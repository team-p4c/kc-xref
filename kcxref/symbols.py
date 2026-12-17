"""The SQLite symbol index.

Each indexed file is an ``images`` row. Its ``rank`` orders sources when two
of them name the same address: 0 for a Mach-O symbol table (Kernel Collection,
KDK, kext), 1 for names that ``ipsw kernel symbolicate`` inferred.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterable, Iterator
from pathlib import Path

from .core import from_sql_i64, to_sql_i64

SCHEMA_VERSION = 2

SCHEMA = """
PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS images (
  id INTEGER PRIMARY KEY,
  build TEXT NOT NULL,
  bundle_id TEXT NOT NULL,
  path TEXT NOT NULL,
  uuid TEXT,
  base INTEGER NOT NULL,
  size INTEGER NOT NULL,
  kind TEXT NOT NULL,
  rank INTEGER NOT NULL DEFAULT 0,
  UNIQUE(build, bundle_id, path)
);
CREATE TABLE IF NOT EXISTS symbols (
  id INTEGER PRIMARY KEY,
  image_id INTEGER NOT NULL REFERENCES images(id) ON DELETE CASCADE,
  address INTEGER NOT NULL,
  rva INTEGER NOT NULL,
  name TEXT NOT NULL,
  symbol_kind TEXT,
  source TEXT NOT NULL,
  prototype TEXT,
  UNIQUE(image_id, address, name)
);
CREATE INDEX IF NOT EXISTS symbols_address_idx ON symbols(address);
CREATE INDEX IF NOT EXISTS symbols_name_idx ON symbols(name);
CREATE INDEX IF NOT EXISTS images_build_idx ON images(build);
"""

RANKS = {"ipsw-symbols": 1}

# Prefer real names over IDA-style placeholders, then the shortest.
NAME_ORDER = ("i.rank, CASE WHEN substr(s.name, 1, 4) = 'sub_' THEN 1 ELSE 0 END, "
              "LENGTH(s.name), s.name")


def rank_for(kind: str) -> int:
    return RANKS.get(kind, 0)


def connect(path: str | Path) -> sqlite3.Connection:
    database = sqlite3.connect(str(path))
    database.row_factory = sqlite3.Row
    database.executescript(SCHEMA)
    columns = {row["name"] for row in database.execute("PRAGMA table_info(images)")}
    if "rank" not in columns:  # schema 1
        database.execute("ALTER TABLE images ADD COLUMN rank INTEGER NOT NULL DEFAULT 0")
        database.execute("UPDATE images SET rank=1 WHERE kind='ipsw-symbols'")
    database.execute("INSERT OR REPLACE INTO meta(key, value) VALUES('schema_version', ?)",
                     (str(SCHEMA_VERSION),))
    database.commit()
    return database


def open_readonly(path: str | Path) -> sqlite3.Connection:
    resolved = Path(path).resolve()
    if not resolved.exists():
        raise FileNotFoundError(f"symbol index not found: {path}")
    database = sqlite3.connect(f"file:{resolved}?mode=ro", uri=True)
    database.row_factory = sqlite3.Row
    return database


def replace_image(database: sqlite3.Connection, *, build: str, bundle_id: str, path: str,
                  uuid: str | None, base: int, size: int, kind: str,
                  symbols: Iterable[tuple[int, str, str | None]]) -> int:
    """Insert or refresh one image and all of its symbols. Returns the symbol count."""
    database.execute(
        """INSERT INTO images(build,bundle_id,path,uuid,base,size,kind,rank)
           VALUES(?,?,?,?,?,?,?,?)
           ON CONFLICT(build,bundle_id,path) DO UPDATE SET
             uuid=excluded.uuid, base=excluded.base, size=excluded.size,
             kind=excluded.kind, rank=excluded.rank""",
        (build, bundle_id, path, uuid, to_sql_i64(base), size, kind, rank_for(kind)),
    )
    image_id = database.execute(
        "SELECT id FROM images WHERE build=? AND bundle_id=? AND path=?",
        (build, bundle_id, path),
    ).fetchone()[0]
    database.execute("DELETE FROM symbols WHERE image_id=?", (image_id,))
    before = database.total_changes
    database.executemany(
        """INSERT OR IGNORE INTO symbols(image_id,address,rva,name,symbol_kind,source,prototype)
           VALUES(?,?,?,?,?,?,NULL)""",
        ((image_id, to_sql_i64(address), to_sql_i64(address - base), name, kind_text, path)
         for address, name, kind_text in symbols),
    )
    return database.total_changes - before


def _rank_expr(database: sqlite3.Connection) -> str:
    columns = {row[1] for row in database.execute("PRAGMA table_info(images)")}
    if "rank" in columns:
        return NAME_ORDER
    return NAME_ORDER.replace("i.rank, ", "")


def lookup_exact(database: sqlite3.Connection, addresses: Iterable[int],
                 build: str | None = None) -> dict[int, sqlite3.Row]:
    """Best name for each address that has one."""
    wanted = sorted({to_sql_i64(address) for address in addresses})
    result: dict[int, sqlite3.Row] = {}
    order = _rank_expr(database)
    build_clause = "AND i.build=?" if build else ""
    for start in range(0, len(wanted), 500):
        chunk = wanted[start:start + 500]
        params: list[object] = list(chunk)
        if build:
            params.append(build)
        rows = database.execute(
            f"""SELECT s.*, i.build, i.bundle_id, i.uuid, i.base, i.path image_path, i.kind image_kind
                  FROM symbols s JOIN images i ON i.id=s.image_id
                 WHERE s.address IN ({','.join('?' * len(chunk))}) {build_clause}
                 ORDER BY s.address, {order}""",
            params,
        )
        for row in rows:
            result.setdefault(from_sql_i64(row["address"]), row)
    return result


def symbols_in_range(database: sqlite3.Connection, start: int, end: int,
                     build: str | None = None) -> Iterator[sqlite3.Row]:
    """Best-named symbol for each address in [start, end)."""
    params: list[object] = [to_sql_i64(start), to_sql_i64(end - 1)]
    build_clause = ""
    if build:
        build_clause = "AND i.build=?"
        params.append(build)
    seen: set[int] = set()
    for row in database.execute(
        f"""SELECT s.*, i.build, i.bundle_id, i.path image_path, i.kind image_kind
              FROM symbols s JOIN images i ON i.id=s.image_id
             WHERE s.address>=? AND s.address<=? {build_clause}
             ORDER BY s.address, {_rank_expr(database)}""",
        params,
    ):
        if row["address"] not in seen:
            seen.add(row["address"])
            yield row
