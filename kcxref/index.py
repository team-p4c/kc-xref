"""kcxref index: build the SQLite symbol index."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import names
from .macho import MachO, MachOError
from .symbols import connect, replace_image


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--db", required=True, help="SQLite symbol index to create or update")
    parser.add_argument("--build", required=True, help="Apple build of the indexed files, e.g. 26C60")
    parser.add_argument("--bundle-id",
                        help="Bundle ID to record for a single-image Mach-O "
                             "(default: the file name; fileset entries use their own IDs)")
    parser.add_argument("--kind", default=None,
                        help="Source label: kc, kdk, kext, ... (default: kc for a Kernel Collection, "
                             "macho otherwise)")
    parser.add_argument("--ipsw-symbols", action="append", default=[], metavar="JSON",
                        help="Names from 'ipsw kernel symbolicate --json' (repeatable)")
    parser.add_argument("macho", nargs="*", help="Mach-O files with symbols: a Kernel Collection, "
                                                 "a KDK kernel or kext, or an extracted kext")


def index_macho(database, path: Path, build: str, bundle_id: str | None,
                kind: str | None) -> list[tuple[str, int]]:
    image = MachO.open(path)
    resolved = str(path.resolve())
    results = []
    if image.is_fileset:
        for entry_id, entry in image.entries():
            base, size = entry.vm_range()
            count = replace_image(
                database, build=build, bundle_id=entry_id, path=f"{resolved}#{entry_id}",
                uuid=entry.uuid, base=base, size=size, kind=kind or "kc",
                symbols=((s.address, s.name, s.kind) for s in entry.symbols()),
            )
            results.append((entry_id, count))
    else:
        base, size = image.vm_range()
        label = bundle_id or path.name
        count = replace_image(
            database, build=build, bundle_id=label, path=resolved, uuid=image.uuid,
            base=base, size=size, kind=kind or "macho",
            symbols=((s.address, s.name, s.kind) for s in image.symbols()),
        )
        results.append((label, count))
    return results


def load_ipsw_symbols(path: Path) -> list[tuple[int, str, str]]:
    """Read ``{"<decimal address>": "name"}`` as written by ``ipsw kernel symbolicate``."""
    with path.open("r", encoding="utf-8") as handle:
        document = json.load(handle)
    if isinstance(document, list):  # [{"address": ..., "name": ...}]
        pairs = ((item.get("address"), item.get("name") or item.get("symbol")) for item in document)
    elif isinstance(document, dict):
        pairs = document.items()
    else:
        raise ValueError(f"{path}: expected a JSON object or list")
    result = []
    for address, name in pairs:
        if address is None or not isinstance(name, str):
            continue
        value = int(address, 0) if isinstance(address, str) and not address.isdigit() else int(address)
        if value == 0:
            continue
        clean = names.normalize(name)
        if clean is not None:
            result.append((value, clean, "ipsw-symbolicate"))
    return result


def run(args: argparse.Namespace) -> int:
    if not args.macho and not args.ipsw_symbols:
        print("kcxref index: give at least one Mach-O or --ipsw-symbols file", file=sys.stderr)
        return 2
    database = connect(args.db)
    total = 0
    try:
        for value in args.macho:
            path = Path(value)
            try:
                results = index_macho(database, path, args.build, args.bundle_id, args.kind)
            except (OSError, MachOError) as error:
                print(f"kcxref index: {path}: {error}", file=sys.stderr)
                return 1
            count = sum(item[1] for item in results)
            total += count
            detail = f"{len(results)} images" if len(results) > 1 else results[0][0]
            print(f"indexed {count:7d} symbols from {path} ({detail})")
        for value in args.ipsw_symbols:
            path = Path(value)
            symbols = load_ipsw_symbols(path)
            low = min((item[0] for item in symbols), default=0)
            high = max((item[0] for item in symbols), default=0)
            count = replace_image(
                database, build=args.build, bundle_id="ipsw-symbolicate", path=str(path.resolve()),
                uuid=None, base=0, size=high - low, kind="ipsw-symbols", symbols=symbols,
            )
            total += count
            print(f"indexed {count:7d} symbols from {path} (ipsw symbolicate)")
        database.commit()
    finally:
        database.close()
    print(f"total: {total} symbols -> {args.db}")
    return 0
