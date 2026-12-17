"""Analyse kexts in IDA, one cached step at a time, in one process or several.

Each kext gets a manifest next to its outputs. It records what each step was
built from: the KC, the kext's UUID, a digest of the plan, the kc-xref version,
and the Diaphora version. A step runs again only when one of those changed.
IDA and Diaphora write to a .partial file that is renamed only after they exit
0 and the result passes a check, so an interrupted run never leaves a database
or an export that a later run would reuse.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import time
import traceback
from concurrent.futures import ProcessPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from . import __version__, idat, plan
from .core import load_json, save_json
from .macho import MachO, MachOError
from .report import ReportError

MANIFEST_SCHEMA = "kcxref.manifest/v1"
SQLITE_SIDE_FILES = ("-wal", "-shm", "-journal", "-crash")


class OutputConflict(RuntimeError):
    pass


class ExportError(idat.IDAError):
    pass


# Errors that fail one kext and let the others go on.
ERRORS = (plan.PlanError, idat.IDAError, MachOError, ReportError, OutputConflict, OSError,
          sqlite3.Error, ValueError, KeyError)


@dataclass(frozen=True)
class Tools:
    idat: str
    diaphora: str | None = None


@dataclass(frozen=True)
class Step:
    name: str
    seconds: float
    cached: bool = False


@dataclass
class Analysis:
    bundle_id: str
    plan: Path
    database: Path
    export: Path | None
    stats: dict
    summary: str
    steps: list[Step] = field(default_factory=list)


def diaphora_version(script: str | None) -> str | None:
    """VERSION_VALUE from the diaphora.py next to ``script``."""
    if not script:
        return None
    source = Path(script).resolve().parent / "diaphora.py"
    try:
        match = re.search(r'^VERSION_VALUE\s*=\s*["\']([^"\']+)', source.read_text(errors="replace"), re.M)
    except OSError:
        return None
    return match.group(1) if match else None


def plan_digest(document: dict[str, Any]) -> str:
    """SHA-256 of what the plan tells IDA, leaving out file paths."""
    stable = {key: value for key, value in document.items() if key not in ("boot_kc", "index_builds")}
    stable["kc"] = {key: value for key, value in document["kc"].items() if key != "path"}
    stable["kext"] = {key: value for key, value in document["kext"].items() if key != "path"}
    return hashlib.sha256(json.dumps(stable, sort_keys=True).encode()).hexdigest()


def _unlink(*paths: Path) -> None:
    for path in paths:
        if path.is_file() or path.is_symlink():
            path.unlink()


def _sqlite_files(path: Path) -> list[Path]:
    return [path, *(Path(f"{path}{suffix}") for suffix in SQLITE_SIDE_FILES)]


def analyze(kc: str, bundle_id: str, output: Path, *, tools: Tools, indexes: list[str] = (),
            tables: list[str] = (), build: str | None = None, boot_kc: str | None = None,
            force: bool = False, on_step: Callable[[Step], None] | None = None) -> Analysis:
    """Plan, load into IDA, apply, and export one kext, reusing every step whose inputs did not change."""
    output.mkdir(parents=True, exist_ok=True)
    steps: list[Step] = []

    def done(name: str, started: float, cached: bool = False) -> None:
        step = Step(name, time.monotonic() - started, cached)
        steps.append(step)
        if on_step is not None:
            on_step(step)

    started = time.monotonic()
    document = plan.build(kc, bundle_id, list(indexes), build, list(tables), boot_kc)
    bundle_id = document["kext"]["bundle_id"]
    plan_path = output / f"{bundle_id}.plan.json"
    save_json(plan_path, document)
    done("plan", started)

    identity = document["kc"]["identity"]
    kext_uuid = document["kext"]["uuid"]
    manifest_path = output / f"{bundle_id}.manifest.json"
    manifest = load_json(manifest_path) if manifest_path.is_file() else {}
    if manifest and not force and (manifest.get("kc"), manifest.get("kext_uuid")) != (identity, kext_uuid):
        raise OutputConflict(
            f"{output} already holds {bundle_id} from another Kernel Collection "
            f"(KC {manifest.get('kc')}, kext {manifest.get('kext_uuid')}; this one is KC {identity}, "
            f"kext {kext_uuid}). Use another -o folder, or pass --force to replace it.")

    database = output / f"{bundle_id}.i64"
    stats_path = output / f"{bundle_id}.apply.json"
    database_key = {"kc": identity, "kext_uuid": kext_uuid, "plan_sha256": plan_digest(document),
                    "kcxref": __version__}
    started = time.monotonic()
    if not force and manifest.get("database") == database_key and database.is_file() and stats_path.is_file():
        done("ida", started, cached=True)
    else:
        manifest = {"schema": MANIFEST_SCHEMA, "bundle_id": bundle_id, "kc": identity,
                    "kc_uuid": document["kc"]["uuid"], "kext_uuid": kext_uuid,
                    "plan_sha256": database_key["plan_sha256"], "kcxref": __version__,
                    "idat": tools.idat, "database": None, "export": None}
        save_json(manifest_path, manifest)
        export_path = output / f"{bundle_id}.diaphora.sqlite"
        _unlink(database, stats_path, *_sqlite_files(export_path))
        _build_database(kc, bundle_id, output, plan_path, stats_path, database, tools)
        manifest["database"] = database_key
        save_json(manifest_path, manifest)
        done("ida", started)
    stats = load_json(stats_path)

    export = None
    if tools.diaphora:
        export = output / f"{bundle_id}.diaphora.sqlite"
        version = diaphora_version(tools.diaphora)
        export_key = {"database": database_key, "diaphora": version}
        started = time.monotonic()
        if not force and manifest.get("export") == export_key and export.is_file():
            done("export", started, cached=True)
        else:
            manifest["export"] = None
            save_json(manifest_path, manifest)
            _build_export(bundle_id, output, database, export, tools)
            manifest["export"] = export_key
            manifest["diaphora"] = {"script": str(Path(tools.diaphora).resolve()), "version": version}
            save_json(manifest_path, manifest)
            done("export", started)
    return Analysis(bundle_id, plan_path, database, export, stats, plan.summary(document), steps)


def _build_database(kc: str, bundle_id: str, output: Path, plan_path: Path, stats_path: Path,
                    database: Path, tools: Tools) -> None:
    partial = output / f"{bundle_id}.partial.i64"
    for leftover in output.glob(f"{bundle_id}.partial.*"):
        _unlink(leftover)
    log = output / f"{bundle_id}.ida.log"
    _unlink(log)
    env = {"KCXREF_PLAN": str(plan_path.resolve()), "KCXREF_APPLY": "1",
           "KCXREF_STATS": str(stats_path.resolve()), "IDA_KCACHE_KEXT": bundle_id}
    processor = MachO.open(kc).ida_processor
    idat.run(tools.idat, idat.APPLY_SCRIPT, Path(kc), env=env, create=partial,
             file_format=idat.kernelcache_format(processor), log=log)
    if not partial.is_file() or partial.stat().st_size == 0:
        raise idat.IDAError(f"IDA exited 0 but wrote no database {partial.name}. See {log}."
                            + ("\n" + idat.log_tail(log) if idat.log_tail(log) else ""))
    if not stats_path.is_file():
        raise idat.IDAError(f"the apply script did not finish: no {stats_path.name}. See {log}.")
    partial.replace(database)
    for leftover in output.glob(f"{bundle_id}.partial.*"):
        _unlink(leftover)


def _build_export(bundle_id: str, output: Path, database: Path, export: Path, tools: Tools) -> None:
    partial = output / f"{bundle_id}.diaphora.partial.sqlite"
    _unlink(*_sqlite_files(partial))
    log = output / f"{bundle_id}.diaphora.log"
    _unlink(log)
    idat.run(tools.idat, Path(tools.diaphora).resolve(), database,
             env={"DIAPHORA_AUTO": "1", "DIAPHORA_EXPORT_FILE": str(partial.resolve()),
                  "DIAPHORA_USE_DECOMPILER": "1"},
             log=log)
    try:
        check_export(partial)
    except ExportError as error:
        tail = idat.log_tail(log)
        _unlink(*_sqlite_files(partial))
        raise ExportError(f"{error}. See {log}." + (f"\n{tail}" if tail else "")) from None
    _unlink(*_sqlite_files(export))
    partial.replace(export)
    _unlink(*_sqlite_files(partial))  # the -shm file that a crashed exporter left


def check_export(path: Path) -> int:
    """Check a finished Diaphora export and fold its WAL into the file. Returns the function count."""
    if not path.is_file():
        raise ExportError(f"Diaphora wrote no {path.name}")
    if Path(f"{path}-crash").exists():
        raise ExportError(f"Diaphora left {path.name}-crash, so the export did not finish")
    database = sqlite3.connect(str(path))
    try:
        tables = {row[0] for row in database.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        missing = {"functions", "version"} - tables
        if missing:
            raise ExportError(f"{path.name} lacks the table {', '.join(sorted(missing))}")
        count = database.execute("SELECT COUNT(*) FROM functions").fetchone()[0]
        if not count:
            raise ExportError(f"Diaphora exported no functions to {path.name}")
        # The file is renamed next; its WAL would not follow it.
        database.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        database.execute("PRAGMA journal_mode=DELETE")
    except sqlite3.DatabaseError as error:
        raise ExportError(f"{path.name} is not a readable SQLite database: {error}") from None
    finally:
        database.close()
    return count


# -------------------------------------------------------------------- jobs
@dataclass(frozen=True)
class Job:
    number: int  # the kext's position, from 1
    total: int
    bundle_id: str
    side: str  # "old", "new", or "" for run
    kc: str
    output: str
    tools: Tools
    options: dict = field(default_factory=dict, hash=False)


@dataclass
class JobResult:
    job: Job
    analysis: Analysis | None
    error: str | None
    steps: list[Step]
    seconds: float


def run_job(job: Job, on_step: Callable[[Job, Step], None] | None = None) -> JobResult:
    """Analyse one kext of one KC. Errors are returned, not raised."""
    started = time.monotonic()
    steps: list[Step] = []

    def record(step: Step) -> None:
        steps.append(step)
        if on_step is not None:
            on_step(job, step)

    try:
        analysis = analyze(job.kc, job.bundle_id, Path(job.output), tools=job.tools, on_step=record,
                           **job.options)
        return JobResult(job, analysis, None, steps, time.monotonic() - started)
    except ERRORS as error:
        message = str(error)
    except Exception as error:  # noqa: BLE001 - a bug in one kext must not stop the others
        message = f"{type(error).__name__}: {error}\n{traceback.format_exc(limit=8)}"
    return JobResult(job, None, message, steps, time.monotonic() - started)


def workers(requested: int) -> int:
    return max(1, min(requested, os.cpu_count() or 1))


def run_jobs(jobs: list[Job], count: int, on_step: Callable[[Job, Step], None],
             on_result: Callable[[JobResult], None]) -> None:
    """Run ``jobs`` in this process (count 1) or in a pool of ``count`` processes."""
    if count <= 1 or len(jobs) <= 1:
        for job in jobs:
            on_result(run_job(job, on_step))
        return
    pool = ProcessPoolExecutor(max_workers=count)
    try:
        futures = {pool.submit(run_job, job): job for job in jobs}
        for future in as_completed(futures):
            try:
                result = future.result()
            except Exception as error:  # noqa: BLE001 - e.g. a worker that crashed
                result = JobResult(futures[future], None, f"worker failed: {type(error).__name__}: {error}", [], 0)
            for step in result.steps:
                on_step(result.job, step)
            on_result(result)
    except BaseException:
        pool.shutdown(wait=False, cancel_futures=True)
        raise
    pool.shutdown(wait=True)
