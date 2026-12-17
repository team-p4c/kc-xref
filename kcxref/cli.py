"""kcxref: patch-diff kexts straight from arm64e Kernel Collections.

kcxref loads one kext of a Kernel Collection into IDA, decodes every pointer
from the KC's chained fixups, names the kernel and kext functions they reach,
and reports the functions that changed between two builds."""

from __future__ import annotations

import argparse
import html
import json
import os
import sqlite3
import sys
from pathlib import Path

from . import __version__, changed, idat, index, kernelcache, pipeline, plan, plandiff, report
from .core import save_json
from .macho import MachO, MachOError
from .pipeline import Job, JobResult, Step, Tools


def find_diaphora(explicit: str | None) -> str | None:
    value = explicit or os.environ.get("KCXREF_DIAPHORA")
    if value and Path(value).is_dir():
        value = str(Path(value) / "diaphora_ida.py")
    if value and not Path(value).is_file():
        raise idat.IDAError(f"Diaphora script not found: {value}")
    return value


def kc_cache(output: Path) -> Path:
    """Where IM4P kernelcaches are decompressed to."""
    return output / ".kc-cache"


class Progress:
    """Progress on stderr as '[i/N] bundle side: step (Ns)', or JSON lines on stdout with --json."""

    def __init__(self, json_lines: bool):
        self.json_lines = json_lines

    def emit(self, event: str, **fields) -> None:
        print(json.dumps({"event": event, **fields}), flush=True)

    def say(self, text: str) -> None:
        if not self.json_lines:
            print(text, flush=True)

    def step(self, job: Job, step: Step) -> None:
        if self.json_lines:
            self.emit("step", index=job.number, total=job.total, bundle_id=job.bundle_id, side=job.side,
                      step=step.name, seconds=round(step.seconds, 3), cached=step.cached)
            return
        timing = "cached" if step.cached else (
            f"{step.seconds:.1f}s" if step.seconds < 10 else f"{step.seconds:.0f}s")
        where = f"{job.bundle_id} {job.side}" if job.side else job.bundle_id
        print(f"[{job.number}/{job.total}] {where}: {step.name} ({timing})", file=sys.stderr, flush=True)

    def failure(self, number: int, total: int, bundle_id: str, error: str) -> None:
        if not self.json_lines:
            indented = "\n".join("  " + line for line in error.splitlines())
            print(f"[{number}/{total}] {bundle_id}: failed\n{indented}", file=sys.stderr, flush=True)


def jobs_option(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("-j", "--jobs", type=int, default=1, metavar="N",
                        help="run N IDA jobs at once (default 1; at most the CPU count)")
    parser.add_argument("--json", action="store_true", help="print progress as JSON lines on stdout")


# ---------------------------------------------------------------- commands
def add_apply_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("database", help="IDA database (.i64) of the kext")
    parser.add_argument("--plan", required=True, help="plan from 'kcxref plan'")
    parser.add_argument("--idat", help="idat binary (default: KCXREF_IDAT, PATH, /Applications/IDA*)")
    parser.add_argument("--force", action="store_true", help="apply even if the plan does not match")
    parser.epilog = f"In the IDA GUI, run {idat.APPLY_SCRIPT} with File > Script file instead."


def run_apply(args: argparse.Namespace) -> int:
    database = Path(args.database)
    if database.suffix not in {".i64", ".idb"}:
        print("kcxref apply: give an IDA database (.i64). 'kcxref run' creates one from the KC.",
              file=sys.stderr)
        return 2
    stats_path = database.with_suffix(".apply.json")
    env = {"KCXREF_PLAN": str(Path(args.plan).resolve()), "KCXREF_APPLY": "1", "KCXREF_STATS": str(stats_path)}
    if args.force:
        env["KCXREF_FORCE"] = "1"
    idat.run(idat.find_idat(args.idat), idat.APPLY_SCRIPT, database, env=env,
             log=database.with_suffix(".ida.log"))
    stats = json.loads(stats_path.read_text()) if stats_path.exists() else {}
    print(f"{database}: " + ", ".join(f"{key}={value}" for key, value in sorted(stats.items()) if value))
    return 0


def add_common(parser: argparse.ArgumentParser, *, diaphora_required: bool = False) -> None:
    parser.add_argument("-o", "--output", required=True, help="directory for every output")
    parser.add_argument("--idat", help="idat binary (default: KCXREF_IDAT, PATH, /Applications/IDA*)")
    parser.add_argument("--diaphora", required=False,
                        help="diaphora_ida.py or the Diaphora folder (default: KCXREF_DIAPHORA)"
                             + ("; needed" if diaphora_required else "; exports the databases when given"))
    parser.add_argument("--tables", action="append", default=[], metavar="JSON",
                        help="dispatch-table config (repeatable)")
    parser.add_argument("--force", action="store_true", help="rebuild databases and exports")
    jobs_option(parser)


def add_run_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("kc", help="Kernel Collection")
    parser.add_argument("kexts", nargs="+", metavar="BUNDLE_ID", help="kexts to analyse")
    parser.add_argument("--index", action="append", default=[], metavar="SQLITE",
                        help="symbol index from 'kcxref index' (repeatable)")
    parser.add_argument("--build", help="build of the indexes to use (default: the one matching the KC)")
    parser.add_argument("--boot-kc", metavar="KC", help="boot KC that an auxiliary KC's pointers reach")
    add_common(parser)


def run_run(args: argparse.Namespace) -> int:
    tools = Tools(idat.find_idat(args.idat), find_diaphora(args.diaphora))
    output = Path(args.output)
    kc = kernelcache.prepare(args.kc, kc_cache(output))
    progress = Progress(args.json)
    options = {"indexes": args.index, "tables": args.tables, "build": args.build, "boot_kc": args.boot_kc,
               "force": args.force}
    jobs = [Job(number, len(args.kexts), bundle_id, "", kc, str(output), tools, options)
            for number, bundle_id in enumerate(args.kexts, 1)]
    failures = 0

    def on_result(result: JobResult) -> None:
        nonlocal failures
        job, analysis = result.job, result.analysis
        if analysis is None:
            failures += 1
            if progress.json_lines:
                progress.emit("kext", index=job.number, total=job.total, bundle_id=job.bundle_id,
                              status="failed", error=result.error)
            else:
                print(f"kcxref run: {job.bundle_id}: {result.error}", file=sys.stderr, flush=True)
            return
        if progress.json_lines:
            progress.emit("kext", index=job.number, total=job.total, bundle_id=analysis.bundle_id, status="ok",
                          database=str(analysis.database), export=str(analysis.export or "") or None,
                          stats=analysis.stats)
            return
        print(analysis.summary)
        print("  ida       " + ", ".join(f"{key}={value}" for key, value in sorted(analysis.stats.items())
                                         if value))
        print(f"  database  {analysis.database}" + (f"\n  export    {analysis.export}" if analysis.export else ""),
              flush=True)

    pipeline.run_jobs(jobs, pipeline.workers(args.jobs), progress.step, on_result)
    if progress.json_lines:
        progress.emit("done", failed=failures)
    return 1 if failures else 0


def add_diff_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("old_kc", help="Kernel Collection of the older build")
    parser.add_argument("new_kc", help="Kernel Collection of the newer build")
    parser.add_argument("kexts", nargs="*", metavar="BUNDLE_ID",
                        help="kexts to compare (default: every kext whose code or data changed)")
    for side in ("old", "new"):
        parser.add_argument(f"--{side}-index", action="append", default=[], metavar="SQLITE",
                            help=f"symbol index for the {side}er build (repeatable)")
        parser.add_argument(f"--{side}-build", metavar="BUILD",
                            help=f"build of the {side} indexes to use (default: the one matching the KC)")
        parser.add_argument(f"--{side}-boot-kc", metavar="KC", help=f"boot KC of the {side} auxiliary KC")
    report.add_selection_arguments(parser)
    add_common(parser, diaphora_required=True)


REPORT_ERRORS = (report.ReportError, sqlite3.Error, OSError)


class DiffState:
    """The status of every kext, written to index.html and summary.json after each change."""

    def __init__(self, output: Path, old_kc: str, new_kc: str, bundles: list[str],
                 changes: dict[str, str], added: list[str], removed: list[str]):
        self.output = output
        self.kcs = {"old": old_kc, "new": new_kc}
        self.added, self.removed = added, removed
        self.records = {bundle_id: {"bundle_id": bundle_id, "status": "pending",
                                    "change": changes.get(bundle_id), "error": None}
                        for bundle_id in bundles}

    def counts(self) -> dict[str, int]:
        statuses = [record["status"] for record in self.records.values()]
        return {status: statuses.count(status) for status in ("ok", "failed", "skipped", "pending")}

    def write(self) -> None:
        counts = self.counts()
        save_json(self.output / "summary.json", {
            "schema": "kcxref.diff-summary/v1", "kcxref": __version__,
            "complete": counts["pending"] == 0,
            "old_kc": self.kcs["old"], "new_kc": self.kcs["new"], "counts": counts,
            "kexts": list(self.records.values()),
            "added_kexts": self.added, "removed_kexts": self.removed,
        })
        page = self.output / "index.html"
        temporary = page.with_name(f".index.html.{os.getpid()}.tmp")
        temporary.write_text(index_page(self.kcs["old"], self.kcs["new"], list(self.records.values()),
                                        self.added, self.removed), encoding="utf-8")
        temporary.replace(page)


def run_diff(args: argparse.Namespace) -> int:
    diaphora = find_diaphora(args.diaphora)
    if diaphora is None:
        print("kcxref diff: pass --diaphora or set KCXREF_DIAPHORA", file=sys.stderr)
        return 2
    tools = Tools(idat.find_idat(args.idat), diaphora)
    output = Path(args.output)
    output.mkdir(parents=True, exist_ok=True)
    progress = Progress(args.json)
    kcs = {side: kernelcache.prepare(path, kc_cache(output))
           for side, path in (("old", args.old_kc), ("new", args.new_kc))}
    entries = {}
    for side, path in kcs.items():
        image = MachO.open(path)
        if not image.is_fileset:
            raise MachOError(f"{path} is not a Kernel Collection (no fileset entries)")
        entries[side] = {entry_id for entry_id, _, _ in image.fileset_entries}
    added = sorted(entries["new"] - entries["old"])
    removed = sorted(entries["old"] - entries["new"])
    changes: dict[str, str] = {}
    bundles = list(dict.fromkeys(args.kexts))
    if not bundles:
        changes = {c.bundle_id: c.status for c in changed.compare(kcs["old"], kcs["new"])
                   if c.status in changed.DIFF_STATUSES}
        bundles = list(changes)
        noun = "kext" if len(bundles) == 1 else "kexts"
        progress.say(f"{len(bundles)} {noun} changed: {', '.join(bundles) or 'none'}")
    if progress.json_lines:
        progress.emit("start", kexts=bundles, added_kexts=added, removed_kexts=removed)

    state = DiffState(output, args.old_kc, args.new_kc, bundles, changes, added, removed)
    jobs = []
    for number, bundle_id in enumerate(bundles, 1):
        present = [side for side in ("old", "new") if bundle_id in entries[side]]
        if len(present) < 2:
            reason = f"only in the {present[0]}er KC" if present else "in neither KC"
            state.records[bundle_id].update(status="skipped", error=reason)
            if progress.json_lines:
                progress.emit("kext", index=number, total=len(bundles), bundle_id=bundle_id, status="skipped",
                              error=reason)
            else:
                print(f"[{number}/{len(bundles)}] {bundle_id}: skipped, {reason}", file=sys.stderr, flush=True)
            continue
        for side in ("old", "new"):
            options = {"indexes": getattr(args, f"{side}_index"), "build": getattr(args, f"{side}_build"),
                       "boot_kc": getattr(args, f"{side}_boot_kc"), "tables": args.tables, "force": args.force}
            jobs.append(Job(number, len(bundles), bundle_id, side, kcs[side], str(output / side), tools, options))
    state.write()

    finished: dict[str, dict[str, JobResult]] = {}

    def on_result(result: JobResult) -> None:
        job = result.job
        finished.setdefault(job.bundle_id, {})[job.side] = result
        if len(finished[job.bundle_id]) == 2:
            finish(job, finished.pop(job.bundle_id))
            state.write()

    def finish(job: Job, sides: dict[str, JobResult]) -> None:
        record = state.records[job.bundle_id]
        record["seconds"] = round(sum(result.seconds for result in sides.values()), 1)
        errors = [f"{side}: {sides[side].error}" for side in ("old", "new") if sides[side].error]
        if not errors:
            try:
                result = report.collect(str(sides["old"].analysis.export), str(sides["new"].analysis.export),
                                        bb_only=args.bb_only, all_structural=args.all_structural)
                page = output / f"{job.bundle_id}.html"
                page.write_text(report.render(result, f"old/{job.bundle_id}", f"new/{job.bundle_id}"),
                                encoding="utf-8")
                save_json(output / f"{job.bundle_id}.json", result)
            except REPORT_ERRORS as error:
                errors.append(f"report: {error}")
        if errors:
            record.update(status="failed", error="\n".join(errors))
            if progress.json_lines:
                progress.emit("kext", index=job.number, total=job.total, bundle_id=job.bundle_id,
                              status="failed", error=record["error"])
            else:
                progress.failure(job.number, job.total, job.bundle_id, record["error"])
            return
        record.update(status="ok", changed=len(result["changed"]), added=len(result["added"]),
                      removed=len(result["removed"]), masked_out=result["masked_out"],
                      report=f"{job.bundle_id}.html", json=f"{job.bundle_id}.json")
        if progress.json_lines:
            progress.emit("kext", index=job.number, total=job.total, bundle_id=job.bundle_id, status="ok",
                          changed=record["changed"], added=record["added"], removed=record["removed"],
                          report=str(page))
        else:
            print(f"[{job.number}/{job.total}] {job.bundle_id}: {record['changed']} changed, "
                  f"{record['added']} added, {record['removed']} removed functions -> {page}", flush=True)

    try:
        pipeline.run_jobs(jobs, pipeline.workers(args.jobs), progress.step, on_result)
    finally:
        state.write()
    counts = state.counts()
    if progress.json_lines:
        progress.emit("done", index=str(output / "index.html"), summary=str(output / "summary.json"), **counts)
    else:
        failed = f", {counts['failed']} failed" if counts["failed"] else ""
        print(f"done: {output / 'index.html'} ({counts['ok']} ok{failed})")
    return 1 if counts["failed"] else 0


def label(path: str, other: str) -> str:
    """The file name, with its folder when both KCs have the same file name."""
    mine, theirs = Path(path), Path(other)
    return f"{mine.parent.name}/{mine.name}" if mine.name == theirs.name else mine.name


STATUS_ORDER = {"failed": 0, "ok": 1, "skipped": 2, "pending": 3}


def index_page(old_kc: str, new_kc: str, records: list[dict], added: list[str], removed: list[str]) -> str:
    records = sorted(records, key=lambda r: (STATUS_ORDER[r["status"]], -r.get("changed", 0), r["bundle_id"]))
    rows = []
    for record in records:
        name = html.escape(record["bundle_id"])
        if record["status"] == "ok":
            cells = (f'<td><a href="{html.escape(record["report"])}">{name}</a></td><td>ok</td>'
                     f'<td>{record["changed"]}</td><td>{record["added"]}</td><td>{record["removed"]}</td>')
        else:
            error = html.escape((record.get("error") or "").strip())
            cells = (f'<td>{name}</td><td class="{record["status"]}">{record["status"]}</td>'
                     f'<td colspan="3"><pre>{error}</pre></td>')
        change = html.escape(record.get("change") or "")
        rows.append(f"<tr>{cells}<td>{change}</td></tr>")
    body = "".join(rows) or '<tr><td colspan="6">No kext changed.</td></tr>'
    extra = "".join(
        f"<h2>{title} ({len(names)})</h2><ul>" + "".join(f"<li>{html.escape(n)}</li>" for n in names) + "</ul>"
        for title, names in (("Kexts added in the newer KC", added), ("Kexts removed from the newer KC", removed))
        if names)
    return (
        '<!doctype html><meta charset="utf-8"><title>kc-xref diff</title>'
        "<style>body{font:14px -apple-system,system-ui,sans-serif;margin:24px;background:#0f1115;color:#d8dee9}"
        "a{color:#79c0ff}table{border-collapse:collapse}td,th{padding:6px 14px;border-bottom:1px solid #2a313c;"
        "text-align:left;vertical-align:top}pre{margin:0;white-space:pre-wrap;max-width:70ch;font-size:12px}"
        ".failed{color:#ffb3ba}.skipped,.pending{color:#8b949e}h2{font-size:15px}</style>"
        f"<h1>{html.escape(label(old_kc, new_kc))} → {html.escape(label(new_kc, old_kc))}</h1>"
        "<table><tr><th>kext</th><th>status</th><th>changed</th><th>added</th><th>removed</th><th>change</th></tr>"
        f"{body}</table>{extra}")


COMMANDS = {
    "changed": (changed.add_arguments, changed.run, "list the kexts whose code or data differs between two KCs"),
    "diff": (add_diff_arguments, run_diff, "analyse a kext in two KCs and report its changed functions"),
    "run": (add_run_arguments, run_run, "load kexts from a KC into IDA and apply their plans"),
    "plan": (plan.add_arguments, plan.run, "decode a kext's pointers from its KC and name them"),
    "plandiff": (plandiff.add_arguments, plandiff.run,
                 "compare a kext's pointer slots, such as vtables, between two KCs without IDA"),
    "apply": (add_apply_arguments, run_apply, "apply a plan to an existing IDA database"),
    "index": (index.add_arguments, index.run, "index symbols from a KC, KDK, kext, or ipsw JSON"),
    "report": (report.add_arguments, report.run, "compare two Diaphora exports"),
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="kcxref", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--version", action="version", version=f"kc-xref {__version__}")
    commands = parser.add_subparsers(dest="command", metavar="COMMAND")
    commands.required = True
    for name, (add, handler, help_text) in COMMANDS.items():
        sub = commands.add_parser(name, help=help_text, description=help_text)
        add(sub)
        sub.set_defaults(handler=handler)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.handler(args)
    except (plan.PlanError, idat.IDAError, MachOError, report.ReportError, pipeline.OutputConflict,
            FileNotFoundError) as error:
        print(f"kcxref {args.command}: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
