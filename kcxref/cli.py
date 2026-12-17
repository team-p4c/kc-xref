"""kcxref: patch-diff kexts straight from arm64e Kernel Collections.

kcxref loads one kext of a Kernel Collection into IDA, decodes every pointer
from the KC's chained fixups, names the kernel and kext functions they reach,
and reports the functions that changed between two builds."""

from __future__ import annotations

import argparse
import html
import json
import os
import sys
from dataclasses import dataclass
from pathlib import Path

from . import __version__, changed, idat, index, plan, report
from .core import save_json
from .macho import MachO, MachOError


@dataclass(frozen=True)
class Analysis:
    bundle_id: str
    plan: Path
    database: Path
    export: Path | None
    stats: dict


def analyze(kc: str, bundle_id: str, output: Path, *, idat_path: str, indexes: list[str],
            tables: list[str], diaphora: str | None, force: bool) -> Analysis:
    """Plan, load into IDA, apply, and optionally export one kext. Safe to run again."""
    output.mkdir(parents=True, exist_ok=True)
    plan_path = output / f"{bundle_id}.plan.json"
    document = plan.build(kc, bundle_id, indexes, None, tables)
    save_json(plan_path, document)
    print(plan.summary(document), flush=True)

    database = output / f"{bundle_id}.i64"
    stats_path = output / f"{bundle_id}.apply.json"
    env = {"KCXREF_PLAN": str(plan_path.resolve()), "KCXREF_APPLY": "1", "KCXREF_STATS": str(stats_path.resolve())}
    log = output / f"{bundle_id}.ida.log"
    if database.exists() and not force:
        try:
            idat.run(idat_path, idat.APPLY_SCRIPT, database, env=env, log=log)
        except idat.IDAError as error:
            raise idat.IDAError(f"{error}\nIDA could not reopen {database}. Pass --force to rebuild it.") from error
    else:
        processor = MachO.open(kc).ida_processor
        idat.run(idat_path, idat.APPLY_SCRIPT, Path(kc), env={**env, "IDA_KCACHE_KEXT": bundle_id},
                 create=database, file_format=idat.kernelcache_format(processor), log=log)
    stats = json.loads(stats_path.read_text()) if stats_path.exists() else {}
    print("  ida       " + ", ".join(f"{key}={value}" for key, value in sorted(stats.items()) if value), flush=True)

    export = None
    if diaphora:
        export = output / f"{bundle_id}.diaphora.sqlite"
        if force or not export.exists():
            export.unlink(missing_ok=True)
            idat.run(idat_path, Path(diaphora).resolve(), database,
                     env={"DIAPHORA_AUTO": "1", "DIAPHORA_EXPORT_FILE": str(export.resolve()),
                          "DIAPHORA_USE_DECOMPILER": "1"},
                     log=output / f"{bundle_id}.diaphora.log")
            if not export.exists():
                raise idat.IDAError(f"Diaphora wrote no {export}. See {bundle_id}.diaphora.log.")
    return Analysis(bundle_id, plan_path, database, export, stats)


def find_diaphora(explicit: str | None) -> str | None:
    value = explicit or os.environ.get("KCXREF_DIAPHORA")
    if value and Path(value).is_dir():
        value = str(Path(value) / "diaphora_ida.py")
    if value and not Path(value).is_file():
        raise idat.IDAError(f"Diaphora script not found: {value}")
    return value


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


def add_run_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("kc", help="Kernel Collection")
    parser.add_argument("kexts", nargs="+", metavar="BUNDLE_ID", help="kexts to analyse")
    parser.add_argument("--index", action="append", default=[], metavar="SQLITE",
                        help="symbol index from 'kcxref index' (repeatable)")
    add_common(parser)


def run_run(args: argparse.Namespace) -> int:
    idat_path = idat.find_idat(args.idat)
    diaphora = find_diaphora(args.diaphora)
    for bundle_id in args.kexts:
        result = analyze(args.kc, bundle_id, Path(args.output), idat_path=idat_path, indexes=args.index,
                         tables=args.tables, diaphora=diaphora, force=args.force)
        print(f"  database  {result.database}" + (f"\n  export    {result.export}" if result.export else ""))
    return 0


def add_diff_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("old_kc", help="Kernel Collection of the older build")
    parser.add_argument("new_kc", help="Kernel Collection of the newer build")
    parser.add_argument("kexts", nargs="*", metavar="BUNDLE_ID",
                        help="kexts to compare (default: every kext whose code changed)")
    parser.add_argument("--old-index", action="append", default=[], metavar="SQLITE",
                        help="symbol index for the older build (repeatable)")
    parser.add_argument("--new-index", action="append", default=[], metavar="SQLITE",
                        help="symbol index for the newer build (repeatable)")
    parser.add_argument("--all-structural", action="store_true",
                        help="also report functions whose edges or instructions changed")
    add_common(parser, diaphora_required=True)


def run_diff(args: argparse.Namespace) -> int:
    diaphora = find_diaphora(args.diaphora)
    if diaphora is None:
        print("kcxref diff: pass --diaphora or set KCXREF_DIAPHORA", file=sys.stderr)
        return 2
    idat_path = idat.find_idat(args.idat)
    bundles = list(args.kexts)
    if not bundles:
        bundles = [c.bundle_id for c in changed.compare(args.old_kc, args.new_kc) if c.status == "changed"]
        noun = "kext" if len(bundles) == 1 else "kexts"
        print(f"{len(bundles)} {noun} changed: {', '.join(bundles) or 'none'}", flush=True)
    output = Path(args.output)
    rows = []
    for bundle_id in bundles:
        old = analyze(args.old_kc, bundle_id, output / "old", idat_path=idat_path, indexes=args.old_index,
                      tables=args.tables, diaphora=diaphora, force=args.force)
        new = analyze(args.new_kc, bundle_id, output / "new", idat_path=idat_path, indexes=args.new_index,
                      tables=args.tables, diaphora=diaphora, force=args.force)
        result = report.collect(str(old.export), str(new.export), all_structural=args.all_structural)
        page = output / f"{bundle_id}.html"
        page.write_text(report.render(result, f"old/{bundle_id}", f"new/{bundle_id}"), encoding="utf-8")
        save_json(output / f"{bundle_id}.json", result)
        print(f"  report    {page}: {len(result['changed'])} changed, {len(result['added'])} added, "
              f"{len(result['removed'])} removed functions", flush=True)
        rows.append((bundle_id, result))
    write_index(output / "index.html", args.old_kc, args.new_kc, rows)
    print(f"done: {output / 'index.html'}")
    return 0


def label(path: str, other: str) -> str:
    """The file name, with its folder when both KCs have the same file name."""
    mine, theirs = Path(path), Path(other)
    return f"{mine.parent.name}/{mine.name}" if mine.name == theirs.name else mine.name


def write_index(path: Path, old_kc: str, new_kc: str, rows: list[tuple[str, dict]]) -> None:
    rows = sorted(rows, key=lambda row: -len(row[1]["changed"]))
    body = "".join(
        f'<tr><td><a href="{html.escape(name)}.html">{html.escape(name)}</a></td>'
        f'<td>{len(result["changed"])}</td><td>{len(result["added"])}</td><td>{len(result["removed"])}</td></tr>'
        for name, result in rows) or '<tr><td colspan="4">No kext changed.</td></tr>'
    path.write_text(
        '<!doctype html><meta charset="utf-8"><title>kc-xref diff</title>'
        "<style>body{font:14px -apple-system,system-ui,sans-serif;margin:24px;background:#0f1115;color:#d8dee9}"
        "a{color:#79c0ff}table{border-collapse:collapse}td,th{padding:6px 14px;border-bottom:1px solid #2a313c;"
        "text-align:left}</style>"
        f"<h1>{html.escape(label(old_kc, new_kc))} → {html.escape(label(new_kc, old_kc))}</h1>"
        "<table><tr><th>kext</th><th>changed</th><th>added</th><th>removed</th></tr>"
        f"{body}</table>", encoding="utf-8")


COMMANDS = {
    "changed": (changed.add_arguments, changed.run, "list the kexts whose code differs between two KCs"),
    "diff": (add_diff_arguments, run_diff, "analyse a kext in two KCs and report its changed functions"),
    "run": (add_run_arguments, run_run, "load kexts from a KC into IDA and apply their plans"),
    "plan": (plan.add_arguments, plan.run, "decode a kext's pointers from its KC and name them"),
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
    except (plan.PlanError, idat.IDAError, MachOError, FileNotFoundError) as error:
        print(f"kcxref {args.command}: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
