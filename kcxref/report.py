"""kcxref report: list the functions that changed between two Diaphora exports.

Functions are paired by mangled name, using only names that occur once in each
database. Before comparing pseudocode, the report masks what changes in every
build without a code change: IDA's address-derived names (sub_, loc_, off_,
qword_, ...), kernel addresses, and the numbering of Hex-Rays locals. A
function whose masked pseudocode is the same in both builds is not listed, so
the list is what the patch touched.
"""

from __future__ import annotations

import argparse
import difflib
import html
import json
import re
import sqlite3
from pathlib import Path

REQUIRED_COLUMNS = {"name", "mangled_function", "nodes", "edges", "instructions", "size",
                    "pseudocode", "assembly"}

AUTO_NAME = re.compile(
    r"\b(?:sub|loc|locret|off|unk|byte|word|dword|qword|xmmword|stru|asc|flt|dbl|algn|j|nullsub|"
    r"jpt|def|funcs|__kcxref)_[0-9A-Fa-f]{4,16}(?:_[0-9]+)?\b")
# A 64-bit kernel address: 0xFFFFFE... on macOS, 0xFFFFFFF0... on iOS. Values from
# KERNEL_HIGH up are small negative numbers and masks, such as 0xFFFFFFFFFFFFFFF0.
KERNEL_ADDRESS = re.compile(r"\b0x[Ff]{4}[0-9A-Fa-f]{12}(?![0-9A-Fa-f])")
KERNEL_LOW = 0xFFFF800000000000
KERNEL_HIGH = 0xFFFFFFFFF0000000
# Hex-Rays numbers locals (v1), arguments (a1), and labels (LABEL_1). One new local
# renumbers the rest, so each side gets its own numbers in order of first use.
LOCAL = re.compile(r"\b(?:([va])(\d+)|LABEL_(\d+))\b")
DECLARATION = re.compile(r"^\s+(?!return\b|delete\b|throw\b|goto\b)[A-Za-z_][\w \t*&:<>,]*?[\s*&]"
                         r"v\d+(?:\[[^\]\n]*\])*;\s*(?://.*)?$")
COMMENT_ADDRESS = re.compile(r"//\s*[0-9A-Fa-f]{8,16}\b.*$", re.MULTILINE)
# Hex-Rays notes where each local lives ("// x21", "// [xsp+28h] [xbp-48h] BYREF").
# Register allocation moves between builds without a source change.
LOCATION_COMMENT = re.compile(r";\s*//\s*(?:\[[^\]\n]*\]|(?:[xwbhsdqv]\d+|x?sp|fp|lr)\b)[^\n]*$", re.MULTILINE)

STYLE = """
:root { color-scheme: dark; --bg:#0f1115; --panel:#161a21; --line:#2a313c; --text:#d8dee9;
  --muted:#8b949e; --accent:#79c0ff; --add:#9be9a8; --addbg:#132b1b; --del:#ffb3ba; --delbg:#341a1f }
* { box-sizing: border-box }
body { margin:0; background:var(--bg); color:var(--text); font:13px/1.45 -apple-system, system-ui, sans-serif }
header { display:flex; gap:16px; align-items:center; padding:10px 14px; border-bottom:1px solid var(--line) }
header h1 { font-size:14px; margin:0; font-weight:600 }
header .stats { color:var(--muted) }
header input { margin-left:auto; width:320px; padding:6px 9px; border-radius:6px;
  border:1px solid var(--line); background:var(--panel); color:var(--text) }
main { height:calc(100vh - 49px); display:grid; grid-template-columns:minmax(340px, 32vw) 1fr }
nav, article { overflow:auto; padding:8px 10px }
nav { border-right:1px solid var(--line) }
nav h3 { font-size:11px; text-transform:uppercase; letter-spacing:.06em; color:var(--muted); margin:14px 4px 6px }
.row { padding:7px 9px; margin:3px 0; background:var(--panel); border:1px solid transparent;
  border-radius:6px; cursor:pointer }
.row:hover { border-color:var(--line) }
.row.active { border-color:var(--accent) }
.row b { display:block; font:600 12px ui-monospace, SFMono-Regular, Menlo, monospace; word-break:break-all }
.row small, .meta { color:var(--muted); font-size:12px }
.delta-up { color:var(--add) } .delta-down { color:var(--del) }
section { display:none } section.active { display:block }
h2 { font:600 15px ui-monospace, SFMono-Regular, Menlo, monospace; margin:6px 0; word-break:break-all }
pre { padding:12px; background:#0b0d11; border:1px solid var(--line); border-radius:8px;
  white-space:pre-wrap; font:12px/1.5 ui-monospace, SFMono-Regular, Menlo, monospace }
pre span { display:block }
.add { color:var(--add); background:var(--addbg) } .del { color:var(--del); background:var(--delbg) }
.hunk { color:var(--accent) } .head { color:#d2a8ff }
.empty { color:var(--muted); padding:20px }
kbd { border:1px solid var(--line); border-radius:4px; padding:0 4px; font-size:11px }
"""

SCRIPT = """
const rows = [...document.querySelectorAll('.row')];
let current = -1;
function show(i) {
  if (i < 0 || i >= rows.length) return;
  rows.forEach(r => r.classList.remove('active'));
  document.querySelectorAll('section').forEach(s => s.classList.remove('active'));
  rows[i].classList.add('active');
  document.getElementById(rows[i].dataset.panel).classList.add('active');
  rows[i].scrollIntoView({block: 'nearest'});
  history.replaceState(null, '', '#' + encodeURIComponent(rows[i].dataset.name));
  current = i;
}
function visible() { return rows.map((r, i) => [r, i]).filter(([r]) => r.style.display !== 'none').map(([, i]) => i); }
rows.forEach((r, i) => { r.addEventListener('click', () => show(i)); });
document.getElementById('filter').addEventListener('input', e => {
  const q = e.target.value.toLowerCase();
  rows.forEach(r => { r.style.display = r.dataset.name.toLowerCase().includes(q) ? '' : 'none'; });
});
document.addEventListener('keydown', e => {
  if (e.target.tagName === 'INPUT') { if (e.key === 'Escape') e.target.blur(); return; }
  const v = visible(); const at = v.indexOf(current);
  if (e.key === 'j' || e.key === 'ArrowDown') { show(v[Math.min(at + 1, v.length - 1)]); e.preventDefault(); }
  if (e.key === 'k' || e.key === 'ArrowUp') { show(v[Math.max(at - 1, 0)]); e.preventDefault(); }
  if (e.key === '/') { document.getElementById('filter').focus(); e.preventDefault(); }
});
const wanted = decodeURIComponent(location.hash.slice(1));
const start = rows.findIndex(r => r.dataset.name === wanted);
show(start >= 0 ? start : 0);
"""


class ReportError(RuntimeError):
    pass


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("old", help="Diaphora export of the older build")
    parser.add_argument("new", help="Diaphora export of the newer build")
    parser.add_argument("-o", "--output", required=True, help="HTML report to write")
    parser.add_argument("--json", metavar="PATH", help="also write the changed functions as JSON")
    add_selection_arguments(parser)
    parser.add_argument("--include-outlined", action="store_true",
                        help="keep _OUTLINED_FUNCTION_* functions")
    parser.add_argument("--raw", action="store_true",
                        help="compare pseudocode as is, without masking addresses and auto names")
    parser.add_argument("--context", type=int, default=3, help="diff context lines (default 3)")


def add_selection_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--bb-only", action="store_true",
                        help="compare only functions whose basic-block count changed (the 0.2 behaviour)")
    parser.add_argument("--all-structural", action="store_true",
                        help="with --bb-only, also compare functions whose edges or instructions changed")


def _mask_address(match: re.Match) -> str:
    value = int(match.group(0), 16)
    return "0xADDR" if KERNEL_LOW <= value < KERNEL_HIGH else match.group(0)


def renumber_locals(text: str) -> str:
    """Number Hex-Rays locals, arguments and labels in order of first use.

    Declarations at the top of the body list every local in Hex-Rays order, so
    they count only for locals that the body never uses.
    """
    lines = text.splitlines()
    ordered = [line for line in lines if not DECLARATION.match(line)]
    ordered += [line for line in lines if DECLARATION.match(line)]
    mapping: dict[str, str] = {}
    counters: dict[str, int] = {}
    for line in ordered:
        for match in LOCAL.finditer(line):
            name = match.group(0)
            if name not in mapping:
                kind = match.group(1) or "LABEL_"
                counters[kind] = counters.get(kind, 0) + 1
                mapping[name] = f"{kind}#{counters[kind]}"
    return LOCAL.sub(lambda match: mapping[match.group(0)], text)


def normalize(text: str, *, pseudocode: bool = True) -> str:
    text = LOCATION_COMMENT.sub(";", text)
    text = COMMENT_ADDRESS.sub("", text)
    text = AUTO_NAME.sub(lambda m: m.group(0).split("_", 1)[0] + "_X", text)
    text = KERNEL_ADDRESS.sub(_mask_address, text)
    if pseudocode:  # in assembly, v0 is a register
        text = renumber_locals(text)
    return "\n".join(line.rstrip() for line in text.splitlines())


def css_class(line: str) -> str:
    if line.startswith(("+++", "---")):
        return "head"
    if line.startswith("+"):
        return "add"
    if line.startswith("-"):
        return "del"
    if line.startswith("@@"):
        return "hunk"
    return "ctx"


def check_schema(database: sqlite3.Connection, alias: str, path: str) -> None:
    columns = {row[1] for row in database.execute(f"PRAGMA {alias}.table_info(functions)")}
    missing = REQUIRED_COLUMNS - columns
    if missing:
        raise ReportError(f"{path} is not a Diaphora export "
                          f"(functions table lacks {', '.join(sorted(missing))})")


UNIQUE = """
  SELECT mangled_function, MIN(id) id FROM {db}.functions
  WHERE mangled_function IS NOT NULL AND mangled_function != ''
  GROUP BY mangled_function HAVING COUNT(*)=1
"""


OUTLINED = "_OUTLINED_FUNCTION_"


def collect(old: str, new: str, *, bb_only: bool = False, all_structural: bool = False,
            include_outlined: bool = False, raw: bool = False, context: int = 3) -> dict:
    """Pair the functions of two exports and diff the text of every pair.

    With ``bb_only``, compare only pairs whose basic-block count changed (or, with
    ``all_structural`` too, whose edges or instruction count changed).
    """
    for path in (old, new):
        if not Path(path).is_file():
            raise ReportError(f"{path}: no such file")
    # Not mode=ro: Diaphora leaves its exports in WAL mode, and a read-only connection
    # cannot replay a WAL file that the exporting process left behind. Only SELECTs run here.
    database = sqlite3.connect(str(Path(old).resolve()))
    try:
        database.row_factory = sqlite3.Row
        database.execute("ATTACH DATABASE ? AS new", (str(Path(new).resolve()),))
        check_schema(database, "main", old)
        check_schema(database, "new", new)
        condition = "1"
        if bb_only:
            condition = "o.nodes != n.nodes"
            if all_structural:
                condition = "(o.nodes != n.nodes OR o.edges != n.edges OR o.instructions != n.instructions)"
        paired = database.execute(f"""
          WITH ou AS ({UNIQUE.format(db='main')}), nu AS ({UNIQUE.format(db='new')})
          SELECT o.name, o.nodes old_bb, n.nodes new_bb, o.edges old_edges, n.edges new_edges,
                 o.instructions old_ins, n.instructions new_ins, o.size old_size, n.size new_size,
                 o.pseudocode old_pseudo, n.pseudocode new_pseudo, o.assembly old_asm, n.assembly new_asm
          FROM ou JOIN nu USING(mangled_function)
          JOIN main.functions o ON o.id=ou.id JOIN new.functions n ON n.id=nu.id
          WHERE {condition}
        """).fetchall()
        outlined = "" if include_outlined else "AND f.name NOT LIKE '\\_OUTLINED\\_FUNCTION\\_%' ESCAPE '\\'"
        only = {}
        for label, left, right in (("added", "new", "main"), ("removed", "main", "new")):
            only[label] = [row[0] for row in database.execute(f"""
              SELECT f.name FROM {left}.functions f
              WHERE f.mangled_function IS NOT NULL AND f.mangled_function != ''
                AND f.name NOT LIKE 'sub\\_%' ESCAPE '\\' {outlined}
                AND f.mangled_function NOT IN (SELECT mangled_function FROM {right}.functions
                                               WHERE mangled_function IS NOT NULL)
              ORDER BY f.name""")]
        totals = {
            "old_functions": database.execute("SELECT COUNT(*) FROM main.functions").fetchone()[0],
            "new_functions": database.execute("SELECT COUNT(*) FROM new.functions").fetchone()[0],
        }
    finally:
        database.close()

    changed = []
    masked_out = 0
    for row in paired:
        name = row["name"] or ""
        if not include_outlined and name.startswith(OUTLINED):
            continue
        # Pseudocode when both sides have it; otherwise assembly on both sides.
        pseudocode = bool(row["old_pseudo"] and row["new_pseudo"])
        old_raw = (row["old_pseudo"] if pseudocode else row["old_asm"]) or ""
        new_raw = (row["new_pseudo"] if pseudocode else row["new_asm"]) or ""
        same_shape = row["old_bb"] == row["new_bb"]
        if raw:
            old_text, new_text = old_raw, new_raw
        else:
            old_text = normalize(old_raw, pseudocode=pseudocode)
            new_text = normalize(new_raw, pseudocode=pseudocode)
        if old_text == new_text and same_shape:
            if old_raw != new_raw:
                masked_out += 1
            continue
        patch = list(difflib.unified_diff(old_text.splitlines(), new_text.splitlines(),
                                          fromfile="old", tofile="new", lineterm="",
                                          n=context))
        changed.append({
            "name": name,
            "compared": "pseudocode" if pseudocode else "assembly",
            "bb": [row["old_bb"], row["new_bb"]],
            "edges": [row["old_edges"], row["new_edges"]],
            "instructions": [row["old_ins"], row["new_ins"]],
            "size": [row["old_size"], row["new_size"]],
            "added_lines": sum(1 for line in patch if line.startswith("+") and not line.startswith("+++")),
            "removed_lines": sum(1 for line in patch if line.startswith("-") and not line.startswith("---")),
            "diff": patch,
        })
    changed.sort(key=_order)
    return {"changed": changed, "added": only["added"], "removed": only["removed"],
            "masked_out": masked_out, **totals}


def _delta(pair: list) -> int:
    return abs((pair[1] or 0) - (pair[0] or 0))


def _order(item: dict) -> tuple:
    """Largest basic-block change first, then the largest text diff."""
    return (-_delta(item["bb"]), -(item["added_lines"] + item["removed_lines"]),
            -_delta(item["instructions"]), item["name"])


def render(result: dict, old: str, new: str) -> str:
    navigation = []
    panels = []

    def row_html(index: int, name: str, meta: str, extra: str = "") -> str:
        return (f'<div class="row" data-panel="p{index}" data-name="{html.escape(name, quote=True)}">'
                f'<b>{html.escape(name)}</b><small>{meta}</small>{extra}</div>')

    for index, item in enumerate(result["changed"]):
        old_bb, new_bb = item["bb"]
        delta = (new_bb or 0) - (old_bb or 0)
        trend = "delta-up" if delta > 0 else "delta-down" if delta < 0 else ""
        meta = (f'<span class="{trend}">BB {old_bb}-&gt;{new_bb} ({delta:+d})</span> · '
                f'ins {item["instructions"][0]}-&gt;{item["instructions"][1]} · '
                f'+{item["added_lines"]}/-{item["removed_lines"]} lines')
        navigation.append(row_html(index, item["name"], meta))
        rendered = "\n".join(f'<span class="{css_class(line)}">{html.escape(line)}</span>'
                             for line in item["diff"]) or '<span class="ctx">(no textual difference)</span>'
        detail = (f'BB {old_bb}-&gt;{new_bb} · edges {item["edges"][0]}-&gt;{item["edges"][1]} · '
                  f'instructions {item["instructions"][0]}-&gt;{item["instructions"][1]} · '
                  f'size {item["size"][0]}-&gt;{item["size"][1]}')
        panels.append(f'<section id="p{index}"><h2>{html.escape(item["name"])}</h2>'
                      f'<div class="meta">{detail}</div><pre>{rendered}</pre></section>')

    offset = len(result["changed"])
    for label in ("added", "removed"):
        names = result[label]
        if not names:
            continue
        navigation.append(f"<h3>{label} functions ({len(names)})</h3>")
        for position, name in enumerate(names):
            index = offset + position
            navigation.append(row_html(index, name, label))
            panels.append(f'<section id="p{index}"><h2>{html.escape(name)}</h2>'
                          f'<div class="meta">only in the {"new" if label == "added" else "old"} build</div>'
                          f"</section>")
        offset += len(names)

    if not navigation:
        navigation.append('<div class="empty">No changed functions.</div>')
    stats = (f'{len(result["changed"])} changed · {len(result["added"])} added · '
             f'{len(result["removed"])} removed · {result["masked_out"]} address-only changes hidden · '
             f'{result["old_functions"]} → {result["new_functions"]} functions')
    title = f"{Path(old).name} → {Path(new).name}"
    return (
        '<!doctype html><html lang="en"><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>kc-xref: {html.escape(title)}</title><style>{STYLE}</style>"
        f'<header><h1>{html.escape(title)}</h1><span class="stats">{stats}</span>'
        '<input id="filter" placeholder="Filter functions  ( / )  ·  j/k to move" autocomplete="off">'
        "</header>"
        f'<main><nav>{"".join(navigation)}</nav><article>{"".join(panels)}</article></main>'
        f"<script>{SCRIPT}</script></html>"
    )


def run(args: argparse.Namespace) -> int:
    result = collect(args.old, args.new, bb_only=args.bb_only, all_structural=args.all_structural,
                     include_outlined=args.include_outlined, raw=args.raw, context=args.context)
    Path(args.output).write_text(render(result, args.old, args.new), encoding="utf-8")
    if args.json:
        Path(args.json).write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"{len(result['changed'])} changed, {len(result['added'])} added, "
          f"{len(result['removed'])} removed, {result['masked_out']} address-only hidden -> {args.output}")
    return 0
