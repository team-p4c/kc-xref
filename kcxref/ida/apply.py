"""Apply a kc-xref plan to the open IDA database.

For each decoded pointer slot whose bytes still hold the raw chained value, the
script writes the decoded address (IDA keeps the original bytes in its patch
list), turns the slot into an offset, adds a data cross-reference, creates a
function at an internal code target that has none, and comments the PAC key and
diversity. It names external targets in new XTRN segments and fills in names
the database lacks. It never replaces a name that is not IDA-generated.

Environment: KCXREF_PLAN (plan path), KCXREF_APPLY=1 (skip the dialog),
KCXREF_STATS (write counters as JSON), KCXREF_FORCE=1 (apply a plan that does
not match this database).
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

import ida_auto
import ida_bytes
import ida_funcs
import ida_idaapi
import ida_kernwin
import ida_name
import ida_offset
import ida_segment
import ida_typeinf
import ida_xref
import idc

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from kcxref.core import parse_address  # noqa: E402
from kcxref.ida.support import (  # noqa: E402
    add_external_segment,
    batch_mode,
    env_or_ask,
    function_start,
    in_segment,
    is_executable,
    log,
    run_script,
    segments,
)

SCHEMAS = {"kcxref.apply-plan/v2"}
CLUSTER_GAP = 0x10000
PAGE = 0x1000
REF_OFF64 = getattr(ida_offset, "REF_OFF64", 9)
IMPORT_SEGMENT_TYPES = {ida_segment.SEG_XTRN, getattr(ida_segment, "SEG_ABSSYM", 10)}


def has_real_name(ea: int) -> bool:
    return ida_bytes.has_user_name(ida_bytes.get_flags(ea))


def set_name(ea: int, name: str) -> bool:
    flags = ida_name.SN_NOWARN | ida_name.SN_FORCE
    if ida_name.set_name(ea, name, flags):
        return True
    cleaned = re.sub(r"[^0-9A-Za-z_$?@.:]", "_", name)
    validate = getattr(ida_name, "validate_name", None)
    if validate is not None:
        cleaned = validate(cleaned, ida_name.VNT_IDENT) or cleaned
    return cleaned != name and bool(ida_name.set_name(ea, cleaned, flags))


def apply_type(ea: int, prototype: str | None) -> bool:
    if not prototype:
        return False
    tif = ida_typeinf.tinfo_t()
    if not ida_typeinf.parse_decl(tif, None, prototype, ida_typeinf.PT_SIL):
        return False
    return bool(ida_typeinf.apply_tinfo(ea, tif, ida_typeinf.TINFO_DEFINITE))


def add_comment(ea: int, text: str) -> None:
    current = ida_bytes.get_cmt(ea, False) or ""
    if text in current:
        return
    ida_bytes.set_cmt(ea, f"{current}; {text}" if current else text, False)


def segment_label(image: str | None) -> str:
    return "kc_" + re.sub(r"[^0-9A-Za-z_]", "_", image or "external")


def create_external_segments(addresses: dict[int, str | None], counters: dict) -> None:
    """Create XTRN segments that cover every address outside the database."""
    outside = sorted(ea for ea in addresses if not in_segment(ea))
    if not outside:
        return
    occupied = sorted((item["start"], item["end"]) for item in segments())
    clusters: list[list[int]] = []
    for ea in outside:
        if clusters and ea - clusters[-1][-1] <= CLUSTER_GAP:
            clusters[-1].append(ea)
        else:
            clusters.append([ea])
    for cluster in clusters:
        start = cluster[0] & ~(PAGE - 1)
        end = (cluster[-1] & ~(PAGE - 1)) + PAGE
        for piece_start, piece_end in subtract(start, end, occupied):
            members = [ea for ea in cluster if piece_start <= ea < piece_end]
            if not members:
                continue
            if add_external_segment(piece_start, piece_end, segment_label(addresses[members[0]])):
                counters["segments"] += 1
                occupied.append((piece_start, piece_end))
                occupied.sort()
            else:
                counters["segment_failures"] += 1


def subtract(start: int, end: int, occupied: list[tuple[int, int]]) -> list[tuple[int, int]]:
    pieces = [(start, end)]
    for low, high in occupied:
        next_pieces = []
        for piece_start, piece_end in pieces:
            if high <= piece_start or low >= piece_end:
                next_pieces.append((piece_start, piece_end))
                continue
            if piece_start < low:
                next_pieces.append((piece_start, low))
            if high < piece_end:
                next_pieces.append((high, piece_end))
        pieces = next_pieces
    return pieces


def make_offset(slot: int) -> bool:
    flags = ida_bytes.get_flags(slot)
    if not ida_bytes.is_qword(flags) or ida_bytes.get_item_head(slot) != slot:
        if not all(ida_bytes.is_unknown(ida_bytes.get_flags(slot + i)) for i in range(8)):
            return False
        if not ida_bytes.create_qword(slot, 8):
            return False
    return bool(ida_offset.op_offset(slot, 0, REF_OFF64))


def loader_imports(names: list[dict]) -> dict[int, int]:
    """External targets whose name IDA's Mach-O loader already gave to an import.

    The loader points each GOT slot at an extern with the imported name. A
    vtable slot that reaches the same kernel function should use that extern
    too: one node per function, and no '_1' duplicate names.
    """
    aliases = {}
    for item in names:
        if not item.get("external"):
            continue
        existing = ida_name.get_name_ea(ida_idaapi.BADADDR, item["name"])
        address = parse_address(item["address"])
        if existing in (ida_idaapi.BADADDR, address) or not in_segment(existing):
            continue
        # IDA's Mach-O loader keeps imports in an 'ABS' (SEG_ABSSYM) or XTRN segment.
        if idc.get_segm_attr(existing, idc.SEGATTR_TYPE) in IMPORT_SEGMENT_TYPES:
            aliases[address] = existing
    return aliases


def check_plan_matches(pointers: list[dict], aliases: dict[int, int]) -> tuple[int, int]:
    matching = 0
    for item in pointers:
        if "target" not in item:
            continue
        target = parse_address(item["target"])
        value = ida_bytes.get_qword(parse_address(item["slot"]))
        if value in (parse_address(item["raw"]), target, aliases.get(target)):
            matching += 1
    return matching, len(pointers)


def ensure_function(target: int, pac: dict | None, counters: dict) -> None:
    """Make ``target`` a function start.

    A code pointer signed with an instruction key (IA or IB) always points at a
    function entry. When IDA has merged that entry into the function before it,
    end that function at the entry and start a new one there.
    """
    start = function_start(target)
    if start == target:
        return
    if start is None:
        if ida_funcs.add_func(target):
            counters["functions_created"] += 1
        return
    if pac and pac.get("key") in ("IA", "IB") and ida_funcs.set_func_end(start, target):
        if ida_funcs.add_func(target):
            counters["functions_split"] += 1


def apply_pointers(pointers: list[dict], aliases: dict[int, int], counters: dict) -> None:
    for item in pointers:
        if "target" not in item:
            continue
        slot = parse_address(item["slot"])
        raw = parse_address(item["raw"])
        real_target = parse_address(item["target"])
        target = aliases.get(real_target, real_target)
        if not in_segment(slot):
            counters["pointer_outside"] += 1
            continue
        value = ida_bytes.get_qword(slot)
        if value == target:
            counters["already_decoded"] += 1
        elif value in (raw, real_target):
            # Raw chained value (ipsw extract), or the bare address that IDA's kernelcache
            # loader wrote when the target has an import alias.
            ida_bytes.patch_qword(slot, target)
            counters["patched"] += 1
        else:
            counters["kept_by_loader"] += 1  # e.g. GOT slots that IDA points at its own imports
            continue
        if make_offset(slot):
            counters["offsets"] += 1
        if ida_xref.add_dref(slot, target, ida_xref.dr_O):
            counters["xrefs"] += 1
        if item.get("internal") and is_executable(target):
            ensure_function(target, item.get("pac"), counters)
        notes = []
        if target != real_target:
            notes.append(f"KC {real_target:#x}")
        if item.get("label"):
            notes.append(item["label"])
        pac = item.get("pac")
        if pac:
            blend = "addr|" if pac.get("addr_div") else ""
            notes.append(f"PAC {pac['key']} {blend}0x{int(pac['diversity']):04x}")
        if notes:
            add_comment(slot, " ".join(notes))


def apply_names(names: list[dict], aliases: dict[int, int], counters: dict) -> None:
    for item in names:
        ea = parse_address(item["address"])
        if ea in aliases:
            counters["import_aliases"] += 1
            continue
        if not in_segment(ea):
            counters["name_failures"] += 1
            continue
        if has_real_name(ea):
            counters["names_kept"] += 1
        elif set_name(ea, item["name"]):
            counters["renamed"] += 1
        else:
            counters["name_failures"] += 1
        if apply_type(ea, item.get("prototype")):
            counters["typed"] += 1


def refresh_decompiler() -> None:
    try:
        import ida_hexrays
    except ImportError:
        return
    if not ida_hexrays.init_hexrays_plugin():
        return
    clear = getattr(ida_hexrays, "clear_cached_cfuncs", None)
    if clear is not None:
        clear()


def main() -> None:
    ida_auto.auto_wait()
    plan_path = env_or_ask("KCXREF_PLAN", False, "*.json", "Open kc-xref apply plan")
    if not plan_path:
        log("cancelled; database unchanged")
        return
    plan = json.loads(Path(plan_path).read_text(encoding="utf-8"))
    if plan.get("schema") not in SCHEMAS:
        raise RuntimeError(f"{plan_path}: not a kc-xref apply plan (schema {plan.get('schema')!r})")
    pointers = plan.get("pointers", [])
    names = plan.get("names", [])

    aliases = loader_imports(names)
    matching, total = check_plan_matches(pointers, aliases)
    if total and matching * 2 < total and os.environ.get("KCXREF_FORCE") != "1":
        raise RuntimeError(
            f"only {matching} of {total} pointer slots hold the plan's raw or decoded value; "
            "this plan is for another binary. Set KCXREF_FORCE=1 to apply it anyway.")

    question = f"Apply {len(pointers)} pointers and {len(names)} names from {Path(plan_path).name}?"
    if os.environ.get("KCXREF_APPLY") != "1":
        if batch_mode() or ida_kernwin.ask_yn(ida_kernwin.ASKBTN_NO, question) != ida_kernwin.ASKBTN_YES:
            log("cancelled; database unchanged (set KCXREF_APPLY=1 in batch mode)")
            return

    counters: dict = {key: 0 for key in (
        "segments", "segment_failures", "patched", "already_decoded", "kept_by_loader",
        "pointer_outside", "offsets", "xrefs", "functions_created", "renamed", "names_kept",
        "name_failures", "typed", "import_aliases", "functions_split")}

    wanted: dict[int, str | None] = {}
    for item in names:
        wanted.setdefault(parse_address(item["address"]), item.get("image"))
    for item in pointers:
        if "target" in item:
            wanted.setdefault(parse_address(item["target"]), item.get("image"))
    for address in aliases:
        wanted.pop(address, None)
    create_external_segments(wanted, counters)

    apply_names(names, aliases, counters)
    apply_pointers(pointers, aliases, counters)
    ida_auto.auto_wait()
    refresh_decompiler()

    log(", ".join(f"{key}={value}" for key, value in counters.items() if value))
    stats_path = os.environ.get("KCXREF_STATS")
    if stats_path:
        Path(stats_path).write_text(json.dumps(counters, indent=2, sort_keys=True) + "\n",
                                    encoding="utf-8")


if __name__ == "__main__":
    run_script(main)
