"""Measure how many of a plan's pointer slots an IDA database can use.

Run inside IDA: KCXREF_PLAN=plan.json KCXREF_MEASURE_OUT=out.json idat -A -Sscripts/ida_measure.py db.i64

A slot counts as decoded when it holds an address in a segment, as referenced
when IDA has a data xref from it to that address, and as named when that
address has a name that IDA did not generate.
"""

import json
import os

import ida_auto
import ida_bytes
import ida_name
import ida_pro
import idautils
import idc


def main():
    ida_auto.auto_wait()
    plan = json.load(open(os.environ["KCXREF_PLAN"], encoding="utf-8"))
    counts = {"slots": 0, "decoded": 0, "referenced": 0, "named": 0,
              "external_slots": 0, "external_named": 0}
    for item in plan["pointers"]:
        slot = int(item["slot"], 16)
        value = ida_bytes.get_qword(slot)
        decoded = idc.get_segm_start(value) != idc.BADADDR
        referenced = decoded and any(x.to == value for x in idautils.XrefsFrom(slot, 0))
        named = decoded and ida_bytes.has_user_name(ida_bytes.get_flags(value)) and bool(ida_name.get_name(value))
        counts["slots"] += 1
        counts["decoded"] += decoded
        counts["referenced"] += referenced
        counts["named"] += named
        if not item.get("internal"):
            counts["external_slots"] += 1
            counts["external_named"] += named
    functions = [f for f in idautils.Functions()
                 if idc.get_segm_attr(f, idc.SEGATTR_PERM) & 1 and idc.get_segm_attr(f, idc.SEGATTR_TYPE) == 2]
    counts["functions"] = len(functions)
    counts["functions_without_xrefs"] = sum(1 for f in functions if not any(True for _ in idautils.XrefsTo(f)))
    with open(os.environ["KCXREF_MEASURE_OUT"], "w", encoding="utf-8") as handle:
        json.dump(counts, handle, indent=2, sort_keys=True)
    ida_pro.qexit(0)


main()
