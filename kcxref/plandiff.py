"""kcxref plandiff: compare the pointer slots of one kext in two KCs, without IDA.

Each slot is keyed by the kext symbol that contains it and its offset from that
symbol, such as a vtable and the byte offset of a method in it, so the key stays
the same when the kext moves. A slot with a --tables label is keyed by the
label. The report lists slots that only one build has, and slots whose target
name changed.
"""

from __future__ import annotations

import argparse
import bisect
import json
import re
from typing import Any

from . import plan
from .core import parse_address
from .macho import MachO

LABEL = re.compile(r"^(.*)\[(\d+)\]$")


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("old_kc", help="Kernel Collection of the older build")
    parser.add_argument("new_kc", help="Kernel Collection of the newer build")
    parser.add_argument("kext", metavar="BUNDLE_ID", help="kext to compare")
    for side in ("old", "new"):
        parser.add_argument(f"--{side}-index", action="append", default=[], metavar="SQLITE",
                            help=f"symbol index for the {side}er build (repeatable)")
        parser.add_argument(f"--{side}-build", metavar="BUILD", help=f"build of the {side} indexes to use")
        parser.add_argument(f"--{side}-tables", action="append", default=[], metavar="JSON",
                            help=f"dispatch-table config for the {side}er build (repeatable)")
        parser.add_argument(f"--{side}-boot-kc", metavar="KC", help=f"boot KC of the {side} auxiliary KC")
    parser.add_argument("--json", action="store_true", help="print JSON")


class Layout:
    """Where a slot or target sits in one kext: the symbol before it, or its section."""

    def __init__(self, image: MachO, extra_names: list[tuple[int, str]]):
        named = {symbol.address: symbol.name for symbol in image.symbols()}
        for address, name in extra_names:
            named.setdefault(address, name)
        self.symbols = sorted(named.items())
        self.addresses = [address for address, _ in self.symbols]
        self.sections = [(section.addr, section.end, f"{section.segname},{section.sectname}")
                         for segment in image.segments for section in segment.sections]

    def section_of(self, address: int) -> tuple[int, int, str] | None:
        for section in self.sections:
            if section[0] <= address < section[1]:
                return section
        return None

    def place(self, address: int) -> tuple[str, int]:
        """(symbol or section, offset) of ``address``. A symbol counts only inside the same section."""
        section = self.section_of(address)
        index = bisect.bisect_right(self.addresses, address) - 1
        if index >= 0:
            start, name = self.symbols[index]
            if section is None or start >= section[0]:
                return name, address - start
        if section is not None:
            return section[2], address - section[0]
        return "?", address


def slot_map(kc: str, bundle_id: str, *, indexes: list[str], build: str | None, tables: list[str],
             boot_kc: str | None) -> dict[tuple[str, str], str]:
    """(table, position) to a description of the slot's target."""
    document = plan.build(kc, bundle_id, indexes, build, tables, boot_kc)
    image = MachO.open(kc).entry(document["kext"]["bundle_id"])
    inner = [(parse_address(item["address"]), item["name"]) for item in document["names"]
             if not item["external"]]
    layout = Layout(image, inner)
    result = {}
    for pointer in document["pointers"]:
        slot = parse_address(pointer["slot"])
        label = LABEL.match(pointer.get("label", ""))
        if label:
            key = (label.group(1), f"[{label.group(2)}]")
        else:
            table, offset = layout.place(slot)
            key = (table, f"{offset:#x}")
        result[key] = describe(pointer, layout)
    return result


def describe(pointer: dict[str, Any], layout: Layout) -> str:
    if pointer.get("name"):
        return pointer["name"]
    if pointer.get("internal"):
        name, offset = layout.place(parse_address(pointer["target"]))
        return f"{name}+{offset:#x}" if offset else name
    return f"{pointer.get('image') or '?'}:unnamed"


def compare(old: dict, new: dict) -> list[dict[str, str]]:
    changes = []
    for key in sorted(old.keys() | new.keys(), key=_order):
        table, offset = key
        if key not in new:
            changes.append({"table": table, "offset": offset, "status": "removed", "old": old[key]})
        elif key not in old:
            changes.append({"table": table, "offset": offset, "status": "added", "new": new[key]})
        elif old[key] != new[key]:
            changes.append({"table": table, "offset": offset, "status": "retargeted",
                            "old": old[key], "new": new[key]})
    return changes


def _order(key: tuple[str, str]) -> tuple:
    table, offset = key
    number = int(offset.strip("[]"), 0)
    return table, number


def run(args: argparse.Namespace) -> int:
    sides = {}
    for side, kc in (("old", args.old_kc), ("new", args.new_kc)):
        sides[side] = slot_map(kc, args.kext, indexes=getattr(args, f"{side}_index"),
                               build=getattr(args, f"{side}_build"), tables=getattr(args, f"{side}_tables"),
                               boot_kc=getattr(args, f"{side}_boot_kc"))
    changes = compare(sides["old"], sides["new"])
    counts = {status: sum(c["status"] == status for c in changes) for status in ("added", "removed", "retargeted")}
    if args.json:
        print(json.dumps({"bundle_id": args.kext, "slots": [len(sides["old"]), len(sides["new"])],
                          "counts": counts, "changes": changes}, indent=2))
        return 0
    if not changes:
        print(f"{args.kext}: no pointer slot changed ({len(sides['old'])} slots)")
        return 0
    table = None
    for change in changes:
        if change["table"] != table:
            table = change["table"]
            print(table)
        if change["status"] == "retargeted":
            detail = f"{change['old']} -> {change['new']}"
        else:
            detail = change.get("new") or change.get("old")
        print(f"  +{change['offset']:<8} {change['status']:11} {detail}")
    print(", ".join(f"{count} {status}" for status, count in counts.items() if count))
    return 0
