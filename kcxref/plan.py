"""kcxref plan: decode every pointer of one kext and name its targets.

The Kernel Collection's chained-fixup chains say which 8-byte slots of the kext
are pointers and where each one points. Names come from the symbol tables of
the KC's fileset entries, then from any index given with --index. Nothing here
needs IDA.
"""

from __future__ import annotations

import argparse
import difflib
import hashlib
import struct
import sys
from collections import Counter
from pathlib import Path
from typing import Any

from . import fixups, kernelcache, symbols
from .core import (
    Interval,
    RangeSet,
    format_address,
    load_json,
    parse_address,
    save_json,
)
from .macho import MachO, MachOError, is_macho

SCHEMA = "kcxref.apply-plan/v2"


class PlanError(RuntimeError):
    pass


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("kext", help="bundle ID in the KC, or a kext file extracted from it")
    parser.add_argument("--kc", required=True, help="Kernel Collection the kext comes from")
    parser.add_argument("-o", "--output", required=True, help="apply plan to write (JSON)")
    parser.add_argument("--index", action="append", default=[], metavar="SQLITE",
                        help="symbol index from 'kcxref index' (repeatable)")
    parser.add_argument("--build", help="use only index entries of this build "
                                        "(default: the build whose images match the KC)")
    parser.add_argument("--boot-kc", metavar="KC",
                        help="boot KC that the pointers of an auxiliary KC reach (cache level 0)")
    parser.add_argument("--tables", action="append", default=[], metavar="JSON",
                        help="dispatch-table config whose slots get a table and selector label "
                             "(repeatable)")


class KCSymbols:
    """Address to (name, fileset entry) for one KC and the KCs it links against.

    Symbols are loaded one entry at a time. ``entries`` holds only the first
    KC's entries, the ones a kext can be selected from.
    """

    def __init__(self, kc: MachO, linked: list[MachO] = ()):
        self.entries = dict(kc.entries())
        self.images = list(self.entries.items())
        for other in linked:
            self.images.extend(other.entries())
        self.owner = Interval((segment.vmaddr, segment.end, index)
                              for index, (_, image) in enumerate(self.images)
                              for segment in image.mapped_segments())
        self._loaded: dict[int, dict[int, str]] = {}

    def entry_of(self, address: int) -> str | None:
        index = self.owner.get(address)
        return None if index is None else self.images[index][0]

    def name(self, address: int) -> str | None:
        index = self.owner.get(address)
        if index is None:
            return None
        if index not in self._loaded:
            table: dict[int, str] = {}
            for symbol in self.images[index][1].symbols():
                current = table.get(symbol.address)
                if current is None or _rank(symbol.name) < _rank(current):
                    table[symbol.address] = symbol.name
            self._loaded[index] = table
        return self._loaded[index].get(address)


def _rank(name: str) -> tuple:
    """Prefer names that are not compiler-local labels, then the shorter one."""
    return (name.startswith(("ltmp", "l_", "L")), len(name), name)


def select_kext(kc: MachO, kc_symbols: KCSymbols, selector: str) -> tuple[str, MachO, MachO | None]:
    """(bundle ID, KC entry, extracted file or None) for a bundle ID or an extracted kext."""
    if is_macho(selector):
        extracted = MachO.open(selector)
        for entry_id, entry in kc_symbols.entries.items():
            if extracted.uuid and entry.uuid == extracted.uuid:
                return entry_id, entry, extracted
        raise PlanError(f"no entry of the KC has the UUID {extracted.uuid} of {selector}. "
                        "Extract the kext from this Kernel Collection.")
    if selector in kc_symbols.entries:
        return selector, kc_symbols.entries[selector], None
    close = difflib.get_close_matches(selector, kc_symbols.entries, n=3, cutoff=0.6)
    hint = f" Did you mean {', '.join(close)}?" if close else ""
    raise PlanError(f"{selector} is neither a kext file nor a bundle ID in the KC.{hint}")


def load_tables(paths: list[str]) -> list[dict[str, Any]]:
    return [table for path in paths for table in load_json(path).get("tables", [])]


def choose_build(database, path: str, build_id: str | None, uuids: set[str]) -> str | None:
    """The build of ``database`` to read names from, or None for every row.

    An index can hold several builds, and the same address names different
    things in each. Without ``build_id``, use the only build, or the one whose
    images have the UUIDs of this KC's entries.
    """
    builds = [row[0] for row in database.execute("SELECT DISTINCT build FROM images ORDER BY build")]
    if build_id:
        if build_id not in builds:
            raise PlanError(f"{path} has no build {build_id}; it holds {', '.join(builds) or 'no build'}")
        return build_id
    if len(builds) <= 1:
        return None
    matching = sorted({row[0] for row in database.execute(
        "SELECT build, uuid FROM images WHERE uuid IS NOT NULL") if row[1] in uuids})
    if len(matching) == 1:
        return matching[0]
    raise PlanError(f"{path} holds builds {', '.join(builds)}, and the KC's UUIDs do not pick one. "
                    "Choose one with --build, or --old-build and --new-build for diff.")


def open_kc(path: str) -> MachO:
    try:
        kc = MachO.open(path)
    except (OSError, MachOError) as error:
        raise PlanError(f"{path}: {error}") from error
    if not kc.is_fileset or kc.chained_fixups is None:
        raise PlanError(f"{path} is not an arm64e Kernel Collection "
                        "(no fileset entries or no LC_DYLD_CHAINED_FIXUPS)")
    return kc


def kc_identity(kc: MachO) -> str:
    """The KC's LC_UUID, or a digest of its load commands and entry UUIDs when it has none."""
    if kc.uuid:
        return kc.uuid
    digest = hashlib.sha256(bytes(kc.data[kc.header_offset:kc.header_offset + 32]))
    (sizeofcmds,) = struct.unpack_from("<I", kc.data, kc.header_offset + 20)
    digest.update(bytes(kc.data[kc.header_offset + 32:kc.header_offset + 32 + sizeofcmds]))
    for entry_id, image in kc.entries():
        digest.update(f"{entry_id}={image.uuid}".encode())
    return "sha256:" + digest.hexdigest()[:32]


def build(kc_path: str, selector: str, index_paths: list[str] = (), build_id: str | None = None,
          table_paths: list[str] = (), boot_kc: str | None = None) -> dict[str, Any]:
    kc = open_kc(kc_path)
    linked = []
    level_bases: tuple[int | None, ...] = (kc.base,)
    if boot_kc:
        boot = open_kc(boot_kc)
        linked.append(boot)
        # Level 0 is the boot KC; this KC's own pointers use its level (1 or 3).
        level_bases = (boot.base, kc.base, kc.base, kc.base)
    kc_symbols = KCSymbols(kc, linked)
    bundle_id, entry, extracted = select_kext(kc, kc_symbols, selector)
    kext_ranges = RangeSet(entry.ranges())
    walked = list(fixups.walk(kc, ranges=list(kext_ranges), level_bases=level_bases))
    elsewhere = [f for f in walked if f.target is None and f.bind is None]
    if elsewhere:
        levels = ", ".join(str(level) for level in sorted({f.cache_level for f in elsewhere}))
        raise PlanError(f"{len(elsewhere)} pointer slots of {bundle_id} point into cache level {levels}, "
                        "another Kernel Collection. Pass the boot KC with --boot-kc to decode them.")
    targets = {f.target for f in walked if f.target is not None}

    target_names: dict[int, tuple[str, str]] = {}
    for target in targets:
        name = kc_symbols.name(target)
        if name:
            target_names[target] = (name, "kc-symtab")
    own = {symbol.address for symbol in entry.symbols()}
    uuids = {image.uuid for _, image in kc_symbols.images if image.uuid}
    inner_names: dict[int, tuple[str, str]] = {}
    index_builds: dict[str, str | None] = {}
    for path in index_paths:
        database = symbols.open_readonly(path)
        try:
            chosen = choose_build(database, path, build_id, uuids)
            index_builds[str(path)] = chosen
            missing = [t for t in targets if t not in target_names]
            for address, row in symbols.lookup_exact(database, missing, chosen).items():
                target_names[address] = (row["name"], row["image_kind"])
            for start, end in kext_ranges:
                for row in symbols.symbols_in_range(database, start, end, chosen):
                    address = parse_address(row["address"])
                    if address not in own:
                        inner_names.setdefault(address, (row["name"], row["image_kind"]))
        finally:
            database.close()

    slots = {f.slot for f in walked}
    labels: dict[int, str] = {}
    unresolved: list[dict[str, Any]] = []
    for table in load_tables(list(table_paths)):
        start = parse_address(table["start"])
        stride = parse_address(table["stride"])
        offset = parse_address(table.get("pointer_offset", 0))
        name = table.get("name", "dispatch")
        for selector_index in range(int(table["count"])):
            slot = start + selector_index * stride + offset
            if slot in slots:
                labels[slot] = f"{name}[{selector_index}]"
            else:
                unresolved.append({"kind": "table_slot", "table": name, "selector": selector_index,
                                   "slot": format_address(slot), "reason": "no chained fixup here"})

    pointers = []
    mismatched = 0
    for fixup in walked:
        item: dict[str, Any] = {"slot": format_address(fixup.slot), "raw": format_address(fixup.raw),
                                "format": fixup.format_name}
        if extracted is not None:
            in_file = extracted.read_u64(fixup.slot)
            if in_file is not None and in_file != fixup.raw:
                item["raw_in_kext"] = format_address(in_file)
                mismatched += 1
        if fixup.target is None:
            unresolved.append({"kind": "bind", "bind": fixup.bind, **item})
            continue
        item["target"] = format_address(fixup.target)
        item["internal"] = fixup.target in kext_ranges
        if fixup.auth:
            item["pac"] = {"key": fixup.key, "diversity": fixup.diversity, "addr_div": fixup.addr_div}
        if fixup.cache_level:
            item["cache_level"] = fixup.cache_level
        if fixup.target in target_names:
            item["name"] = target_names[fixup.target][0]
        if not item["internal"]:
            item["image"] = kc_symbols.entry_of(fixup.target) or "?"
        if fixup.slot in labels:
            item["label"] = labels[fixup.slot]
        pointers.append(item)

    names = [{"address": format_address(address), "name": name, "source": source, "external": True,
              "image": kc_symbols.entry_of(address)}
             for address, (name, source) in sorted(target_names.items()) if address not in kext_ranges]
    names += [{"address": format_address(address), "name": name, "source": source, "external": False}
              for address, (name, source) in sorted(inner_names.items())]

    externals = [p for p in pointers if not p["internal"]]
    stats = {
        "pointers": len(pointers),
        "internal_pointers": len(pointers) - len(externals),
        "external_pointers": len(externals),
        "external_pointers_named": sum(1 for p in externals if "name" in p),
        "authenticated": sum(1 for p in pointers if "pac" in p),
        "names_external": sum(1 for n in names if n["external"]),
        "names_internal": sum(1 for n in names if not n["external"]),
        "labels": len(labels),
        "raw_mismatch": mismatched,
        "external_images": dict(Counter(p["image"] for p in externals).most_common()),
    }
    return {
        "schema": SCHEMA,
        "kext": {"bundle_id": bundle_id, "uuid": entry.uuid,
                 "path": str(Path(selector).resolve()) if extracted is not None else None,
                 "ranges": [[format_address(s), format_address(e)] for s, e in kext_ranges]},
        "kc": {"path": str(Path(kc_path).resolve()), "uuid": kc.uuid, "identity": kc_identity(kc),
               "base": format_address(kc.base)},
        "boot_kc": str(Path(boot_kc).resolve()) if boot_kc else None,
        "build": build_id,
        "index_builds": index_builds,
        "pointers": pointers,
        "names": names,
        "unresolved": unresolved,
        "stats": stats,
    }


def summary(plan: dict[str, Any]) -> str:
    stats = plan["stats"]
    lines = [
        f"{plan['kext']['bundle_id']} ({plan['kext']['uuid']})",
        f"  pointers  {stats['pointers']:6d}  {stats['internal_pointers']} internal, "
        f"{stats['external_pointers']} external, {stats['authenticated']} PAC-signed",
        f"  named     {stats['external_pointers_named']:6d}  of {stats['external_pointers']} external pointers",
        f"  names     {stats['names_external']:6d}  external targets, "
        f"{stats['names_internal']} kext addresses its symbol table lacks",
    ]
    if stats["labels"]:
        lines.append(f"  labels    {stats['labels']:6d}  dispatch-table slots")
    if stats["raw_mismatch"]:
        lines.append(f"  warning   {stats['raw_mismatch']} slots in the kext file differ from the KC")
    top = list(stats["external_images"].items())[:5]
    if top:
        lines.append("  targets   " + ", ".join(f"{name} {count}" for name, count in top))
    return "\n".join(lines)


def run(args: argparse.Namespace) -> int:
    try:
        kc = kernelcache.prepare(args.kc, Path(args.output).resolve().parent / ".kc-cache")
        plan = build(kc, args.kext, args.index, args.build, args.tables, args.boot_kc)
    except (PlanError, FileNotFoundError) as error:
        print(f"kcxref plan: {error}", file=sys.stderr)
        return 1
    save_json(args.output, plan)
    print(summary(plan))
    print(f"-> {args.output}")
    return 0
