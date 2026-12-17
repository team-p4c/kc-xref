"""kcxref changed: list the kexts whose code or data differs between two Kernel Collections.

A kext with the same LC_UUID in both builds is the same linked binary, so a
difference in its bytes comes only from its new place in the KC ("relinked").
A kext with a new UUID and the same code bytes but different data, such as a
new dispatch table, is "data-changed". With the same data too, it was rebuilt
without a change ("rebuilt"). "changed" and "data-changed" kexts need a diff.

Data is compared with every chained-fixup slot masked: a pointer into the kext
counts as its segment and offset, a pointer outside it only by its PAC bits,
so moving the KC or the kernel does not count as a change.
"""

from __future__ import annotations

import argparse
import bisect
import hashlib
import json
import struct
import sys
from dataclasses import asdict, dataclass

from . import fixups
from .core import RangeSet
from .macho import MachO, MachOError, Segment


@dataclass(frozen=True)
class Kext:
    uuid: str | None
    text_size: int
    text_sha1: str
    data_size: int = 0
    data_sha1: str = ""


@dataclass(frozen=True)
class Change:
    bundle_id: str
    status: str  # changed, data-changed, rebuilt, relinked, added or removed
    old: Kext | None
    new: Kext | None

    @property
    def text_delta(self) -> int:
        return (self.new.text_size if self.new else 0) - (self.old.text_size if self.old else 0)


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("old_kc", help="Kernel Collection of the older build")
    parser.add_argument("new_kc", help="Kernel Collection of the newer build")
    parser.add_argument("--all", action="store_true", help="also list rebuilt and relinked kexts")
    parser.add_argument("--json", action="store_true", help="print JSON")


# Bits of a kernel-cache pointer that do not depend on where things are: PAC
# diversity, address diversity, key, and the authenticated flag.
PAC_BITS = (0xFFFF << 32) | (1 << 48) | (3 << 49) | (1 << 63)
ZEROFILL = {0x1, 0xC, 0x12}
DIFF_STATUSES = ("changed", "data-changed")
ORDER = {"changed": 0, "data-changed": 1, "added": 2, "removed": 3, "rebuilt": 4, "relinked": 5}


def open_kc(path: str) -> MachO:
    kc = MachO.open(path)
    if not kc.is_fileset:
        raise MachOError(f"{path} is not a Kernel Collection (no fileset entries)")
    return kc


def _sections(image: MachO, executable: bool):
    for segment in image.mapped_segments():
        if segment.executable != executable:
            continue
        for section in segment.sections:
            if section.offset and section.size and section.flags & 0xFF not in ZEROFILL:
                yield section


def kexts(kc: MachO, data_for: set[str] | None = None) -> dict[str, Kext]:
    """UUID and code digest of every kext, and the data digest of those in ``data_for`` (all if None)."""
    images = dict(kc.entries())
    wanted = set(images) if data_for is None else data_for & set(images)
    ranges = RangeSet((s.addr, s.end) for bundle_id in wanted for s in _sections(images[bundle_id], False))
    slots = sorted(fixups.raw_slots(kc, ranges)) if ranges and kc.chained_fixups else []
    addresses = [slot[0] for slot in slots]
    result = {}
    for entry_id, image in images.items():
        code, code_size = hashlib.sha1(), 0
        for section in _sections(image, True):
            code.update(bytes(kc.data[section.offset:section.offset + section.size]))
            code_size += section.size
        kext = Kext(image.uuid, code_size, code.hexdigest(), 0, "")
        if entry_id in wanted:
            data, data_size = hashlib.sha1(), 0
            segments = image.mapped_segments()
            for section in _sections(image, False):
                raw = bytes(kc.data[section.offset:section.offset + section.size])
                data.update(f"{section.segname},{section.sectname}:".encode())
                data.update(_masked(raw, section.addr, slots, addresses, segments, kc.base))
                data_size += section.size
            kext = Kext(image.uuid, code_size, code.hexdigest(), data_size, data.hexdigest())
        result[entry_id] = kext
    return result


def _masked(raw: bytes, start: int, slots: list, addresses: list[int], segments: list[Segment],
            base: int) -> bytes:
    """``raw`` with each chained-fixup slot replaced by what stays when the KC moves."""
    pieces = []
    cursor = 0
    first = bisect.bisect_left(addresses, start)
    last = bisect.bisect_left(addresses, start + len(raw))
    for slot, value, pointer_format in slots[first:last]:
        at = slot - start
        if at < cursor:
            continue
        pieces.append(raw[cursor:at])
        pieces.append(_canonical(value, pointer_format, segments, base))
        cursor = at + 8
    pieces.append(raw[cursor:])
    return b"".join(pieces)


def _canonical(value: int, pointer_format: int, segments: list[Segment], base: int) -> bytes:
    if pointer_format != fixups.DYLD_CHAINED_PTR_64_KERNEL_CACHE:
        return b"P"
    pac = value & PAC_BITS if value >> 63 else 0
    if (value >> 30) & 3 == 0:
        target = base + (value & ((1 << 30) - 1))
        for index, segment in enumerate(segments):
            if segment.contains(target):
                return b"I" + struct.pack("<QIQ", pac, index, target - segment.vmaddr)
    return b"X" + struct.pack("<Q", pac)


def compare(old_path: str, new_path: str) -> list[Change]:
    old_kc, new_kc = open_kc(old_path), open_kc(new_path)
    old, new = kexts(old_kc, set()), kexts(new_kc, set())
    # Data decides only between data-changed and rebuilt: a new UUID with the same code.
    rebuilt = {bundle_id for bundle_id in old.keys() & new.keys()
               if old[bundle_id].uuid != new[bundle_id].uuid
               and old[bundle_id].text_sha1 == new[bundle_id].text_sha1}
    if rebuilt:
        old, new = kexts(old_kc, rebuilt), kexts(new_kc, rebuilt)
    changes = []
    for bundle_id in sorted(old.keys() | new.keys()):
        before, after = old.get(bundle_id), new.get(bundle_id)
        if before is None:
            changes.append(Change(bundle_id, "added", None, after))
        elif after is None:
            changes.append(Change(bundle_id, "removed", before, None))
        elif before.uuid == after.uuid:
            if before.text_sha1 != after.text_sha1:
                changes.append(Change(bundle_id, "relinked", before, after))
        elif before.text_sha1 != after.text_sha1:
            changes.append(Change(bundle_id, "changed", before, after))
        elif before.data_sha1 != after.data_sha1:
            changes.append(Change(bundle_id, "data-changed", before, after))
        else:
            changes.append(Change(bundle_id, "rebuilt", before, after))
    changes.sort(key=lambda change: (ORDER[change.status], -abs(change.text_delta), change.bundle_id))
    return changes


def run(args: argparse.Namespace) -> int:
    try:
        changes = compare(args.old_kc, args.new_kc)
        if not args.all:
            changes = [change for change in changes
                       if change.status in (*DIFF_STATUSES, "added", "removed")]
    except (OSError, MachOError) as error:
        print(f"kcxref changed: {error}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps([{**asdict(change), "text_delta": change.text_delta} for change in changes], indent=2))
        return 0
    if not changes:
        print("no kext code or data changed" + ("" if args.all else " (--all lists rebuilt and relinked kexts)"))
        return 0
    width = max(len(change.bundle_id) for change in changes)
    for change in changes:
        old_size = change.old.text_size if change.old else 0
        new_size = change.new.text_size if change.new else 0
        print(f"{change.status:12} {change.bundle_id:{width}}  text {old_size:#x} -> {new_size:#x} "
              f"({change.text_delta:+d})")
    counts = {status: sum(c.status == status for c in changes) for status in ORDER}
    print(", ".join(f"{count} {status}" for status, count in counts.items() if count))
    return 0
