"""kcxref changed: list the kexts whose code differs between two Kernel Collections.

A kext with the same LC_UUID in both builds is the same linked binary, so a
difference in its bytes comes only from its new place in the KC ("relinked").
A kext with a new UUID and the same code bytes was rebuilt without a code
change ("rebuilt"). Only "changed" kexts need a diff.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from dataclasses import asdict, dataclass

from .macho import MachO, MachOError


@dataclass(frozen=True)
class Kext:
    uuid: str | None
    text_size: int
    text_sha1: str


@dataclass(frozen=True)
class Change:
    bundle_id: str
    status: str  # changed, rebuilt, relinked, added or removed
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


def kexts(path: str) -> dict[str, Kext]:
    kc = MachO.open(path)
    if not kc.is_fileset:
        raise MachOError(f"{path} is not a Kernel Collection (no fileset entries)")
    result = {}
    for entry_id, image in kc.entries():
        digest = hashlib.sha1()
        size = 0
        for segment in image.mapped_segments():
            if not segment.executable:
                continue
            for section in segment.sections:
                if section.offset and section.size:
                    digest.update(bytes(kc.data[section.offset:section.offset + section.size]))
                    size += section.size
        result[entry_id] = Kext(image.uuid, size, digest.hexdigest())
    return result


def compare(old_path: str, new_path: str) -> list[Change]:
    old, new = kexts(old_path), kexts(new_path)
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
        else:
            changes.append(Change(bundle_id, "rebuilt", before, after))
    order = {"changed": 0, "added": 1, "removed": 2, "rebuilt": 3, "relinked": 4}
    changes.sort(key=lambda change: (order[change.status], -abs(change.text_delta), change.bundle_id))
    return changes


def run(args: argparse.Namespace) -> int:
    try:
        changes = compare(args.old_kc, args.new_kc)
        if not args.all:
            changes = [change for change in changes if change.status in ("changed", "added", "removed")]
    except (OSError, MachOError) as error:
        print(f"kcxref changed: {error}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps([{**asdict(change), "text_delta": change.text_delta} for change in changes], indent=2))
        return 0
    if not changes:
        print("no kext code changed" + ("" if args.all else " (--all lists rebuilt and relinked kexts)"))
        return 0
    width = max(len(change.bundle_id) for change in changes)
    for change in changes:
        old_size = change.old.text_size if change.old else 0
        new_size = change.new.text_size if change.new else 0
        print(f"{change.status:8} {change.bundle_id:{width}}  text {old_size:#x} -> {new_size:#x} "
              f"({change.text_delta:+d})")
    counts = {status: sum(c.status == status for c in changes)
              for status in ("changed", "added", "removed", "rebuilt", "relinked")}
    print(", ".join(f"{count} {status}" for status, count in counts.items() if count))
    return 0
