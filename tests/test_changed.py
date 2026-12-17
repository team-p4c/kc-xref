import json
import shutil
import tempfile
import unittest
from pathlib import Path

from tests import machobuilder as mb
from tests.test_cli import kcxref

NEW_UUID = "11111111-0000-0000-0000-000000000002"
OFFSET = {name: address - mb.BASE for name, address in (
    ("kernel_func", mb.KERNEL_FUNC), ("kernel_data", mb.KERNEL_DATA),
    ("kext_func", mb.KEXT_FUNC), ("kext_stripped", mb.KEXT_STRIPPED))}
TARGETS = [OFFSET["kernel_func"], OFFSET["kext_func"], OFFSET["kext_stripped"], OFFSET["kernel_data"]]


class DataChangeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.old = self.tmp / "old.kc"
        self.old.write_bytes(mb.build_kc())

    def changed(self, new_bytes, *extra):
        new = self.tmp / "new.kc"
        new.write_bytes(new_bytes)
        return json.loads(kcxref("changed", self.old, new, "--json", *extra).stdout)

    def test_new_data_with_the_same_code_is_a_data_change(self):
        [change] = self.changed(mb.build_kc(kext_uuid=NEW_UUID, kext_extra=b"new table"))
        self.assertEqual(change["status"], "data-changed")
        self.assertNotEqual(change["old"]["data_sha1"], change["new"]["data_sha1"])

    def test_a_retargeted_internal_pointer_is_a_data_change(self):
        targets = list(TARGETS)
        targets[1] = OFFSET["kext_stripped"]
        [change] = self.changed(mb.build_kc(kext_uuid=NEW_UUID, targets=targets))
        self.assertEqual(change["status"], "data-changed")

    def test_moved_pointers_alone_are_not_a_data_change(self):
        # The whole KC moves: every pointer's raw value stays, every target moves.
        moved = mb.build_kc(kext_uuid=NEW_UUID, base=mb.BASE + 0x40000)
        self.assertEqual(self.changed(moved), [])
        [change] = self.changed(moved, "--all")
        self.assertEqual(change["status"], "rebuilt")
        # A pointer into the kernel that moved inside the kernel is masked too.
        targets = list(TARGETS)
        targets[3] = OFFSET["kernel_data"] + 0x10
        self.assertEqual(self.changed(mb.build_kc(kext_uuid=NEW_UUID, targets=targets)), [])


class PlanDiffTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.old = self.tmp / "old.kc"
        self.old.write_bytes(mb.build_kc(vtable=True))

    def plandiff(self, new_bytes, *extra):
        new = self.tmp / "new.kc"
        new.write_bytes(new_bytes)
        return kcxref("plandiff", self.old, new, "com.example.kext", *extra)

    def test_retargeted_added_and_removed_slots(self):
        targets = list(TARGETS)
        targets[0], targets[1] = OFFSET["kext_func"], OFFSET["kernel_func"]
        new = mb.build_kc(kext_uuid=NEW_UUID, vtable=True, targets=targets, pointers=3,
                          base=mb.BASE + 0x40000)
        data = json.loads(self.plandiff(new, "--json").stdout)
        changes = {(c["table"], c["offset"]): c for c in data["changes"]}
        self.assertEqual(changes[(mb.VTABLE, "0x0")]["status"], "retargeted")
        self.assertEqual((changes[(mb.VTABLE, "0x0")]["old"], changes[(mb.VTABLE, "0x0")]["new"]),
                         ("_kernel_func", "_kext_func"))
        self.assertEqual((changes[(mb.VTABLE, "0x8")]["old"], changes[(mb.VTABLE, "0x8")]["new"]),
                         ("_kext_func", "_kernel_func"))
        self.assertEqual(changes[(mb.VTABLE, "0x18")]["status"], "removed")
        self.assertNotIn((mb.VTABLE, "0x10"), changes)  # unnamed internal target, same place
        self.assertEqual(data["counts"], {"added": 0, "removed": 1, "retargeted": 2})
        text = self.plandiff(new).stdout
        self.assertIn("retargeted", text)
        self.assertIn("_kernel_func -> _kext_func", text)

    def test_same_plan_has_no_changes(self):
        result = self.plandiff(mb.build_kc(kext_uuid=NEW_UUID, vtable=True, base=mb.BASE + 0x40000))
        self.assertIn("no pointer slot changed", result.stdout)


if __name__ == "__main__":
    unittest.main()
