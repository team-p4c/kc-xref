import json
import shutil
import tempfile
import unittest
from pathlib import Path

from kcxref import fixups, plan
from tests import machobuilder as mb
from tests.test_cli import kcxref

BOOT_BASE = mb.BASE - 0x100000  # a boot KC below the auxiliary KC


class CacheLevelTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)

    def write(self, name, data):
        path = self.tmp / name
        path.write_bytes(data)
        return str(path)

    def test_decode_does_not_guess_the_base_of_another_level(self):
        raw = mb.kc_rebase(0x100, 0, level=1)
        fixup, _ = fixups.decode(raw, fixups.DYLD_CHAINED_PTR_64_KERNEL_CACHE, 0, mb.BASE)
        self.assertIsNone(fixup.target)
        self.assertEqual((fixup.cache_level, fixup.bind), (1, None))
        fixup, _ = fixups.decode(raw, fixups.DYLD_CHAINED_PTR_64_KERNEL_CACHE, 0, mb.BASE,
                                 level_bases=(BOOT_BASE, mb.BASE))
        self.assertEqual(fixup.target, mb.BASE + 0x100)

    def test_pointers_into_another_level_are_refused_without_its_kc(self):
        kc = self.write("aux.kc", mb.build_kc(levels=(1, 0, 0, 0)))
        with self.assertRaisesRegex(plan.PlanError, "cache level 1.*--boot-kc"):
            plan.build(kc, "com.example.kext")
        result = kcxref("plan", "com.example.kext", "--kc", kc, "-o", self.tmp / "p.json", check=False)
        self.assertEqual(result.returncode, 1)
        self.assertIn("--boot-kc", result.stderr)

    def test_boot_kc_supplies_the_base_and_the_names_of_level_0(self):
        # In an auxiliary KC, level 0 is the boot KC and the KC's own pointers use another level.
        aux = self.write("aux.kc", mb.build_kc(levels=(0, 3, 3, 3)))
        boot = self.write("boot.kc", mb.build_kc(base=BOOT_BASE))
        document = plan.build(aux, "com.example.kext", boot_kc=boot)
        by_slot = {int(p["slot"], 16): p for p in document["pointers"]}
        first = by_slot[mb.KEXT_DATA]
        self.assertEqual(int(first["target"], 16), BOOT_BASE + (mb.KERNEL_FUNC - mb.BASE))
        self.assertEqual((first["name"], first["image"]), ("_kernel_func", "com.example.kernel"))
        self.assertEqual(int(by_slot[mb.KEXT_DATA + 8]["target"], 16), mb.KEXT_FUNC)
        self.assertTrue(by_slot[mb.KEXT_DATA + 8]["internal"])
        result = kcxref("plan", "com.example.kext", "--kc", aux, "--boot-kc", boot, "-o", self.tmp / "p.json")
        self.assertIn("pointers       4", result.stdout)


class IndexBuildTests(unittest.TestCase):
    """An index that holds several builds must not mix their names."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.kc = self.tmp / "kernelcache"
        self.kc.write_bytes(mb.build_kc())
        self.index = self.tmp / "index.sqlite"
        for build, name in (("T1", "_table_t1"), ("T2", "_table_t2")):
            symbols = self.tmp / f"{build}.json"
            symbols.write_text(json.dumps({str(mb.KERNEL_DATA): name}))
            kcxref("index", "--db", self.index, "--build", build, "--ipsw-symbols", symbols)

    def name_of_kernel_data(self, **options):
        document = plan.build(str(self.kc), "com.example.kext", [str(self.index)], **options)
        return {int(p["slot"], 16): p.get("name") for p in document["pointers"]}[mb.KEXT_DATA + 0x18]

    def test_several_builds_without_a_choice_are_refused(self):
        with self.assertRaisesRegex(plan.PlanError, "T1, T2"):
            self.name_of_kernel_data()

    def test_build_option_selects_the_rows(self):
        self.assertEqual(self.name_of_kernel_data(build_id="T2"), "_table_t2")

    def test_build_whose_images_match_the_kc_is_chosen(self):
        kcxref("index", "--db", self.index, "--build", "T1", self.kc)
        self.assertEqual(self.name_of_kernel_data(), "_table_t1")

    def test_unknown_build_is_refused(self):
        with self.assertRaisesRegex(plan.PlanError, "no build T9"):
            self.name_of_kernel_data(build_id="T9")


if __name__ == "__main__":
    unittest.main()
