import shutil
import tempfile
import unittest
from pathlib import Path

from kcxref import report
from tests.test_cli import diaphora_db


def row(name, pseudo, *, nodes=2, edges=1, instructions=5, size=20, assembly=None):
    return (name, "_" + name, nodes, edges, instructions, "a", size, pseudo, assembly)


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)

    def collect(self, old_rows, new_rows, **options):
        self.folder = Path(tempfile.mkdtemp(dir=self.tmp))
        diaphora_db(self.folder / "old.sqlite", old_rows)
        diaphora_db(self.folder / "new.sqlite", new_rows)
        return report.collect(str(self.folder / "old.sqlite"), str(self.folder / "new.sqlite"), **options)

    def names(self, result):
        return [item["name"] for item in result["changed"]]

    def test_fix_with_the_same_basic_block_count_is_listed(self):
        result = self.collect([row("check", "if (a > 0x100)\n  return 1;")],
                              [row("check", "if (a >= 0x100)\n  return 1;")])
        self.assertEqual(self.names(result), ["check"])
        self.assertIn("+if (a >= 0x100)", result["changed"][0]["diff"])
        self.assertEqual(self.names(self.collect([row("check", "if (a > 0x100)")],
                                                 [row("check", "if (a >= 0x100)")], bb_only=True)), [])

    def test_sorted_by_structural_delta_then_diff_size(self):
        result = self.collect(
            [row("small", "a();"), row("large", "a();\nb();\nc();"), row("structural", "x();", nodes=2)],
            [row("small", "a2();"), row("large", "a2();\nb2();\nc2();"), row("structural", "x();\ny();", nodes=4)])
        self.assertEqual(self.names(result), ["structural", "large", "small"])

    def test_identical_functions_are_not_counted_as_hidden(self):
        result = self.collect([row("same", "a();"), row("moved", "return sub_FFFFFE000BBCF1D4();")],
                              [row("same", "a();"), row("moved", "return sub_FFFFFE000BBD0000();")])
        self.assertEqual(self.names(result), [])
        self.assertEqual(result["masked_out"], 1)

    def test_ios_kernel_addresses_are_masked(self):
        result = self.collect([row("f", "return qword_X + 0xFFFFFFF007004000LL;")],
                              [row("f", "return qword_X + 0xFFFFFFF00700C000LL;")])
        self.assertEqual(self.names(result), [])
        self.assertEqual(report.normalize("x = 0xfffffe0007004000;"), "x = 0xADDR;")
        self.assertEqual(report.normalize("x = 0xFFFFFFF0076A1F28LL;"), "x = 0xADDRLL;")

    def test_masks_and_small_negatives_are_not_addresses(self):
        result = self.collect([row("f", "x &= 0xFFFFFFFFFFFFFFF0LL;")],
                              [row("f", "x &= 0xFFFFFFFFFFFFFFF8LL;")])
        self.assertEqual(self.names(result), ["f"])

    def test_a_new_local_does_not_renumber_the_others(self):
        # Hex-Rays gives the new local the number v3, so the old v3 becomes v4.
        old = ("__int64 __fastcall f(__int64 a1)\n{\n  __int64 v2; // x19\n  int v3; // w20\n\n"
               "  v2 = g(a1);\n  v3 = h(v2);\n  return v3 + v2;\n}")
        new = ("__int64 __fastcall f(__int64 a1)\n{\n  __int64 v2; // x19\n  int v3; // w21\n"
               "  int v4; // w20\n\n  v2 = g(a1);\n  v4 = h(v2);\n  v3 = check(v4);\n  if (v3)\n"
               "    return 0;\n  return v4 + v2;\n}")
        [item] = self.collect([row("f", old)], [row("f", new, nodes=3)])["changed"]
        changed = [line for line in item["diff"] if line[:1] in "+-" and not line.startswith(("+++", "---"))]
        self.assertIn("+  v#3 = check(v#2);", changed)
        self.assertNotIn("+  v#2 = h(v#1);", changed)
        self.assertNotIn("+  return v#2 + v#1;", changed)
        self.assertEqual([line for line in changed if line.startswith("-")], [])

    def test_outlined_functions_are_left_out_of_added_and_removed(self):
        result = self.collect([row("_OUTLINED_FUNCTION_3", None, assembly="ret"), row("gone", "a();")],
                              [row("_OUTLINED_FUNCTION_9", None, assembly="ret"), row("fresh", "a();")])
        self.assertEqual((result["added"], result["removed"]), (["fresh"], ["gone"]))
        result = report.collect(str(self.folder / "old.sqlite"), str(self.folder / "new.sqlite"),
                                include_outlined=True)
        self.assertEqual(result["added"], ["_OUTLINED_FUNCTION_9", "fresh"])

    def test_assembly_is_used_on_both_sides_when_one_side_lacks_pseudocode(self):
        result = self.collect([row("f", "return 1;", assembly="mov x0, #1\nret")],
                              [row("f", None, assembly="mov x0, #1\nret")])
        self.assertEqual(self.names(result), [])

    def test_missing_export_is_a_report_error(self):
        with self.assertRaisesRegex(report.ReportError, "no such file"):
            report.collect(str(self.tmp / "absent.sqlite"), str(self.tmp / "absent2.sqlite"))


if __name__ == "__main__":
    unittest.main()
