import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from kcxref.macho import MachO
from tests import machobuilder as mb

REPO = Path(__file__).resolve().parent.parent


ENV = {key: value for key, value in os.environ.items() if not key.startswith("KCXREF_")}


def kcxref(*args, check=True):
    return subprocess.run([sys.executable, "-m", "kcxref", *map(str, args)],
                          cwd=REPO, env=ENV, check=check, capture_output=True, text=True)


class Workspace(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.kc = self.tmp / "kernelcache"
        self.kc.write_bytes(mb.build_kc())
        self.kext = self.tmp / "com.example.kext"
        self.kext.write_bytes(mb.build_extracted_kext())


class PlanTests(Workspace):
    def plan(self, *extra, kext="com.example.kext", check=True):
        output = self.tmp / "plan.json"
        result = kcxref("plan", kext, "--kc", self.kc, "-o", output, *extra, check=check)
        return (json.loads(output.read_text()) if output.exists() else None), result

    def test_pointers_are_decoded_and_named(self):
        plan, result = self.plan()
        self.assertIn("pointers       4", result.stdout)
        self.assertEqual(plan["schema"], "kcxref.apply-plan/v2")
        self.assertEqual(plan["kext"]["bundle_id"], "com.example.kext")
        by_slot = {int(p["slot"], 16): p for p in plan["pointers"]}
        first = by_slot[mb.KEXT_DATA]
        self.assertEqual(int(first["target"], 16), mb.KERNEL_FUNC)
        self.assertEqual(first["name"], "_kernel_func")
        self.assertEqual(first["image"], "com.example.kernel")
        self.assertFalse(first["internal"])
        self.assertEqual(first["pac"], {"key": "IA", "diversity": 0x1234, "addr_div": True})
        self.assertTrue(by_slot[mb.KEXT_DATA + 8]["internal"])
        self.assertEqual(by_slot[mb.KEXT_DATA + 8]["name"], "_kext_func")
        self.assertNotIn("name", by_slot[mb.KEXT_DATA + 0x18])  # kernel address without a symbol
        external_names = [n for n in plan["names"] if n["external"]]
        self.assertEqual([n["name"] for n in external_names], ["_kernel_func"])
        self.assertEqual(plan["stats"]["external_pointers"], 2)
        self.assertEqual(plan["stats"]["external_pointers_named"], 1)

    def test_index_names_fill_gaps(self):
        index = self.tmp / "index.sqlite"
        symbols = self.tmp / "symbols.json"
        symbols.write_text(json.dumps({str(mb.KERNEL_DATA): "_kernel_table",
                                       str(mb.KEXT_STRIPPED): "_stripped_helper",
                                       str(mb.KERNEL_FUNC): "_inferred_name"}))
        kcxref("index", "--db", index, "--build", "T1", "--ipsw-symbols", symbols)
        plan, _ = self.plan("--index", index)
        by_slot = {int(p["slot"], 16): p for p in plan["pointers"]}
        self.assertEqual(by_slot[mb.KEXT_DATA + 0x18]["name"], "_kernel_table")
        self.assertEqual(by_slot[mb.KEXT_DATA]["name"], "_kernel_func")  # KC symtab wins
        inner = [n for n in plan["names"] if not n["external"]]
        self.assertEqual([(int(n["address"], 16), n["name"]) for n in inner],
                         [(mb.KEXT_STRIPPED, "_stripped_helper")])

    def test_tables_label_slots(self):
        tables = self.tmp / "tables.json"
        tables.write_text(json.dumps({"tables": [
            {"name": "methods", "start": hex(mb.KEXT_DATA), "count": 3, "stride": "0x10"}]}))
        plan, _ = self.plan("--tables", tables)
        labels = {int(p["slot"], 16): p.get("label") for p in plan["pointers"]}
        self.assertEqual(labels[mb.KEXT_DATA], "methods[0]")
        self.assertEqual(labels[mb.KEXT_DATA + 0x10], "methods[1]")
        [missing] = [u for u in plan["unresolved"] if u["kind"] == "table_slot"]
        self.assertEqual(missing["selector"], 2)

    def test_extracted_kext_file_selects_its_entry(self):
        plan, _ = self.plan(kext=self.kext)
        self.assertEqual(plan["kext"]["bundle_id"], "com.example.kext")
        self.assertEqual(plan["stats"]["pointers"], 4)
        self.assertEqual(plan["stats"]["raw_mismatch"], 0)

    def test_kext_from_another_kc_is_refused(self):
        self.kext.write_bytes(mb.build_extracted_kext(uuid="00000000-0000-0000-0000-000000000001"))
        plan, result = self.plan(kext=self.kext, check=False)
        self.assertEqual(result.returncode, 1)
        self.assertIn("UUID", result.stderr)
        self.assertIsNone(plan)

    def test_unknown_bundle_id_suggests_a_close_match(self):
        _, result = self.plan(kext="com.example.kxet", check=False)
        self.assertEqual(result.returncode, 1)
        self.assertIn("Did you mean com.example.kext", result.stderr)

    def test_not_a_kernel_collection(self):
        result = kcxref("plan", "com.example.kext", "--kc", self.kext, "-o", self.tmp / "x.json", check=False)
        self.assertEqual(result.returncode, 1)
        self.assertIn("not an arm64e Kernel Collection", result.stderr)


class ChangedTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.old = self.tmp / "old.kc"
        self.old.write_bytes(mb.build_kc(kext_code=b"\x1f\x20\x03\xd5"))

    def changed(self, new_bytes, *extra):
        new = self.tmp / "new.kc"
        new.write_bytes(new_bytes)
        return json.loads(kcxref("changed", self.old, new, "--json", *extra).stdout)

    def test_identical_collections_have_no_changes(self):
        self.assertEqual(self.changed(self.old.read_bytes()), [])

    def test_new_uuid_and_new_code_is_a_change(self):
        [change] = self.changed(mb.build_kc(kext_uuid="11111111-0000-0000-0000-000000000002",
                                            kext_code=b"\xc0\x03\x5f\xd6"))
        self.assertEqual((change["bundle_id"], change["status"]), ("com.example.kext", "changed"))

    def test_same_uuid_with_new_bytes_is_only_relinked(self):
        new = mb.build_kc(kext_code=b"\xc0\x03\x5f\xd6")
        self.assertEqual(self.changed(new), [])
        [change] = self.changed(new, "--all")
        self.assertEqual(change["status"], "relinked")

    def test_new_uuid_with_same_code_is_only_rebuilt(self):
        new = mb.build_kc(kext_uuid="11111111-0000-0000-0000-000000000002", kext_code=b"\x1f\x20\x03\xd5")
        self.assertEqual(self.changed(new), [])
        [change] = self.changed(new, "--all")
        self.assertEqual(change["status"], "rebuilt")


class IndexTests(Workspace):
    def setUp(self):
        super().setUp()
        self.index = self.tmp / "index.sqlite"
        kcxref("index", "--db", self.index, "--build", "T1", self.kc)

    def test_index_records_every_fileset_entry(self):
        database = sqlite3.connect(self.index)
        images = database.execute("SELECT bundle_id, uuid, kind FROM images ORDER BY bundle_id").fetchall()
        names = {row[0] for row in database.execute("SELECT name FROM symbols")}
        database.close()
        self.assertEqual(images, [("com.example.kernel", mb.KERNEL_UUID, "kc"),
                                  ("com.example.kext", mb.KEXT_UUID, "kc")])
        self.assertEqual(names, {"_kernel_func", "_kext_func"})

    def test_reindexing_replaces_symbols(self):
        kcxref("index", "--db", self.index, "--build", "T1", self.kc)
        database = sqlite3.connect(self.index)
        self.assertEqual(database.execute("SELECT COUNT(*) FROM symbols").fetchone()[0], 2)
        database.close()


@unittest.skipUnless(sys.platform == "darwin" and all(shutil.which(t) for t in ("cc", "nm")),
                     "needs the macOS toolchain")
class ToolchainCrossCheck(unittest.TestCase):
    def test_symbols_match_nm(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "lib.c"
            source.write_text("static int hidden(int x) { return x - 1; }\n"
                              "int kcxref_alpha(int x) { return hidden(x) + 1; }\n"
                              "__attribute__((weak)) int kcxref_beta(int x) { return x * 3; }\n")
            dylib = Path(directory) / "lib.dylib"
            subprocess.run(["cc", "-dynamiclib", "-O0", "-o", dylib, source], check=True)
            nm = subprocess.run(["nm", "-n", "-U", dylib], check=True,
                                capture_output=True, text=True).stdout
            expected = {(int(parts[0], 16), parts[-1]) for parts in map(str.split, nm.splitlines())
                        if len(parts) == 3}
            ours = {(s.address, s.name) for s in MachO.open(dylib).symbols()}
            self.assertEqual(ours, expected)


DIAPHORA_COLUMNS = ("id INTEGER PRIMARY KEY, name TEXT, mangled_function TEXT, nodes INTEGER, "
                    "edges INTEGER, instructions INTEGER, mnemonics TEXT, size INTEGER, "
                    "pseudocode TEXT, assembly TEXT")


def diaphora_db(path, rows):
    database = sqlite3.connect(path)
    database.execute(f"CREATE TABLE functions ({DIAPHORA_COLUMNS})")
    database.executemany(
        "INSERT INTO functions(name, mangled_function, nodes, edges, instructions, mnemonics, "
        "size, pseudocode, assembly) VALUES(?,?,?,?,?,?,?,?,?)", rows)
    database.commit()
    database.close()


class DiaphoraReportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        diaphora_db(self.tmp / "old.sqlite", [
            ("grows", "_grows", 3, 3, 10, "a", 40, "if (x) {\n  return 1;\n}", None),
            ("same_bb", "_same_bb", 2, 1, 5, "a", 20, "a();", None),
            ("moved", "_moved", 2, 1, 6, "a", 24,
             "__int64 v1; // x20\nreturn sub_FFFFFE000BBCF1D4(0xFFFFFE0007004000LL);", None),
            ("_OUTLINED_FUNCTION_1", "_OUTLINED_FUNCTION_1", 1, 0, 2, "a", 8, None, "ret"),
            ("only_old", "_only_old", 1, 0, 1, "a", 4, None, None),
        ])
        diaphora_db(self.tmp / "new.sqlite", [
            ("grows", "_grows", 5, 6, 14, "a", 56, "if (x) {\n  if (n > 4) return 0;\n  return 1;\n}", None),
            ("same_bb", "_same_bb", 2, 1, 7, "b", 28, "a();\nb();", None),
            ("moved", "_moved", 2, 1, 7, "a", 28,
             "__int64 v1; // x21\nreturn sub_FFFFFE000BBD0000(0xFFFFFE0007008000LL);", None),
            ("_OUTLINED_FUNCTION_1", "_OUTLINED_FUNCTION_1", 2, 1, 3, "a", 12, None, "nop\nret"),
            ("only_new", "_only_new", 1, 0, 1, "a", 4, None, None),
        ])

    def report(self, *extra):
        output = self.tmp / "report.html"
        data = self.tmp / "report.json"
        result = kcxref("report", self.tmp / "old.sqlite", self.tmp / "new.sqlite",
                        "-o", output, "--json", data, *extra)
        return output.read_text(), json.loads(data.read_text()), result.stdout

    def test_default_compares_the_text_of_every_pair(self):
        page, data, _ = self.report()
        self.assertIn("<h2>grows</h2>", page)
        self.assertIn("BB 3-&gt;5", page)
        self.assertIn("if (n &gt; 4) return 0;", page)
        self.assertIn("<h2>same_bb</h2>", page)  # same basic-block count, new call
        self.assertNotIn("_OUTLINED_FUNCTION_1", page)
        self.assertEqual([item["name"] for item in data["changed"]], ["grows", "same_bb"])
        self.assertEqual((data["added"], data["removed"]), (["only_new"], ["only_old"]))

    def test_bb_only_lists_only_basic_block_changes(self):
        page, data, _ = self.report("--bb-only")
        self.assertNotIn("<h2>same_bb</h2>", page)
        self.assertEqual([item["name"] for item in data["changed"]], ["grows"])

    def test_address_only_changes_are_hidden(self):
        _, data, stdout = self.report("--bb-only", "--all-structural")
        self.assertEqual(sorted(item["name"] for item in data["changed"]), ["grows", "same_bb"])
        self.assertEqual(data["masked_out"], 1)
        self.assertIn("1 address-only hidden", stdout)
        _, data, _ = self.report("--bb-only", "--all-structural", "--raw", "--include-outlined")
        self.assertEqual(sorted(item["name"] for item in data["changed"]),
                         ["_OUTLINED_FUNCTION_1", "grows", "moved", "same_bb"])

    def test_rejects_a_database_that_is_not_diaphora(self):
        bogus = self.tmp / "bogus.sqlite"
        sqlite3.connect(bogus).execute("CREATE TABLE functions (id INTEGER)").connection.close()
        result = kcxref("report", bogus, self.tmp / "new.sqlite", "-o", self.tmp / "x.html", check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not a Diaphora export", result.stderr)


class EntryPointTests(unittest.TestCase):
    def test_every_command_has_help(self):
        for command in ("changed", "diff", "run", "plan", "plandiff", "apply", "index", "report"):
            self.assertIn("usage: kcxref", kcxref(command, "--help").stdout)

    def test_diff_needs_diaphora(self):
        result = kcxref("diff", "a.kc", "b.kc", "-o", "out", check=False)
        self.assertEqual(result.returncode, 2)
        self.assertIn("--diaphora", result.stderr)

    def test_apply_needs_a_database(self):
        result = kcxref("apply", "kext.bin", "--plan", "plan.json", check=False)
        self.assertEqual(result.returncode, 2)
        self.assertIn("kcxref run", result.stderr)


if __name__ == "__main__":
    unittest.main()
