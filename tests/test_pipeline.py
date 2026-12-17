"""run and diff end to end, with tests/fake_idat.py in place of IDA and Diaphora."""

import json
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from kcxref import __version__, idat
from tests import machobuilder as mb
from tests.test_cli import ENV, REPO

NEW_UUID = "11111111-0000-0000-0000-000000000002"
FAKE_IDAT = REPO / "tests" / "fake_idat.py"


def executable(path: Path, body: str) -> Path:
    path.write_text(body)
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


class Pipeline(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.old = self.tmp / "old" / "kernelcache"
        self.new = self.tmp / "new" / "kernelcache"
        for path, data in ((self.old, mb.build_kc()),
                           (self.new, mb.build_kc(kext_uuid=NEW_UUID, kext_code=b"\xc0\x03\x5f\xd6",
                                                  extra_kext="com.example.added"))):
            path.parent.mkdir()
            path.write_bytes(data)
        self.idat = executable(self.tmp / "idat", f'#!/bin/sh\nexec "{sys.executable}" "{FAKE_IDAT}" "$@"\n')
        self.diaphora = self.tmp / "diaphora"
        self.diaphora.mkdir()
        (self.diaphora / "diaphora_ida.py").write_text("# stand-in\n")
        (self.diaphora / "diaphora.py").write_text('VERSION_VALUE = "3.4"\n')
        self.calls = self.tmp / "calls.jsonl"
        self.spec_path = self.tmp / "spec.json"
        self.spec({"rows": {"old": [["f", "_f", 1, 0, 1, "ret", 4, "return 0;", "ret"]],
                            "new": [["f", "_f", 1, 0, 1, "ret", 4, "return 1;", "ret"]]}})
        self.out = self.tmp / "out"

    def spec(self, value):
        self.spec_path.write_text(json.dumps(value))

    def kcxref(self, *args, check=True, path=None):
        env = {**ENV, "FAKE_IDAT_SPEC": str(self.spec_path), "FAKE_IDAT_CALLS": str(self.calls),
               "PYTHONDONTWRITEBYTECODE": "1"}
        if path is not None:
            env["PATH"] = path
        result = subprocess.run([sys.executable, "-m", "kcxref", *map(str, args)], cwd=REPO, env=env,
                                capture_output=True, text=True, check=False)
        if check and result.returncode != 0:
            self.fail(f"exit {result.returncode}\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}")
        return result

    def diff(self, *extra, check=True):
        return self.kcxref("diff", self.old, self.new, *extra, "-o", self.out, "--idat", self.idat,
                           "--diaphora", self.diaphora, check=check)

    def call_log(self):
        if not self.calls.exists():
            return []
        return [json.loads(line) for line in self.calls.read_text().splitlines()]

    def summary(self):
        return json.loads((self.out / "summary.json").read_text())


class CacheTests(Pipeline):
    def test_diff_writes_report_summary_and_manifest(self):
        result = self.diff("com.example.kext")
        data = self.summary()
        [kext] = data["kexts"]
        self.assertEqual((kext["bundle_id"], kext["status"], kext["changed"]), ("com.example.kext", "ok", 1))
        self.assertEqual(data["counts"]["failed"], 0)
        self.assertIn("[1/1] com.example.kext old: ida (", result.stderr)
        self.assertIn("[1/1] com.example.kext new: export (", result.stderr)
        manifest = json.loads((self.out / "old" / "com.example.kext.manifest.json").read_text())
        self.assertEqual(manifest["kcxref"], __version__)
        self.assertEqual(manifest["kext_uuid"], mb.KEXT_UUID)
        self.assertTrue(manifest["kc"])
        self.assertEqual(len(manifest["plan_sha256"]), 64)
        self.assertEqual(manifest["diaphora"]["version"], "3.4")
        export = self.out / "new" / "com.example.kext.diaphora.sqlite"
        self.assertFalse(Path(f"{export}-wal").exists())  # checkpointed before the rename
        self.assertEqual([p.name for p in export.parent.iterdir() if ".partial" in p.name], [])
        database = sqlite3.connect(export)
        self.assertEqual(database.execute("SELECT COUNT(*) FROM functions").fetchone()[0], 1)
        database.close()

    def test_second_run_reuses_databases_and_exports(self):
        self.diff("com.example.kext")
        self.assertEqual(len(self.call_log()), 4)
        result = self.diff("com.example.kext")
        self.assertEqual(len(self.call_log()), 4)
        self.assertIn("ida (cached)", result.stderr)
        self.assertIn("export (cached)", result.stderr)

    def test_a_new_index_rebuilds_only_that_side(self):
        self.diff("com.example.kext")
        symbols = self.tmp / "symbols.json"
        symbols.write_text(json.dumps({str(mb.KERNEL_DATA): "_kernel_table"}))
        index = self.tmp / "index.sqlite"
        self.kcxref("index", "--db", index, "--build", "T1", "--ipsw-symbols", symbols)
        self.diff("com.example.kext", "--new-index", index)
        later = self.call_log()[4:]
        self.assertEqual(sorted(call["script"] for call in later), ["apply.py", "diaphora_ida.py"])
        self.assertTrue(all("/new/" in (call["create"] or call["target"]) for call in later))

    def test_failed_export_is_not_kept(self):
        self.spec({"empty_export": ["/new/"]})
        result = self.diff("com.example.kext", check=False)
        self.assertEqual(result.returncode, 1)
        [kext] = self.summary()["kexts"]
        self.assertEqual(kext["status"], "failed")
        self.assertIn("no functions", kext["error"])
        self.assertFalse((self.out / "new" / "com.example.kext.diaphora.sqlite").exists())
        self.spec({})
        self.diff("com.example.kext")
        self.assertEqual(self.summary()["kexts"][0]["status"], "ok")
        self.assertEqual([call["script"] for call in self.call_log()[4:]], ["diaphora_ida.py"])

    def test_output_of_another_kc_is_refused_with_a_clear_message(self):
        run = ("--idat", self.idat, "-o", self.out)
        self.kcxref("run", self.old, "com.example.kext", *run)
        result = self.kcxref("run", self.new, "com.example.kext", *run, check=False)
        self.assertEqual(result.returncode, 1)
        self.assertIn("another Kernel Collection", result.stderr)
        self.assertNotIn("could not reopen", result.stderr)
        self.kcxref("run", self.new, "com.example.kext", *run, "--force")

    def test_force_rebuilds(self):
        self.diff("com.example.kext")
        self.diff("com.example.kext", "--force")
        self.assertEqual(len(self.call_log()), 8)


class FailureTests(Pipeline):
    def test_one_failing_kext_does_not_stop_diff(self):
        self.spec({"fail": ["com.example.kernel"]})
        result = self.diff("com.example.kernel", "com.example.kext", check=False)
        self.assertEqual(result.returncode, 1)
        kexts = {kext["bundle_id"]: kext for kext in self.summary()["kexts"]}
        self.assertEqual(kexts["com.example.kext"]["status"], "ok")
        failed = kexts["com.example.kernel"]
        self.assertEqual(failed["status"], "failed")
        self.assertIn("fake IDA failure in the log", failed["error"])
        self.assertIn("stderr detail", failed["error"])
        self.assertFalse((self.out / "old" / "com.example.kernel.i64").exists())
        page = (self.out / "index.html").read_text()
        self.assertIn("failed", page)
        self.assertIn('href="com.example.kext.html"', page)
        self.assertIn("[2/2] com.example.kext", result.stderr)

    def test_kext_in_one_kc_only_is_skipped(self):
        result = self.diff("com.example.added", "com.example.kext")
        kexts = {kext["bundle_id"]: kext for kext in self.summary()["kexts"]}
        self.assertEqual(kexts["com.example.added"]["status"], "skipped")
        self.assertIn("only in the newer KC", kexts["com.example.added"]["error"])
        self.assertEqual(result.returncode, 0)

    def test_a_file_that_is_not_a_kc_is_an_error(self):
        self.old.write_bytes(mb.build_extracted_kext())
        result = self.diff("com.example.kext", check=False)
        self.assertEqual(result.returncode, 1)
        self.assertIn("not a Kernel Collection", result.stderr)

    def test_idat_error_has_the_tail_of_stderr_and_log(self):
        failing = executable(self.tmp / "failing-idat",
                             "#!/bin/sh\necho 'first line' >&2\necho 'license expired' >&2\nexit 4\n")
        log = self.tmp / "x.log"
        log.write_text("old run\n")
        with self.assertRaises(idat.IDAError) as raised:
            idat.run(str(failing), idat.APPLY_SCRIPT, self.tmp / "x.i64", log=log)
        message = str(raised.exception)
        self.assertIn("exited with 4", message)
        self.assertIn("license expired", message)


class IndexPageTests(Pipeline):
    def test_index_lists_kexts_added_in_the_newer_kc(self):
        self.diff("com.example.kext")
        self.assertEqual(self.summary()["added_kexts"], ["com.example.added"])
        self.assertIn("com.example.added", (self.out / "index.html").read_text())

    def test_default_diff_includes_data_changes(self):
        self.new.write_bytes(mb.build_kc(kext_uuid=NEW_UUID, kext_extra=b"new table"))
        self.diff()
        [kext] = self.summary()["kexts"]
        self.assertEqual((kext["bundle_id"], kext["change"], kext["status"]),
                         ("com.example.kext", "data-changed", "ok"))


class AutomationTests(Pipeline):
    def test_json_progress_lines(self):
        result = self.diff("com.example.kext", "--json")
        events = [json.loads(line) for line in result.stdout.splitlines()]
        steps = [(e["side"], e["step"]) for e in events if e["event"] == "step"]
        self.assertIn(("old", "ida"), steps)
        self.assertIn(("new", "export"), steps)
        self.assertEqual(events[-1]["event"], "done")
        self.assertEqual(events[-1]["failed"], 0)
        kext = [e for e in events if e["event"] == "kext"][0]
        self.assertEqual((kext["status"], kext["changed"]), ("ok", 1))

    def test_parallel_jobs_overlap(self):
        self.spec({"sleep": 0.5})
        self.diff("com.example.kernel", "com.example.kext", "-j", "2")
        self.assertEqual([kext["status"] for kext in self.summary()["kexts"]], ["ok", "ok"])
        applies = sorted((call["start"], call["end"]) for call in self.call_log() if call["script"] == "apply.py")
        self.assertEqual(len(applies), 4)
        self.assertTrue(any(later[0] < earlier[1] for earlier, later in zip(applies, applies[1:])),
                        "no two IDA runs overlapped")

    def test_im4p_kernelcache_is_decompressed_with_ipsw(self):
        payload = mb.build_kc()
        im4p = self.tmp / "kernelcache.im4p"
        im4p.write_bytes(b"\x30\x83\x00\x00\x00\x16\x04IM4P\x16\x04krnl" + b"PAYLOAD:" + payload)
        tools = self.tmp / "bin"
        tools.mkdir()
        executable(tools / "ipsw", f'''#!{sys.executable}
import sys
from pathlib import Path
source, output = Path(sys.argv[3]), Path(sys.argv[sys.argv.index("-o") + 1])
assert sys.argv[1:3] == ["kernel", "dec"], sys.argv
output.mkdir(parents=True, exist_ok=True)
data = source.read_bytes()
(output / (source.name + ".decompressed")).write_bytes(data[data.index(b"PAYLOAD:") + 8:])
''')
        run = ("run", im4p, "com.example.kext", "--idat", self.idat, "-o", self.out)
        result = self.kcxref(*run, check=False, path="/usr/bin:/bin")
        self.assertEqual(result.returncode, 1)
        self.assertIn("ipsw kernel dec", result.stderr)
        self.kcxref(*run, path=f"{tools}:/usr/bin:/bin")
        plan = json.loads((self.out / "com.example.kext.plan.json").read_text())
        self.assertIn(".kc-cache", plan["kc"]["path"])
        self.assertEqual(plan["stats"]["pointers"], 4)


if __name__ == "__main__":
    unittest.main()
