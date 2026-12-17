"""A stand-in for idat in tests. It takes idat's arguments and does what kc-xref expects.

With the apply script, it writes the -o database and the KCXREF_STATS counters.
With Diaphora, it writes an export with the rows that FAKE_IDAT_SPEC gives for
the side ("old" or "new") the database is in, and leaves it in WAL mode as
Diaphora does. FAKE_IDAT_SPEC is a JSON file:

  {"rows": {"old": [...], "new": [...]},     rows of tests.test_cli.diaphora_db
   "fail": ["text", ...],                    exit 1 when a path or kext contains it
   "fail_step": "apply" or "export",         the run that fails (default apply)
   "empty_export": ["text", ...],            export with no functions
   "sleep": 0.3}                             seconds per run

Each run appends a JSON line to FAKE_IDAT_CALLS.
"""

import json
import os
import sqlite3
import sys
import time
from pathlib import Path

COLUMNS = ("id INTEGER PRIMARY KEY, name TEXT, mangled_function TEXT, nodes INTEGER, "
           "edges INTEGER, instructions INTEGER, mnemonics TEXT, size INTEGER, "
           "pseudocode TEXT, assembly TEXT")
DEFAULT_ROW = ["f", "_f", 1, 0, 1, "ret", 4, "return 0;", "ret"]


def main() -> int:
    options = {"create": None, "script": None, "log": None}
    target = None
    for argument in sys.argv[1:]:
        if argument.startswith("-o"):
            options["create"] = argument[2:]
        elif argument.startswith("-S"):
            options["script"] = argument[2:].strip('"')
        elif argument.startswith("-L"):
            options["log"] = argument[2:]
        elif not argument.startswith("-"):
            target = argument
    spec_path = os.environ.get("FAKE_IDAT_SPEC")
    spec = json.loads(Path(spec_path).read_text()) if spec_path else {}
    script = Path(options["script"]).name
    kext = os.environ.get("IDA_KCACHE_KEXT", "")
    started = time.time()
    time.sleep(spec.get("sleep", 0))
    calls = os.environ.get("FAKE_IDAT_CALLS")
    if calls:
        with open(calls, "a", encoding="utf-8") as handle:
            handle.write(json.dumps({"script": script, "target": target, "create": options["create"],
                                     "kext": kext, "start": started, "end": time.time()}) + "\n")
    where = " ".join(filter(None, [target, options["create"], kext,
                                   os.environ.get("DIAPHORA_EXPORT_FILE")]))
    step = "apply" if script == "apply.py" else "export"
    if spec.get("fail_step", "apply") == step and any(text in where for text in spec.get("fail", [])):
        if options["log"]:
            Path(options["log"]).write_text("loading...\nTraceback (most recent call last):\n"
                                            "RuntimeError: fake IDA failure in the log\n")
        print("fake idat: stderr detail", file=sys.stderr)
        return 1

    if script == "apply.py":
        plan = json.loads(Path(os.environ["KCXREF_PLAN"]).read_text())
        Path(os.environ["KCXREF_STATS"]).write_text(json.dumps({"patched": len(plan["pointers"])}))
        if options["create"]:
            Path(options["create"]).write_bytes(b"fake i64 for " + plan["kext"]["bundle_id"].encode())
        return 0

    export = os.environ["DIAPHORA_EXPORT_FILE"]
    side = Path(target).parent.name
    rows = spec.get("rows", {}).get(side, [DEFAULT_ROW])
    if any(text in where for text in spec.get("empty_export", [])):
        rows = []
    database = sqlite3.connect(export)
    database.execute("PRAGMA journal_mode=WAL")
    database.execute(f"CREATE TABLE functions ({COLUMNS})")
    database.execute("CREATE TABLE version (value text)")
    database.execute("INSERT INTO version VALUES ('3.4')")
    database.executemany("INSERT INTO functions(name, mangled_function, nodes, edges, instructions, "
                         "mnemonics, size, pseudocode, assembly) VALUES(?,?,?,?,?,?,?,?,?)", rows)
    database.commit()
    os._exit(0)  # like IDA: the WAL file stays behind, not checkpointed


if __name__ == "__main__":
    sys.exit(main())
