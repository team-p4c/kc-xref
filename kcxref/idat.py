"""Run IDA in batch mode (idat -A)."""

from __future__ import annotations

import glob
import os
import shutil
import subprocess
from pathlib import Path

PACKAGE = Path(__file__).resolve().parent
APPLY_SCRIPT = PACKAGE / "ida" / "apply.py"


class IDAError(RuntimeError):
    pass


def find_idat(explicit: str | None = None) -> str:
    candidates = [explicit, os.environ.get("KCXREF_IDAT"), shutil.which("idat"), shutil.which("idat64")]
    for pattern in ("/Applications/IDA*/Contents/MacOS/idat", "/opt/ida*/idat", str(Path.home() / "ida*/idat")):
        candidates.extend(sorted(glob.glob(pattern), reverse=True))
    for candidate in candidates:
        if candidate and Path(candidate).is_file() and os.access(candidate, os.X_OK):
            return candidate
    raise IDAError("idat not found. Pass --idat or set KCXREF_IDAT.")


def kernelcache_format(processor: str) -> str:
    """IDA's loader entry that loads one kext of a Kernel Collection."""
    return f"Apple XNU kernelcache for {processor} (single kext)"


def tail(text: str, lines: int = 20) -> str:
    return "\n".join(text.rstrip().splitlines()[-lines:])


def log_tail(log: Path | None, lines: int = 20) -> str:
    if log is None or not log.exists():
        return ""
    return tail(log.read_text(errors="replace"), lines)


def run(idat: str, script: Path, target: Path, *, env: dict[str, str] | None = None,
        create: Path | None = None, file_format: str | None = None, log: Path | None = None) -> None:
    """Run ``script`` on ``target``. With ``create``, build that new database from ``target``.

    On failure, the error ends with the last lines of idat's stderr and of the log.
    """
    command = [idat, "-A"]
    if create is not None:
        command += ["-c", f"-o{create}"]
    if file_format:
        command.append(f"-T{file_format}")
    if log is not None:
        command.append(f"-L{log}")
    command += [f'-S"{script}"' if " " in str(script) else f"-S{script}", str(target)]
    try:
        result = subprocess.run(command, env={**os.environ, **(env or {})}, stdout=subprocess.DEVNULL,
                                stderr=subprocess.PIPE, text=True, errors="replace", check=False)
    except OSError as error:
        raise IDAError(f"cannot run {idat}: {error}") from error
    if result.returncode != 0:
        details = []
        if result.stderr.strip():
            details.append("idat stderr:\n" + tail(result.stderr))
        if log_tail(log):
            details.append(f"{log.name}:\n" + log_tail(log))
        raise IDAError(f"idat exited with {result.returncode} running {script.name} on {target}"
                       + "".join("\n" + detail for detail in details))
