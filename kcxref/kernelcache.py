"""Decompress an IM4P kernelcache with ipsw, once, into a cache folder."""

from __future__ import annotations

import hashlib
import shutil
import subprocess
from pathlib import Path

from .macho import MachOError, is_im4p, is_macho


def prepare(path: str, cache: Path | None) -> str:
    """``path``, or the decompressed copy of an IM4P kernelcache when ipsw is on PATH.

    Without ipsw or a cache folder, return ``path`` unchanged; reading it then
    fails with a message that says how to decompress it.
    """
    with Path(path).open("rb") as handle:
        head = handle.read(32)
    ipsw = shutil.which("ipsw")
    if not is_im4p(head) or ipsw is None or cache is None:
        return path
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    folder = cache / digest.hexdigest()[:16]
    found = _find_macho(folder)
    if found is not None:
        return str(found)
    partial = cache / f".{folder.name}.partial"
    shutil.rmtree(partial, ignore_errors=True)
    partial.mkdir(parents=True)
    result = subprocess.run([ipsw, "kernel", "dec", str(Path(path).resolve()), "-o", str(partial)],
                            capture_output=True, text=True, errors="replace", check=False)
    found = _find_macho(partial)
    if result.returncode != 0 or found is None:
        detail = "\n".join((result.stderr or result.stdout).strip().splitlines()[-5:])
        shutil.rmtree(partial, ignore_errors=True)
        raise MachOError(f"'ipsw kernel dec' could not decompress {path}" + (f":\n{detail}" if detail else ""))
    shutil.rmtree(folder, ignore_errors=True)
    partial.rename(folder)
    return str(folder / found.relative_to(partial))


def _find_macho(folder: Path) -> Path | None:
    if not folder.is_dir():
        return None
    return next((item for item in sorted(folder.rglob("*")) if item.is_file() and is_macho(item)), None)
