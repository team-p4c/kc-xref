"""Clean up names that come from ``ipsw kernel symbolicate``.

That tool emits some names in demangled form, such as ``vtable for OSArray``.
A Mach-O symbol table holds the mangled form, ``__ZTV7OSArray``. Using the
mangled form keeps names identical across builds and across sources, which is
what a Diaphora match by name needs.
"""

from __future__ import annotations

import re

_IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def mangle_nested(qualified: str) -> str | None:
    parts = qualified.split("::")
    if not all(_IDENTIFIER.match(part) for part in parts):
        return None
    encoded = "".join(f"{len(part)}{part}" for part in parts)
    return f"N{encoded}E" if len(parts) > 1 else encoded


def normalize(name: str) -> str | None:
    """Return the name to store, or None to drop it."""
    name = name.strip()
    if not name or name.startswith("<unknown>"):
        return None
    for prefix, tag in (("vtable for ", "TV"), ("typeinfo for ", "TI"), ("typeinfo name for ", "TS")):
        if name.startswith(prefix):
            mangled = mangle_nested(name[len(prefix):])
            if mangled is not None:
                return f"__Z{tag}{mangled}"
            break
    return name
