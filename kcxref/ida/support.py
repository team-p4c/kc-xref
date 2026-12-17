"""Helpers shared by the scripts in ida/. Imported only inside IDA.

Segment access goes through idc and idautils, which keep the same interface
from IDA 9.0 to 9.4; IDA 9.4 deprecates the segment_t functions of ida_segment.
"""

from __future__ import annotations

import os
import traceback
from collections.abc import Iterator
from typing import Callable

PREFIX = "[kc-xref]"


def log(message: str) -> None:
    import ida_kernwin

    ida_kernwin.msg(f"{PREFIX} {message}\n")


def batch_mode() -> bool:
    import ida_kernwin

    return bool(ida_kernwin.cvar.batch)


def run_script(main: Callable[[], None]) -> None:
    """Run ``main``; in batch mode (idat -A) exit IDA with 0 on success and 1 on error."""
    import ida_pro

    if not batch_mode():
        main()
        return
    try:
        main()
    except BaseException:  # noqa: BLE001 - report every failure as a non-zero exit
        traceback.print_exc()
        ida_pro.qexit(1)
    ida_pro.qexit(0)


def env_or_ask(variable: str, save: bool, pattern: str, prompt: str) -> str | None:
    import ida_kernwin

    value = os.environ.get(variable)
    if value:
        return value
    if batch_mode():
        raise RuntimeError(f"set {variable} when running without the GUI")
    return ida_kernwin.ask_file(save, pattern, prompt)


def segments() -> Iterator[dict]:
    import idautils
    import idc

    for start in idautils.Segments():
        yield {
            "start": start,
            "end": idc.get_segm_end(start),
            "name": idc.get_segm_name(start),
            "class": _segment_class(start),
            "perm": idc.get_segm_attr(start, idc.SEGATTR_PERM),
            "type": idc.get_segm_attr(start, idc.SEGATTR_TYPE),
        }


def _segment_class(ea: int) -> str:
    import ida_segment

    getter = getattr(ida_segment, "get_segment_class", None)
    if getter is not None:
        return getter(ea) or ""
    segment = ida_segment.getseg(ea)
    return (ida_segment.get_segm_class(segment) or "") if segment is not None else ""


def in_segment(ea: int) -> bool:
    import idc

    return idc.get_segm_start(ea) != idc.BADADDR


def is_executable(ea: int) -> bool:
    import ida_segment
    import idc

    if not in_segment(ea):
        return False
    return bool(idc.get_segm_attr(ea, idc.SEGATTR_PERM) & ida_segment.SEGPERM_EXEC)


def add_external_segment(start: int, end: int, name: str) -> bool:
    """Create a 64-bit XTRN segment for code outside the database."""
    import ida_segment
    import idc

    flags = idc.ADDSEG_NOSREG | idc.ADDSEG_QUIET
    if not idc.add_segm_ex(start, end, 0, 2, idc.saRelPara, idc.scPub, flags):
        return False
    idc.set_segm_name(start, name)
    idc.set_segm_class(start, "XTRN")
    idc.set_segm_type(start, ida_segment.SEG_XTRN)
    idc.set_segm_attr(start, idc.SEGATTR_PERM, ida_segment.SEGPERM_READ | ida_segment.SEGPERM_EXEC)
    return True


def function_start(ea: int) -> int | None:
    """Start of the function that contains ``ea``, or None."""
    import ida_funcs
    import ida_idaapi

    getter = getattr(ida_funcs, "get_func_start", None)
    if getter is not None:
        start = getter(ea)
        return None if start == ida_idaapi.BADADDR else start
    function = ida_funcs.get_func(ea)
    return None if function is None else function.start_ea
