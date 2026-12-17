"""Decode chained-fixup pointers.

A Kernel Collection records every pointer that the kernel linker slides in
``LC_DYLD_CHAINED_FIXUPS``. A kext extracted from it still holds the raw chained
values, which IDA cannot follow. This module walks those chains, using the
Kernel Collection as the authority, and decodes each slot into a target
address and its pointer-authentication details.
"""

from __future__ import annotations

import struct
from collections.abc import Iterable, Iterator
from dataclasses import dataclass

from .core import RangeSet
from .macho import MachO, MachOError

_U64 = struct.Struct("<Q")

MASK64 = (1 << 64) - 1

DYLD_CHAINED_PTR_ARM64E = 1
DYLD_CHAINED_PTR_64 = 2
DYLD_CHAINED_PTR_64_OFFSET = 6
DYLD_CHAINED_PTR_ARM64E_KERNEL = 7
DYLD_CHAINED_PTR_64_KERNEL_CACHE = 8
DYLD_CHAINED_PTR_ARM64E_USERLAND = 9
DYLD_CHAINED_PTR_ARM64E_FIRMWARE = 10
DYLD_CHAINED_PTR_ARM64E_USERLAND24 = 12

DYLD_CHAINED_PTR_START_NONE = 0xFFFF

PAC_KEYS = ("IA", "IB", "DA", "DB")

FORMAT_NAMES = {
    DYLD_CHAINED_PTR_ARM64E: "arm64e",
    DYLD_CHAINED_PTR_64: "64",
    DYLD_CHAINED_PTR_64_OFFSET: "64_offset",
    DYLD_CHAINED_PTR_ARM64E_KERNEL: "arm64e_kernel",
    DYLD_CHAINED_PTR_64_KERNEL_CACHE: "64_kernel_cache",
    DYLD_CHAINED_PTR_ARM64E_USERLAND: "arm64e_userland",
    DYLD_CHAINED_PTR_ARM64E_FIRMWARE: "arm64e_firmware",
    DYLD_CHAINED_PTR_ARM64E_USERLAND24: "arm64e_userland24",
}

# Bytes between chain links, per pointer format.
STRIDE = {
    DYLD_CHAINED_PTR_ARM64E: 8,
    DYLD_CHAINED_PTR_64: 4,
    DYLD_CHAINED_PTR_64_OFFSET: 4,
    DYLD_CHAINED_PTR_ARM64E_KERNEL: 4,
    DYLD_CHAINED_PTR_64_KERNEL_CACHE: 4,
    DYLD_CHAINED_PTR_ARM64E_USERLAND: 8,
    DYLD_CHAINED_PTR_ARM64E_FIRMWARE: 4,
    DYLD_CHAINED_PTR_ARM64E_USERLAND24: 8,
}


@dataclass(frozen=True)
class Fixup:
    slot: int
    raw: int
    target: int | None
    format: int
    auth: bool = False
    key: str | None = None
    diversity: int = 0
    addr_div: bool = False
    bind: int | None = None
    cache_level: int = 0

    @property
    def format_name(self) -> str:
        return FORMAT_NAMES.get(self.format, str(self.format))



def _bits(value: int, low: int, width: int) -> int:
    return (value >> low) & ((1 << width) - 1)


def decode(raw: int, pointer_format: int, slot: int, image_base: int,
           level_bases: tuple[int | None, ...] = ()) -> tuple[Fixup, int]:
    """Decode one chained pointer. Returns the fixup and the next-link count.

    A Kernel Collection pointer adds its target to the base of its cache level:
    0 for the boot KC, 1 for the pageable KC, 3 for the auxiliary KC. Without
    ``level_bases``, level 0 is ``image_base``. A pointer whose level has no
    known base gets the target None.
    """
    fmt = pointer_format
    if fmt == DYLD_CHAINED_PTR_64_KERNEL_CACHE:
        target = _bits(raw, 0, 30)
        level = _bits(raw, 30, 2)
        auth = bool(raw >> 63)
        if level_bases:
            base = level_bases[level] if level < len(level_bases) else None
        else:
            base = image_base if level == 0 else None
        fixup = Fixup(slot, raw, None if base is None else (base + target) & MASK64, fmt, auth,
                      PAC_KEYS[_bits(raw, 49, 2)] if auth else None,
                      _bits(raw, 32, 16) if auth else 0,
                      bool(_bits(raw, 48, 1)) if auth else False,
                      cache_level=level)
        return fixup, _bits(raw, 51, 12)

    if fmt in (DYLD_CHAINED_PTR_64, DYLD_CHAINED_PTR_64_OFFSET):
        bind = bool(raw >> 63)
        next_count = _bits(raw, 51, 12)
        if bind:
            return Fixup(slot, raw, None, fmt, bind=_bits(raw, 0, 24)), next_count
        target = _bits(raw, 0, 36) | (_bits(raw, 36, 8) << 56)
        if fmt == DYLD_CHAINED_PTR_64_OFFSET:
            target += image_base
        return Fixup(slot, raw, target & MASK64, fmt), next_count

    if fmt in (DYLD_CHAINED_PTR_ARM64E, DYLD_CHAINED_PTR_ARM64E_KERNEL,
               DYLD_CHAINED_PTR_ARM64E_USERLAND, DYLD_CHAINED_PTR_ARM64E_FIRMWARE,
               DYLD_CHAINED_PTR_ARM64E_USERLAND24):
        auth = bool(raw >> 63)
        bind = bool(_bits(raw, 62, 1))
        next_count = _bits(raw, 51, 11)
        if bind:
            ordinal = _bits(raw, 0, 24 if fmt == DYLD_CHAINED_PTR_ARM64E_USERLAND24 else 16)
            if auth:
                return Fixup(slot, raw, None, fmt, True, PAC_KEYS[_bits(raw, 49, 2)],
                             _bits(raw, 32, 16), bool(_bits(raw, 48, 1)), bind=ordinal), next_count
            return Fixup(slot, raw, None, fmt, bind=ordinal), next_count
        absolute_rebase = fmt in (DYLD_CHAINED_PTR_ARM64E, DYLD_CHAINED_PTR_ARM64E_FIRMWARE)
        if auth:
            target = (image_base + _bits(raw, 0, 32)) & MASK64
            return Fixup(slot, raw, target, fmt, True, PAC_KEYS[_bits(raw, 49, 2)],
                         _bits(raw, 32, 16), bool(_bits(raw, 48, 1))), next_count
        target = _bits(raw, 0, 43) | (_bits(raw, 43, 8) << 56)
        if not absolute_rebase:
            target += image_base
        return Fixup(slot, raw, target & MASK64, fmt), next_count

    raise MachOError(f"unsupported chained pointer format {fmt}")


@dataclass(frozen=True)
class ChainStart:
    segment_address: int
    page_size: int
    pointer_format: int
    page_starts: tuple[int, ...]


def chain_starts(image: MachO) -> list[ChainStart]:
    if image.chained_fixups is None:
        return []
    try:
        return _chain_starts(image)
    except struct.error as error:
        raise MachOError(f"malformed chained fixups: {error}") from None


def _chain_starts(image: MachO) -> list[ChainStart]:
    dataoff, datasize = image.chained_fixups
    data = image.data
    limit = min(len(data), dataoff + datasize)

    def check(start: int, size: int, what: str) -> None:
        if start < dataoff or start + size > limit:
            raise MachOError(f"chained fixups: {what} at {start:#x} runs past the fixup data")

    check(dataoff, 28, "header")
    _, starts_offset, *_ = struct.unpack_from("<7I", data, dataoff)
    starts = dataoff + starts_offset
    check(starts, 4, "segment count")
    (seg_count,) = struct.unpack_from("<I", data, starts)
    check(starts, 4 + seg_count * 4, f"table of {seg_count} segments")
    offsets = struct.unpack_from(f"<{seg_count}I", data, starts + 4)
    result = []
    for info_offset in offsets:
        if not info_offset:
            continue
        at = starts + info_offset
        check(at, 22, "segment info")
        _, page_size, pointer_format, segment_offset, _, page_count = struct.unpack_from(
            "<IHHQIH", data, at)
        check(at, 22 + page_count * 2, f"{page_count} page starts")
        pages = struct.unpack_from(f"<{page_count}H", data, at + 22)
        result.append(ChainStart(image.base + segment_offset, page_size, pointer_format, pages))
    return result


def walk(image: MachO, *, ranges: Iterable[tuple[int, int]] | None = None,
         level_bases: tuple[int, ...] = ()) -> Iterator[Fixup]:
    """Yield every chained fixup of ``image``.

    With ``ranges``, only pages that overlap one of the (start, end) address
    ranges are walked, and only slots inside a range are yielded.
    """
    wanted = sorted(ranges) if ranges is not None else None
    base = image.base
    for start in chain_starts(image):
        stride = STRIDE.get(start.pointer_format)
        if stride is None:
            raise MachOError(f"unsupported chained pointer format {start.pointer_format}")
        for index, page_start in enumerate(start.page_starts):
            if page_start == DYLD_CHAINED_PTR_START_NONE:
                continue
            page = start.segment_address + index * start.page_size
            if wanted is not None and not _overlaps(wanted, page, page + start.page_size):
                continue
            slot = page + page_start
            while True:
                raw = image.read_u64(slot)
                if raw is None:
                    break
                fixup, next_count = decode(raw, start.pointer_format, slot, base, level_bases)
                if wanted is None or _inside(wanted, slot):
                    yield fixup
                if not next_count:
                    break
                slot += next_count * stride


def next_count(raw: int, pointer_format: int) -> int:
    """Distance to the next pointer of a chain, in strides."""
    if pointer_format in (DYLD_CHAINED_PTR_64_KERNEL_CACHE, DYLD_CHAINED_PTR_64,
                          DYLD_CHAINED_PTR_64_OFFSET):
        return _bits(raw, 51, 12)
    return _bits(raw, 51, 11)


def raw_slots(image: MachO, ranges: RangeSet | None = None) -> Iterator[tuple[int, int, int]]:
    """Yield (slot, raw value, pointer format) for every chained pointer, without decoding it.

    With ``ranges``, walk only the pages that overlap them; slots outside them may still be yielded.
    """
    data = image.data
    size = len(data)
    for start in chain_starts(image):
        stride = STRIDE.get(start.pointer_format)
        if stride is None:
            raise MachOError(f"unsupported chained pointer format {start.pointer_format}")
        segment = image.segment_for(start.segment_address)
        if segment is None:
            continue
        # File offset of an address in this segment, and where the segment's file bytes end.
        delta = segment.fileoff - segment.vmaddr
        limit = min(size, segment.fileoff + segment.filesize) - 8
        fmt = start.pointer_format
        for index, page_start in enumerate(start.page_starts):
            if page_start == DYLD_CHAINED_PTR_START_NONE:
                continue
            page = start.segment_address + index * start.page_size
            if ranges is not None and not ranges.overlaps(page, page + start.page_size):
                continue
            slot = page + page_start
            while slot + delta <= limit:
                (raw,) = _U64.unpack_from(data, slot + delta)
                yield slot, raw, fmt
                step = next_count(raw, fmt)
                if not step:
                    break
                slot += step * stride


def _overlaps(ranges: list[tuple[int, int]], start: int, end: int) -> bool:
    return any(low < end and start < high for low, high in ranges)


def _inside(ranges: list[tuple[int, int]], address: int) -> bool:
    return any(low <= address < high for low, high in ranges)
