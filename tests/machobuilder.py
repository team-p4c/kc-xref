"""Build tiny Mach-O files and a Kernel Collection for tests, without a toolchain."""

from __future__ import annotations

import struct
import uuid as uuidlib

MH_MAGIC_64 = 0xFEEDFACF
MH_KEXT_BUNDLE = 0xB
MH_FILESET = 0xC
CPU_ARM64 = 0x0100000C

BASE = 0xFFFFFE0007004000
KERNEL_FUNC = BASE + 0x8100
KERNEL_DATA = BASE + 0x8200  # inside the kernel's text range, unnamed
KEXT_FUNC = BASE + 0xA010
KEXT_STRIPPED = BASE + 0xA040  # code in the kext with no symbol
KEXT_DATA = BASE + 0xC000

KERNEL_UUID = "11111111-2222-3333-4444-555555555555"
KEXT_UUID = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE"


def _name16(text: str) -> bytes:
    return text.encode().ljust(16, b"\0")


def segment(name, vmaddr, vmsize, fileoff, filesize, prot, sections=()):
    """sections: (sectname, addr, size, offset, flags)."""
    body = struct.pack("<II16s4Q4I", 0x19, 72 + 80 * len(sections), _name16(name), vmaddr, vmsize,
                       fileoff, filesize, prot, prot, len(sections), 0)
    for sectname, addr, size, offset, flags in sections:
        body += struct.pack("<16s16s2Q8I", _name16(sectname), _name16(name), addr, size, offset,
                            3, 0, 0, flags, 0, 0, 0)
    return body


def uuid_command(text: str) -> bytes:
    return struct.pack("<II", 0x1B, 24) + uuidlib.UUID(text).bytes


def symtab_command(symoff, nsyms, stroff, strsize) -> bytes:
    return struct.pack("<6I", 0x2, 24, symoff, nsyms, stroff, strsize)


def chained_command(dataoff, datasize) -> bytes:
    return struct.pack("<4I", 0x80000034, 16, dataoff, datasize)


def fileset_entry(entry_id: str, vmaddr: int, fileoff: int) -> bytes:
    name = entry_id.encode() + b"\0"
    size = (32 + len(name) + 7) & ~7
    return struct.pack("<IIQQII", 0x80000035, size, vmaddr, fileoff, 32, 0) + name.ljust(size - 32, b"\0")


def header(filetype: int, commands: list[bytes]) -> bytes:
    body = b"".join(commands)
    return struct.pack("<8I", MH_MAGIC_64, CPU_ARM64, 0xC0000002, filetype, len(commands), len(body), 0, 0) + body


def symbols_blob(symbols):
    """symbols: (name, address, section ordinal, external). Returns (nlists, strings)."""
    strings = b"\0"
    nlists = b""
    for name, address, ordinal, external in symbols:
        nlists += struct.pack("<IBBHQ", len(strings), 0xE | (1 if external else 0), ordinal, 0, address)
        strings += name.encode() + b"\0"
    return nlists, strings


def kc_rebase(target_offset: int, next_count: int, *, auth=False, key=0, diversity=0, addr_div=False,
              level=0) -> int:
    value = target_offset | (level << 30) | (next_count << 51)
    if auth:
        value |= (diversity << 32) | (int(addr_div) << 48) | (key << 49) | (1 << 63)
    return value


# The kext's data page holds four chained pointers 8 bytes apart.
FIXUPS = [
    (KEXT_DATA + 0x00, kc_rebase(KERNEL_FUNC - BASE, 2, auth=True, key=0, diversity=0x1234, addr_div=True)),
    (KEXT_DATA + 0x08, kc_rebase(KEXT_FUNC - BASE, 2)),
    (KEXT_DATA + 0x10, kc_rebase(KEXT_STRIPPED - BASE, 2, auth=True, key=2, diversity=0xBEEF)),
    (KEXT_DATA + 0x18, kc_rebase(KERNEL_DATA - BASE, 0)),
]
VTABLE = "__ZTV10ExampleKext"  # optional kext symbol at KEXT_DATA, for plandiff


def kext_data(levels=(0, 0, 0, 0), targets=None, extra: bytes = b"", pointers: int = 4) -> bytes:
    """The kext's __const: the chained pointers, then ``extra`` bytes of plain data at 0x80.

    ``targets`` replaces the target offsets (from the KC base) of the four pointers.
    ``pointers`` ends the chain early; the slots after it hold zero.
    """
    data = bytearray(0x100)
    for index, (slot, raw) in enumerate(FIXUPS[:pointers]):
        if targets is not None:
            raw = (raw & ~((1 << 30) - 1)) | targets[index]
        raw = (raw & ~(3 << 30)) | (levels[index] << 30)
        if index == pointers - 1:
            raw &= ~(0xFFF << 51)
        struct.pack_into("<Q", data, slot - KEXT_DATA, raw)
    data[0x80:0x80 + len(extra)] = extra
    return bytes(data)


def build_kc(kext_uuid: str = KEXT_UUID, kext_code: bytes = b"", *, base: int = BASE,
             levels=(0, 0, 0, 0), targets=None, kext_extra: bytes = b"", vtable: bool = False,
             kc_uuid: str | None = None, pointers: int = 4, extra_kext: str | None = None) -> bytes:
    """A fileset with a kernel and one kext, plus the chained fixups of the kext's data.

    ``kext_code`` fills the start of the kext's __text, to model a code change.
    ``base`` moves the whole KC; ``levels`` sets the cache level of each pointer.
    """
    shift = base - BASE
    image = bytearray(0x10000)
    image[0x8000:0x8100] = kext_data(levels, targets, kext_extra, pointers)
    image[0x6000:0x6000 + len(kext_code)] = kext_code

    # __LINKEDIT at file 0xC000: kernel symbols, kext symbols, then chained fixups.
    kernel_nl, kernel_str = symbols_blob([("_kernel_func", KERNEL_FUNC + shift, 1, True)])
    kext_symbols = [("_kext_func", KEXT_FUNC + shift, 1, True)]
    if vtable:
        kext_symbols.append((VTABLE, KEXT_DATA + shift, 2, False))
    kext_nl, kext_str = symbols_blob(kext_symbols)
    cursor = 0xC000
    layout = {}
    for key, blob in (("knl", kernel_nl), ("kst", kernel_str), ("xnl", kext_nl), ("xst", kext_str)):
        layout[key] = cursor
        image[cursor:cursor + len(blob)] = blob
        cursor = (cursor + len(blob) + 7) & ~7

    starts_in_segment = struct.pack("<IHHQIHH", 24, 0x4000, 8, 0xC000, 0, 1, 0)
    seg_count = 4
    starts_in_image = struct.pack("<I", seg_count) + struct.pack(
        f"<{seg_count}I", 0, 0, 4 + 4 * seg_count, 0) + starts_in_segment
    fixups_header = struct.pack("<7I", 0, 28, 28 + len(starts_in_image), 28 + len(starts_in_image), 0, 1, 0)
    chained = fixups_header + starts_in_image
    layout["chained"] = cursor
    image[cursor:cursor + len(chained)] = chained
    linkedit_end = cursor + len(chained)

    kernel = header(0x2, [  # MH_EXECUTE
        segment("__TEXT_EXEC", base + 0x8000, 0x2000, 0x4000, 0x2000, 5,
                [("__text", base + 0x8000, 0x2000, 0x4000, 0x80000400)]),
        uuid_command(KERNEL_UUID),
        symtab_command(layout["knl"], 1, layout["kst"], len(kernel_str)),
    ])
    kext = header(MH_KEXT_BUNDLE, [
        segment("__TEXT", base + 0x2000, 0x1000, 0x2000, 0x1000, 1),
        segment("__TEXT_EXEC", base + 0xA000, 0x1000, 0x6000, 0x1000, 5,
                [("__text", base + 0xA000, 0x1000, 0x6000, 0x80000400)]),
        segment("__DATA_CONST", KEXT_DATA + shift, 0x100, 0x8000, 0x100, 3,
                [("__const", KEXT_DATA + shift, 0x100, 0x8000, 0)]),
        uuid_command(kext_uuid),
        symtab_command(layout["xnl"], len(kext_symbols), layout["xst"], len(kext_str)),
    ])
    image[0x1000:0x1000 + len(kernel)] = kernel
    image[0x2000:0x2000 + len(kext)] = kext

    commands = [
        segment("__TEXT", base, 0x4000, 0, 0x4000, 1),
        segment("__TEXT_EXEC", base + 0x8000, 0x4000, 0x4000, 0x4000, 5),
        segment("__DATA_CONST", base + 0xC000, 0x4000, 0x8000, 0x4000, 3),
        segment("__LINKEDIT", base + 0x10000, 0x4000, 0xC000, 0x4000, 1),
        chained_command(layout["chained"], len(chained)),
        fileset_entry("com.example.kernel", base + 0x1000, 0x1000),
        fileset_entry("com.example.kext", base + 0x2000, 0x2000),
    ]
    if extra_kext:  # a second entry that shares the kext's header, to model an added kext
        commands.append(fileset_entry(extra_kext, base + 0x2000, 0x2000))
    if kc_uuid:
        commands.append(uuid_command(kc_uuid))
    top = header(MH_FILESET, commands)
    assert len(top) < 0x1000
    image[0:len(top)] = top
    return bytes(image[:linkedit_end])


def build_extracted_kext(uuid: str = KEXT_UUID) -> bytes:
    """The kext as 'ipsw kernel extract' writes it: same addresses, raw chained values."""
    nlists, strings = symbols_blob([("_kext_func", KEXT_FUNC, 1, True)])
    body = bytearray(0x3000)
    body[0x2000:0x2100] = kext_data()
    symoff = 0x2100
    stroff = symoff + len(nlists)
    commands = [
        segment("__TEXT", BASE + 0x2000, 0x1000, 0, 0x1000, 1),
        segment("__TEXT_EXEC", BASE + 0xA000, 0x1000, 0x1000, 0x1000, 5,
                [("__text", BASE + 0xA000, 0x1000, 0x1000, 0x80000400)]),
        segment("__DATA_CONST", KEXT_DATA, 0x100, 0x2000, 0x100, 3,
                [("__const", KEXT_DATA, 0x100, 0x2000, 0)]),
        uuid_command(uuid),
        symtab_command(symoff, 1, stroff, len(strings)),
    ]
    head = header(MH_KEXT_BUNDLE, commands)
    body[0:len(head)] = head
    body[symoff:symoff + len(nlists)] = nlists
    body[stroff:stroff + len(strings)] = strings
    return bytes(body[:stroff + len(strings)])
