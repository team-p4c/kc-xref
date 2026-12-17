"""A small, dependency-free Mach-O reader.

It reads only what kc-xref needs: segments and sections, the symbol table,
the indirect symbol table, the UUID, fileset entries of a Kernel Collection,
and the location of the chained-fixup data. File offsets in a fileset entry
are relative to the start of the whole Kernel Collection, so every image
keeps a reference to the full file buffer.
"""

from __future__ import annotations

import mmap
import struct
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE
FAT_MAGIC_64 = 0xCAFEBABF
MH_FILESET = 0xC

CPU_TYPE_ARM64 = 0x0100000C
CPU_SUBTYPE_ARM64E = 2

LC_SYMTAB = 0x2
LC_SEGMENT_64 = 0x19
LC_UUID = 0x1B
LC_DYLD_CHAINED_FIXUPS = 0x80000034
LC_FILESET_ENTRY = 0x80000035

N_STAB = 0xE0
N_TYPE = 0x0E
N_EXT = 0x01
N_PEXT = 0x10
N_SECT = 0xE

VM_PROT_EXECUTE = 0x4

HEADER_SIZE = 32
SECTION_SIZE = 80
NLIST_SIZE = 16
# Smallest valid size of each load command that kc-xref reads.
MIN_COMMAND_SIZE = {LC_SEGMENT_64: 72, LC_UUID: 24, LC_SYMTAB: 24, LC_DYLD_CHAINED_FIXUPS: 16,
                    LC_FILESET_ENTRY: 32}


class MachOError(ValueError):
    pass


@dataclass(frozen=True)
class Section:
    segname: str
    sectname: str
    addr: int
    size: int
    offset: int
    flags: int

    @property
    def end(self) -> int:
        return self.addr + self.size


@dataclass(frozen=True)
class Segment:
    name: str
    vmaddr: int
    vmsize: int
    fileoff: int
    filesize: int
    maxprot: int
    initprot: int
    sections: tuple[Section, ...]

    @property
    def end(self) -> int:
        return self.vmaddr + self.vmsize

    @property
    def executable(self) -> bool:
        return bool(self.initprot & VM_PROT_EXECUTE) or self.name in {
            "__TEXT_EXEC", "__TEXT_BOOT_EXEC", "__PRELINK_TEXT_EXEC",
        }

    def contains(self, address: int) -> bool:
        return self.vmaddr <= address < self.end


@dataclass(frozen=True)
class Symbol:
    address: int
    name: str
    kind: str
    external: bool = False


@dataclass
class MachO:
    data: bytes | mmap.mmap
    header_offset: int
    filetype: int
    cputype: int
    cpusubtype: int
    segments: list[Segment] = field(default_factory=list)
    uuid: str | None = None
    symtab: tuple[int, int, int, int] | None = None
    chained_fixups: tuple[int, int] | None = None
    fileset_entries: list[tuple[str, int, int]] = field(default_factory=list)
    entry_id: str | None = None

    # ------------------------------------------------------------------ build
    @classmethod
    def parse(cls, data: bytes | mmap.mmap, offset: int = 0, *, arch: str = "arm64e",
              _in_fat: bool = False) -> "MachO":
        try:
            return cls._parse(data, offset, arch, _in_fat)
        except struct.error as error:
            raise MachOError(f"truncated or malformed Mach-O at {offset:#x}: {error}") from None

    @classmethod
    def _parse(cls, data: bytes | mmap.mmap, offset: int, arch: str, in_fat: bool) -> "MachO":
        if offset < 0 or len(data) < offset + 4:
            raise MachOError("file is too small to be a Mach-O")
        (magic,) = struct.unpack_from(">I", data, offset)
        if magic in (FAT_MAGIC, FAT_MAGIC_64):
            if in_fat:
                raise MachOError("fat file slice is itself a fat file")
            return cls.parse(data, _fat_slice(data, offset, arch), arch=arch, _in_fat=True)
        (magic,) = struct.unpack_from("<I", data, offset)
        if magic != MH_MAGIC_64:
            if is_im4p(bytes(data[offset:offset + 32])):
                raise MachOError("this is a compressed IM4P kernelcache; decompress it first "
                                 "with 'ipsw kernel dec <file>', or put ipsw on PATH and 'kcxref "
                                 "run', 'diff', and 'plan' decompress it")
            raise MachOError(f"not a 64-bit little-endian Mach-O (magic {magic:#x})")
        if len(data) < offset + HEADER_SIZE:
            raise MachOError("file ends inside the Mach-O header")
        _, cputype, cpusubtype, filetype, ncmds, sizeofcmds, _, _ = struct.unpack_from("<8I", data, offset)
        image = cls(data, offset, filetype, cputype, cpusubtype)
        cursor = offset + HEADER_SIZE
        end = cursor + sizeofcmds
        if end > len(data):
            raise MachOError(f"load commands ({sizeofcmds:#x} bytes) run past the end of the file")
        for _ in range(ncmds):
            if cursor + 8 > end:
                raise MachOError("load commands run past sizeofcmds")
            cmd, cmdsize = struct.unpack_from("<II", data, cursor)
            if cmdsize < max(8, MIN_COMMAND_SIZE.get(cmd, 8)) or cursor + cmdsize > end:
                raise MachOError(f"bad load command size {cmdsize} at {cursor:#x}")
            image._load_command(cmd, cursor, cmdsize)
            cursor += cmdsize
        return image

    @classmethod
    def open(cls, path: str | Path, *, arch: str = "arm64e") -> "MachO":
        with Path(path).open("rb") as handle:
            try:
                data: bytes | mmap.mmap = mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ)
            except ValueError:  # empty file
                data = b""
        return cls.parse(data, arch=arch)

    def _load_command(self, cmd: int, at: int, size: int) -> None:
        data = self.data
        if cmd == LC_SEGMENT_64:
            name = _cstr(data[at + 8:at + 24])
            vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, _ = struct.unpack_from(
                "<4Q4I", data, at + 24)
            if 72 + nsects * SECTION_SIZE > size:
                raise MachOError(f"segment {name} at {at:#x} claims {nsects} sections, "
                                 f"more than its {size}-byte command holds")
            sections = []
            cursor = at + 72
            for _ in range(nsects):
                sectname = _cstr(data[cursor:cursor + 16])
                segname = _cstr(data[cursor + 16:cursor + 32])
                addr, sect_size, offset, _, _, _, flags, _, _, _ = struct.unpack_from(
                    "<2Q8I", data, cursor + 32)
                sections.append(Section(segname, sectname, addr, sect_size, offset, flags))
                cursor += 80
            self.segments.append(Segment(name, vmaddr, vmsize, fileoff, filesize, maxprot,
                                         initprot, tuple(sections)))
        elif cmd == LC_UUID:
            raw = bytes(data[at + 8:at + 24])
            text = raw.hex().upper()
            self.uuid = f"{text[:8]}-{text[8:12]}-{text[12:16]}-{text[16:20]}-{text[20:]}"
        elif cmd == LC_SYMTAB:
            self.symtab = struct.unpack_from("<4I", data, at + 8)
        elif cmd == LC_DYLD_CHAINED_FIXUPS:
            self.chained_fixups = struct.unpack_from("<II", data, at + 8)
        elif cmd == LC_FILESET_ENTRY:
            vmaddr, fileoff, name_offset = struct.unpack_from("<QQI", data, at + 8)
            if not 32 <= name_offset < size:
                raise MachOError(f"fileset entry at {at:#x} has its name outside the command")
            entry_id = _cstr(data[at + name_offset:at + size])
            self.fileset_entries.append((entry_id, vmaddr, fileoff))

    # ---------------------------------------------------------------- queries
    @property
    def ida_processor(self) -> str:
        """The processor part of IDA's kernelcache format name, such as 'ARM64e-kpauth0'."""
        if self.cpusubtype & 0xFF != CPU_SUBTYPE_ARM64E:
            return "ARM64"
        kernel = "k" if self.cpusubtype & 0x40000000 else ""
        return f"ARM64e-{kernel}pauth{(self.cpusubtype >> 24) & 0xF}"

    @property
    def is_fileset(self) -> bool:
        return self.filetype == MH_FILESET

    @property
    def base(self) -> int:
        """Address of the Mach-O header: the first segment that maps file offset 0."""
        for segment in self.segments:
            if segment.fileoff == 0 and segment.filesize:
                return segment.vmaddr
        mapped = [s for s in self.segments if s.vmsize and s.name not in {"__PAGEZERO"}]
        return min((s.vmaddr for s in mapped), default=0)

    def mapped_segments(self) -> list[Segment]:
        return [s for s in self.segments
                if s.vmsize and s.name not in {"__PAGEZERO", "__LINKEDIT"}]

    def vm_range(self) -> tuple[int, int]:
        mapped = self.mapped_segments()
        if not mapped:
            return 0, 0
        start = min(s.vmaddr for s in mapped)
        return start, max(s.end for s in mapped) - start

    def ranges(self) -> list[tuple[int, int]]:
        """Mapped address ranges, one per section when the segment has sections."""
        result = []
        for segment in self.mapped_segments():
            if segment.sections:
                result.extend((s.addr, s.end) for s in segment.sections if s.size)
            else:
                result.append((segment.vmaddr, segment.end))
        return sorted(result)

    def segment_for(self, address: int) -> Segment | None:
        for segment in self.segments:
            if segment.contains(address) and segment.name != "__PAGEZERO":
                return segment
        return None

    def is_executable(self, address: int) -> bool:
        segment = self.segment_for(address)
        return segment is not None and segment.executable

    def file_offset(self, address: int) -> int | None:
        segment = self.segment_for(address)
        if segment is None or address - segment.vmaddr >= segment.filesize:
            return None
        return segment.fileoff + (address - segment.vmaddr)

    def read(self, address: int, size: int) -> bytes | None:
        offset = self.file_offset(address)
        if offset is None or offset + size > len(self.data):
            return None
        return bytes(self.data[offset:offset + size])

    def read_u64(self, address: int) -> int | None:
        raw = self.read(address, 8)
        return None if raw is None else struct.unpack("<Q", raw)[0]

    # ---------------------------------------------------------------- symbols
    def _nlists(self) -> Iterator[tuple[int, str, int, int, int]]:
        if self.symtab is None:
            return
        symoff, nsyms, stroff, strsize = self.symtab
        data = self.data
        if symoff + nsyms * NLIST_SIZE > len(data) or stroff + strsize > len(data):
            raise MachOError(f"symbol table ({nsyms} symbols at {symoff:#x}, strings at {stroff:#x}) "
                             "runs past the end of the file")
        strings_end = stroff + strsize
        for index in range(nsyms):
            strx, n_type, n_sect, n_desc, n_value = struct.unpack_from("<IBBHQ", data, symoff + index * 16)
            if strx == 0 or stroff + strx >= strings_end:
                name = ""
            else:
                start = stroff + strx
                stop = data.find(b"\0", start, strings_end)
                name = bytes(data[start:stop if stop >= 0 else strings_end]).decode("utf-8", "replace")
            yield index, name, n_type, n_sect, n_value

    def _section_by_ordinal(self) -> dict[int, Section]:
        ordinal = 1
        table = {}
        for segment in self.segments:
            for section in segment.sections:
                table[ordinal] = section
                ordinal += 1
        return table

    def symbols(self) -> list[Symbol]:
        """Defined, non-debug symbols sorted by address."""
        sections = self._section_by_ordinal()
        result = []
        for _, name, n_type, n_sect, n_value in self._nlists():
            if not name or n_type & N_STAB or (n_type & N_TYPE) != N_SECT:
                continue
            section = sections.get(n_sect)
            where = f"{section.segname},{section.sectname}" if section else "?"
            external = bool(n_type & N_EXT)
            visibility = "external" if external else ("private-external" if n_type & N_PEXT else "local")
            result.append(Symbol(n_value, name, f"{where}:{visibility}", external))
        result.sort(key=lambda symbol: (symbol.address, symbol.name))
        return result

    # ---------------------------------------------------------------- fileset
    def entries(self) -> Iterator[tuple[str, "MachO"]]:
        for entry_id, _, fileoff in self.fileset_entries:
            try:
                image = MachO.parse(self.data, fileoff)
            except MachOError as error:
                raise MachOError(f"fileset entry {entry_id}: {error}") from None
            image.entry_id = entry_id
            yield entry_id, image

    def entry(self, entry_id: str) -> "MachO":
        for name, image in self.entries():
            if name == entry_id:
                return image
        raise KeyError(entry_id)


def _cstr(raw: bytes) -> str:
    raw = bytes(raw)
    end = raw.find(b"\0")
    return (raw if end < 0 else raw[:end]).decode("utf-8", "replace")


def _fat_slice(data, offset: int, arch: str) -> int:
    magic, count = struct.unpack_from(">II", data, offset)
    wide = magic == FAT_MAGIC_64
    entry_size = 32 if wide else 20
    if offset + 8 + count * entry_size > len(data):
        raise MachOError(f"fat header lists {count} slices, more than the file holds")
    fallback = None
    for index in range(count):
        at = offset + 8 + index * entry_size
        if wide:
            cputype, cpusubtype, slice_offset, _, _, _ = struct.unpack_from(">iiQQII", data, at)
        else:
            cputype, cpusubtype, slice_offset, _, _ = struct.unpack_from(">iiIII", data, at)
        if cputype & 0xFFFFFFFF == CPU_TYPE_ARM64:
            subtype = cpusubtype & 0xFF
            if (arch == "arm64e") == (subtype == CPU_SUBTYPE_ARM64E):
                return slice_offset
            fallback = slice_offset if fallback is None else fallback
    if fallback is None:
        raise MachOError("fat file has no arm64 slice")
    return fallback


def is_im4p(head: bytes) -> bool:
    """True for the start of an IM4P container, the compressed form of a kernelcache."""
    return head[:1] == b"\x30" and b"IM4P" in head[:32]


def is_macho(path: str | Path) -> bool:
    try:
        with Path(path).open("rb") as handle:
            head = handle.read(4)
    except OSError:
        return False
    return len(head) == 4 and (struct.unpack("<I", head)[0] == MH_MAGIC_64 or
                               struct.unpack(">I", head)[0] in (FAT_MAGIC, FAT_MAGIC_64))
