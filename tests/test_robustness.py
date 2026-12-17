import shutil
import struct
import tempfile
import unittest
from pathlib import Path

from kcxref import fixups
from kcxref.macho import MachO, MachOError
from tests import machobuilder as mb
from tests.test_cli import kcxref


def exercise(data: bytes) -> None:
    """Everything kc-xref reads from a KC: header, entries, symbols, fixups."""
    kc = MachO.parse(data)
    for _, image in kc.entries():
        image.symbols()
    kc.symbols()
    list(fixups.walk(kc))


class MalformedInputTests(unittest.TestCase):
    def setUp(self):
        self.kc = bytearray(mb.build_kc())

    def assert_clean(self, data: bytes) -> None:
        try:
            exercise(bytes(data))
        except MachOError:
            pass

    def test_truncated_files_raise_macho_errors_only(self):
        for length in [*range(0, 64), *range(64, len(self.kc), 97), len(self.kc) - 1]:
            with self.subTest(length=length):
                self.assert_clean(self.kc[:length])

    def test_corrupted_header_bytes_raise_macho_errors_only(self):
        for offset in range(16, 0x400, 4):
            for value in (0, 0xFFFFFFFF, 0x7FFFFFFF):
                data = bytearray(self.kc)
                struct.pack_into("<I", data, offset, value)
                with self.subTest(offset=offset, value=value):
                    self.assert_clean(data)

    def test_section_count_beyond_the_command(self):
        # The first command is the fileset's __TEXT segment; nsects is at +64.
        struct.pack_into("<I", self.kc, 32 + 64, 1000)
        with self.assertRaisesRegex(MachOError, "sections"):
            MachO.parse(bytes(self.kc))

    def test_symbol_count_beyond_the_file(self):
        kc = MachO.parse(bytes(self.kc))
        kernel = kc.entry("com.example.kernel")
        symoff, _, stroff, strsize = kernel.symtab
        kernel.symtab = (symoff, 0x10000000, stroff, strsize)
        with self.assertRaisesRegex(MachOError, "symbol table"):
            kernel.symbols()

    def test_fixup_segment_count_beyond_the_data(self):
        kc = MachO.parse(bytes(self.kc))
        dataoff, _ = kc.chained_fixups
        starts = dataoff + struct.unpack_from("<I", self.kc, dataoff + 4)[0]
        struct.pack_into("<I", self.kc, starts, 0x40000000)
        with self.assertRaisesRegex(MachOError, "chained fixups"):
            list(fixups.walk(MachO.parse(bytes(self.kc))))

    def test_fat_slice_that_points_at_itself(self):
        fat = struct.pack(">II", 0xCAFEBABE, 1) + struct.pack(">iiIII", 0x0100000C, 2, 0, 64, 0)
        with self.assertRaises(MachOError):
            MachO.parse(fat + b"\0" * 64)


class MalformedInputCLITests(unittest.TestCase):
    def test_commands_report_a_malformed_kc_without_a_traceback(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        kc = tmp / "kernelcache"
        data = bytearray(mb.build_kc())
        struct.pack_into("<I", data, 0x2000 + 32 + 64, 1000)  # the kext's first segment: nsects
        kc.write_bytes(bytes(data))
        for command in (["plan", "com.example.kext", "--kc", kc, "-o", tmp / "plan.json"],
                        ["changed", kc, kc], ["index", "--db", tmp / "i.sqlite", "--build", "T", kc]):
            with self.subTest(command=command[0]):
                result = kcxref(*command, check=False)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertNotIn("Traceback", result.stderr)
                self.assertIn("com.example.kext", result.stderr)


if __name__ == "__main__":
    unittest.main()
