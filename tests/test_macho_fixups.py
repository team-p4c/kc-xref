import unittest

from kcxref import fixups
from kcxref.core import RangeSet
from kcxref.macho import MachO, MachOError
from kcxref.names import normalize
from tests import machobuilder as mb


class MachOTests(unittest.TestCase):
    def setUp(self):
        self.kc = MachO.parse(mb.build_kc())
        self.kext = MachO.parse(mb.build_extracted_kext())

    def test_fileset_entries_and_symbols(self):
        self.assertTrue(self.kc.is_fileset)
        self.assertEqual(self.kc.base, mb.BASE)
        entries = dict(self.kc.entries())
        self.assertEqual(sorted(entries), ["com.example.kernel", "com.example.kext"])
        kernel = entries["com.example.kernel"]
        self.assertEqual(kernel.uuid, mb.KERNEL_UUID)
        [symbol] = kernel.symbols()
        self.assertEqual((symbol.name, symbol.address), ("_kernel_func", mb.KERNEL_FUNC))
        self.assertTrue(symbol.external)

    def test_extracted_kext(self):
        self.assertEqual(self.kext.uuid, mb.KEXT_UUID)
        self.assertEqual(self.kext.read_u64(mb.KEXT_DATA), mb.FIXUPS[0][1])
        self.assertTrue(self.kext.is_executable(mb.KEXT_FUNC))
        self.assertFalse(self.kext.is_executable(mb.KEXT_DATA))
        self.assertIsNone(self.kext.read_u64(mb.BASE + 0x50000))

    def test_rejects_non_macho(self):
        with self.assertRaises(MachOError):
            MachO.parse(b"\x7fELF" + b"\0" * 60)

    def test_compressed_kernelcache_names_the_fix(self):
        with self.assertRaisesRegex(MachOError, "ipsw kernel dec"):
            MachO.parse(b"\x30\x83\x02\x84\x30\x16\x04IM4P\x16\x04krnl" + b"\0" * 48)

    def test_ida_format_name(self):
        self.assertEqual(self.kc.ida_processor, "ARM64e-kpauth0")  # as in macOS 26 and iOS 24 KCs


class FixupTests(unittest.TestCase):
    def test_walk_follows_the_chain(self):
        kc = MachO.parse(mb.build_kc())
        walked = list(fixups.walk(kc))
        self.assertEqual([(f.slot, f.raw) for f in walked], mb.FIXUPS)
        first, second, third, fourth = walked
        self.assertEqual(first.target, mb.KERNEL_FUNC)
        self.assertEqual((first.auth, first.key, first.diversity, first.addr_div), (True, "IA", 0x1234, True))
        self.assertEqual((second.target, second.auth), (mb.KEXT_FUNC, False))
        self.assertEqual((third.key, third.diversity, third.addr_div), ("DA", 0xBEEF, False))
        self.assertEqual(fourth.target, mb.KERNEL_DATA)

    def test_walk_limits_to_ranges(self):
        kc = MachO.parse(mb.build_kc())
        walked = list(fixups.walk(kc, ranges=[(mb.KEXT_DATA + 8, mb.KEXT_DATA + 0x10)]))
        self.assertEqual([f.slot for f in walked], [mb.KEXT_DATA + 8])
        self.assertEqual(list(fixups.walk(kc, ranges=[(0, 0x1000)])), [])

    def test_real_kernel_cache_values(self):
        # A signed vtable slot in the macOS 26C60 KC layout (base 0xfffffe0007004000),
        # and the real GOT slot of _IOFreeData.
        base = 0xFFFFFE0007004000
        vtable, next_count = fixups.decode(0x80112D4104A10E38, fixups.DYLD_CHAINED_PTR_64_KERNEL_CACHE,
                                           0, base)
        self.assertEqual(vtable.target, 0xFFFFFE000BA14E38)
        self.assertEqual((vtable.key, vtable.diversity, vtable.addr_div, next_count), ("IA", 0x2D41, True, 2))
        got, _ = fixups.decode(0x80110000054275B0, fixups.DYLD_CHAINED_PTR_64_KERNEL_CACHE, 0, base)
        self.assertEqual(got.target, 0xFFFFFE000C42B5B0)  # _IOFreeData

    def test_arm64e_formats(self):
        rebase = (0x12 << 43) | 0x4000 | (3 << 51)
        fixup, next_count = fixups.decode(rebase, fixups.DYLD_CHAINED_PTR_ARM64E, 0, 0x100000000)
        self.assertEqual((fixup.target, next_count), ((0x12 << 56) | 0x4000, 3))
        fixup, _ = fixups.decode(rebase, fixups.DYLD_CHAINED_PTR_ARM64E_USERLAND, 0, 0x100000000)
        self.assertEqual(fixup.target, (0x12 << 56) + 0x100004000)
        bind = (1 << 62) | 7
        fixup, _ = fixups.decode(bind, fixups.DYLD_CHAINED_PTR_ARM64E, 0, 0)
        self.assertEqual((fixup.target, fixup.bind), (None, 7))
        with self.assertRaises(MachOError):
            fixups.decode(0, 99, 0, 0)


class CoreTests(unittest.TestCase):
    def test_range_set_merges_and_tests_membership(self):
        ranges = RangeSet([(10, 20), (15, 30), (40, 50)])
        self.assertEqual(list(ranges), [(10, 30), (40, 50)])
        self.assertIn(29, ranges)
        self.assertNotIn(30, ranges)
        self.assertNotIn(5, ranges)

    def test_ipsw_names_are_mangled(self):
        self.assertEqual(normalize("vtable for OSArray"), "__ZTV7OSArray")
        self.assertEqual(normalize("vtable for OSObject::MetaClass"), "__ZTVN8OSObject9MetaClassE")
        self.assertEqual(normalize("vtable for OSValueObject<void*>"), "vtable for OSValueObject<void*>")
        self.assertIsNone(normalize("<unknown>_trap"))
        self.assertEqual(normalize("_kernel_func"), "_kernel_func")


if __name__ == "__main__":
    unittest.main()
