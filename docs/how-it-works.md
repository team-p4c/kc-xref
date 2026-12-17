# How kc-xref works

This page explains the decisions behind each step. The [README](../README.md)
says how to run the commands.

## Pointers come from the KC's fixup chains

A Kernel Collection is a Mach-O of type `MH_FILESET`. One `LC_FILESET_ENTRY`
load command per image points at that image's own Mach-O header inside the
file. The images are the kernel and each kext. Their segments interleave in
one address space. File offsets inside an entry count from the start of the
whole KC, not from the entry's header.

The KC's `LC_DYLD_CHAINED_FIXUPS` lists every page that holds pointers, and the
offset of the first pointer in each page. Each pointer stores the distance to
the next one, so a page is a linked chain. Kernel Collections use the pointer
format `DYLD_CHAINED_PTR_64_KERNEL_CACHE`:

| Bits | Field |
| --- | --- |
| 0 to 29 | target, as an offset from the KC base |
| 30 and 31 | cache level, 0 for this KC |
| 32 to 47 | PAC diversity |
| 48 | address diversity |
| 49 and 50 | PAC key: IA, IB, DA, or DB |
| 51 to 62 | distance to the next pointer, in 4-byte steps |
| 63 | authenticated |

The KC base is the address of the KC's `__TEXT` segment. For the GOT slot of
`_IOFreeData` in a kext of macOS 26C60, the raw value is
`0x80110000054275b0`. Its low 30 bits are `0x054275b0`. Added to the base
`0xfffffe0007004000`, they give `0xfffffe000c42b5b0`, the address of
`_IOFreeData` in the kernel.

`kcxref plan` walks only the chain pages that overlap the kext's sections. That
takes about 5 ms for one kext. Walking all 1,038,431 fixups of a macOS 26C60 KC
takes about 2 s in pure Python. A slot that is not on a chain is not a pointer.
kc-xref never guesses: an early prototype that searched an extracted kext for
values that looked like pointers accepted 75 false slots out of 858.

## Names come from the KC's symbol tables

Each fileset entry keeps its own `LC_SYMTAB`. In a macOS KC, the kernel entry
has about 7,000 symbols and the whole KC has about 340,000. kc-xref maps each
target address to the entry whose segment contains it, then reads that entry's
symbols. When several names share an address, it prefers names that are not
compiler-local labels, then the shortest one.

An index from `kcxref index` fills the remaining gaps, in the order you give
the indexes. Names from `ipsw kernel symbolicate` come in demangled form, such
as `vtable for OSObject::MetaClass`. kc-xref stores the mangled form,
`__ZTVN8OSObject9MetaClassE`, so that the same object has the same name in
every source and every build. For the 89 vtables that both the macOS 26C60
symbol tables and its `ipsw` map name, the two names are identical.

## Writing into IDA

`kcxref/ida/apply.py` changes the database in this order:

1. It creates one XTRN segment for each cluster of outside targets, aligned to
   4 KiB pages and clipped to avoid existing segments.
2. It names each outside target. It never replaces a name that IDA did not
   generate.
3. For each slot, it writes the decoded address. IDA keeps the original bytes
   in its patch list. Then it makes the slot an offset when the bytes are
   undefined, adds a data cross-reference, and comments the PAC key and
   diversity.

IDA's Mach-O loader gives each imported symbol an extern in its own segment
and points the GOT there. When a vtable slot reaches the same kernel function,
kc-xref points the slot at that extern instead of at the real address. The
function then has one node in the cross-reference graph and one name. Without
this, IDA appends `_1` to the second name. The real address goes into the
slot's comment as `KC 0x...`.

A slot signed with an instruction key, IA or IB, points at the start of a
function. When IDA has merged that start into the function before it, the
script ends the earlier function there and creates a new one. In the iOS 24B156
IOSurface, this split 25 functions.

The script checks every slot before it writes. It writes a slot that holds the
raw chained value, or the bare address that IDA's loader wrote. It skips other
values, such as GOT slots that the loader filled. It refuses a plan when fewer
than half of the slots hold an expected value, because then the plan is for
another binary. Running it twice gives the same database.

## Which kexts changed

`kcxref changed` reads the `LC_UUID` and the bytes of the executable sections of
every kext in both KCs:

| UUID | Code bytes | Status | Meaning |
| --- | --- | --- | --- |
| same | same | not listed | Nothing changed. |
| same | different | `relinked` | The same binary at a new address. Branch and page offsets changed. |
| different | same | `rebuilt` | Built again without a code change. |
| different | different | `changed` | The code changed. |

Masking the immediates of `B`, `BL`, `ADRP`, `ADD`, and `LDR` did not make the
code of a relinked kext compare equal, so kc-xref uses the UUID instead. The
linker computes the UUID from the linked binary, before the KC places it.

## The report

`kcxref report` pairs functions by mangled name, using names that occur once in
each Diaphora export. By default it lists pairs whose basic-block count
changed. Before comparing pseudocode, it masks text that changes with every
build:

- IDA's address names, such as `sub_FFFFFE000BBCF1D4`
- kernel addresses
- Hex-Rays comments that say where a local lives, such as `// x21` or
  `// [xsp+28h]`

A pair whose masked pseudocode is equal and whose basic-block count did not
change is hidden and counted. For smbfs between macOS 26B123 and 26B131,
masking removed 8 of 229 diff lines. Most of the gain on that update came from
`changed`, which left 1 kext to look at instead of 349.

## Measuring

`scripts/ida_measure.py` runs inside IDA and reads a plan. For each slot, it
checks three things. Does the slot hold an address in a segment? Does IDA have a
data cross-reference from the slot to that address? Does that address have a
name that IDA did not generate? It also counts functions without a cross-reference.
Run it on databases made in different ways to compare them:

```sh
KCXREF_PLAN=plan.json KCXREF_MEASURE_OUT=counts.json \
	idat -A -Sscripts/ida_measure.py kext.i64
```
