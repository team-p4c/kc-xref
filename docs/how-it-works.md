# How kc-xref works

This page explains the decisions behind each step. The
[README](https://github.com/team-p4c/kc-xref/blob/main/README.md) says how to
run the commands.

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
| 0 to 29 | target, as an offset from the base of its cache level |
| 30 and 31 | cache level: 0 for the boot KC, 1 for the pageable KC, 3 for the auxiliary KC |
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

In the boot KC, every pointer has cache level 0. An auxiliary KC holds
third-party kexts, and its level 0 pointers reach the boot KC. kc-xref does not
guess the base of another KC. When a kext has pointers of a level it has no
base for, `plan` stops and names the level. `--boot-kc` gives it the boot KC,
whose base and symbols then resolve those pointers.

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
the indexes. One index can hold several builds, and an address names different
things in each. kc-xref reads one build: the one you name with `--build`, the
only one, or the one whose images have the UUIDs of the KC's entries. When
none of these picks a build, it stops and lists them. Names from `ipsw kernel symbolicate` come in demangled form, such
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
every kext in both KCs. For a kext with a new UUID and the same code, it also
compares the bytes of the other sections:

| UUID | Code bytes | Data bytes | Status | Meaning |
| --- | --- | --- | --- | --- |
| same | same | any | not listed | Nothing changed. |
| same | different | any | `relinked` | The same binary at a new address. Branch and page offsets changed. |
| different | same | same | `rebuilt` | Built again without a change. |
| different | same | different | `data-changed` | A table or a constant changed. |
| different | different | any | `changed` | The code changed. |

Data holds pointers, and a pointer changes whenever its target moves. Before
comparing data, `changed` replaces each chained-fixup slot with what stays the
same when the KC moves. A pointer into the kext itself becomes its segment and
offset. A pointer to anything else keeps only its PAC key and diversity. A
method that now points at another function of the kext counts as a change, and
a kernel function that moved does not. `diff` analyzes `changed` and
`data-changed` kexts.

`kcxref plandiff` shows what changed in the pointers. It builds the plan of
one kext in both KCs and keys each slot by the kext symbol before it and the
offset from that symbol, such as a vtable and a method's place in it. It lists
slots that only one build has, and slots whose target has a new name.

Masking the immediates of `B`, `BL`, `ADRP`, `ADD`, and `LDR` did not make the
code of a relinked kext compare equal, so kc-xref uses the UUID instead. The
linker computes the UUID from the linked binary, before the KC places it.

## The report

`kcxref report` pairs functions by mangled name, using names that occur once in
each Diaphora export, and compares the pseudocode of every pair. A fix that
keeps the basic-block count, such as `a > 0x100` becoming `a >= 0x100`, changes
only the text, so a basic-block filter would miss it. `--bb-only` keeps that
filter for a quick first look. When one side has no pseudocode, both sides use
assembly. Before comparing, the report masks text that changes with every
build:

- IDA's address names, such as `sub_FFFFFE000BBCF1D4`
- kernel addresses, `0xFFFFFE...` on macOS and `0xFFFFFFF0...` on iOS, but not
  masks such as `0xFFFFFFFFFFFFFFF0`
- Hex-Rays comments that say where a local lives, such as `// x21` or
  `// [xsp+28h]`
- the numbers of Hex-Rays locals, arguments, and labels

Hex-Rays numbers locals in its own order, so one new local can renumber the
others and change every line that uses them. The report renumbers them on each
side in order of first use in the body. A new local that is first used after
the others then changes only its own lines.

A pair whose masked text is equal and whose basic-block count did not change is
hidden. When only masked text differed, it is counted as an address-only
change. The list starts with the largest basic-block change, then the largest
text diff. For smbfs between macOS 26B123 and 26B131,
masking removed 8 of 229 diff lines. Most of the gain on that update came from
`changed`, which left 1 kext to look at instead of 349.

## Caching and failures

`run` and `diff` keep a manifest next to each kext's outputs. It records the
KC's UUID, the kext's UUID, a SHA-256 of the plan without file paths, the
kc-xref version, and the Diaphora version. A step runs again only when its
inputs changed. A new index or `--tables` changes the plan, so kc-xref builds
that kext's database again and exports it again. It rebuilds the database
instead of applying the new plan to the old one, because the IDA script never
replaces a name.

IDA writes to `BUNDLE.partial.i64` and Diaphora to
`BUNDLE.diaphora.partial.sqlite`. kc-xref renames each file only after idat
exits 0 and the file passes a check. A database must exist, and the apply
script must have written its counters. An export must have its tables, at least
one function, and no crash marker from Diaphora. Diaphora leaves its export in WAL mode, so kc-xref
folds the WAL into the file before the rename. An interrupted run therefore
never leaves a file that a later run would reuse.

When the folder holds a kext from another KC, kc-xref stops and says so.
`--force` replaces it.

`diff` runs each kext of each build as one job, `-j N` of them at once. A job
that fails marks its kext as failed and the others go on. After each kext,
`diff` rewrites `index.html` and `summary.json`, so both show the state so far.
The error in each holds the last lines of idat's stderr and of the IDA log.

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
