# kc-xref

[한국어](https://github.com/team-p4c/kc-xref/blob/main/README.ko.md)

kc-xref diffs macOS and iOS kernel extensions between two builds, working
straight from the arm64e Kernel Collections (KCs). You don't need a Kernel
Debug Kit. It decodes every pointer in a kext from the KC's chained fixups
and names its target, then loads the kext into IDA and compares the builds with
[Diaphora](https://github.com/joxeankoret/diaphora).
[How kc-xref works](https://github.com/team-p4c/kc-xref/blob/main/docs/how-it-works.md)
explains the details.

## Requirements

- Python 3.9 or later.
- IDA Pro 9 for `run`, `diff`, and `apply`, with Hex-Rays for pseudocode.
- Diaphora 3 for `diff`.
- [ipsw](https://github.com/blacktop/ipsw), only to decompress an IM4P kernelcache or to name symbols in an iOS KC.

## Install

```sh
pipx install git+https://github.com/team-p4c/kc-xref.git
```

You can also run `python3 -m pip install .` in a clone. kc-xref looks for
`idat` on `PATH` and under `/Applications/IDA*`. Point it at `idat` and
Diaphora with `--idat` and `--diaphora`, or with `KCXREF_IDAT` and
`KCXREF_DIAPHORA`.

## Usage

Give each command the kernelcache of both builds:

```sh
kcxref changed old/kernelcache new/kernelcache
kcxref diff old/kernelcache new/kernelcache --diaphora ~/src/diaphora -o out/ -j 4
```

`changed` lists the kexts whose code or data differs. `diff` analyzes those
kexts, or only the bundle IDs you add after the two paths. It writes
`out/index.html` with one page per kext, and `out/summary.json` for scripts.

`diff` compares the pseudocode of every function that has the same name in
both builds. A fix that keeps the basic-block count, such as `>` becoming `>=`,
still shows up. `--bb-only` compares only functions whose basic-block count
changed.

A kext that fails does not stop the others. `diff` marks it as failed in the
index and in `summary.json`, and exits with status 1. Run the same command
again to retry. kc-xref keeps each database and export whose inputs did not
change. `-j 4` runs four IDA jobs at once, and `--json` prints progress as
JSON lines. When `ipsw` is on `PATH`, kc-xref decompresses an IM4P kernelcache
by itself.

| Command | What it does |
| --- | --- |
| `changed OLD_KC NEW_KC` | Lists the kexts whose code or data differs. |
| `diff OLD_KC NEW_KC [BUNDLE_ID ...] -o DIR` | Analyzes both builds and writes the HTML report. |
| `plandiff OLD_KC NEW_KC BUNDLE_ID` | Compares vtable and dispatch-table slots without IDA. |
| `run KC BUNDLE_ID ... -o DIR` | Loads kexts into IDA with every pointer named. |
| `plan BUNDLE_ID --kc KC -o PLAN` | Writes the named pointers of one kext as JSON. |
| `apply DATABASE --plan PLAN` | Applies a plan to an IDA database you made yourself. |
| `index --db DB --build BUILD ...` | Builds a symbol index for a stripped KC. |
| `report OLD_EXPORT NEW_EXPORT -o HTML` | Compares two Diaphora exports. |

Run `kcxref COMMAND --help` to see every option.

## Limitations

- kc-xref reads only fileset KCs with `LC_DYLD_CHAINED_FIXUPS`, so older prelinked kernelcaches don't work.
- iOS KCs are stripped. To get names, build an index with `kcxref index` and pass it to `diff` with `--old-index` and `--new-index`. When one index holds several builds, kc-xref uses the build whose UUIDs match the KC, or the one you name with `--old-build` and `--new-build`.
- An auxiliary KC points into the boot KC. Pass the boot KC with `--boot-kc`, or with `--old-boot-kc` and `--new-boot-kc` for `diff`.
- The report pairs functions by mangled name, so a renamed function shows up as one removed and one added.

## Development

Run the tests with `python3 -m unittest discover -s tests -t .`.

## License

MIT. See [LICENSE](https://github.com/team-p4c/kc-xref/blob/main/LICENSE).
