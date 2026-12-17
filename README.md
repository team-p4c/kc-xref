# kc-xref

[한국어](README.ko.md)

kc-xref diffs macOS and iOS kernel extensions between two builds, working
straight from the arm64e Kernel Collections (KCs). You don't need a Kernel
Debug Kit. It decodes every pointer in a kext from the KC's chained fixups
and names its target, then loads the kext into IDA and compares the builds with
[Diaphora](https://github.com/joxeankoret/diaphora).
[How kc-xref works](docs/how-it-works.md) explains the details.

## Requirements

- Python 3.9 or later.
- IDA Pro 9 for `run`, `diff`, and `apply`, with Hex-Rays for pseudocode.
- Diaphora 3 for `diff`.
- [ipsw](https://github.com/blacktop/ipsw), only to decompress an IM4P kernelcache or to name symbols in an iOS KC.

## Install

```sh
git clone https://github.com/team-p4c/kc-xref.git
cd kc-xref
python3 -m pip install .
```

kc-xref looks for `idat` on `PATH` and under `/Applications/IDA*`, and you can
point it at `idat` and Diaphora with `--idat` and `--diaphora` or with
`KCXREF_IDAT` and `KCXREF_DIAPHORA`.

## Usage

Give each command the decompressed kernelcache of both builds:

```sh
kcxref changed old/kernelcache new/kernelcache
kcxref diff old/kernelcache new/kernelcache --diaphora ~/src/diaphora -o out/
```

`changed` lists the kexts whose code differs. `diff` analyzes those kexts, or
only the bundle IDs you add after the two paths, and writes `out/index.html`.
It links to one page per kext with the pseudocode diff of each changed
function.

| Command | What it does |
| --- | --- |
| `changed OLD_KC NEW_KC` | Lists the kexts whose code differs. |
| `diff OLD_KC NEW_KC [BUNDLE_ID ...] -o DIR` | Analyzes both builds and writes the HTML report. |
| `run KC BUNDLE_ID ... -o DIR` | Loads kexts into IDA with every pointer named. |
| `plan BUNDLE_ID --kc KC -o PLAN` | Writes the named pointers of one kext as JSON. |
| `apply DATABASE --plan PLAN` | Applies a plan to an IDA database you made yourself. |
| `index --db DB --build BUILD ...` | Builds a symbol index for a stripped KC. |
| `report OLD_EXPORT NEW_EXPORT -o HTML` | Compares two Diaphora exports. |

Run `kcxref COMMAND --help` to see every option.

## Limitations

- kc-xref reads only fileset KCs with `LC_DYLD_CHAINED_FIXUPS`, so older prelinked kernelcaches don't work.
- iOS KCs are stripped. To get names, build an index with `kcxref index` and pass it to `diff` with `--old-index` and `--new-index`.
- The report pairs functions by mangled name, so a renamed function shows up as one removed and one added.

## Development

Run the tests with `python3 -m unittest discover -s tests -t .`.

## License

MIT. See [LICENSE](LICENSE).
