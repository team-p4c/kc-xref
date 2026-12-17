# Changelog

## 0.3.0

- The report compares the pseudocode of every paired function, so fixes that
  keep the basic-block count show up. `--bb-only` keeps the old filter.
- The report masks iOS kernel addresses and renumbers Hex-Rays locals on each
  side. It leaves `_OUTLINED_FUNCTION_*` out of the added and removed lists.
- `run` and `diff` keep a manifest per kext and rebuild only the steps whose
  inputs changed. IDA and Diaphora write to `.partial` files that are renamed
  only after a check, so an interrupted run is never reused.
- A failing kext no longer stops `diff`. `index.html` and `summary.json` show
  each kext as ok, failed, or skipped, and errors end with the IDA log.
- `-j N` runs IDA jobs in parallel, and `--json` prints progress as JSON lines.
- `changed` also compares data with pointers masked and reports
  `data-changed`. The index lists kexts added in the newer KC.
- New `plandiff` command compares vtable and dispatch-table slots without IDA.
- `plan` refuses pointers into another cache level instead of decoding them
  wrongly, and `--boot-kc` resolves them for an auxiliary KC.
- An index with several builds no longer mixes names. kc-xref picks the build
  that matches the KC, or the one given with `--build`, `--old-build`, or
  `--new-build`.
- Truncated or malformed Mach-O files give a clear error instead of a
  traceback.
- With `ipsw` on `PATH`, `run`, `diff`, and `plan` decompress IM4P
  kernelcaches by themselves.
- The package declares its license as an SPDX expression and links to the
  repository. The README documents `pipx install`.

## 0.2.0

kc-xref now works from the Kernel Collection itself.

- `plan` walks the KC's chained fixups and decodes every pointer slot of a
  kext. Names come from the symbol tables of every fileset entry, so pointers
  into the kernel and into other kexts get names.
- `run` loads a kext with IDA's single-kext loader and applies the plan. ipsw
  is no longer needed for that step.
- `changed` lists the kexts whose code differs between two KCs. It reports
  kexts that were only rebuilt or moved separately.
- `diff` runs both builds through IDA and Diaphora and writes one report per
  kext and an index page.
- The IDA script reuses the externs that IDA's loader created for imports,
  splits functions that IDA merged across a signed code pointer, and skips
  slots that do not hold an expected value.
- The report masks address names, kernel addresses, and Hex-Rays location
  comments before comparing pseudocode, and lists added and removed functions.
- `index` reads Mach-O files without `nm` and `otool`, indexes every entry of a
  KC, and reads `ipsw kernel symbolicate` JSON.
- Removed `scan`, `resolve`, `extract`, and the `dispatch_scan.py` IDA script.
  An arm64e kext calls the kernel through stubs, so the scan found no direct
  call to resolve. `plan --tables` replaces the dispatch scanner.
- The IDA scripts are part of the package, so a non-editable install works.

## 0.1.0

First version: an IDA call scan, a symbol index built with `nm`, and a
Diaphora report.
