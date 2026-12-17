# Changelog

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
