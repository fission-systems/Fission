# GDT in Fission: how Ghidra's data type archives are used

*Scope: everything below was validated against **Ghidra 12.0.4** only. The on-disk format this depends
on (the Java-serialization and streaming-ZIP wrapper, the XOR mask on chained buffers, the
`LocalBufferFile` B-tree node layout) is Ghidra's internal database format, not a documented or versioned
interchange format, so none of this is guaranteed to hold on other Ghidra releases.*

GDT is a small, fixed, known-ahead-of-time set of archives, so it is extracted **offline once** by
`repack_signatures` into plain JSON and packed tables. There is no runtime `.gdt` parser in Fission.

## Extraction

The struct, enum and function-signature records are stored in Ghidra's `LocalBufferFile` B-tree format
(composite, component, pointer, array and enum records, keyed by a 64-bit Data-Type-ID whose top byte is
`DataTypeManagerDB`'s kind tag). There is no reason to carry a runtime reader for about 10 archives that
never change per run. A one-shot tool (`repack_signatures gdt-structs` / `gdt-enums` / `gdt-signatures`,
in `fission-signatures`) walks the tree once and emits `structures.json`, `base_types.json` and packed
`.fpk` signature tables; Rust just loads those. **36MB** of source `.gdt` (windows_vs12 32/64, mac_osx,
rust-common, generic_clib 32/64, golang 1.15-1.25) compresses to about **8.5MB** of derived data, and
that is what feeds type and prototype propagation. This has not been tested against multiple Ghidra
versions: it was only run against the GDT files shipped with the Ghidra install used to source them.

## Distribution boundary

Two different postures are possible, and it is worth stating which one this is:

1. **Repack and redistribute** (what Fission does): the shipped `.fpk` files are a re-encoded copy of
   data Ghidra itself bundles and distributes under Apache 2.0. That license permits redistribution of
   derived works, but it obliges carrying attribution and NOTICE and stating what was changed. Whether
   Fission's own NOTICE and attribution files say this correctly has not been certified here; it is worth
   an explicit compliance pass.
2. **Local extraction only**: ship the converter, not the converted data, so the user points it at their
   own Ghidra install and extraction happens on their machine. This avoids the redistribution question at
   the cost of requiring a local Ghidra install.

Function ID databases are no longer read or shipped ([ADR 0040](../adr/0040-remove-function-id.md)).
