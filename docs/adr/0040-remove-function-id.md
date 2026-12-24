# ADR 0040: Remove Function ID; the knowledge base replaces it

**Status:** Accepted
**Last verified:** 2026-12-24

## Context

Fission named statically linked library functions in two ways that overlapped:
a port of Ghidra's Function ID (FID), which hashes instructions and looks the
hashes up in Ghidra's databases, and the Fission knowledge base (FKB,
`crates/fission-knowledge`), which identifies a function by its bytes and
carries trust and ambiguity handling with each answer.

Where the two disagreed, FID could override a correct name, because the
`StrongFid` provenance outranked `StrongFunctionDb`, the provenance FunctionDB
and FKB names use.

On two statically linked MSVC test programs with 1,268 library functions, FID
named about 450 correctly and FKB named 621 with none wrong. 158 functions were
named correctly only by FID.

## Decision

Remove Function ID entirely: the database readers and packed tables, the
instruction hashing in the SLEIGH runtime, the matcher and database builder, the
`StrongFid` provenance, the `fid` command and FID output fields, and FID database
discovery. The optional resource install existed only for the FID packs, so
`resources.lock`, `scripts/install-resources.{sh,ps1}` and
`cargo xtask resources` go with it.

FunctionDB, FKB, IDA FLIRT `.sig` files, type signatures and the Ghidra
function-start patterns are unchanged.

## Consequences

- One source of byte-based library names, so no second matcher can override it.
- Coverage is lost until FKB covers it: the 158 functions above, and libraries or
  architectures for which there was a FID database and there is no FKB entry.
- Without an FKB image there is no bundled library-function identification.
  FunctionDB tables and `.sig` files are read only when the user supplies them.
- The JSON and text output of `identify` changes: the FID fields and the
  no-database warning are gone, and an unsupported instruction set is no longer
  an error. `identify` reports FunctionDB and FLIRT matches only; it does not
  consult FKB, whose names appear in decompiler output.
- `resources status`, `info --identity` and the capabilities listing lose their
  FID fields, and the `fid` command and its schema are gone.
- The `.fpk` container no longer reads the columnar codec or the hash index that
  only the FID packs used.
- Release archives no longer carry `fission-install-resources`. FID packs that
  are already installed are ignored.
