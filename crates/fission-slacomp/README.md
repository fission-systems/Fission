# fission-slacomp

Fission's SLEIGH compiler: a `.slaspec` and its includes to a `.sla` image.
Since ADR 0022 it is on the runtime path: the repository has no compiled
`.sla` files, and `fission-sleigh` compiles each language from the spec source
(`crates/fission-sleigh/specs`) the first time it is needed, checks the
element stream against `crates/fission-sleigh/specs/compiled.sha256`, and
caches the image. Its tests also build a frontend directly from the in-memory
stream (`compile_frontend_for_entry_spec_from_source`). It reproduced every
`.sla` that Ghidra's Java `support/sleigh` had built for Fission byte for
byte before those were removed (#1199), so a patched spec needs no Ghidra
install.

```bash
# from the .slaspec's directory
cargo run --release -p fission-slacomp -- x86-64.slaspec /tmp/x86-64.sla
# every spec, its element stream checked against compiled.sha256
cargo nextest run -p fission-slacomp
```

`fission_slacomp` takes `sleigh`'s flags (`-a`, `-y`, `-D`, and so on). The library
entry points are `compile_slaspec(path)`, which returns the `.sla` image, and
`compile_slaspec_stream(path)`, which returns the uncompressed packed element
stream whose SHA-256 `crates/fission-sleigh/specs/compiled.sha256` pins. They open files relative to the spec's
directory and never reads or changes the process's working directory, so
the source names recorded in the image match a `sleigh x.slaspec` run from there.
The library prints nothing: `compile_slaspec_with_diagnostics(path)` also returns the
compiler's warnings, and a failed compile's error carries its diagnostics. Only the
`fission_slacomp` command line writes them to stderr, as `sleigh` does.

`fission-sleigh` is the only workspace crate that depends on it.

## Testing

```bash
cargo nextest run -p fission-slacomp
cargo nextest run -p fission-slacomp --test golden   # the pinned digests only
cargo bench --profile quick-release -p fission-slacomp
```

- Unit tests beside the code in `src/`: the fdlibm `log` against Java's
  `StrictMath.log` bits (`src/sleigh/fdlibm_log.rs`) and the zlib port
  against `flate2`'s inflater (`src/base/deflate.rs`).
- `tests/golden.rs` compiles every shipped spec and checks its element
  stream against `crates/fission-sleigh/specs/compiled.sha256`; it also
  checks that `compile_slaspec_stream` returns that stream and that the
  library returns warnings instead of printing them.
- `tests/integration/` is one binary (`main.rs`) for the error paths, with
  an in-memory source reader: `preprocessor_errors` (include cycles,
  unknown directives, an unmatched `@elif`, self-expanding macros, parsing
  again after a failure) and `spec_error_contract` (a spec that does not
  compile returns `CompileError` with its diagnostics, which name the file
  and line).

## Verification obligations

| Level | Applies as |
|---|---|
| L0 | `cargo fmt --check`, `cargo clippy -p fission-slacomp`, `cargo check` |
| L1 | unit tests in `src/`; `tests/golden.rs`; `tests/integration/` |
| L2 | `benches/` (a synthetic spec compiled to an image and to a stream, a malformed spec, scaling over the number of definitions; counting allocator) |
| L3 | `#![forbid(unsafe_code)]` in the library; no fuzz target (the input is the repository's own spec source) |
| L4 | through `fission-sleigh`: every language is compiled from source at first use and refused unless its digest matches |

## Where the code comes from

The compiler is a port of Ghidra's C++ `slgh_compile`, `slghparse` and
`slghscan`. It was made through kuna (`Noelo-Lab/kuna`, Apache-2.0), whose
`kuna-slacomp` crate is that port. Fission took kuna-slacomp together with
everything it compiles against in `kuna-sleigh`, `kuna-base` and `kuna-num`,
all at kuna commit `c6cf22c45f5eb608808e71d6f1e85ff59d243cfe`, and modified it:

- **Layout.** The four crates became private modules of this crate:
  `kuna-base` became `src/base/`, `kuna-num` became `src/num/`,
  `kuna-sleigh` became `src/sleigh/` and `kuna-slacomp` became
  `src/compiler/`. Paths were rewritten to match (`kuna_base::` to
  `crate::base::`, and so on).
- **Renames.** kuna's `kuna_*.rs` modules lost the prefix
  (`kuna_handleview.rs` became `handleview.rs`), and `KunaResult`/`KunaError`
  became `SlaResult`/`SlaError`.
- **No thiserror.** The `thiserror` derive was replaced by a hand-written
  `Display`/`Error` impl, so there are no runtime dependencies.
- **Pruning.** Everything the compiler cannot reach was removed. The
  mechanical part was repeated rounds of deleting what rustc's `dead_code`
  lint reports (functions, methods, then types and the impls of removed
  types), repairing the compile errors that cascade from each round, and
  letting `cargo fix` drop unused imports. Some code is live only through
  enum arms the compiler never constructs, and `dead_code` cannot see that.
  That part was removed by hand: the join, fspec and iop address-space kinds
  (with their join records and fspec registry), kuna's XML parser and DOM,
  and the float formats. The result is about 29.7k lines, down from a
  closure of about 62k.
- **Determinism.** The one `HashSet` became a `BTreeSet`.
- **Formatting.** The tree was re-formatted with Fission's `rustfmt`.

The first line of every ported file names its kuna source. The full mapping:

| File here | kuna source (`decompiler/crates/...`) |
|---|---|
| `src/base/address.rs` | `kuna-base/src/address.rs` |
| `src/base/error.rs` | `kuna-base/src/error.rs` |
| `src/base/filemanage.rs` | `kuna-base/src/filemanage.rs` |
| `src/base/marshal.rs` | `kuna-base/src/marshal.rs` |
| `src/base/space.rs` | `kuna-base/src/space.rs` |
| `src/base/types.rs` | `kuna-base/src/types.rs` |
| `src/base/xml.rs` | `kuna-base/src/xml.rs` |
| `src/bin/fission_slacomp.rs` | `kuna-slacomp/src/bin/slacomp.rs` |
| `src/compiler/consistency.rs` | `kuna-slacomp/src/consistency.rs` |
| `src/compiler/encode.rs` | `kuna-slacomp/src/encode.rs` |
| `src/compiler/local_collisions.rs` | `kuna-slacomp/src/local_collisions.rs` |
| `src/compiler/pcodecompile_actions.rs` | `kuna-slacomp/src/pcodecompile_actions.rs` |
| `src/compiler/slacompmain.rs` | `kuna-slacomp/src/slacompmain.rs` |
| `src/compiler/slgh_compile/` (split into one file per concern) | `kuna-slacomp/src/slgh_compile.rs` |
| `src/compiler/slghparse.rs` | `kuna-slacomp/src/slghparse.rs` |
| `src/compiler/slghscan.rs` | `kuna-slacomp/src/slghscan.rs` |
| `src/num/opcodes.rs` | `kuna-num/src/opcodes.rs` |
| `src/num/pcoderaw.rs` | `kuna-num/src/pcoderaw.rs` |
| `src/sleigh/context.rs` | `kuna-sleigh/src/context.rs` |
| `src/sleigh/expressionplan.rs` | `kuna-sleigh/src/kuna_expressionplan.rs` |
| `src/sleigh/globalcontext.rs` | `kuna-sleigh/src/globalcontext.rs` |
| `src/sleigh/handleview.rs` | `kuna-sleigh/src/kuna_handleview.rs` |
| `src/sleigh/instructionbytes.rs` | `kuna-sleigh/src/kuna_instructionbytes.rs` |
| `src/sleigh/pcodecompile.rs` | `kuna-sleigh/src/pcodecompile.rs` |
| `src/sleigh/semantics.rs` | `kuna-sleigh/src/semantics.rs` |
| `src/sleigh/slaformat/ids.rs` | `kuna-sleigh/src/slaformat/ids.rs` |
| `src/sleigh/slaformat.rs` | `kuna-sleigh/src/slaformat.rs` |
| `src/sleigh/sleigh.rs` | `kuna-sleigh/src/sleigh.rs` |
| `src/sleigh/sleighbase.rs` | `kuna-sleigh/src/sleighbase.rs` |
| `src/sleigh/slghpatexpress.rs` | `kuna-sleigh/src/slghpatexpress.rs` |
| `src/sleigh/slghpattern.rs` | `kuna-sleigh/src/slghpattern.rs` |
| `src/sleigh/slghsymbol.rs` | `kuna-sleigh/src/slghsymbol.rs` |
| `src/sleigh/translate.rs` | `kuna-sleigh/src/translate.rs` |

Files new in Fission: `lib.rs`, the `mod.rs` files, `src/sleigh/fdlibm_log.rs`,
`src/base/deflate.rs` (it replaces kuna-base's `compression.rs`, which
compressed through `flate2`) and `tests/golden.rs`.
`SleighCompile::compile_to_bytes`, `compile_to_stream` and `set_base_dir` were
added to the ported `slgh_compile` (now `slgh_compile/entry.rs`), and `encode_to_stream_bytes` to `encode.rs`.

## Where it deliberately differs from the C++ compiler

The first two exist so the output matches what Ghidra's Java compiler
built, because that is what the checked-in files are.

1. **`log` is fdlibm's** (`src/sleigh/fdlibm_log.rs`). The decision-tree
   builder ranks candidate fields by entropy. In `ARM8_le` and `ARM8m_le` two
   candidates tie exactly but sum the same terms in a different order, so the
   winner depends on the last bit of `ln`. macOS libm rounds `ln(5/13)` one ulp
   away from fdlibm. Java's `Math.log` and `StrictMath.log` agree with fdlibm
   (all 1,320,601 inputs checked on JDK 21, aarch64). Computing `log` in
   plain IEEE arithmetic also makes the output independent of the host.
2. **The image is compressed by zlib's own algorithm** (`src/base/deflate.rs`,
   a transcription of zlib 1.3.1's level-6 `deflate_slow` and `trees.c`).
   Every `.sla` Fission had checked in is exactly zlib level 6, and other deflate
   implementations (flate2's default miniz_oxide among them) pick different
   matches and blocks.

3. **A parse error says where it is.** The error that ends a parse is reported
   as `file:line - ERROR message (at `text`)`, `text` being the source of the
   last token read. A preprocessor error names its directive's line, not the
   next one. It changes no output.

## Re-syncing from kuna

kuna's compiler may gain fixes worth taking. To take them:

1. Diff `decompiler/crates/kuna-{slacomp,sleigh,base,num}/src` between
   `c6cf22c4` and the new kuna commit. Ignore files the table above does not
   list: they were not carried over.
2. Apply the hunks that touch code still present here, rewriting paths as
   above. A hunk that only touches removed code needs nothing.
3. Run `cargo nextest run -p fission-slacomp`. It must still report every
   stream digest pinned. If an entry differs, the fix changes compiler
   output, and the digest change needs its own evidence and review, as a
   spec change does (`crates/fission-sleigh/specs/README.md`).
4. Update the commit in every file's first line, in this README, in
   `NOTICE` and in `THIRD_PARTY.md`.
