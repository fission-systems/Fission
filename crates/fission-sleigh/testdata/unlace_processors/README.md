# Unlace processor smoke rows

Test data, not compiled into any binary.

## Provenance

- Source: [`coleleavitt/unlace`](https://github.com/coleleavitt/unlace),
  `crates/unlace-cli/tests/processors.toml` (git blob
  `d63e0f979ebbbb3bff365de2911503f999c4e8d4`) and the files under
  `crates/unlace-cli/tests/fixtures/` that the imported rows use, at commit
  `d508b6c0c2fc5419b73e4b12c302378ce6160b34`: the snapshot the SLEIGH specs were
  imported from (`crates/fission-sleigh/specs/README.md`).
- Licence: Apache-2.0, Unlace's `LICENSE`
  (`crates/fission-resources/data/licenses/sleigh/unlace/LICENSE`). Listed in
  `THIRD_PARTY.md` and `NOTICE`.
- Imported by `scripts/sleigh/gen_unlace_processor_smoke.py`, which refuses any other
  blob. Data only, no Unlace code. Rerunning it rewrites everything here except the
  hand-added `xfail` and `emulate` fields.

What was taken:

- `rows.json` `images`: the hex images, with the comment above each in the upstream
  file (the instructions it holds), verbatim. `family_comments`: the comment above each
  upstream family, verbatim.
- `fixtures/`: the raw-image fixtures the imported rows use, with their assembler, C,
  OpenCL or LLVM source and the directory's `README.md` when the snapshot has them.
  They are hand-assembled from manuals or built by Unlace's author from those sources.
- Not taken: Unlace's `expect`/`forbid` strings (substrings of Unlace's own decompiled
  C: no oracle for Fission, and not something to tune Fission's printer to), container
  rows (ELF or object files routed by Unlace's loader) and the rows of languages Fission
  does not have. Those rows stay in `rows.json` with a `skip` reason, so they are
  counted, not dropped.

## Rows

One row per (Unlace function, language): 448 rows.

| | rows |
|---|---|
| mapped to a Fission language (`language`, `entry`, `runtime_status`) | 304 (80 `executable_candidate`, 224 `registered_compile_only`; 104 entries) |
| skipped: container row, not a raw image | 100 |
| skipped: no SLEIGH language with this id in Fission | 26 |
| skipped: TMS320C28 (excluded from the spec import, device-support licence) | 18 |

A language id with a fifth, compiler-spec component (`x86:LE:64:default:gcc`) maps to
the language without it.

The imported `base` and `address` values are in the language's default-space
addressable units (words for word-addressed languages). Check (a) converts both
to byte coordinates using the compiled SLA default-space word size before
slicing the image or invoking the byte-addressed runtime. The word-addressed
entries are currently compile-only; check (b) tests their refusal.

## Checks and what they prove

- (a) `fission-sleigh` `runtime::unlace_processor_smoke_tests` (8 shards): the
  function at each mapped row's address decodes and lifts from the compiled `.sla`, and
  no instruction it reaches selects an `unimpl` constructor (found from the
  constructor's SLEIGH source line, because Fission lifts `unimpl` as zero p-code ops;
  `an_unimpl_constructor_fails_check_a_and_ret_alone_passes` is the negative control).
  Compile-only entries are lifted through a frontend built in the test with the
  runtime's compile-only gate skipped; production still refuses them.
  This is decoder coverage: it says the bytes decode into instructions whose templates
  lift without a typed error, not that the p-code is right.
- (b) `fission-cli` `unlace_processor_smoke_cli::decomp_shard_*`: `fission_cli
  --contract v1 --language <id> --base <base> --no-db decomp <image> --addr <address>
  --json`. An executable entry must give an `ok` envelope with code; that is all it
  proves (decomp returns a function up to a word that does not decode, by design, so
  (b) passes on rows (a) fails). A compile-only entry's id must be refused by
  `--language` as not lift-ready.
- (c) `fission-cli` `unlace_processor_smoke_cli::emulated_rows_match_their_documented_intent`:
  for rows whose fixture source states what a function computes, `fission_cli call`
  runs it in Fission's emulator and the return value must match. That matches the
  documented intent of another project's listing: mechanical evidence, not an oracle,
  and nothing is promoted on it.

A row's `xfail` (`{"decode": ...}`, `{"decomp": ...}`, or an `emulate` case's `xfail`)
is a known failure with its reason. It must keep failing: a row that starts passing
fails its test until the marker is removed.

Run them:

```bash
cargo nextest run -p fission-sleigh --lib unlace_processor_smoke
cargo nextest run -p fission-cli --test integration unlace_processor_smoke
```
