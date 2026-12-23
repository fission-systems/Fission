# Writing and changing SLEIGH processor specs

Fission decodes and lifts machine instructions through the SLEIGH processor modules checked in under [`crates/fission-sleigh/specs/languages/`](https://github.com/fission-systems/Fission/blob/main/crates/fission-sleigh/specs/languages/). Most modules come verbatim from Ghidra (with targeted semantic fixes layered via re-apply scripts), and additional modules come from [`coleleavitt/unlace`](https://github.com/coleleavitt/unlace). This guide adapts the workflow from [`noelo-Lab/kuna`](https://github.com/noelo-Lab/kuna) (`docs/sleigh-specs.md`) to Fission's build, verification, and provenance rules.

For the SLEIGH language itself (tokens, constructors, context variables, p-code semantics), read Ghidra's manual: <https://ghidra.re/ghidra_docs/languages/html/sleigh.html>. Fission's in-house compiler (`crates/fission-slacomp`) compiles the same language. See [`crates/fission-sleigh/specs/README.md`](https://github.com/fission-systems/Fission/blob/main/crates/fission-sleigh/specs/README.md) for the snapshot inventory, the digest log, and the list of local Ghidra deviations.

## The files of a module

A processor module lives in `crates/fission-sleigh/specs/languages/<Processor>/`:

| File | Holds | Read at runtime? |
|---|---|---|
| `.slaspec` (+ `.sinc` files it `@include`s) | Registers, tokens, instruction decoding, and p-code semantics | Compiled on first use into `<cache>/sla/` |
| `.ldefs` | One `<language>` per variant: id, `.slaspec`/`.sla`, `.pspec`, and `.cspec` per compiler | Yes |
| `.pspec` | Program counter, context register defaults, volatile (MMIO) ranges | Yes |
| `.cspec` | Data sizes, stack pointer, return address, calling conventions, callee-saved registers | Yes |
| `.opinion` | Binary loader matching rules (`e_machine`, `e_flags`, etc.) | Yes |

No `.sla` files are checked into the repository ([ADR 0022](adr/0022-one-binary-embedded-resources.md)). `fission-sleigh-specs` (`crates/fission-sleigh/specs/build.rs`) packs `languages/`, `ghidra_language_manifest.json`, and `compiled.sha256` into a compressed archive embedded in `fission_cli`, and `fission-sleigh` compiles each language on first use via `fission-slacomp`.

A language ID has the form `<processor>:<endian>:<size>:<variant>` (for example, `s390x:BE:64:default`), and a compiler spec id adds the compiler (e.g., `default`, `gcc`, `windows`). Language discovery reads `ghidra_language_manifest.json` and the `.ldefs`/`.opinion` files under the resolved spec root (`FISSION_SLEIGH_SPEC_DIR`, `--resource-root` / `FISSION_RESOURCE_ROOT`, or the embedded spec archive). Regenerate `ghidra_language_manifest.json` with:

```sh
cargo run --release -p fission-sleigh --example generate_sleigh_frontends
```

## Compiling and inspecting

To compile a single `.slaspec` directly from its directory:

```sh
cargo run --release -p fission-slacomp -- <entry>.slaspec /tmp/<entry>.sla
```

To compile every checked-in spec and check its uncompressed element stream against the pinned SHA-256 digests in [`crates/fission-sleigh/specs/compiled.sha256`](https://github.com/fission-systems/Fission/blob/main/crates/fission-sleigh/specs/compiled.sha256):

```sh
cargo nextest run -p fission-slacomp
```

Note that `fission-sleigh` refuses at runtime to lift from any compiled `.sla` image whose element-stream SHA-256 differs from the `compiled.sha256` embedded into the binary.

To inspect what a constructor produces on a binary before midend normalization or structuring:

```sh
fission_cli raw-pcode <binary> --addr <address> [--instruction-limit N]
```

For headerless firmware or raw blobs, pass the global loader flags `--language <id> --base <vma>` (and optionally `--entry <addr>`) to `raw-pcode`, `disasm`, `decomp`, or `languages` to list supported IDs.

## Adding a module Ghidra does not have

1. **Write the module and provenance notes.** Place the SLEIGH files under `crates/fission-sleigh/specs/languages/<Processor>/` and document where the instruction definitions and encoding evidence came from. For inferred constructors, record the evidence in comments so future audits know what was observed versus derived from a vendor manual.
2. **Choose between `unimpl` and an opaque `pcodeop` based on known side effects.** Fission treats `unimpl` as an unmodeled instruction boundary (truncating or marking incomplete lifting). A `define pcodeop <name>;` assigned to the destination register keeps control flow connected, but tells the decompiler the instruction has no other hidden side effects:
   - Use an opaque `pcodeop` only when instruction length, operands, and the full set of modified registers/flags are known and only the exact computed value is unknown.
   - Keep `unimpl` when the instruction may alter control flow, touch memory, or modify implicit state. A silent missing effect corrupts the CFG and dataflow, which is worse than an explicit incomplete lift.
3. **Model `.cspec` and `.pspec` accurately.** Verify the program counter, context defaults, volatile MMIO windows (`.pspec`), stack pointer, return register/slot, parameter registers, and callee-saved split (`.cspec`). If the architecture needs dedicated ABI or register-family handling beyond generic slots, check `crates/fission-cspec`, `crates/fission-core/src/core/calling_convention.rs`, and `crates/fission-midend-core/src/abi_param.rs`.
4. **Make the binary loadable.** Ensure an `.opinion` file (and, where needed, object loader/manifest handling in `crates/fission-core/src/architecture.rs` and `crates/fission-loader`) maps the container (`e_machine`, `e_flags`, etc.) to the right language ID.
5. **Pin digests and manifest.** Regenerate `ghidra_language_manifest.json` (`cargo run --release -p fission-sleigh --example generate_sleigh_frontends`), add the entry digest to `compiled.sha256`, and record the file metadata in `MANIFEST.sha256.json`.

## Adapting a third-party module

Community SLEIGH modules exist for many processors Ghidra lacks (Fission tracks its bulk import from `coleleavitt/unlace` in [`crates/fission-resources/data/licenses/sleigh/unlace/PROVENANCE.md`](https://github.com/fission-systems/Fission/blob/main/crates/fission-resources/data/licenses/sleigh/unlace/PROVENANCE.md)). Starting from a community module is allowed only when its license permits redistribution:

- **Apache-2.0, MIT, BSD, or ISC**: adapt it, keep its copyright headers, and include its license text and attribution under `crates/fission-resources/data/licenses/`. For Unlace processors, update provenance with `scripts/sleigh/gen_unlace_provenance.py` (`cargo nextest run -p fission-sleigh unlace_provenance` enforces this).
- **No clear license (WTFPL, "all rights reserved", missing `LICENSE`)**: do not copy it. (For example, Unlace's `H8` specs were excluded from Fission because that package is licensed under WTFPL.) Write any needed module cleanly from the processor's architecture manual instead.

Compiler agreement alone (`fission-slacomp` matching an upstream compiler) is **not** semantic validation: a published module can compile cleanly and still have wrong p-code semantics, wrong register sizes, or wrong delay-slot behavior. Imported entries remain `registered_compile_only` until promoted per entry.

To promote an entry in Fission (`<processor>/<entry_id>`):

1. Add an execution oracle test in [`crates/fission-emulator/tests/integration/imported_elf_oracles.rs`](https://github.com/fission-systems/Fission/blob/main/crates/fission-emulator/tests/integration/imported_elf_oracles.rs) backed by QEMU, Unicorn, or another independent oracle.
2. Add or verify the emulator `ArchInfo` / calling convention entry in `crates/fission-emulator/src/arch/`.
3. Add `<processor>/<entry_id>  # <test_name>` to [`crates/fission-sleigh/specs/executable-imported-entries.txt`](https://github.com/fission-systems/Fission/blob/main/crates/fission-sleigh/specs/executable-imported-entries.txt) (and remove `<Processor>` from `compile-only-processors.txt` if it was there). Promotion is strictly per entry; sibling variants of the same processor stay `registered_compile_only` until tested by their own oracle.
4. Regenerate `ghidra_language_manifest.json` and `PROVENANCE.md` if needed.

## Checking a module

`fission-slacomp` accepting a `.slaspec` only checks SLEIGH syntax and table compilation. Any PR adding or rewriting a processor module should report which oracle checked its semantics, from strongest to weakest:

| Oracle | What it verifies | Report in the PR |
|---|---|---|
| Execution (`QEMU`, `Unicorn`, or `binutils-gdb` `sim/`) | Registers, flags, and memory after execution against random/representative inputs | Forms tested, input coverage, and any known unmodeled differences (`fission_cli verify --tier ground-truth` where applicable). For RV64, LA64, PPC64LE, MIPS64 and SPARC V9, add the instruction to `crates/fission-emulator/tests/integration/qemu_differential/cases/` and drop the baseline lines the fix removes |
| Reference CPU core (e.g., MAME debugger) | Architectural state transitions step-by-step | Same as above |
| Reference disassembler (`llvm-objdump`, `objdump`) | Decode and operand syntax only (`tests/integration/decode_differential`) | Disassembly agreement across assembled/real byte streams (note: does not verify flags, carry/borrow, signedness, or delay slots) |
| ISA architecture manual alone | Constructor encodings and p-code side effects | Hand-checked instruction vectors and unit/lift tests |

Remember that **neither Ghidra nor benchmark scores are correctness oracles** ([ADR 0017](adr/0017-ghidra-is-not-an-oracle.md), [ADR 0019](adr/0019-freshbench-is-the-benchmark.md)). When fixing a third-party Unlace spec, if the bug is also present upstream in `coleleavitt/unlace`, open an upstream PR as well. For architectures Unicorn can execute, [`scripts/sleigh/verify_imported_oracles.py`](https://github.com/fission-systems/Fission/blob/main/scripts/sleigh/verify_imported_oracles.py) reproduces the expected register/memory values used by the imported-architecture oracle tests; it is an optional developer check (requires the `unicorn` Python package), not a CI dependency.

## Changing a checked-in or vendored spec

A constructor that emits wrong p-code is a correctness bug and should be fixed at the spec owner, pinned by a test that fails under the unmodified spec.

1. **Prove the compiler baseline first.** Run `cargo nextest run -p fission-slacomp` on the **unmodified parent commit** so you know all current digests in `compiled.sha256` reproduce cleanly before your edit.
2. **Keep edits modular and guarded.** Shared `.sinc` files affect every `.slaspec` that includes them. If a constructor fix applies to only one variant (or mode), guard it with `@ifdef` / context predicates so sibling specs stay intact.
3. **Record a re-apply script.** Because `languages/` tracks upstream Ghidra / Unlace files verbatim plus documented patches, save a reproducible Python patcher in `scripts/sleigh/apply_<topic>.py` and document the change in [`crates/fission-sleigh/specs/README.md`](https://github.com/fission-systems/Fission/blob/main/crates/fission-sleigh/specs/README.md).
4. **Update `compiled.sha256` cleanly.** Re-run `cargo nextest run -p fission-slacomp` after editing. It will print the new digest for each affected `<processor>/<entry>`. Copy only the expected changed digests into `compiled.sha256`, and add a row to the digest table in `crates/fission-sleigh/specs/README.md` (date, entries, reason, PR/issue). If an unexpected entry's digest changes, investigate why before updating anything.
5. **Re-run all spec and provenance checks before committing:**
   - `cargo nextest run -p fission-slacomp`
   - `cargo nextest run -p fission-sleigh-specs`
   - `cargo nextest run -p fission-sleigh`
   - `cargo test -p fission-emulator --test integration` (if `executable-imported-entries.txt` or `ArchInfo` changed)
   - Any regression tests verifying that the old spec fails and the fixed spec passes against an execution or manual oracle.
