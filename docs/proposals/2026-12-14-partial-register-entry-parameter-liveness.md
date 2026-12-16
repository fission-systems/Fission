# Partial-register entry-parameter liveness

## 1. Baseline Row Anchor

- Binary: temporary x86-64 ELF assembled from `/tmp/fission_xor_dl_repro.S`
- Function: `fib_xorb`
- Address: `0x201120`
- Corpus row or benchmark command: `fission_cli verify /tmp/fission_xor_dl_repro.elf --addr 0x201120 --tier ground-truth --runs 64 --json`
- Current output summary: decompiles `int fib_xorb(int param_1, int param_2) { return param_1 + param_2; }`; the machine adds the preserved bytes of RDX after clearing DL.
- Semantic cases passed / total: 2 / 5 checked; ground-truth Diverged on 3 runs.
- Failure category: missing third entry argument and loss of its unmodified register bytes after a partial write.
- Relevant benchmark/static/readability observations: correctness-only change; no similarity claim.

## 2. Owner Proof

- [x] SLEIGH/raw p-code:
- [x] Builder/materialize:
- [ ] Normalize:
- [ ] Structuring:
- [ ] Type/data recovery:
- [ ] Printer:
- [ ] Benchmark/automation:

Evidence: `raw-pcode` represents `xor dl, dl` as a one-byte `IntXor` to REGISTER-space offset `0x10`, followed by a four-byte `IntAdd` input from EDX. Ground-truth reports emulator results different from both PreHIR and HIR. `fission-cspec::entry_arity::infer_entry_register_param_use` removed the entire ABI parameter slot on any overlapping output, including DL. After byte-aware liveness retained the slot, `fission-pcode`'s `try_lower_scalar_ssa_piece_reassembly` still refused to combine the operation-defined low byte with untouched entry-defined upper bytes, so the builder emitted the original full parameter and lost the clear. Both owners required fixes.

## 3. Generality / Invariant Proof

Generalized rule: an entry parameter remains live in every byte not overwritten by a definition. A later input consumes that parameter only when its byte range overlaps a still-live entry byte. A transfer forwards a parameter only while its full ABI slot remains unchanged.

ISA-agnostic check:

- [x] Production condition uses ABI register-slot ranges and p-code storage ranges, not one ISA or function.
- [x] Architecture-specific register facts remain in `RegisterNamer` / cspec.
- [x] Synthetic tests state partial-write and overlapping-read shapes without compiler-specific assumptions.

Comparable coverage: 32-bit full-slot writes still invalidate the slot; a read of only an overwritten low byte must not revive the parameter.

## 4. Risk And Ownership Check

- Existing passes/owners: `fission-cspec::entry_arity` for ABI entry-byte liveness; `fission-pcode` builder scalar-SSA piece reassembly for preserving untouched entry lanes in a wide read.
- Shared analysis/substrate candidate: ABI register-slot ranges and p-code varnode ranges, already exposed by `RegisterNamer` and the operation stream.
- Why extending those owners is sufficient: cspec retains a parameter while any input byte remains live and only forwards wholly unmodified slots; builder reassembles an entry lane with same-block operation-defined lanes, after conservatively rejecting calls and phis.
- Possible interaction: parameter arity, untouched-argument forwarding at CFG transfers, entry-lane bindings, call clobbers, and big-endian lane offsets.
- New or changed owner-to-owner dependency: none.
- Telemetry impact: none.
- Known cases that must not change: full-slot overwrites, low-byte-only reads after that byte was overwritten, and forwarding of modified argument registers.

## 5. Validation Matrix

- [x] Targeted invariant tests: cspec byte-liveness regression failed before the fix (`Some(2)` vs `Some(3)`); builder wide-read regression failed after the cspec fix and before reassembly support.
- [x] Crate-level gate: `cargo nextest run -p fission-cspec` (111 passed).
- [x] Focused binary rerun: quick-release CLI `verify --tier ground-truth --runs 64` on the same synthetic ELF (64/64 equivalent).
- [x] Related checks: `cargo check -p fission-pcode && cargo check -p fission-decompiler`; `cargo clippy -p fission-pcode --locked -- -D warnings -A clippy::style -A clippy::complexity`; full `cargo nextest run -p fission-pcode` (1,837 passed, 3 skipped).
- [x] Boundary audit: `git diff --check` passed; no pass/helper dependency is added.

## 6. AI Review / Prompt Firewall

- Was an AI model asked for implementation advice? No.

## 7. Review Notes

- Production code will contain no function, address, binary, or corpus guards.
- This is a semantic correctness fix, not a benchmark-driven readability change.
- No new metric, pass, helper layer, or dependency is planned.
