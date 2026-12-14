# Decompiler Change Proposal

## 1. Baseline Row Anchor

- Binary: Issue #2162's minimal lifted x86-32 sequence; no original executable was attached.
- Function: synthetic stack-frame/address calculations from the issue.
- Address: synthetic p-code starts at `0x1000`.
- Corpus row or benchmark command: `cargo nextest run -p fission-pcode <negative_width_four_displacement_test>`.
- Current output summary: raw `0xfffffbd4` can be treated as positive `4,294,966,228` by stack/address consumers, although its four-byte signed displacement is `-0x42c`.
- Semantic cases passed / total: issue #2162 reports affected call sites; no original binary run is available in this checkout.
- Failure category: wrong stack coordinate / relocated address; some stack coordinates can become unbounded positive allocations.
- Relevant benchmark/static/readability observations: semantic correctness only; no quality or similarity claim.

## 2. Owner Proof

- [x] Builder/materialize

Evidence: `fission_pcode_ir::block_cfg::signed_const_displacement` already decodes a width-four `0xfffffbd4` as `-1068`, but remaining builder call sites in stack tracking, global/relocation address resolution, and switch-target arithmetic use `const_offset`, which preserves the unsigned value.

## 3. Generality / Invariant Proof

Generalized rule: address displacements and stack deltas are signed at the constant varnode's own width; addresses, bit masks, shift counts, and byte indices remain unsigned where their operation defines them that way.

- [x] Production condition is based on operation semantics and varnode width, not one ISA enum.
- [x] Signed constant decoding stays in the shared p-code helper; ISA facts stay in the register namer/cspec.
- [x] Synthetic regression tests use generic p-code operations and explicit widths.

Comparable coverage: positive stack allocations and nonnegative global offsets retain their current values; shift counts and `SubPiece` byte offsets remain unsigned.

## 4. Risk And Ownership Check

- Existing owner: builder stack-coordinate and address-resolution helpers.
- Shared analysis/substrate candidate: `signed_const_displacement` in `fission-pcode-ir` already expresses the invariant.
- Why extending those owners is sufficient: replace raw constant reads only at consumers that interpret an operand as a signed displacement.
- Possible interaction: frame-size detection, alloca-probe sizes, relocation offsets, switch target bounds, and 32-bit wraparound.
- New owner-to-owner dependency: none.
- Telemetry impact: none.
- Known cases that must not change: unsigned addresses, shift counts, scales, and `SubPiece` byte offsets.

## 5. Validation Matrix

- [x] Targeted invariant tests: width-four negative displacement is decoded as `-0x42c` by the shared helper; add failing regressions at the affected builder consumers.
- [x] Crate-level gate: `cargo nextest run -p fission-pcode` — 1,845 passed, 3 skipped.
- [x] Focused semantic check: synthetic p-code tests cover negative width-four stack deltas, RSP adjustments, global and relocated addresses, scaled pointer arithmetic, and switch address expressions. The issue has no attached executable, so no real-binary emulator run was available.
- [x] Optional related checks: `cargo check -p fission-pcode` and `cargo clippy -p fission-pcode --all-targets --locked -- -D warnings -A clippy::style -A clippy::complexity` passed.
- [x] Boundary audit: no new production helper, pass, or dependency; unsigned addresses, scales, shifts, and `SubPiece` offsets remain unsigned.
- [x] Negative control: temporarily changed `signed_const_displacement` to return the raw constant and reran `cargo nextest run -p fission-pcode signed_global_displacement_tests`; all 4 tests failed on the unsigned values. The shared helper was restored before the passing full suite.
- [ ] Base-vs-head output comparison: pending the PR CI run; no local executable was available to compare.

## 6. AI Review / Prompt Firewall

- Was an AI model asked for implementation advice? No.

## 7. Review Notes

- No function, address, binary, or corpus guard is planned.
- This is a correctness change; no benchmark improvement is claimed.
