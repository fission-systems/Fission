# Historical emulator JIT experiments — initial implementation

[Project index](https://github.com/fission-systems/Fission/blob/main/PROJECT.md) · Historical working log (July 2026); these entries describe the state at their recorded dates.

- **New — self-implemented JIT skeleton for `fission-emulator`, genuinely
  working (not just compiling) for a real opcode subset, 2026-07-22**
  (commit `3469278d`). User's explicit direction: Cranelift
  (`crate::jit`) is an external dependency that must eventually be
  replaced with a self-implemented compiler, and wanted a skeleton —
  clarified specifically that this means a real JIT (native codegen),
  not an interpreter, after an initial interpreter-first proposal was
  rejected.
  - `crate::jit::TbBackend` trait is the seam: `JitCompiler` (Cranelift)
    now implements it as a pure refactor (zero behavior change), and
    `crate::selfjit::SelfJitCompiler` implements it as the new
    self-implemented backend — `core.rs`'s TB cache/chaining logic
    doesn't need to know which one produced a given function pointer.
  - `selfjit::codebuf`: real RWX-free executable memory management
    (mmap RW → write → mprotect RX) plus a real AArch64 I-cache
    invalidation fix (`sys_icache_invalidate`) — found load-bearing the
    hard way (omitting it reliably caused SIGBUS on real generated code
    past a couple of trivial instructions), not assumed.
  - `selfjit::emit::aarch64`: a minimal hand-encoded A64 assembler
    (immediate loads, register ALU, compare+conditional branch, call,
    ret). `emit::x86_64` is a same-shaped, unimplemented stub — this
    session's own dev machine is Apple Silicon, so x86-64 host codegen
    could not be built *and verified* here the same way.
  - `selfjit::compiler::SelfJitCompiler`: translates `Copy`, `IntAdd/
    Sub/And/Or/Xor`, `IntEqual/NotEqual/SLess/Less`, and single-exit
    `Branch`/`CBranch` into real AArch64 machine code, reusing the
    *same* `jit_read_space`/`jit_write_space` host callbacks
    `crate::jit::compiler` (Cranelift) already uses rather than
    re-deriving memory-model correctness from scratch. All other
    `PcodeOpcode` variants (~55 of ~70) and intra-instruction relative
    branches (the TZCNT-style loop construct — see the fix earlier this
    same session) return a descriptive `Err`, not silently-wrong output.
  - Two real bugs found and fixed while getting the integration test to
    actually *pass*, not just compile — both confirmed via bisection
    against already-passing narrower tests, not guessed:
    1. `compile_translation_block` returned a raw pointer into an
       `ExecutableCode` that was then immediately dropped (unmapping the
       page) — the returned function pointer outlived its own mapping.
       Fixed with a `code_arena: Vec<ExecutableCode>` field that outlives
       every compiled TB, matching how Cranelift's own `JITModule` keeps
       all compiled functions alive for the process's lifetime.
    2. The fixed "value is here right now" registers originally lived in
       X9-X11 — caller-saved per AAPCS64, which a *second*
       `jit_read_space` call is explicitly permitted to clobber. `10 +
       32` silently came out as leftover garbage from inside
       `jit_read_space`'s own compiled body, not 42, until moved to
       callee-saved X20-X22 (alongside the existing X19 for the emulator
       pointer) with the prologue/epilogue extended to match.
  - **Not wired in anywhere as the active backend** —
    `crate::core::Emulator` still only ever constructs
    `crate::jit::JitCompiler`. Flipping the default before the coverage
    gap closes would silently break every guest program touching an
    unimplemented opcode, given there is still no interpreter fallback.
    `selfjit::mod`'s own doc comment lays out the recommended path to
    closing that gap: **copy-and-patch** stencil codegen (the technique
    CPython 3.13's JIT and early LuaJIT/WebKit baseline tiers used, not
    a second full Cranelift-equivalent with real register allocation),
    plus the concrete remaining steps in order (remaining opcodes,
    intra-instruction branches, the x86-64 emitter, differential testing
    against Cranelift on this session's own real corpus binaries, only
    then a default flip and the `cranelift-*` dependency removal).
  - Validated: `fission-emulator --lib` 37/37 (33 pre-existing + 4 new:
    `codebuf`'s mmap/mprotect/call round-trip, 2 `aarch64` emitter
    encoding checks, `SelfJitCompiler`'s own real compile-and-execute
    integration test), full `cargo nextest run --workspace` 2146/2153 —
    same 7 pre-existing failures (the separate memcpy/`.text`-overrun
    bug recorded above), no new regressions. clippy clean on every new
    file.
- **Self-implemented JIT: opcode coverage expanded from ~10 to ~25,
  including a real branch-and-set bug this expansion's own new tests
  caught, 2026-07-22.** User's explicit direction: Cranelift is a
  general-purpose JIT so `selfjit` doesn't need to match its generality —
  fine to take Fission-specific shortcuts. Kept going down
  `selfjit::mod`'s own priority list (integer arithmetic/shifts/
  comparisons/extension next after the original Copy/Add/Sub/cmp subset).
  - Added to `emit::aarch64`: `mul_reg`/`udiv_reg`/`sdiv_reg`/`msub_reg`
    (MUL/UDIV/SDIV/MSUB — remainder is computed as `a - (a/b)*b`, since
    AArch64 has no direct remainder instruction), `lsl_reg`/`lsr_reg`/
    `asr_reg` (register-amount shifts), `Cond::Ls`/`Cond::Hi` (unsigned
    <=/>), and `Cond::invert()`.
  - Added to `compiler::compile_op`: `IntMult`, `IntDiv`/`IntSDiv`,
    `IntRem`/`IntSRem`, `IntLeft`/`IntRight`/`IntSRight`, `Int2Comp`
    (negate, via `sub xzr - x`), `IntNegate` (bitwise NOT, via `eor` with
    an all-ones immediate — no `ORN`/`MVN` encoding implemented),
    `BoolNegate`/`BoolAnd`/`BoolOr`/`BoolXor` (booleans reuse the same
    `and`/`orr`/`eor` as their `Int*` counterparts, since p-code booleans
    are already 0/1-valued), `IntZExt` (free — `jit_read_space` already
    zero-extends on read, so it's byte-for-byte `Copy`'s body), `IntSExt`
    (sign-fill via `lsl` into the top of the register then `asr` back
    down, parameterized on the input varnode's declared byte size — no
    `SXTB`/`SXTH`/`SXTW` encodings implemented), `IntSLessEqual`/
    `IntLessEqual` (extends the existing comparison arm). Also fixed
    `IntLess`, which had silently mapped to a *signed* `Cond::Lt` since
    the original skeleton landed — corrected to `Cond::Cc` (unsigned <),
    matching `IntLess`'s actual p-code semantics.
  - **Real bug found and fixed by this batch's own new tests, not by
    inspection**: the comparison-op "materialize `cond ? 1 : 0`"
    branch-and-set sequence patched its placeholder branch instruction
    with a target equal to that branch's own fallthrough address — a
    branch that lands in the same place whether taken or not, i.e. a
    no-op regardless of the condition. Every comparison op
    (`IntEqual`/`IntNotEqual`/`IntSLess`/`IntLess`, and this batch's own
    new `IntSLessEqual`/`IntLessEqual`) silently always produced `1`,
    and nothing before this batch exercised a *false* outcome to catch
    it — the original integration test only used `IntAdd`. Caught by
    `unsigned_and_signed_less_equal_and_bool_ops` (a 6<=5 case
    unexpectedly came back `1`). Fixed by switching to the same
    branch-on-inverse-condition-to-the-false-arm shape
    `emit::aarch64::tests::cmp_and_conditional_branch` already proved
    correct (add `Cond::invert()`, branch past the true-arm on
    `cond.invert()` instead of branching *to* a no-op target on `cond`
    itself). Locked down with a dedicated regression test exercising
    both the true and false side of all four original comparison ops.
  - Documented, not fixed, two pre-existing correctness gaps uncovered
    while writing this batch (see `compiler.rs`'s own doc comment):
    arithmetic/shift results aren't truncated to the varnode's declared
    bit width (everything runs in full 64-bit host registers), and shift
    amounts aren't clamped to that width before shifting (AArch64 masks
    shift-by-register mod 64, which only matches p-code's own
    "shift >= width → 0" semantics for 64-bit operands).
  - `IntCarry`/`IntSCarry`/`IntSBorrow` deliberately deferred (need
    either ARM's own NZCV flag extraction or manual overflow arithmetic,
    neither implemented in the emitter) — user confirmed leaving them for
    a later batch.
  - Validated: `fission-emulator --lib` 42/42 (5 new opcode-coverage
    tests + the regression test above), full workspace `cargo build
    --workspace` clean, clippy clean on every changed file.
