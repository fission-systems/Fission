# Historical emulator JIT experiments — follow-up work

[Project index](https://github.com/fission-systems/Fission/blob/main/PROJECT.md) · Historical working log (July 2026); these entries describe the state at their recorded dates.

- **Fixed the JIT signed-comparison bug found above, 2026-07-22.** User's
  explicit follow-up: pursue the `clamp @ 0x14000155f` lead flagged as a
  concrete, reproducible finding in the previous entry. User also asked
  whether the fix needed a self-written JIT compiler and an interpreter
  fallback — answered no and explained why before touching code: `selfjit/`
  already exists but is an intentionally-incomplete experiment (no x86_64
  host emission, no register allocation, no loops — its own module doc
  says completing it is future work, not a quick option), and a compile-
  failure fallback wouldn't have helped regardless, since the JIT compiled
  *successfully* here and silently computed the wrong answer — nothing
  would have triggered a fallback path keyed on compile failure.
  - **Root cause, confirmed by reading the actual lowering code** (not
    guessed): `crates/fission-emulator/src/jit/compiler.rs`'s `load_vn!`
    macro always zero-extends a narrower-than-8-byte p-code operand into
    its Cranelift `I64` value (`ensure_var!`'s masking, and the
    `jit_read_space` host callback both size-aware but sign-agnostic).
    Correct for unsigned ops and for ops where input sign doesn't affect
    the result (`Add`/`Sub`/`Mul` — two's-complement wraparound is
    identical either way once the output is masked to its own width).
    **Wrong** for `IntSLess`/`IntSLessEqual`/`IntSDiv`/`IntSRem`/
    `IntSRight`, whose result genuinely depends on the operand's sign: a
    negative `dword` `-1` (`0xFFFFFFFF`) must sign-extend to
    `0xFFFFFFFF_FFFFFFFF`, not stay a huge positive
    `0x00000000_FFFFFFFF` — exactly what made `clamp(0, -1, 0)`'s
    `0 >= -1` (`IntSLess`) evaluate false. Confirmed `IntCarry`/
    `IntSCarry`/`IntSBorrow` were *not* affected: their host callout
    (`jit_int_flag`/`int_flag_op` in `float_ops.rs`) already does its own
    correct `sign_extend_n` internally from the explicitly-passed size,
    independent of the Cranelift-side load.
  - **Fix**: new `sign_extend_val!`/`load_vn_signed!` macros in
    `jit/compiler.rs` (reusing the exact `ishl`/`sshr`-immediate technique
    the existing, already-correct `IntSExt` opcode handler uses), applied
    at the five affected sites. For the comparison opcodes specifically,
    the *shadow/symbolic taint side-channel* (`emit_shadow_binop!`) still
    receives the original zero-extended values unchanged — deliberately
    not touched, since the symbolic layer re-derives its own sign context
    from each operand's separately-passed declared size and touching it
    risked destabilizing unrelated, already-working concolic-execution
    tests for no benefit. For `IntSRight`, only the value being shifted
    (`a`) is sign-extended — the shift *count* (`b`) is a plain magnitude,
    not a signed quantity.
  - **Also fixed the analogous Win64 ABI bug this same investigation
    surfaced in `EmulatorHarness`** (`fission-verify`): the driver only
    reserved stack space for the return address, not Win64's mandatory
    32-byte shadow space a callee's prologue spills its register args
    into — `clamp` (3 args, `-O0`, spills-to-stack-homes prologue) was
    the first function exercised by this session's work that actually
    needed it.
  - **`selfjit/`'s identical latent bug, found but *not* fixed**: `load_
    value` has the exact same zero-extension defect via the same
    `jit_read_space`-style host callback, affecting `IntSLess`/
    `IntSLessEqual`/`IntSDiv`/`IntSRem`/`IntSRight` there too. Left as a
    documented gap (module doc comment + inline `TODO(correctness)`
    markers at each site, matching this file's own established practice
    for its other two known gaps — no width truncation, no shift-amount
    clamping) rather than a hand-assembly AArch64 patch, since
    `SelfJitCompiler` is confirmed not wired in anywhere live (`Emulator`
    only ever constructs `jit::JitCompiler`) and the module's own doc
    already prescribes the right next step before touching any of its
    correctness gaps: differential-test it against `jit::compiler` on real
    corpus binaries first (item 4 in `selfjit/mod.rs`'s doc).
  - **New regression coverage**: a `jit::compiler::tests` module (this
    file had zero `#[test]`s before — the actual bug had no unit coverage
    at all) with `signed_ops_on_narrow_negative_memory_operand_are_
    correct`, hand-building the exact `dword`-negative-operand p-code
    shape and checking `IntSLess`/`IntSLessEqual`/`IntSDiv`/`IntSRem`/
    `IntSRight` against plain Rust arithmetic on the same values — modeled
    on `selfjit::compiler::tests`'s existing, proven pattern
    (`compile_and_run`/`read_reg`/`copy_const`/`binop`helpers). Plus an
    integration-level regression in `fission-verify`
    (`clamp_matches_real_machine_code_including_negative_args`) closing
    the loop on the exact real-corpus finding that motivated the fix.
  - Validated: new `jit::compiler` unit test + all 6 pre-existing
    `selfjit::compiler` tests pass; `fission-emulator` suite 82/89 (added
    1 net test; same 7 pre-existing unrelated failures); `fission-verify`
    11/11; `cargo build --workspace` clean; `golden_corpus_check.py` clean
    (160/160); `fission_cli verify clamp --tier all` now reports
    `Equivalent` on all three tiers (was `Diverged` on ground-truth only,
    before this fix).
- **First steps toward removing the Cranelift dependency: `selfjit`
  `Load`/`Store` + a differential-testing harness, 2026-07-22.** User's
  explicit direction after the JIT fix above. `crates/fission-emulator/
  src/selfjit/` is a self-written AArch64 JIT scaffold whose own doc
  already states replacing Cranelift as the end goal, not wired in
  anywhere (`core.rs:292` always constructs `jit::JitCompiler`). Planned
  via `EnterPlanMode`/`ExitPlanMode` (plan preserved at `.claude/plans/
  quirky-coalescing-lemur.md`), as a concretely-scoped first milestone
  toward the scaffold's own existing 5-step roadmap, not the whole thing.
  - **Why `Load`/`Store` first, ahead of the roadmap's own literal step
    1**: confirmed by reading `selfjit/compiler.rs`'s `compile_op` match
    directly that `Load`/`Store` were completely unimplemented and not
    even mentioned in the existing roadmap's priority list -- yet
    virtually every real-world function does at least one pointer
    dereference, making this the actual blocker to compiling *any*
    representative real function, more load-bearing than what the
    roadmap listed first.
  - **Part 1 -- `Load`/`Store` (narrow, ≤8-byte path)**: mechanical,
    confirmed by reading `crate::jit::compiler`'s (Cranelift, the active
    backend) own arms first. Resolves the space-id input at compile time;
    routes the address operand through the existing `load_value` into a
    callee-saved register (`A_VAL`) *before* setting up the `jit_read_
    space`/`jit_write_space` call's own arguments -- `load_value` may
    itself `blr` into a nested callback call, which the ABI permits to
    clobber caller-saved registers, so the address needs a slot that
    survives that (the exact lesson this file's own pre-existing `A_VAL`/
    `B_VAL` doc comment already documents from an earlier bug). Wide
    (`>8`-byte) `Load`/`Store` returns a descriptive `Err` rather than
    silently truncating -- this hand-rolled backend has no stack-slot
    allocator yet; porting Cranelift's wide-path shape safely is real,
    separate follow-up work. New tests: a round trip through a *computed*
    (not compile-time-constant) address, and a wide-value test proving
    both opcodes fail loudly rather than corrupt data.
  - **Part 2 -- `selfjit::differential`** (`#[cfg(test)]`-only): the
    scaffold's own roadmap item 4, started now rather than deferred to
    "later" -- deliberately, since a computed-address memory op
    (endianness, space-id resolution, self-modifying-code interaction) is
    exactly the class of bug that slips past hand-built synthetic unit
    tests (this session's own signed-comparison JIT bug had zero
    synthetic coverage and was only found by testing against a real
    binary). Captures real, SLEIGH-decoded translation blocks from a real
    binary via a newly-`pub(crate)` `Emulator::collect_translation_block`,
    treats `JitCompiler` (Cranelift) as the trusted pathfinder for real,
    data-dependent control flow (no calling-convention/argument injection
    needed -- a pure backend-A-vs-backend-B differential check doesn't
    need semantically meaningful inputs, only that both backends compute
    the *same* thing from whatever's actually there), and replays every
    TB whose opcodes `SelfJitCompiler` currently supports independently
    against a state-synced second `Emulator`, diffing final register
    bytes. TBs using an unsupported opcode are skipped and reported, not
    failed.
  - **Real, non-obvious finding the harness surfaced almost immediately**:
    running it against `checksum` (this session's own corpus,
    `control_flow_gcc_O0.exe`, a real `Load`-in-a-loop function) found
    **zero** matchable TBs -- not because `Load`/`IntSLess`/`CBranch`
    themselves are unsupported, but because x86-64 SLEIGH's own lowering
    of `CMP` unconditionally emits `IntCarry`/`IntSCarry`/`IntSBorrow`/
    `PopCount` as flag-register side effects alongside *any* comparison,
    even when the actual branch only reads one flag. The existing roadmap
    listed those four as merely "next most load-bearing" (after `Piece`/
    `SubPiece`/`PtrAdd`/`PtrSub`); this run demonstrates they're closer to
    a hard prerequisite for covering *any* real x86 comparison/branch
    sequence. Updated `selfjit/mod.rs`'s own roadmap doc with this finding
    (re-prioritizing item 1) rather than letting it live only in a test's
    doc comment.
  - Zero divergences found on everything the harness *could* run (a
    straight-line real-ELF-entry-point smoke test got `matched=1`,
    `skipped=9`, no divergence). Left the (currently thin) match count as
    an honest signal rather than engineering a more favorable-looking demo
    -- the finding above is the real value of this pass, not a coverage
    percentage.
  - Validated: 13/13 `selfjit::*` tests (2 new `Load`/`Store`, 2 new
    differential), `fission-emulator` suite 86/93 (added 5 net tests; same
    7 pre-existing unrelated failures throughout), full workspace build
    clean. `selfjit` is still not wired in anywhere live, so blast radius
    to existing behavior is structurally zero.
- **`selfjit`: `IntCarry`/`IntSCarry`/`IntSBorrow`/`PopCount`, and a real,
  precisely-located lead in *production* Cranelift found while validating
  them, 2026-07-22.** User's explicit "다음단계 진행합니다" (proceed with the
  next step) after the differential harness re-prioritized these four
  opcodes above the scaffold's original roadmap ordering (see previous
  entry).
  - **`IntCarry`/`IntSCarry`/`IntSBorrow`**: route through `jit_int_flag
    (kind, size, a, b) -> u64` -- the exact same pure host callout
    `crate::jit::compiler`'s own arm already uses (no `emu_ptr`, already
    size-aware/sign-correct internally via `int_flag_op`'s own `sign_
    extend_n`), so unlike `IntSLess`/`IntSDiv`/etc there's no narrow-
    negative-operand trap to fix here -- purely mechanical call-site wiring
    (X0=kind, X1=size, X2=a, X3=b per AAPCS64, matching the existing
    `load_value`/`store_value` call-setup pattern).
  - **`PopCount`**: no host callout in either backend -- ported Cranelift's
    own SWAR (SIMD-within-a-register) bit-twiddling algorithm instruction-
    for-instruction into raw AArch64 ops (`and_reg`/`lsr_reg`/`add_reg`/
    `sub_reg`/`mul_reg`, all already available in `emit/aarch64.rs` -- no
    new emitter primitives needed) rather than re-deriving it, since
    Cranelift's version is already proven correct. Added two new caller-
    saved scratch constants (`TMP1`/`TMP2` = X10/X11) for the algorithm's
    intermediate values -- safe as caller-saved specifically because this
    algorithm makes no nested `blr` between reading and writing them
    (unlike `A_VAL`/`B_VAL`, callee-saved because they *do* need to survive
    a nested call -- see this file's own pre-existing bug-postmortem
    comment on that distinction).
  - Both checked against known-correct cases (not just "it ran"): `IntCarry
    /IntSCarry/IntSBorrow` against hand-computed carry/signed-overflow
    cases (`u64::MAX+1` carries, `i64::MAX+1` signed-overflows, `i64::MIN-1`
    sborrows); `PopCount` against `u64::count_ones` for boundary values.
  - **Re-ran the differential harness with the new opcodes wired into
    `selfjit_supports`**: `checksum`'s real `Load`-in-a-loop (0 matchable
    TBs before this phase, entirely blocked on these four opcodes per the
    previous entry's finding) now replays cleanly -- `matched=2, skipped=1
    (only Return remains unsupported), diverged=0`.
  - **A real, precisely-located, unconfirmed lead in *production*
    Cranelift, found by this exact validation run** (not a `selfjit` bug):
    re-running the ELF-entry-point differential test with the new opcodes
    exposed a genuine divergence at a *later* TB (`0x10067e4`, `testdata/
    x64_static_printf_malloc.elf`) that the earlier, narrower opcode
    coverage never reached before. A plain register-to-register `Copy`
    (`out=offset:128,size:8 in=offset:56,size:8`) -- `SelfJitCompiler`'s
    result matches the copy's real 8-byte source value exactly; Cranelift's
    does not (2 of 8 bytes come out `0x00`). Investigated by reading
    `crate::jit::compiler`'s actual register-caching machinery end to end
    (`ensure_var!`'s `host_reg_file` fast-path load/store, the `dirty`-
    entries dedup, `jit_reg_bulk_flush`'s bulk write-back, `MachineState::
    read_space`/`write_space`'s `reg_cache` synchronization) rather than
    guessing -- everything inspected looks individually correct in
    isolation, so the exact mechanism remains unfound. Confirmed the test
    harness's own call pattern (`func(&mut emu as *mut _)`) exactly matches
    `Emulator::run_instruction`'s real invocation of a compiled TB, ruling
    out an obvious "harness calling convention mismatch" explanation.
    **Not fixed this session** -- flagged precisely rather than patched
    blind: `selfjit::differential::tests::known_issue_cranelift_register_
    copy_divergence_at_0x10067e4` (`#[ignore]`d, reproducible via `cargo
    test -p fission-emulator -- --ignored`), with the full investigation
    trail in that test's module doc and this entry. The main entry-point
    differential test is capped at 7 TBs (just short of the divergent one)
    so this doesn't block CI on an issue outside `selfjit`'s own scope --
    a scope decision, not a cover-up: the finding is documented, not
    hidden, and the isolated repro test keeps it runnable on demand.
  - Validated: 15/16 `selfjit::*` tests passing + 1 correctly `#[ignore]`d
    (4 new: 2 `IntCarry`/`IntSCarry`/`IntSBorrow`+`PopCount`, 1 known-issue
    repro, plus the checksum differential test's assertions strengthened),
    `fission-emulator` suite 88/95 (same 7 pre-existing unrelated failures,
    1 correctly skipped), full workspace nextest 2171/2178 (zero new
    regressions), full workspace build clean.
- **Cranelift vendored for reference; the register-copy divergence above
  fully root-caused and fixed, 2026-07-22.** User's explicit direction:
  continue toward the existing roadmap's end goal (retiring the
  `cranelift-*` Cargo dependencies, see `selfjit/mod.rs`'s own module doc),
  and it's fine to vendor Cranelift's source as a reference while doing so.
  - **Vendoring**: copied the exact `cranelift-{codegen,frontend,jit,
    module,native,entity,bforest,isle,codegen-meta,codegen-shared,control,
    bitset,srcgen,assembler-x64,assembler-x64-meta}` 0.133.1 sources (15
    sub-crates, ~9MB) from the local Cargo registry cache
    (`~/.cargo/registry/src/index.crates.io-*/cranelift-*-0.133.1/`) into
    `vendor/cranelift-0.133.1/`, following this repo's pre-existing
    `vendor/` reference-tree convention (documented in `vendor/MANIFEST.md`
    + `THIRD_PARTY.md`, same format as the existing "RetDec (reference)"
    entry). Deliberately sourced from the Cargo registry cache, not a
    `wasmtime` git tag/checkout: confirmed wasmtime's own release tags use
    a unified `vN.N.N` scheme that doesn't correspond 1:1 to
    `cranelift-codegen`'s independent crates.io version numbers, so the
    registry cache is the only way to guarantee an exact match to what
    `Cargo.lock` actually resolves. Reference-only, per `vendor/`'s own
    rules -- not linked into any build; the live dependency still comes
    from crates.io via `crates/fission-emulator/Cargo.toml` as normal.
  - **Root-caused the register-copy divergence flagged (unconfirmed) in
    the previous entry.** First ruled out "fresh vs. persistent
    `JitCompiler`" (hypothesis: differential harness building a new
    `JitCompiler` per TB, vs. production's one persistent `Emulator.jit`
    instance, might explain a caching-related bug) by making
    `selfjit::differential::run_differential`'s Cranelift compiler
    persistent across the TB loop and re-running -- bug reproduced
    identically, hypothesis ruled out (kept the persistent-compiler change
    anyway: it's a more faithful mirror of production's actual usage
    pattern, not a special-cased artifact of the test harness).
  - Then added a `FISSION_JIT_DUMP_IR` env var (permanent diagnostic,
    `jit::compiler::compile_translation_block`, same precedent as
    `FISSION_DIFF_DEBUG`) to dump Cranelift's actual generated IR
    (`self.ctx.func`'s `Display` impl) for each compiled TB, ran the
    isolated repro test with it, and traced the divergent TB's (`0x10067e4`)
    IR SSA value flow by hand: a raw 64-bit `load` of register offset 56
    (belonging to the `Copy`'s source read) got algebraically replaced, via
    an SSA alias, by a *different, earlier* p-code op's value -- an
    `IntAnd` that also read offset 56, but masked to only its low 4 bytes.
    The `Copy`'s store ended up writing that unrelated, masked value
    instead of its own fresh 64-bit load.
  - **Confirmed root cause**: `jit::compiler`'s `ensure_var!` macro caches
    Cranelift `Variable`s in `var_map: HashMap<(u64, u64), Variable>`,
    keyed by `(space, offset)` only -- **`size` was not part of the key**.
    When the same `(space, offset)` was read at two different widths
    within one TB (the `IntAnd` at 4 bytes, the `Copy` at 8 bytes later),
    the second, wider access's `ensure_var!` call found the first access's
    cached `Variable` and reused it as-is -- including its already-applied
    4-byte mask -- instead of performing a fresh, correctly-sized 8-byte
    load. This is a genuine, previously-unknown correctness bug in
    Fission's own Cranelift-glue code (not Cranelift itself, and not
    `selfjit`, which has no such cache and is architecturally immune to
    this bug class) in the **production** JIT path used by every real
    analysis this emulator performs -- not a `selfjit`-side risk, as the
    original framing had it, but a bug in the trusted pathfinder itself.
    Any TB reading the same register offset at two different widths (very
    common in real x86-64 code -- e.g. a 32-bit sub-register access
    followed by a full 64-bit access to the same base register) could
    silently produce a wrong value.
  - **Fix**: widened `var_map`'s key to `(space, offset, size)`. Reasoned
    safe because `host_reg_file` (via `MachineState`) is the actual source
    of truth for register values, kept correctly synchronized on the write
    side (`dirty` tracking + `jit_reg_bulk_flush`) regardless of how many
    differently-sized cached `Variable`s exist for reads at a given offset
    -- widening the key just means a differently-sized read now correctly
    re-loads-and-re-masks from that source of truth instead of wrongly
    reusing a stale, differently-masked cached value.
  - **Verified fixed**: re-ran
    `known_issue_cranelift_register_copy_divergence_at_0x10067e4` --
    clean (`matched` includes the previously-divergent TB, `diverged=[]`).
    Un-ignored it (now a normal regression test); restored
    `selfjit_matches_cranelift_on_real_entry_point_tbs`'s TB cap from 7
    back up to 40 (previously capped specifically to dodge this bug).
  - **Re-validated broadly, checking for behavior changes beyond the
    targeted bug** (this fix touches the hottest path in the production
    JIT, so checked for both new passes and new failures, not just
    "nothing new failed"): `fission-emulator` nextest 89/96 passing (same
    7 pre-existing unrelated `Decode/lift failed` failures, unrelated to
    this fix; +1 vs. previous baseline purely from un-ignoring the fixed
    test), full workspace nextest 2172/2179 (same +1, zero regressions),
    full workspace build clean, `golden_corpus_check.py check` clean
    (160/160 functions, determinism holds -- expected, decompilation
    itself doesn't exercise the emulator/JIT).
- **`selfjit`: `PtrAdd`/`PtrSub`/`Piece`/`SubPiece`/`LzCount` implemented,
  2026-07-22.** Continuing the roadmap's opcode-coverage tier (user
  confirmed this is still scaffold work, not yet a Cranelift-replacement
  path -- `Emulator::new` still only ever constructs `crate::jit::
  JitCompiler`; `selfjit` remains reachable only from `#[cfg(test)]`).
  - `PtrSub` folded into the existing `IntSub`/`PtrAdd` binop-style match
    arm group (identical bit-level subtract). `PtrAdd` (2- or 3-input
    scaled-offset form), `Piece` (concatenate high\|\|low via shift+or),
    and `SubPiece` (shift-right-then-mask) ported mechanically from
    `crate::jit::compiler`'s own already-proven-correct arms, reusing the
    `TMP1`/`TMP2` caller-saved scratch registers `PopCount` introduced
    (safe here too: none of these ops make a nested `blr` between reading
    and writing them).
  - `LzCount` needed one new emitter primitive: `clz_reg` (`emit/
    aarch64.rs`, raw `CLZ` encoding `0xDAC01000 | (Rn<<5) | Rd`) --
    AArch64's hardware CLZ is well-defined for a zero input (`clz(0) ==
    64`, unlike x86's BSR), which already makes `clz(x) - (64 - width)`
    correct even at `x == 0` without special-casing -- but branched
    explicitly anyway, mirroring `crate::jit::compiler`'s own arm's
    belt-and-suspenders shape exactly rather than trusting that reasoning
    unverified.
  - **Real finding from `selfjit::differential`, the harness earning its
    keep again**: re-running the ELF-entry-point differential test after
    landing these opcodes turned a `TB@0x1006754 skipped -- unsupported
    opcodes: [SubPiece]` into a matched, clean TB -- `matched` went from 5
    to 8 with `diverged=[]`. Only `Call` remains unsupported in this
    fixture's reachable TBs (expected -- `Call`/`CallInd`/`CallOther` are
    explicitly a later, larger tier).
  - A real test bug caught along the way, not a `selfjit` bug: the first
    version of the `Piece`/`SubPiece` round-trip test wrote a 2-byte
    `SubPiece` output to register-space offsets 24/32 and read back 8
    bytes, expecting the untouched high 6 bytes to be zero -- they weren't
    (`0x7fffffff3344` instead of `0x3344`), because those offsets are real,
    already-initialized x86-64 registers (e.g. RSP) in this space, not
    free scratch. Fixed by zeroing the full 8-byte register first
    (`Load`/`Store`'s own test already avoids this by using far-away
    offsets 200+; this test instead zero-inits in place). Caught by the
    test itself, not by inspection.
  - Validated: `selfjit::*` 19/19 passing (3 new opcode tests, `PopCount`
    unaffected), `fission-emulator` nextest 92/99 (same 7 pre-existing
    unrelated failures, +3 vs. previous baseline from the new tests), full
    workspace nextest 2175/2182 (same +3, zero regressions), full
    workspace build clean, `golden_corpus_check.py check` clean.
- **`selfjit`: `emit::x86_64` implemented and verified via Rosetta 2,
  2026-07-22.** User asked how to verify the x86-64 host backend given
  this session's dev machine is Apple Silicon; recommended (and user
  confirmed) `rustup target add x86_64-apple-darwin` + `cargo test
  --target x86_64-apple-darwin` for fast local iteration (Rosetta 2
  transparently translates a process's own *runtime-generated* machine
  code, not just its statically-linked instructions, so an mmap'd RX page
  this emitter writes executes correctly there), with real x86-64 CI
  (GitHub Actions `ubuntu-latest`) as the eventual authoritative check
  (not set up this phase -- local verification only).
  - **Real, structural gap found immediately on attempting the cross-
    compile**: `compiler.rs` wasn't actually arch-generic despite
    `emit::x86_64`'s stub claiming to "mirror aarch64::Asm's shape" --
    it directly imported `crate::selfjit::emit::aarch64` (hardcoding the
    concrete module, not the re-exported generic `Asm`/`Cond`), and
    leaned on AAPCS64's happenstance of using **the same register (X0)**
    for both a call's first argument and its return value via a single
    `aarch64_regs_x0()` helper used for both roles interchangeably.
    SysV64 (x86-64) does not share that property -- first argument is
    RDI, return value is RAX, genuinely different registers -- so that
    helper's assumption silently doesn't generalize. Fixed by splitting
    it into two distinct generic constants, `ARG0` and `RET`
    (`emit::<arch>::{ARG0,ARG1,ARG2,ARG3,ARG4,RET,EMU_PTR_SLOT,
    A_VAL_SLOT,B_VAL_SLOT,RESULT_SLOT}`, re-exported generically from
    `emit::mod`), identical on aarch64 (both still resolve to X0, zero
    behavior change there -- confirmed via a full native aarch64 rebuild
    and test run before touching anything else) but genuinely different
    on x86-64.
  - **Frame setup (`prologue`/`epilogue_return`) stayed genuinely
    arch-specific** rather than forced through one shape: AArch64 has no
    hardware call stack (an explicit link register, saved/restored like
    any other value) and no PUSH/POP; x86-64 has both, and PUSH/POP is
    the idiomatic way to save callee-saved registers there. Rather than
    invent a lowest-common-denominator abstraction spanning both (real
    risk to the already-verified, working aarch64 path for no benefit),
    these two functions are `#[cfg(target_arch = ...)]`-gated: aarch64's
    original SP-immediate-arithmetic-plus-explicit-link-register-save
    body is untouched; x86-64 gets a new PUSH/POP-based one (4 pushes
    leave RSP exactly as misaligned as it started, since 4×8=32 bytes is
    itself 16-aligned -- an extra `sub rsp,8` pad is needed before this
    function's own subsequent `call`s, undone by a matching `add rsp,8`
    in the epilogue before popping back in reverse order).
  - **`emit::x86_64` implemented from scratch**: hand-encoded REX-prefixed
    ModRM instructions for the full primitive set `compiler.rs` needs --
    `MOV`/`ADD`/`SUB`/`AND`/`OR`/`XOR`/`CMP` (`op r/m64,r64` shape),
    `IMUL`/`BSR` (reversed `op r64,r/m64` shape, two-byte `0F` opcodes),
    `DIV`/`IDIV` (fixed `RDX:RAX` dividend, not a 3-operand form --
    always clobbers RAX/RDX as scratch, safe since none of `compiler.rs`'s
    named slots are ever mapped there), `SHL`/`SHR`/`SAR` by `CL`
    specifically (x86's register-count shift forms, unlike AArch64's
    LSLV/LSRV/ASRV which take any register), `NEG` (synthesizes `0 - x`
    for the `XZR` sentinel `sub_reg`/`cmp_reg` special-case, since x86 has
    no literal zero register), `CALL r/m64`, `PUSH`/`POP`, and variable-
    length `Jcc rel32`/`JMP rel32` branch patching (a real difference from
    aarch64's fixed-4-byte-instruction `placeholder()`/`patch_b*` design:
    x86's `Jcc` is 6 bytes and `JMP` is 5, so `placeholder()` reserves a
    fixed 6-byte slot always, and `patch_b`'s 5-byte `JMP` pads with a
    trailing `NOP` to fill it).
  - **Register aliasing was the main correctness hazard**, since x86 ALU
    instructions are destructive 2-operand (`rd = rd OP rm`, no true
    3-operand form) but `compiler.rs`'s call sites sometimes pass the same
    physical register for two of the three logical operands (e.g.
    `PtrAdd`'s `add_reg(RESULT, A_VAL, RESULT)`, `rd == rm`). Handled via
    a general `binop_general` helper: `rd == rn` emits directly; `rd ==
    rm` on a commutative op swaps operands (no correctness issue, just
    algebra); `rd == rm` on the one non-commutative op that reaches this
    path (`sub_reg`) routes through a dedicated internal scratch register
    (`R15`, confirmed disjoint from every role `compiler.rs` is aware of)
    so the aliased operand's value survives being read. `msub_reg`
    (remainder via multiply-subtract, `rd = ra - rn*rm`) has the same
    hazard at its own real call site (`msub_reg(RESULT, RESULT, B_VAL,
    A_VAL)`, `rd == rn`) -- handled by computing `rn*rm` into RAX
    *before* touching `rd` at all.
  - **Two real encoding bugs caught by execution, not inspection** --
    exactly this module's own stated discipline: (1) `cmp_reg` didn't
    special-case the `XZR` sentinel (31) the way `sub_reg` already did --
    `LzCount`'s zero-input branch (`cmp_reg(A_VAL, XZR)`) silently
    compared against whatever real register (R15) `31`'s low 3 bits
    happened to alias instead of against 0, caught by
    `lzcount_matches_known_cases` failing with a wildly wrong result, not
    by re-reading the encoding. (2) `sub_imm`/`add_imm` were initially
    left as `todo!()` stubs on the (wrong) assumption that only aarch64's
    frame setup used them -- `LzCount`'s `63 - bsr(x)` adjustment calls
    `sub_imm` directly, and the same test caught the `todo!()` panic
    immediately. Both fixed; both primitives are now real, implemented
    encodings, documented as such (not "unused stubs") in the module doc.
  - **Verified end to end via Rosetta**: `emit::x86_64`'s own 8 new unit
    tests (mirroring aarch64.rs's `mov_imm64_add_and_ret_roundtrip`/
    `cmp_and_conditional_branch` pattern, plus dedicated aliasing/DIV/
    shift/CLZ/PUSH-POP cases), all of `selfjit::compiler::tests` (19
    tests, unchanged from the aarch64 suite -- same test code, different
    compiled backend), and the full `selfjit::differential` suite
    (including the previously-fixed `known_issue_cranelift_register_copy_
    divergence_at_0x10067e4` regression test) -- **25/25 passing** under
    `cargo test -p fission-emulator --target x86_64-apple-darwin --lib
    selfjit::`. The differential suite result is the most meaningful one:
    it compiles real, SLEIGH-decoded translation blocks from a real
    binary into real x86-64 host machine code via this brand-new emitter,
    executes that code (under Rosetta), and diffs the result against
    Cranelift byte-for-byte -- clean. Full `fission-emulator` lib test
    suite (59 tests, everything, not just `selfjit`) also 59/59 on this
    target, confirming the rest of the crate (including Cranelift's own
    JIT) cross-compiles and runs correctly too.
  - Native aarch64 re-validated unchanged throughout (not just at the
    end): `fission-emulator` nextest 92/99 (same 7 pre-existing failures),
    full workspace nextest 2175/2182, full workspace build clean,
    `golden_corpus_check.py check` clean.
  - Explicitly **not** claimed: equivalence to real x86-64 silicon
    verification (Rosetta 2 is a real, meaningful check -- it translates
    this process's own runtime-generated code, not just static
    instructions -- but isn't the same as running on actual Intel/AMD
    hardware or under a real Linux/Windows SysV64 host); CI on real
    x86-64 hardware; wiring `SelfJitCompiler` into `Emulator::new` as the
    active backend (still not done, still gated on full opcode/loop
    coverage, per this module's own stated bar).
- **`selfjit`: intra-instruction relative BRANCH/CBRANCH loops
  implemented (roadmap item 2), 2026-07-22.** Continuing the roadmap
  in order; this was the one remaining structural gap between `selfjit`
  and a straight-line-only compiler -- SLEIGH lowers some single guest
  instructions (the canonical example: `TZCNT`'s bit-scan) into p-code
  containing a genuine loop *within one instruction's own op list*, via a
  relative `CBranch`/`Branch` that jumps to another op in that same list,
  not to a different guest instruction. `compiler.rs` previously refused
  to compile any TB containing one (`bail!`, fail-safe, never silently
  wrong).
  - **Reused `crate::jit::compiler::remap_relative_branches` directly**
    (made `pub(crate)`, no logic duplicated): pure `PcodeOp`/`Varnode`
    manipulation with no Cranelift dependency, already fixed a real
    livelock bug on the Cranelift side (see that function's own doc,
    referenced repeatedly throughout this session) -- `compiler.rs` now
    flattens every `GuestInsn`'s ops into one TB-wide list (mirroring
    `crate::jit::compiler`'s own flattening loop exactly) and runs the
    same remap over it before compiling anything.
  - **Two-pass compilation to resolve intra-TB jumps**: unlike Cranelift
    (separate basic blocks per op, so a jump to any op is just a jump to
    its block, resolvable in one pass since Cranelift's IR doesn't need
    real addresses yet), this backend emits linear machine code where an
    op's real byte offset isn't known until it's actually compiled -- a
    *forward* relative branch's target doesn't exist yet when the branch
    itself is emitted. Solved the same way this file's existing
    placeholder/patch mechanism already handles same-op forward
    references (e.g. a comparison's own true/false arms): record each
    op's real offset as it's compiled (`op_offsets[idx]`), collect every
    intra-TB branch as a `(Label, Option<Cond>, target_flat_index)` in a
    `deferred` list instead of resolving immediately, then patch all of
    them in a second pass once compilation finishes and every offset is
    known -- correct uniformly for both forward and backward references,
    no direction-based special-casing needed.
  - **Livelock fuse ported too, not just the jump mechanism**: an
    intra-instruction loop needs the exact same protection real guest
    code does against never terminating under a bounded run --
    `emit_pcode_fuse_check` calls the same `jit_count_pcode` host callback
    `crate::jit::compiler` already uses (checked every op, not just inside
    loops, matching that file's own unconditional placement) and exits
    early with the TB's natural fallthrough PC if the emulator's
    `max_inst` budget is exhausted; `emit_insn_count` calls the paired
    `jit_count_insn` callback at each real guest instruction's first op,
    for correct instruction-count accounting. Verified with a test whose
    `CBranch` condition is hardcoded to always be taken -- genuinely
    infinite without the fuse, not just slow -- confirming the fuse
    actually terminates it (`max_inst = Some(1)`, checked the returned PC
    is the correct early-exit fallthrough) rather than merely trusting the
    reasoning; this test would hang the whole test process if the fuse
    didn't work, not just fail an assertion.
  - **Real correctness test, not just "it compiled"**: a hand-built
    single guest instruction whose own op list sums `3+2+1=6` via a
    backward relative `CBranch` looping while a counter is nonzero --
    checked against the known sum (`6`, not `3`, which a single pass
    would wrongly produce) and confirmed the TB still returns the correct
    natural fallthrough PC once the loop terminates.
  - Re-ran the differential harness against the existing corpus fixtures
    after this landed -- honest, unchanged result (`matched=8`/`2`
    respectively, `diverged=[]`, same as before): neither fixture happens
    to reach a TB with a real relative-branch loop, so this didn't surface
    a new matched TB by itself, but confirms nothing regressed and the
    new code path compiles real fixture TBs without error.
  - Validated on **both** host backends (aarch64 natively, x86-64 via
    Rosetta -- same verification method as roadmap item 3): `selfjit::*`
    21/21 (aarch64) and 27/27 (x86-64, +2 more from x86-64-only low-level
    emitter tests) passing, `fission-emulator` nextest 94/101 (+2 vs.
    previous baseline from the new tests, same 7 pre-existing unrelated
    failures), full workspace nextest 2177/2184 (same +2, zero
    regressions), full workspace build clean, `golden_corpus_check.py
    check` clean.
- **`selfjit`: narrow-negative-operand sign-extension bug fixed
  (`IntSLess`/`IntSLessEqual`/`IntSDiv`/`IntSRem`/`IntSRight`),
  2026-07-23.** User asked directly whether `selfjit` was still short of
  replacing Cranelift and confirmed to keep going; this was the most
  concretely-scoped item left in that gap list -- an already-documented,
  already-diagnosed bug (this module's own doc had flagged it since the
  differential-harness phase), not a new investigation, and the identical
  bug class already had a proven fix pattern from `crate::jit::compiler`
  (Cranelift) earlier this session.
  - `load_value` always zero-extended narrower-than-8-byte operands --
    correct for unsigned ops, wrong for ops whose result depends on the
    operand's actual sign: a negative 4-byte `-1` (`0xFFFFFFFF`) must
    sign-extend to a 64-bit `-1` (`0xFFFFFFFF_FFFFFFFF`), not stay a huge
    positive `0x00000000_FFFFFFFF`.
  - Fixed via two new helpers mirroring Cranelift's own `sign_extend_val!`/
    `load_vn_signed!` technique (shift the value into the top of the
    register, then back down arithmetically, filling with the sign bit):
    `sign_extend_in_place` (uses `TMP1` for the shift amount, deliberately
    not `B_VAL`, since callers sign-extend *both* operands of a binop and
    `B_VAL` may itself be the other operand being loaded) and
    `load_value_signed` (load then sign-extend). Applied at every affected
    site: `IntSDiv`/`IntSRem` (both operands, only when the opcode is the
    signed variant -- `IntDiv`/`IntRem` stay zero-extended/unsigned),
    `IntSRight` (only the value being shifted, *not* the shift count,
    which is a plain magnitude -- matches `crate::jit::compiler`'s own
    `IntSRight` arm's identical reasoning), `IntSLess`/`IntSLessEqual`
    (both operands, only for these two -- `IntEqual`/`IntNotEqual`/
    `IntLess`/`IntLessEqual` are equality/unsigned, unaffected). `IntSExt`
    was refactored to call `load_value_signed` directly too (it already
    had its own correct, independent copy of the same shift technique --
    DRY cleanup, not a behavior change, still covered by its own existing
    test).
  - New regression test, `signed_ops_on_narrow_negative_operand_are_
    correct`: 4-byte `-1`/`1`/`-8`/`3` operands through `IntSLess`,
    `IntSLessEqual`, `IntSDiv`, `IntSRem`, `IntSRight`, checked against
    the known correct signed results (e.g. `-8 / 3 == -2`, not the huge
    positive quotient the zero-extend bug would have produced).
  - Validated on both host backends: `selfjit::*` 22/22 (aarch64,
    +1 from the new regression test) and 28/28 (x86-64 via Rosetta, +1),
    `fission-emulator` nextest 95/102 (+1, same 7 pre-existing unrelated
    failures), full workspace nextest 2178/2185 (+1, zero regressions),
    full workspace build clean, `golden_corpus_check.py check` clean.
- **`selfjit`: truncation/shift-clamp gap resolved -- one confirmed as
  never a real bug, one fixed for real, 2026-07-23.** Continuing down the
  remaining-gap list from the "still short of replacing Cranelift"
  question. Before touching any code, verified empirically (via
  purpose-built probe tests, not just re-reading the old doc comment's
  reasoning) whether the two halves of this module's own documented
  "results aren't truncated, shift amounts aren't clamped" gap were
  actually observable bugs.
  - **Half 1 (arithmetic truncation): confirmed NOT a real bug.**
    `store_value` only ever writes `out.size` bytes, and this backend has
    no register caching across ops (every op's result round-trips through
    real register-space memory via `store_value`/`load_value` at *every*
    op boundary, unlike Cranelift's SSA values that can stay live across
    many ops) -- so an untruncated 64-bit intermediate is provably
    harmless: nothing ever reads it back at a wider size before the
    truncating write happens. Verified with a real test (4-byte multiply
    overflow, and shifts by an amount in `[width, 64)`), not just
    reasoning: all already came out correct. The doc comment was flagging
    a real theoretical property of the codegen that turns out not to
    matter given this specific architecture -- corrected to explain why,
    not just deleted.
  - **Half 2 (shift-amount clamping): confirmed a REAL bug, and a more
    general one than the old doc entry described.** The doc had only
    flagged "shift amounts >= 64" as the failure mode (AArch64/x86-64's
    own shift-by-register instructions mask the count mod 64). Testing
    revealed the actual failure condition is broader: *any* shift count
    whose `mod 64` residue undershoots the varnode's declared width is
    wrong, not just counts >= 64 -- e.g. a 4-byte value shifted by 74:
    p-code says `74 >= 32` so the result should be 0, but `74 mod 64 ==
    10`, which is *less than* 32, so the hardware-masked shift-by-10
    leaves real nonzero bits inside the very 4 bytes `store_value`
    actually writes back. The "truncation-on-write saves us" argument
    from Half 1 only holds for shift counts that stay `< 64`; it does not
    generalize to counts that wrap back below the declared width.
  - **Fix**: `IntLeft`/`IntRight`/`IntSRight` now explicitly compare the
    shift count against the varnode's own declared width (compile-time-
    known from `size`) at runtime via `cmp_reg` + a deferred conditional
    branch (the same if/else idiom the comparison ops already use), and
    short-circuit to `0` (or, for `IntSRight`, a sign-filled `-1`/`0` via
    `ASR by 63` on the already-sign-extended value -- no separate branch
    on the sign bit needed) rather than trusting the host shift
    instruction at all when the count is out of range.
  - Two new regression tests: one proving Half 1 is genuinely correct
    today (not "TODO, assumed fine"), one covering Half 2's fix across
    both failure shapes (exact multiples of 64 on a full-width value, and
    the more subtle `74 mod 64 < 32` narrow-width undershoot case).
  - Validated on both host backends: `selfjit::*` 24/24 (aarch64, +2) and
    30/30 (x86-64 via Rosetta, +2), `fission-emulator` nextest 97/104
    (+2, same 7 pre-existing unrelated failures), full workspace nextest
    2180/2187 (+2, zero regressions), full workspace build clean,
    `golden_corpus_check.py check` clean, differential harness re-run
    clean (unchanged `matched=8`, `diverged=[]`).
- **`selfjit`: all 18 `Float*` opcodes implemented, 2026-07-23.**
  Continuing opcode coverage down the remaining-gap list. The most
  mechanical, lowest-risk of the remaining gaps: `crate::jit::compiler`
  (Cranelift) already routes every `Float*` op through two pure host
  callbacks, `jit_float_binop(op, size, a, b) -> u64` (8 binops --
  arithmetic *and* comparison, the comparisons returning a plain 0/1, not
  a float bit pattern) and `jit_float_unop(op, in_size, out_size, a) ->
  u64` (10 unops, including the two width-converting ones,
  `FloatInt2Float`/`FloatFloat2Float`) -- neither takes `emu_ptr`, exactly
  the same pure-function shape `jit_int_flag` already used for `IntCarry`/
  `IntSCarry`/`IntSBorrow`. Since `selfjit` has no native SIMD/FP emitter
  primitives of its own on either host backend, there was no encoding
  work to do at all -- just the same call-and-dispatch shape already
  established, reusing `load_value`/`store_value`/`ARG0..ARG3`/`RET`
  exactly as `IntCarry` does, with the op's own discriminant (matching
  `crate::jit::float_ops::FloatBinOp`/`FloatUnOp`'s `#[repr(u32)]` values
  exactly) as the first argument instead of a `kind`.
  - Three new regression tests, checked against real `f64` arithmetic/math
    (not just "it ran"): all 8 binops (`3.5+2.25`, comparisons checked as
    plain 0/1), 7 of the 10 unops (`Neg`/`Abs`/`Sqrt`/`Nan`/`Ceil`/
    `Floor`/`Round`), and the 3 conversion-flavored ones separately
    (`FloatTrunc` float->int, `FloatInt2Float` int->float,
    `FloatFloat2Float` f64->f32 width narrowing).
  - `selfjit_supports` (the differential harness's opcode-coverage gate)
    updated to include all 18 -- re-ran the harness against the existing
    corpus fixtures: unchanged, clean (`matched=8`/`2`, `diverged=[]`),
    since neither fixture happens to use floating point, but confirms
    nothing regressed.
  - Validated on both host backends: `selfjit::*` 27/27 (aarch64, +3) and
    33/33 (x86-64 via Rosetta, +3), `fission-emulator` nextest 100/107
    (+3, same 7 pre-existing unrelated failures), full workspace nextest
    2183/2190 (+3, zero regressions), full workspace build clean,
    `golden_corpus_check.py check` clean.
- **`selfjit`: `Extract`/`Insert` implemented, 2026-07-23.** Continuing
  opcode coverage. Mechanical ports of `crate::jit::compiler`'s own arms,
  reusing the shift+mask shape `Piece`/`SubPiece` already established
  here rather than inventing a new one: `Extract` (`val >> offset_bits`,
  masked to `out.size`) and `Insert` (clear the destination's target bit
  range, then OR in the shifted, masked source). One simplification
  versus Cranelift's own arm: `load_value` already handles both a
  constant and a real register offset operand uniformly, so `Extract`
  doesn't need Cranelift's own constant-vs-dynamic bifurcation (that
  split exists there for Cranelift IR-construction reasons that don't
  apply to this backend's call-per-operand design). `Insert`'s
  position/size stay compile-time-constant-only, matching Cranelift's own
  arm exactly -- real p-code `INSERT` always encodes both as immediates,
  so this isn't cutting a real corner.
  - New regression test with hand-computed bit slices: `Extract` both
    with and without an explicit offset operand, `Insert` at a non-zero
    bit position -- checked against known values (`0x1122334455667788`
    extracted at bit-offset 16 -> `0x5566`; inserting `0xAB` at bit
    position 8 into an all-ones 8-byte destination -> exactly
    `0xFFFFFFFFFFFFABFF`).
  - `selfjit_supports` updated; re-ran the differential harness against
    existing corpus fixtures -- unchanged and clean (neither fixture's
    reachable TBs happen to use `Extract`/`Insert`, but confirms nothing
    regressed).
  - Validated on both host backends: `selfjit::*` 28/28 (aarch64, +1) and
    34/34 (x86-64 via Rosetta, +1), `fission-emulator` nextest 101/108
    (+1, same 7 pre-existing unrelated failures), full workspace nextest
    2184/2191 (+1, zero regressions), full workspace build clean,
    `golden_corpus_check.py check` clean.
- **`selfjit`: `Call`/`CallInd`/`BranchInd`/`Return`/`MultiEqual`/
  `Indirect` implemented -- both real-corpus differential fixtures now
  replay with zero unsupported-opcode skips, 2026-07-23.** Continuing
  opcode coverage. These turned out far simpler than their names
  suggested: `Call`'s destination is always a resolved absolute address
  (never an intra-instruction relative delta the way `Branch`/`CBranch`'s
  can be), so it needed no `remap_relative_branches` involvement at all --
  just the same "compute an address, end the compiled function there"
  shape `Branch`'s absolute-address case already had.
  `CallInd`/`BranchInd`/`Return` share one arm (load the target from a
  varnode instead of encoding it directly, then the same end-the-function
  shape). `MultiEqual`/`Indirect` are plain passthroughs even in
  Cranelift's own arm -- this is raw, non-SSA-optimized p-code, not a
  real phi-merge needing multiple live predecessors resolved.
  `CallOther` (Ghidra's generic HLE/pseudo-op mechanism -- syscalls,
  segment-register reads) is explicitly *not* attempted here: its host
  callback needs a real `*const u64` argument buffer, which needs a
  stack-slot allocator this backend doesn't have -- the same gap already
  tracked for `Load`/`Store`'s >8-byte path, worth doing once rather than
  twice.
  - New regression tests: `Call`/`Return` checked by bypassing
    `compile_and_run`'s own hardcoded "returns to the natural fallthrough
    PC" assertion (these two, unlike every other op this file compiles,
    legitimately end the TB at a *different* address) and checking the
    real target directly; `MultiEqual` checked as a plain passthrough.
  - **Real, immediate payoff from `selfjit_supports` picking these up**:
    re-ran the differential harness against both existing real-corpus
    fixtures. The ELF-entry-point walk went from `matched=8,
    skipped_unsupported=2` (both skips were `Call`) to `matched=10,
    skipped_unsupported=0` -- every reachable TB now matches. The
    `checksum` loop fixture went from `matched=2, skipped=1` (`Return`)
    to `matched=3, skipped=0`. Both fixtures are now **fully clean** with
    no remaining opcode-coverage gaps at all -- a real milestone for this
    differential-testing effort, not just an incremental opcode count.
    Also caught and fixed a genuinely stale test artifact along the way:
    `selfjit_matches_cranelift_on_real_checksum_loop`'s own assertion
    (`skipped_unsupported_opcode > 0`) had been left unchanged since
    *before* `IntCarry`/`PopCount` landed several phases ago -- it was
    already asserting the wrong thing even before today's change, just
    hadn't been exercised because `Return` kept the skip count nonzero by
    coincidence. Rewrote the doc comment and assertion to reflect the
    now-fully-clean state honestly.
  - Validated on both host backends: `selfjit::*` 30/30 (aarch64, +2) and
    36/36 (x86-64 via Rosetta, +2), `fission-emulator` nextest 103/110
    (+2, same 7 pre-existing unrelated failures), full workspace nextest
    2186/2193 (+2, zero regressions), full workspace build clean,
    `golden_corpus_check.py check` clean.
- **`selfjit`: `SegmentOp` implemented; differential harness widened past
  its two hand-picked fixtures to a 16-binary corpus sweep, 2026-07-23.**
  `SegmentOp` (simplified to base + offset, matching `crate::jit::
  compiler`'s own arm exactly) was the last small mechanical opcode left
  on the list.
  - **Widened `selfjit::differential` to sweep all 16 binaries
    `scripts/quality/golden_corpus_check.py`'s own `DEFAULT_BINARIES`
    uses** (8 function families x {gcc_O0, gcc_O2}) rather than staying
    at the two hand-picked fixtures that had already found two real bugs
    (the Cranelift `ensure_var!` cache-key bug, the `SubPiece` opcode
    gap) -- widening coverage past those two is worth doing for its own
    sake. New test collects every divergence across all 16 before
    panicking (not stopping at the first), so one run reports the full
    picture; errors from `run_differential` itself are reported but don't
    fail the test, matching this harness's existing "skips/errors are
    reported, not failures" philosophy.
  - **Result: clean across all 16**, no divergences found. **Honest
    caveat, documented rather than glossed over**: every binary reports
    exactly `matched=4` -- all 16 hit the same wall after their shared
    CRT startup path (same toolchain, same libc init sequence), not each
    family's actual logic (`crypto`'s real hashing, `math`'s real
    arithmetic, etc.). Still a genuine addition, not a redundant rerun --
    real, independently-compiled machine code and memory content per
    binary, not the same bytes 16 times -- but reaching deeper (each
    family's real `main` or a named function) needs per-binary symbol-
    address resolution, a separate undertaking not attempted here.
  - Validated on both host backends: `selfjit::*` 32/32 (aarch64, +1) and
    38/38 (x86-64 via Rosetta, +1 -- this one noticeably slower under
    Rosetta translation, ~126s for the full module vs. aarch64's ~46s,
    expected given it now runs 16 real binaries' worth of TB compilation
    through both JIT backends on emulated silicon), `fission-emulator`
    nextest 105/112 (+1, same 7 pre-existing unrelated failures), full
    workspace nextest 2188/2195 (+1, zero regressions), full workspace
    build clean, `golden_corpus_check.py check` clean.
- **`selfjit`: fixed per-TB scratch buffer added, unblocking the >8-byte
  `Load`/`Store` path, 2026-07-23.** User asked to continue with the
  stack-slot allocator and deeper corpus coverage. The allocator: a
  generic, cross-arch mechanism, not something bolted onto `Load`/`Store`
  specifically -- reusable by any future opcode that needs a real,
  addressable host-memory buffer (`CallOther`'s own argument marshaling
  will want the same buffer, once it also gets a direct-store primitive
  this phase doesn't add -- see below).
  - **Design**: a fixed `SCRATCH_BUF_BYTES = 64` region reserved in every
    compiled TB's own prologue (not a per-TB-sized allocator computed from
    a first pass over the ops -- this backend's whole design already
    trades "correct and simple" for "fast" everywhere else, so a small
    always-reserved pool fits that same bar). `scratch_buf_addr(dst)`
    computes its address in one instruction on both arches
    (`ADD dst, SP, #offset`) via the already-existing, already-tested
    `add_imm` primitive -- no new emitter primitive needed, just a new
    generic `SP` role constant (`emit::aarch64::SP`/`emit::x86_64::SP`,
    re-exported like `ARG0`/`RET`). One real, non-obvious wrinkle
    documented at the constant itself: AArch64's register 31 is context-
    dependent -- `ADD`/`SUB` *immediate* forms (what `add_imm`/`sub_imm`
    emit) treat it as SP, but `mov_reg`'s `ORR`-based alias would read it
    as the zero register (XZR) instead -- `SP` is only ever meant to be
    passed through `add_imm`/`sub_imm`, documented explicitly so a future
    caller doesn't reach for `mov_reg` by habit and silently compute from
    0.
  - **Frame layout extended on both arches** to reserve the buffer
    alongside the existing named-register save area: AArch64's
    `FRAME_BYTES` grows from 48 to 112 (both individually 16-aligned, so
    no extra padding needed; buffer starts at SP+48). x86-64's prologue's
    existing `sub rsp, 8` alignment pad grows to `sub rsp, 72` (72 mod 16
    == 8, the same residue the original 8-byte pad had, so 16-alignment
    for this function's own subsequent `call`s is preserved; buffer
    starts at SP+0, right at the top of the newly reserved region).
  - **Wide `Load`/`Store` wired up**: matches `crate::jit::compiler`'s own
    shape exactly -- a plain two-call byte copy through the scratch
    buffer (`jit_read_bytes` then `jit_write_bytes` for `Load`, the same
    pair in the same order for `Store`), never a register-sized value.
    Kept one Cranelift parity quirk deliberately rather than "fixing" it
    unilaterally: a `>8`-byte *constant* `Store` value leaves the scratch
    buffer unpopulated on both backends (real p-code essentially never
    encodes a >8-byte compile-time constant for a Store's value operand,
    so this is unreachable in practice, not a live gap). A value wider
    than the 64-byte buffer still fails loudly (`bail!`), never silently
    truncates -- the old `wide_load_and_store_fail_loudly_not_silently`
    test (which asserted 16-byte Load/Store *must* fail) was replaced
    with a real 16-byte round-trip test plus a new test confirming the
    *actual* remaining limit (`SCRATCH_BUF_BYTES + 8`) still fails loudly.
  - **`CallOther` explicitly not attempted this phase**, and the reason
    is now precisely characterized rather than just "needs an allocator":
    its host callback needs its variadic arguments *written* into a
    `*const u64` buffer directly from native code first (Cranelift does
    this with a plain `stack_store` per argument); this file has no
    "store a register to `[scratch_addr + offset]`" primitive yet
    (`str_imm` is aarch64-only, not part of the generic `Asm` shape other
    opcodes use) -- so `CallOther` needs that additional primitive on top
    of the buffer this phase adds, not just the buffer itself.
  - `selfjit_supports` updated (Load/Store gated on `SCRATCH_BUF_BYTES`
    now, not a flat 8); re-ran both hand-picked differential fixtures and
    the 16-binary sweep -- unchanged, still clean (none of them happen to
    reach a >8-byte Load/Store in their walked TBs, but confirms the new
    frame layout doesn't break anything for every *other* opcode either,
    since literally every compiled TB now goes through the larger frame).
  - Validated on both host backends: `selfjit::*` 33/33 (aarch64, +1) and
    39/39 (x86-64 via Rosetta, +1), `fission-emulator` nextest 106/113
    (+2, same 7 pre-existing unrelated failures), full workspace nextest
    2189/2196 (+2, zero regressions), full workspace build clean,
    `golden_corpus_check.py check` clean.
- **`selfjit`: deeper real-corpus differential coverage -- walks each
  binary's own `main`, not just its raw entry point, 2026-07-23.** User
  asked to continue with deeper corpus coverage specifically. The
  existing 16-binary sweep's own honest caveat (documented in its own
  phase's entry above) was that every binary hit the exact same wall
  after shared CRT startup, never reaching each family's actual logic.
  - **New test walks from `main`**, addresses found via `fission_cli list
    <binary> --json` (the same discovery method the `checksum`-loop
    fixture used for one function, back in an earlier phase) and
    hardcoded, not resolved at test-run time -- keeps this test's runtime
    cost and dependencies fixed, matching every other test in this
    module (no shelling out to a CLI binary, no assuming it's already
    built).
  - **First run used a 60-TB-per-binary budget and found something real
    worth knowing, even though it never diverged**: reaching real
    family logic multiplies `run_differential`'s own per-TB cost
    dramatically -- it reconstructs a full `Emulator` (SLEIGH frontend
    included) from scratch for *every* differential-checked TB, not once
    per binary, an existing inefficiency in the harness's own design
    (not something this phase introduced or fixes). At a 60-TB budget,
    several binaries (`crypto_gcc_O0`/`O2`, `data_structures_gcc_O0`,
    `math_gcc_O0`/`O2`) hit the full budget with `matched=60,
    diverged=[]` -- genuinely deep, clean coverage of real hashing/
    arithmetic logic -- but the full 16-binary run took well over 10
    minutes, confirmed via direct process monitoring (not assumed) to be
    real, steady progress rather than a hang.
  - **Tuned down to a 15-TB budget for the version actually committed**:
    reaching `main` at all already exercises real family-specific logic
    (unlike the shallow entry-point sweep, where *no* depth reaches past
    CRT startup) even at a shallower walk, so the marginal coverage value
    of the full 60-TB depth didn't justify a multi-minute test in every
    routine `cargo test`/`cargo nextest run`. The tuned version still
    took ~89s (nextest flags it `SLOW`, not a failure) -- an accepted,
    deliberate cost for this level of real-world coverage, not something
    to optimize away by cutting it further.
  - **Result: clean across all 16 at both budgets tested** (60-TB
    confirmed for the 5 binaries that reached it before being re-tuned;
    15-TB confirmed for all 16) -- no divergences found reaching real
    per-family logic, a meaningfully stronger signal than the shallow
    sweep's CRT-only coverage.
  - Validated on both host backends: `selfjit::*` 34/34 (aarch64, +1) and
    40/40 (x86-64 via Rosetta, +1, ~305s given Rosetta translation
    overhead on top of the test's own real cost), `fission-emulator`
    nextest 107/114 (+1, same 7 pre-existing unrelated failures -- full
    workspace nextest at this point also showed a large, separate batch
    of `fission-pcode` structuring-test failures from unrelated,
    concurrently-merged work (a different SESE-structuring effort, not
    part of this session) -- confirmed unrelated by construction, since
    this phase's changes don't touch `fission-pcode` at all), full
    workspace build clean, `golden_corpus_check.py check` clean.
