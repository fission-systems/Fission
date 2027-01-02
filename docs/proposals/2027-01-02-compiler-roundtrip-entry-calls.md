# Entry formals and computed calls on a native round trip

## Baseline row anchor

At `121aa8e8a`, compile two C functions with the native backend and link
with `ld.lld --no-relax -Ttext=0x400000 -e calc`. On AArch64 and RV64I,
`calc` at 0x400000 reads two argument registers but prints `calc(void)`.
The emitted text fails strict compilation on x0 or a0 despite 64/64
ground-truth agreement per target. Moving only the ELF entry to signed_shift
at 0x400104 moves the defect too.

Recompiling signed_shift on RV64I produces an indirect call at 0x40007c.
PreHIR calls a constant through an opaque pointer (4194520), with 0/64
checked. In a second program, compiled by clang for RV64I at O0 and O2,
mix (entry) calls scale through an opaque constant and apply calls scale
without an origin. Both check 0/32 at both levels. A real function-pointer
call in the same program is the negative control.

## Owner proof

PreviewBuilder clears register aliases solely on the image entry address.
The loader also has an exact exported code symbol with extent and the
lifted body returns. The same body recovers formals away from the entry.
For calls the existing branch evaluator handles the masked address
`(base + displacement) & ~1`, but the scalar call folder rejects it.
Later, deindirect rebuilds a call with no instruction origin.

## Generality and invariant

Retain ordinary ABI read-before-write inference at a separately evidenced
returning exported function, keeping startup suppression for bare entries,
probes and imports. Recover a computed target only from exact width-bounded
constant dataflow at the use, with a known callee identity. Never interpret
a dynamic pointer or a load as a constant address. Use the same identity for
argument recovery. Renaming a call preserves its instruction and sequence.

## Risk and ownership

Use the existing loader index, dominance, scalar folding, ABI and callee
facts. No new pass, dependency, telemetry or ISA-specific branches. A known
target does not prove a secondary return register or a callee prototype.
Keep verification limitations visible, especially when calls are stubbed.

## Validation matrix

- Synthetic returning export vs startup, masked constant vs dynamic target,
  retained origin through normalization, with tests failing before changes.
- Run fission-pcode and fission-midend-normalize tests, check, lint and format.
- Repeat cache-disabled decomp, strict compilation, emulator calls and
  ground-truth checks on both programs. Compare the frozen M2 Go and C
  sample outputs and failure categories against the clean baseline.

## Callee summary coverage

The first build recovered the target, but O0 mix and apply both still
passed two values to a one-parameter scale. Callee summary discovery only
visits direct calls and jumps. Use the same bounded straight-line proof for
summary discovery, cache dependencies and lowering, so a call gets the
existing callee evidence even when its opcode is indirect. Check partial
overwrites, calls and conditional writes as barriers.

## Dynamic carrier control

In the O0 indirect function (0x5000b0) and a separate pair of callback
wrappers (0x600000 and the following function), a pointer in the second
argument register is passed again as a second argument. At O2 the pointer
is in the third register and the one-argument prefix is correct. Extend
the existing carrier exclusion through the call instruction's own
alignment mask and zero displacement only. An offset or an intervening
register write must not exclude a live argument. Do not promote the
dynamic pointer to a direct callee.

## Whole-program arity

The raw call-arity pre-analysis sees an additional staged register in O0
mix and apply. After target recovery the project definition is widened
to two arguments while normalized calls use one. Clang rejects both
sites. For newly resolved masked calls, respect locked callee arity
before seeding fixed-width hints. Retain direct evidence and avoid
promoting guesses to proof. Check project translation units at O0 and O2.

## Local results

- The two native cases on each architecture can be recompiled together by
  Fission. Original and rebuilt machine code agree with the integer model
  on 64 input pairs per case in the emulator. Source verification proves
  signed_shift on both. For calc it reports parameter_type_mismatch
  (the inferred parameters are signed).
- RV64I mix and apply go from 0/64 checked to 64/64 each at O0 and O2.
  These are synthetic call models. Independently, clang C11 builds all
  six project units (previously zero). The rebuilt mix, apply and dynamic
  callback wrapper agree with the originals and a scalar oracle on 16
  inputs each at both levels via Fission's emulator. Unknown prototypes
  still warn in clang. The strict Fission C frontend does not accept those
  function-pointer casts or the individual inferred extern declarations.
- Re-decompiling the rebuilt RV64I objects exposes the private divmod
  helper's second result. Its address and inputs are recovered, but the
  caller reads the old argument in place of the remainder. Ground-truth
  verification diverges on 3 of 7 checked runs for calc and 3 of 12 for
  signed_shift (64 planned each). AArch64 checks 64/64 each. Multi-result
  call bindings remain open. No overall equivalence claim.

## Follow-up on stack arguments and the final call result

At 2b18b124a the verify gate finds two newly checkable divergences.
In the multi_arch_calls O2 fixtures, RV32 0x11188 and RV64 0x100120c
both drop the last two of ten arguments and emit a bare return. Both
diverge on the first three of 64 planned runs. An independent O1 RV64I
relay at 0x500030 returning the sum of ten arguments spaced by two
reproduces both omissions.

The call-store fallback reads only literal offsets, even when the
instruction copies its literal into a temporary before adding the stack
pointer. Resolve the displacement at the add and keep the ABI slot,
saved-register and contiguous-prefix checks. A caller with a declared
integer return can forward the live primary call binding through a
control-only return even when no explicit instruction writes that
register. Require the binding to reach the return without a clobber.
Check repeated temporaries, a void control, both gate fixtures, the O1
relay, the builder suite and both frozen samples.

After the fix all three wrappers pass ten arguments and return the
callee's value. Ground-truth is inconclusive on each (0/64 checked).
The call observer captures eight registers and cannot compare the stack
slots. No verifier or baseline changes were made.

As an independent check, compile each rendered wrapper with Clang C11
at O0 and O2, linking the original callee source separately, without
relaxation. Run the original ELF and both rebuilt versions in Fission's
emulator for x from -32 through 31. Compare the low 32 bits to
55x + 330 for each weighted-sum fixture and 10x + 90 for the relay.
All nine binaries match on all 64 inputs each. Clang warns about the
inferred unprototyped calls on RV64. These comparisons exercise the
machine ABI, without establishing C prototype compatibility.

The [scalar helper follow-up](2027-01-02-compiler-scalar-division-helpers.md)
also addresses the earlier second-round RV64I result for new objects.

The same result-binding rule repairs the bare return at LoongArch64
0x10103c0. The ten arguments were already present there. The gate moves
from three divergences in three checks to inconclusive (0/64) on the
unobserved stack slots, so its old divergence entry is removed. The
original and O0 and O2 rebuilds each match 55x + 330 on all 64 inputs
under the same independent emulator check.
