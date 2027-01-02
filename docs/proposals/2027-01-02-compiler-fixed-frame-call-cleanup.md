# Fixed-frame addresses across calls with known stack cleanup

## 1. Baseline row

At 9f19be2a3 run `fission_cli verify crates/fission-dir/fixtures/multi_arch_core_i686_o2.elf --addr 0x112b0 --tier ground-truth --runs 64 --json`.
The O2 entry function has 64/64 Suspect runs. For inputs (0, 0) the fourth
call receives 0xffffdecc on the machine and 0xffffdeb4 in HIR. Its modeled
return agrees. The pointer argument differs by 24 bytes.

## 2. Owner proof

Raw p-code correctly computes the frame pointer plus −16 and pushes the
result through a register copy. PreHIR already takes the address of
`local_2c`, also the destination of the outgoing store. The exported slot is
CFA−48. Saving the frame pointer and pushing the return address put the
actual object at CFA−24.

The fixed-frame analysis in the p-code builder rejects all calls where
the convention permits a callee pop. This disables the existing backing
for escaped objects. The block walker already consumes the callee's
return stack delta. Separate base-relative offsets can then collide
when only scalar slots remain. Investigate that first loss of evidence.

## 3. Invariant and generality

For a recognized return-address push, the store sees the transient stack
pointer, the call reads the pre-push pointer and the successor adds only
the bytes the callee releases beyond its return address. Use the same
body evidence as the block walker. Unknown cleanup and conflicting joins
must still decline. No name, address, target tuple or ISA branch.

An independent i686 C program built with frame pointers, debug information
and separate callees passes a local after another call, passes an interior
array element and passes one local twice. At O1 (0x4010c0, 0x401100,
0x401140) and Os (0x4010b4, 0x4010ef, 0x40112c) each is Suspect on 64/64
runs. The first pointer is four bytes too high in each case.

## 4. Risks and ownership

Extend the existing fixed-frame propagation and reuse the call cleanup
fact. Preserve the get-PC rule, caller-clean ABIs, checked arithmetic and
conservative unknowns. Frame backing can change unrelated scalar bindings.
Do not invent object extents or relax the verifier. No new dependencies,
passes or telemetry.

## 5. Validation matrix

- Exercise plain returns, callee argument cleanup, missing evidence and
  call-site coordinates with synthetic p-code.
- Run the real fixture regression in fission-dir and the fission-pcode suite.
- Repeat the ground-truth comparisons, inspect PreHIR and compare verify
  gate coverage and baseline. Require no lost equivalent results.
- Run formatting, owner and pass checks, Clippy and paired frozen M2
  samples. Samples only detect output and failure changes.

## 6. Review firewall

No external model consulted. The separate C callers and synthetic p-code
exercise the rule independently of the repository fixture.

## 7. Review notes

Check the production diff for shared ownership, unproven effects and
row-specific guards. No benchmark quality claim.

## Measured result

The fixture regression evaluates the last call in both trees at two
different CFAs. Without the change it observes 65488 instead of 65512 at
CFA 65536. With the change both trees pass CFA−24 and preserve the other
two arguments. The printed expression is eight bytes into the fixed
frame at CFA−32. The outgoing argument store remains at CFA−48.

In the 496-function gate this one function moves from Suspect to
Inconclusive (3/64 checked). There are no new divergences or lost
equivalent results. The inferred object extent leaves 61 runs undecided.
The binary's DWARF declares an int but supplies a constant value for
the local, with no independent stack location. The verifier is unchanged.

In a separate check, compile each emitted caller with Clang C11 for
i686 at O0 and O2 with wrapping arithmetic and link the other functions
from a separate translation unit. Run the original and both rebuilds with
`fission_cli call` for 64 pairs per function. For i from 0 through 63
use a = i − 32 and b = ((29i + 17) mod 83) − 41. The entry function and
the O1 independent callers passing a local and an interior element match
their integer models in all 576 executions. The return alone does not
prove the pointer address.

A repeated-address caller still emits stack register arithmetic. The O0
probe also exposes a separate incorrect argument to an earlier call.
These cases remain open.
