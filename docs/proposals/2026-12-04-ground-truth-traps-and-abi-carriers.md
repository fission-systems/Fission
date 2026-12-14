# Ground-truth divide traps and ABI return carriers

## 1. Baseline row anchor

These are focused x86-64 Linux ELF probes for verifier correctness. Fission's
emulator ran the guest binaries. The build under test was the V2 candidate,
commit `10e385dd1b24e59259280daef01d3e25f10c399e`, CLI SHA-256
`ac158e3215ca879c47238a6f2d3a3529a7d6bb05b6a1d6872a2c9176ebe229e0`.
The earlier reference build `581466d57` reproduced the divide issue.

| Probe | Source or instruction | Observed result |
| --- | --- | --- |
| Integer divide | `mov eax,edi; cdq; idiv esi; ret` | `fission_cli call --arg 42 --arg 0` returned 0. The same call with divisor 6 returned 7. A separate eight-run ground-truth probe checked seven runs. |
| SSE return | `volatile double fp_value = 1.25; double return_sse(void) { return fp_value; }` | Clang emitted `movsd fp_value(%rip), %xmm0; ret`. The verifier compared the tree's 64-bit representation of 1.25 with sampled RAX values (0, -1, 1) and reported three divergences. |
| x87 return | `volatile long double x87_value = 1.75L; long double return_x87(void) { return x87_value; }` | Clang emitted `fldt x87_value(%rip); ret`. The printed `long double` function had a bare return. Ground truth reported 8/8 agreement. |
| Integer control | `volatile unsigned int int_value = 7; unsigned int return_integer(void) { return int_value; }` | Clang emitted `movl int_value(%rip), %eax; ret`. Ground truth reported 8/8 agreement. |

Compile the return probes with
`clang --target=x86_64-unknown-linux-gnu -fuse-ld=lld -nostdlib -static -O2 -g -Wl,-e,return_integer returns.c -o returns.elf`.
Use `llvm-nm` to resolve the three addresses and run
`fission_cli verify returns.elf --addr <address> --tier ground-truth --runs 8 --json`.

## 2. Owner proof

**SLEIGH and emulator.** The x86 SLEIGH DIV and IDIV constructors extend the
divisor and execute raw p-code division and remainder without a zero-divisor
edge. The emulator assigns zero for a zero divisor in both the `u64` and
wide p-code paths. The ground-truth comparator has a specific exception for
an arithmetic trap in the tree because the machine run supplies no matching
trap. The exception needs an ISA-proven machine event before it can change.
The Intel instruction reference requires #DE for zero divisors and quotient
overflow. RISC-V's spec requires values for zero divisors, and its SLEIGH
constructors explicitly generate those values before the raw division.
[References](https://cdrdv2-public.intel.com/782156/325383-sdm-vol-2abcd.pdf#page=125)
[RISC-V M extension](https://docs.riscv.org/reference/isa/v20240411/unpriv/m-st-ext.html)

**ABI-to-verifier boundary.** The optimizer already receives ABI exit
live-outs. Ground truth reads a single integer register in both plain and
stubbed call paths. The printed HIR can carry a source return type name from
debug information while its computational type remains an integer or unknown.
The two probes establish that checking the latter type alone admits a wrong
register and a missing value. The carrier that the machine writes must
reach the verifier as typed evidence.

**Existing coverage.** The verifier compares observable writes made by the
function, including bounded objects reached through output pointers. Tests
in `ground_truth_admissibility.rs` cover an aliased output pointer and a
wrong store into an escaped frame object. Effects inside stubbed callees
need independent contracts. Ground truth already honors ordered sparse
`ParamIndex` values. Complete unique permutations can use the same ABI
indices. Mixed, duplicate and absent origins still need a policy before
they can support a stronger assurance claim.

## 3. Generality and invariants

- Architected division faults are explicit outcomes of the instruction.
  Publish the cause and faulting instruction before destination registers
  change. Keep the divide model in the ISA specification and preserve
  defined nontrapping zero-divisor behavior.
- Derive call entry slots and the ordered return carriers from the resolved
  ABI for the function. Carry class, width, extension, and confidence across
  the typed decompiler-to-verifier boundary. Read and compare those machine
  values, including >64-bit payloads. A required carrier with no model or a
  missing observation yields an explicit non-passing verdict.
- For modeled floating-point returns, compare observable bits under a
  documented format and NaN policy. Define x87 stack position and padding
  separately from storage bytes. A missing return from a declared
  non-void function must remain distinguishable from a void return.
- For ambiguous entry bindings, use known carrier evidence where an
  assignment is unique. Otherwise explain the unresolved binding before
  claiming equivalence.

## 4. Risk and ownership

Two contract decisions remain. The x86 lift must represent conditional #DE
in a way that preserves the non-faulting lift and is consumable by
decompilation and emulation. The typed result contract must carry enough
information to compare multi-register and x87 returns without duplicating
ABI resolution. Model unhandled guest exceptions separately from OS-level
signal and exception delivery.

Keep `fission-sleigh` and its specification as the instruction owner,
`fission-emulator` as the execution owner, and `fission-dir` as the checked
observation owner. The interim verifier rejects explicit floating-point
declarations where the integer-only harness cannot check them. A future
implementation must check both supported carriers and failures in carrier
resolution. It must report whether caller slot ambiguities are absent or
have prevented a comparison.

## 5. Validation matrix

| Check | Expected evidence |
| --- | --- |
| x86 DIV/IDIV fixture on each operand width | Zero divisor, quotient overflow and ordinary quotient/remainder have the expected distinct outcomes. Faults preserve result registers. |
| Cross-ISA divide controls | AArch64 and RISC-V retain their specified values for zero divisors. |
| SLEIGH recompile and raw p-code review | Recompile the checked-in x86 overlays byte-for-byte from the edited source, audit every intended difference and run the native compiler parity gate. |
| ABI return fixtures | Correct SSE and x87 returns agree, a changed or missing return diverges, and unresolved carriers are explicitly unavailable. Include an integer control and NaN/signed-zero cases. |
| Pointer and argument fixtures | Preserve observed output-pointer stores, sparse integer-passed parameters, register-slot permutations, and the existing unsupported paths for ambiguous evidence. |
| Full verification regressions | Run affected crate tests, compare every changed gate row with checked counts, and run the 13-fixture mutation baseline on both builds. |

## 6. AI review and firewall

The reproductions use small stand-alone fixtures. No external or cross-model
review was used.

## 7. Review notes

The design uses instruction and ABI contracts independent of fixture names
or addresses. The reproduction demonstrates false assurance and incorrect
comparison on a real ABI. Candidate changes still need measured gate
evidence before any claim of broader correctness.
