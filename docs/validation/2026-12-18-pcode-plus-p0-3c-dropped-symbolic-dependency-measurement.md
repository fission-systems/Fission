# P-code+ P0-3c: measuring dropped symbolic dependencies

Status: measurement, plus one counter refinement. No behaviour change: the drop is still counted
and not prevented. Everything below is measured locally (4-core container, `quick-release`
`fission_cli`, `sandbox --json`) unless marked otherwise.

## Question

P0-3a made the emulator count a `CALLOTHER` that ran with a symbolic or tainted argument
(`metrics.shadow_dependencies_dropped`): the userop's concrete answer is written and no shadow
model relates it to its arguments, so the symbolic/taint dependency stops there. Before choosing
between **fail**, **havoc** (a fresh unconstrained symbol) and **model it**: how often does this
happen in real symbolic runs, and what does it cost?

## Counter refinement

A supervisor call (`syscall`, `svc`, ...) names no operands: its arguments are registers the
p-code never mentions, so the P0-3a counter could not see them. It now also counts a supervisor
call whose ABI registers (number and six arguments) carried a shadow, under
`"<name> [registers] nr=<raw syscall number>"`. That is an upper bound (the handler may read
fewer than six). Unit test with a negative control: `syscall_with_a_symbolic_argument_register_is_counted_separately`
(removing the branch fails it).

## Subjects and runs

74 `sandbox` runs: 12 subjects x {`--sym-explore --sym-max-steps 256`, `--taint`} x 3 stdin strings
(the concolic fixture: 1). Stdin is the symbolic/tainted source in both modes. Address space capped
at 6 GB per run. Metrics are global across an exploration (`ConcolicPathState` leaves `metrics`
on the host emulator), so a count is events over all replays, not distinct sites.

- Committed fixtures: `x64_concolic_branch_sys`, `x64_binary_stdin_sys`, `x64_static_printf_malloc`,
  `compress_o2_stripped` (ncompress 4.2.4, real code), `linux_x64_hello_sys`.
- Probes I wrote (static glibc, `gcc -static -O2`, read stdin and process it): string functions,
  `strtol`/`snprintf`, `qsort`, FNV+CRC loops, `strtod`/`sqrt`, and three SSE probes
  (`pcmpistri`/AES-NI/`pshufb`...). These are **hand-written probes, not a corpus**: they say what
  can happen, not how often it happens in the wild. No FreshBench or whole-corpus run.

## Results

| What was dropped | Runs where seen | Which runs |
|---|---:|---|
| operand of an **answered** userop (`pshufb`, `pmaddubsw`, `pmulld`, `psadbw`, `pmovzxbw`) | 6 of 6 | the SSE probe that only uses answered userops, both modes |
| operand of an **unanswered** userop (`pcmpistri`) | 6 of 6 completed (the `sym` runs) | the two probes that use it: `sym` stops with `reasons: run_error`; the 6 `taint` runs exit 1 with `unanswered userop` before any report (fail-closed, as P0-2a intends) |
| syscall ABI registers, all `exit` / `exit_group` (`nr=60`, `nr=231`) | 14 of 62 completed runs | exit status derived from the input; the syscall never returns |
| anything else | 0 | every other fixture and probe |

62 of 74 runs completed. Of the 12 that did not, 6 are the intended `Fail` stops above and **6 are
memory aborts** (two probes, `sym`, 3 inputs each: `memory allocation of 56 bytes failed` within
about 5 s at the 6 GB cap). Unrelated to this change: a plain-C variant with four symbolic bytes
aborts the same way even at `--sym-max-steps 2`. It is reported here as a separate unbounded-resource
finding; its cause was not investigated.

Natural libc code did not trigger an explicit-operand drop in any run: the string, parse, sort,
hash and floating-point probes execute only `LOCK`, `UNLOCK`, `cpuid`, `rdtsc` and `syscall`.
The compress fixture and the committed fixtures execute no userop other than `syscall`.

## What a drop costs: a matched pair

`p_ctl1` returns 3, 5 or 7 depending on the low two bits of the first stdin byte. `p_simd1` is the
same program with the byte routed through `pshufb` using the identity permutation, so the value
and the exits are identical.

```c
/* p_ctl1 */ unsigned v=(unsigned char)b[0];
/* p_simd1 */ unsigned v=(unsigned char)_mm_cvtsi128_si32(_mm_shuffle_epi8(_mm_load_si128((__m128i*)b), identity));
/*  both  */ if (v & 1) return 3; if (v & 2) return 5; return 7;
```

| | concrete exits over the same 40 inputs (emulator) | `--sym-explore` paths | `shadow_dependencies_dropped` |
|---|---|---|---|
| `p_ctl1` | 3: 18, 5: 19, 7: 3 | 2 exited, 1 infeasible | `syscall [registers] nr=231` |
| `p_simd1` | 3: 18, 5: 19, 7: 3 (identical) | **1** exited, 0 infeasible | `pshufb` |

The result of `pshufb` is concrete to the explorer, so the two branches on it are never forks and
the exploration reports one path where the program has three. Nothing in the report says paths were
lost: `reasons` is `{'exited': 1}`. The larger SSE probe (`p_simd2`, five answered userops feeding
the same three exits) behaves the same: concrete exits {3: 20, 5: 8, 7: 12}, one explored path.
(`p_ctl1` itself reaches only 2 of 3 paths: that is the explorer's own limit and is unrelated to
userops; it is why the comparison is a pair and not an absolute.)

## What this says about the options

- **Fail on every counted drop is wrong as stated.** The only drops in ordinary programs are on
  `exit`/`exit_group` registers (14 runs), which lose nothing; failing there would stop any program
  whose exit status depends on its input. A refinement is needed: ignore a supervisor call that
  does not return, and judge the rest per syscall.
- **For a userop operand the loss is real and invisible.** An answered userop with a symbolic
  operand silently turns its result concrete, and the exploration under-reports paths with no
  `reasons` entry. At minimum this must be surfaced as an incompleteness reason in the symbolic
  report; failing is defensible for `--sym-explore` runs that claim completeness.
- **Havoc is the sound cheap option but not free:** a fresh unconstrained result would make the
  branches fork, and replay verification (`path_infeasible`, `replay_fallback`) would reject the
  inputs the solver invents wherever the real userop disagrees. Per userop, the Concrete column
  (P0-3b, 96 names) is the set that could instead get a real `SymExpr` model, checked against the
  same oracle; that is the lowering that P0-3 still lacks.
- Exposure in real code is **not measured**: the probes that drop were written to use these
  userops. Whether glibc ifunc variants, compression or crypto code on a real corpus reaches them
  with input-derived operands needs a corpus run (off this machine, per the repo's rules).

## Not done / limits

- Hand-written probes and 5 fixtures only; no corpus. x86-64 Linux, stdin as the only source;
  `--sym-argv`, `--sym-range` and files were not exercised. AArch64 not run.
- Counts are events over all replays; nothing here counts distinct sites or paths affected.
- The syscall-register count is an upper bound and does not say whether the handler used the
  shadowed register.
- No change to what the explorer reports or stops on; the choice (fail / havoc / model, and whether
  `--fail-on-partial` should cover it) is left to the owner.

## Reproduction

Probe sources are the snippets above plus plain C/SSE variants of the same shape; compile with
`gcc -static -O2 -w`. `fission_cli sandbox <prog> --stdin-mock <text> --sym-explore --sym-max-steps 64 --json`
and read `metrics.shadow_dependencies_dropped` and `symbolic.reasons`.
