# Semantic fuzzing with Csmith

`cargo xtask semantic-fuzz` checks that the C Fission prints **behaves** like
the binary it came from. It generates a C program with Csmith, compiles and
runs it, decompiles its functions, recompiles the decompiled C in their place,
runs that, and compares the two programs' exit status and output. Every
generated or reconstructed program runs inside a sandbox; the trusted tools
(Csmith, the compilers, binutils, `fission_cli`) run on the host. The design and its limits are in
[ADR 0026](adr/0026-csmith-semantic-fuzzing-is-an-external-harness.md).

It complements `fission_cli verify`, which checks the HIR against Fission's
own emulator and solver; this harness uses neither, and keeps the two
verdicts apart.

## Requirements

Linux on x86-64 with unprivileged user namespaces (bubblewrap must start).
On Ubuntu 24.04:

```bash
sudo apt-get install csmith libcsmith-dev creduce bubblewrap gcc clang binutils
cargo build --release -p fission-cli    # or: --profile quick-release, then --fission PATH
```

The versions the harness was validated with are pinned in
`xtask/semantic-fuzz-tools.lock`; a run prints any difference, and
`--strict-tools` turns it into an error. On macOS there is no sandbox backend
and the harness refuses to execute anything (run it in a Linux VM or
container that allows user namespaces).

## Commands

```bash
cargo xtask semantic-fuzz run --cases 1000 --seed 42        # gcc -O0, scalar profile
cargo xtask semantic-fuzz run --cases 100 --compiler gcc,clang --opt O0,O1,O2,O3,Os --verify
cargo xtask semantic-fuzz reproduce --case scalar-868405494-gcc-O2-x86_64-unstripped
cargo xtask semantic-fuzz minimize --case scalar-868405494-gcc-O2-x86_64-unstripped
cargo xtask semantic-fuzz reproduce --case scalar-868405494-gcc-O2-x86_64-unstripped --minimized
cargo xtask semantic-fuzz report                             # the latest run again
cargo xtask semantic-fuzz self-test --cases 40 --mutants 3   # does the harness catch wrong code?
cargo xtask semantic-fuzz corpus                             # replay the regression corpus
cargo xtask semantic-fuzz corpus-add --case scalar-868405494-gcc-O2-x86_64-unstripped --name sign-extend-compare-gcc-o2
```

`--cases N` is the number of seeds; each seed is expanded across the matrix
(`--compiler` x `--opt` x `--arch` x `--stripped/--unstripped/--both`). Case
seeds come from the master `--seed`, so the same command makes the same cases.
`--jobs N` runs cases in parallel (default: the CPU count, at most 8).

A case id is the recipe of its program:
`<profile>-<seed>-<compiler>-<opt>-<arch>-<stripped|unstripped>`. Given the
same tool versions, the same `fission_cli` build and the same verdict options
(`--recompile-opt`, `--timeout-s`, `--mem-mb`), `reproduce --case ID` rebuilds
it from nothing. Each case record keeps those options under `options`, its
`reproduce` command carries any that are not the defaults, and `reproduce`
says when it ran with different ones.

## What a case does

1. Csmith writes `orig.c` from the case seed and the profile's options
   (`scalar`: up to three functions, integers only; `pointers`: pointers and
   arrays; `default`: Csmith's defaults without `argc`).
2. The compiler builds `orig.bin` with `-Dstatic=`, so every generated
   function (`func_N`) has external linkage and can be replaced at link time.
3. `orig.bin` runs twice in the sandbox; a program that does not finish, or
   whose output changes between runs, is an `InvalidTestCase`.
4. `fission_cli decomp orig.bin --project --addresses-file targets.txt`
   prints one translation unit (`dec.c`) with every `func_N` the binary
   defines.
5. The original without those functions (`rest.c`) is linked with `dec.c`
   compiled as `-O0 -w -fwrapv -fno-strict-aliasing -fcommon`. Nothing in
   `dec.c` is edited.
6. The reconstruction runs in the sandbox under the same limits and is
   compared with the original: exit status and every byte of stdout.
7. On a difference, each function is substituted alone (the rest stays
   original, `objcopy --weaken`) to find the ones that cause it; with
   `--verify`, `fission_cli verify --tier ground-truth` is run on those and
   its verdict is recorded beside the external one.

## Verdicts

| Verdict | Meaning | Counts as |
|---|---|---|
| `Equivalent` | same exit status and output | success |
| `SemanticMismatch` | different output or exit status | behavioral defect |
| `ReconstructedExecutionFailure` | the reconstruction crashed | behavioral defect |
| `Timeout` | the reconstruction did not finish where the original did, on two runs | behavioral defect |
| `RecompilationFailure` | the printed C does not compile or link | capability gap |
| `DecompilationFailure` | `fission_cli` failed or did not print a function | capability gap |
| `OriginalExecutionFailure` | the original crashed | excluded |
| `InvalidTestCase` | the original does not compile, finish, or repeat | excluded |
| `Unsupported` | not testable here (stripped, another architecture) | excluded |
| `InfrastructureFailure` | the harness, a tool or the sandbox failed | excluded, exit 1 |

Rates are printed with their numerator and denominator ("valid" cases exclude
the last four rows; "executed" cases are the first four). Equivalence on the
sampled inputs is evidence, not a proof, and weak evidence: quote the
equivalence rates together with the share of valid cases that recompiled and
the self-test's mutation detection rate (below), which shows which kinds of
fault a run can see at all.

A reconstruction that times out or that the sandbox fails to start is run
once more before its verdict is kept: load from parallel workers, or a
sandbox that could not be set up (`bwrap: ...` or `prlimit: ...` on stderr),
is not the program's behavior. A sandbox failure is an
`InfrastructureFailure`, never a defect, and is neither a culprit in
localization nor a detected mutant in the self-test.

## Output

Under `target/semantic-fuzz/` (or `--out`):

- `runs/<name>/run.json`: the command, limits, reconstruction contract and
  provenance (tool versions, host, the binary hash of `fission_cli` and the
  commit of the checkout; with `--fission` pointing elsewhere, only the hash
  identifies the binary under test).
- `runs/<name>/results.tsv`: one line per case, written as cases finish.
- `runs/<name>/records/<id>.json`: every case's full record.
- `runs/<name>/summary.json`, `summary.txt`: the metrics.
- `cases/<id>/`: the files of failing cases (`orig.c`, `orig.bin`, `dec.c`,
  the reconstruction, `case.json`, `verify-*.json`, and after `minimize`,
  `minimized.c`). Equivalent cases are deleted unless `--keep-equivalent`;
  at most `--max-retained-per-signature` (3) cases per failure signature are
  kept, except behavioral defects, which are always kept, within
  `--max-retained` (200) and `--max-disk-mb` (2048).

## Sandbox

Every generated and reconstructed program runs under bubblewrap: all namespaces unshared (no network but
`lo`, its own PID namespace), only `/usr` mounted (read-only), a 16 MiB tmpfs
at `/tmp`, an empty environment, and `prlimit` limits (address space
`--mem-mb`, CPU, 16 MiB files, 64 descriptors, no core files). A wall-clock
limit (`--timeout-s`) kills the whole process group; stdout is capped at
1 MiB. Before the first case a probe must see only `lo` and a low PID, or the
run stops. An ignored test (`cargo test -p xtask -- --include-ignored`) checks
the rest on a real sandbox: no `/etc`, home or checkout, nothing of the host
writable, the file-size and address-space limits hit, and nothing left running
after a wall-clock kill. The compilers and binutils are not sandboxed; their
input is Csmith's output and the decompiled C.

## Minimizing

`minimize` runs C-Reduce on a retained case's `orig.c`. Its predicate
(`semantic-fuzz interesting`) keeps a candidate only when it still compiles,
runs cleanly under gcc's UBSan, prints the same
under gcc and clang at -O0, and still gives the same verdict at the same stage.
Before any of that, gcc and clang must both accept it as strict C11
(`-std=c11 -pedantic-errors`, with a missing return value, an implicit
declaration, a declaration or definition without a prototype, an
integer/pointer mix-up, an uninitialized read and a `printf` argument that
does not match its format made errors; the Csmith headers count as system
headers). UBSan does not see a function that falls off its end, a call with
the wrong number of arguments through a declaration without a prototype, a
pointer compared with an integer or a mismatched `printf` argument, and
C-Reduce finds all four; every Csmith original passes the check.
The result is `minimized.c` in the case's directory: `cases/<id>/`, or
`repro/<id>/` for a case that only `reproduce` rebuilt.

## Regression corpus

`xtask/semantic-fuzz-corpus/` holds minimized programs and
`MANIFEST.tsv`, one line per entry: its `name`, its `program`
(`<program>.c`; one program can serve several entries), the `case` id whose
compiler, optimization level and architecture it is replayed with, the
verdict it is `expect`ed to give, and a `note`.

`corpus` replays every entry and compares verdicts:

| Recorded | Now | Outcome | Fails the check |
| --- | --- | --- | --- |
| `Equivalent` | `Equivalent` | same | no |
| `Equivalent` | anything else | regressed | yes |
| a defect | the same defect | same | no |
| a defect | `Equivalent` | fixed: change `expect` to `Equivalent` | no |
| a defect | another failure | changed | no |
| any | `InfrastructureFailure` | infra | yes |
| any | `Unsupported` | skipped (another host) | no |

So a guard holds behavior that works today, and a known bug stays visible
without holding the check red. `corpus-add` copies a case's `minimized.c`
(or `--source FILE`) as a new program, or with `--program NAME` replays a
program already in the corpus under another case's build, and records the
verdict it gives now; a program that is not strict C (as above),
`InvalidTestCase`, `Unsupported` or an infrastructure failure here is
refused. `corpus` checks every program for strict C again and fails if one
is not.

The first entries are three minimized programs, each with the builds where
it fails (or failed) and some where it round-trips:

- `sign-extend-compare`: an `int8_t` compared as unsigned was zero-extended
  where it should be sign-extended at gcc -O2 and clang -O1 and -O2; fixed
  on main, so all its entries now guard the fix;
- `stale-quotient`: at gcc -O2, a quotient is re-evaluated after the
  variable holding its divisor was overwritten, so the reconstruction
  divides by zero;
- `lost-loop-store`: a store inside a loop is lost: dropped at gcc -O2, taken
  from an unset register at gcc -O1, and gone with the whole rotated loop at
  clang -O1.

## Scheduled run

`.github/workflows/semantic-fuzz.yml` runs every Monday (and on manual
dispatch) on `ubuntu-24.04`, whose packages are the versions in the lock:
100 seeds as gcc and clang at -O0 and -O2 (400 cases) with `--verify`, seeded
by the run number, then `corpus`. The job summary shows both summaries; the
retained cases, records and corpus results are attached as
`semantic-fuzz-<run number>` for 30 days. It is not a gate (ADR 0016): a red
run (a behavioral difference, an infrastructure failure or a corpus
regression) opens or updates the `CI red: Semantic fuzz` issue through
`reusable-report-red.yml` with the counts, and the first green run closes it.
The campaign finds differences in most runs today, so expect that issue to
stay open while the defects it counts are being fixed; each weekly comment
carries the equivalent-of-valid figure, which is the trend to watch.

## Self-test

`self-test` measures the harness on cases that round-trip as `Equivalent`:

- controls: the same reconstruction run again, and the original functions
  substituted through the same link path, must both be `Equivalent`;
- mutants: eight operators (arithmetic, signedness, truncation, shift,
  branch, dropped store, return value, comparison) edit the decompiled C at
  up to `--mutants` sites each; the share that is no longer `Equivalent` is
  the mutation detection rate. A surviving mutant may be equivalent on that
  input.

Csmith programs discard many intermediate values, so the detection rate is
modest; read a clean run with that in mind.
