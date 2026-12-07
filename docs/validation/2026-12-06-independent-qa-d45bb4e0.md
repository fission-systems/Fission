# Independent QA pass: `main` @ d45bb4e0 (2026-12-06)

An independent verification pass over decompiler correctness, reliability, CLI contract, cross-ISA support and performance. It changed no engine code. Every claim below rests on a command anyone can rerun, mostly on public synthetic C sources (`2026-12-06-independent-qa/qa1.c`, `qa2.c`, plus the small repro files quoted in each issue). There is no third-party code and no non-public data.

- **Tested commit:** `d45bb4e0`. `origin/main` is now `436d2c89`, which differs only in `CONTRIBUTING.md`.
- **Baseline for regression checks:** `v0.8.0` (`157cab2d`), built the same way on the same machine.
- **Build:** `cargo build --profile quick-release -p fission-cli` (rustc 1.97.0).
- **Host:** Linux 6.18 x86-64, 4 vCPU, shared with nothing else during the timed runs.
- **Compilers:** gcc 13.3.0, Ubuntu clang 18.1.3, LLD 18.1.3 (`ld.lld`, `lld-link`).
- **Oracle:** `fission_cli verify --tier ground-truth` (emulator vs PreHIR vs HIR), default seed `7743216498942505843`. Each defect claim was also checked against the raw machine code, and for arithmetic, against a value recomputed by hand.

## Release-readiness grid

| area | grade | basis |
|---|---|---|
| Build & CI | **CONDITIONAL PASS** | All non-skipped checks on `d45bb4e0` are green: Linux core 1/2 and 2/2, extras, macOS, lint, wasm, verify-gate, decomp-corpus, CLI smoke and security. The local quick-release build was clean. On `main` 50900773, CI Fast Gate is green on both the push and the merge queue. On the current `main` e6942daa (#1925), 40 checks have passed and 0 failed so far, with 3 still running when this was written. The only red checks are the `free-model-draft.yml` dispatch (an automation job, not a gate). The last `ci-heavy` run is the 2026-12-06 nightly on 3342ab53, so no `ci-heavy` result exists for 50900773. A release tag needs one on the exact SHA (`release-tag.yml`). The merge queue is also blocked intermittently by the macOS debugger flake #2000; its fix, #2033, needs macOS and was not run here. Code review of 9d5a7bb5 found one logic gap, posted on the PR: a handler that returns through `sigreturn` restores the registers, so on the dropped-step path it would be classified as "signal not delivered", and its second breakpoint hit would be lost. That is predicted from the code, not observed. |
| Regression tests | **CONDITIONAL PASS** | CI suites are green. #1971: two soundness tests that now pass are still `#[ignore]`d, and two failing builder wrong-code tests have no tracking issue. Locally, `cargo test --lib --tests` on `fission-dir`, `fission-midend-{core,prehir,normalize,structuring}` and `fission-pcode` ran 11 test binaries: 3,445 passed, 0 failed, 13 ignored (3 min 24 s wall). Doctests and the other crates were not run locally. The CI verify gate covers none of the open wrong-code issues and has no x86-32, ARM32 or PE fixture (#2007). Fix-without-test check on #1925's emulator fixes, in a throwaway worktree of e6942daa (`cargo test -p fission-emulator --test integration`): each fix was removed in turn, and its tests failed every time. The byte order from the language (b1c1f054, no test in its own commit; main's two e500 tests catch it): 2 of 2 fail. A float op on a size with no format (6a1ac67b, source reverted): 1 of 1 fails. The unverified-NaN and R5900 refusals (29ac7944, the two guards made to return `Ok`): 2 of 2 fail. |
| Correctness (x86-64 ELF, promised) | **FAIL** | 24 P0 wrong-code defects still present on `main` 4a6dc289 (table below). 22 are pre-existing in v0.8.0. #2012, #2015, #2016, #2018, #2020–#2024, #2026–#2030 and #2050 were added on later mains. #1972 (fixed by #2043), #1970 (by #2046) and #1985 (by #2045) are no longer counted; their reproducers now pass compile-and-run, although the issues are still open on GitHub. **Two are regressions merged on `main`: #2057 (from #2048; since #2046 also `s16`/`s16c`/`rec_sum`) and #2063 (from #2046: clang -Os `bsearch_i` never terminates, a false `equivalent`).** Most have native-admissible `verify` counterexamples. The rest are shown by native execution of the binary and by compiling and running the printed C: #2020 and #2021, whose `verify` counterexamples are synthetic only, #2024, which `verify` cannot see, and #2026 and #2028, which `verify` refuses. 85 of the 129 x86-64 `diverged` results on `main` 58e8fbe5 are confirmed wrong code under filed issues; every compile-and-run failure among them is now traced and filed. A compile-and-run sweep over 290 function builds finds the printed C wrong in 73 and uncompilable in 5, the same on v0.8.0. 35 of those 78 are not `diverged` under `verify` (section below). |
| Correctness (other promised cells: ELF x86-32, ARM32/Thumb, PE x86/x64) | **FAIL** | **Regression on `main` 4a6dc289: #2064 (from #2053): ARM -O0 `popc` and AArch64 gcc -O0 `fib_iter` no longer terminate; each has a one-edit negative control that gives 0 wrong.** Compile-and-run on x86-32 and AArch64 (510 scalar function builds, the build's own machine code as reference): 335 of 510 right on `main`, 157 wrong, 15 do not compile, 3 loop (section below). Mostly the x86-64 classes, plus #2005 and #1982. **One regression against v0.8.0** (AArch64 clang -O0 `bswap16`, bisected to #1888, reported on #1985). Seven builds are fixed. On `main` edb2e0ae (#1958), statically linked ELF x86-32 has ground truth. A dynamically linked ELF32 (the default `gcc -m32` output, and ARM32 too) is refused at emulator setup by `verify`, `call` and `fuzz`: 628 of 628 functions `harness` on the 12 dynamic x86-32 corpus builds (#2040). The static builds show 23 native-admissible divergences in 161 functions, all traced to the machine code. 20 are real wrong code: the cmov default (#1968) ×8, #2005 ×4, #1982 ×2, #1986 ×2, #2006 ×2, #2004 ×1 and #1985 ×1. The other 3 are the verifier false positive #2003. ARM32/Thumb still has none: `Register r13 not found in register_map` (#1978). ARM32/Thumb compile-and-run (168 scalar function builds, `qemu-arm`): 100 right, 33 wrong, 15 crash, 20 do not link (section below; new defect #2036). The cause is that the emulator's ARM32 descriptor names `r13`/`r14`/`r15`, while the ARM spec defines `sp`/`lr`/`pc`. With those four names changed in a throwaway local build, the setup error goes away. Behind it, Thumb IT-block instructions run unconditionally in the emulator (#2035): 18 of the 21 IT functions read `diverged` for that reason, so ARM32/Thumb verdicts cannot be graded yet. #1982 and #1998 reproduce on PE x86, #1987 on PE x64. On PE x64 -O2, an incoming argument register passed unchanged to a call is dropped from the call and from the caller's parameter list (`pass2(a, b) { return ext2(a, b) * 2; }` prints `int f(void)` calling `ext2()`), while `verify` says `equivalent` (#2039, the #69 symptom; SysV ELF prints it right). |
| Correctness oracle (`verify`) | **FAIL** | **False `equivalent` at scale (#2032): a compile-and-run sweep over 430 scalar-argument function builds finds the printed C wrong in 38 of the 340 builds that `verify` calls `equivalent` (11%), each with 256/256 agreeing runs. `verify` evaluates the tree, not what the printed C means (operator signedness, `%` against `&`, `int` width, pointer scaling, string literals, `void` returns).** The verdicts reproduce, but it also gives a false `equivalent` on over-wide `.bss` stores (#1981) and false `diverged` on `__int128` code (#1964), on pointer `+`/`-` (#1835, still open) on narrow-typed `Add` (#1989 item 2), on x86-64 `int` sums printed as `unsigned long long`, where the tree sign-extends what the printed C zero-extends (#2019, 10 sweep results), and **on 32-bit images whenever a pointer argument has bit 31 set (#2041)**: `return p[1];` reads `diverged`. 63 of the 180 `diverged` verdicts on 32-bit builds rest only on such runs. 18 of the 19 x86-32 ones compiled and run print correct C; the 19th is #2024, found for the wrong reason. The pointer/call compile-and-run sweep below finds its 19 `equivalent` builds right. The scalar sweep does not (section below). It also finds 30 wrong printed functions that `verify` calls `inconclusive`, and 5 more that it calls `unsupported`. Its 256-run sample misses inputs that matter (a string containing `"abc"`, a negative array element, a not-found key), and it evaluates the tree rather than the printed text (#2024), or does not compare a dropped return (#2025). The same blind spot plus call stubs answered with the machine's own post-call `rax` give `equivalent` 256/256 on gcc -O2 IPA-RA functions printed as `void` (#2050). On main be7f05c8, `--cross-check-oracle` on 4 binaries (x86-64 gcc/clang -O2, AArch64 -O2, x86-32 -O2): 10,277 runs agreed, 0 disagreed (27 of 197 functions refused by the independent interpreter: calls, values wider than 8 bytes, indirect branches). `--mutate` kill rate 46–78% per binary, but survivors cannot be read: all 10 `swap_call_args` survivors are `__sborrow`/`__scarry` swaps (equivalent or 1-in-2³² mutants), and a survivor carries no mutant text (#2014). |
| Performance | **CONDITIONAL PASS** | No regression beyond noise against v0.8.0 on 20 small binaries × 3 runs. On five public system binaries (93 KB–1.4 MB, up to 2,345 functions), 3 alternated runs each on `main` 4962bf88: total median CPU +0.3% and wall +0.2% against v0.8.0, per-binary CPU −3.6% to +3.2%, all inside the same-version run spread (2.3–13.3%). Peak RSS −3.7% to +2.9%. Re-run on `main` 58e8fbe5, same binaries and method: total median CPU −1.1% and wall −0.6%, per-binary CPU −2.6% (bash) to +6.2% (make), inside the same-version spread (0.7–14.6%; make 8.3% and 7.3%). Peak RSS −1.7% to +6.1%. Same function counts, every run exit 0. Larger inputs, `decomp --all --json`, `main` e6942daa against v0.8.0, sequential, version order alternated: `rg` (5.3 MB, 8,532 functions), 3 runs each, median wall 207.8 s vs 207.2 s and CPU 809 s vs 810 s (no change); peak RSS 3,752 MB vs 3,528 MB (+6.3%), and every `main` run (3,744–3,999 MB) is above every v0.8.0 run (3,397–3,654 MB), so the increase is real, not noise. `gdb` (8.9 MB, 15,763 functions), 1 run each: wall 626 s vs 702 s (−10.8%), CPU 2,477 s vs 2,777 s (−10.8%), peak RSS 6,387 MB vs 6,313 MB (+1.2%). Every function `ok` on both. No memory budget is documented, so the `rg` RSS rise is recorded, not filed. Emulator speed-ups #1770 (merged) and #1783 (open): callgrind instruction counts in `run_inner` fall 19–33% on 6 bench guests; the 8 guests give byte-identical results, and no verdict changes (re-verification table). Not a PASS: `verify` on real binaries is unbounded (#2002). |
| Compatibility / CLI JSON contract | **CONDITIONAL PASS** | Two schema/contract breaks (#1966, #1967) and one ambient-config hazard (#1965). The x86-64 output is deterministic across runs. CLI surface against v0.8.0, from every subcommand's `--help` on `main` e6942daa: the same 36 subcommands. The only flags gone are the documented pre-1.0 removals (5704fda1, `docs/CLI.md` "Removed before 1.0"): `decomp --engine/--profile/--compiler-id`, which v0.8.0 accepted with a warning, and the flat `fission_cli <binary> --info` form. Each now exits 2, and under `--contract v1` prints one `usage_error` envelope, as documented. Checked by running each one. Scripts written against v0.8.0 that pass these flags break, as the docs say. |
| Reliability (malformed input, determinism, cancellation) | **PASS** | 33 malformed inputs × the input-taking commands = 137 runs: 0 crashes, panics or timeouts. `decomp --all` and `verify` JSON were byte-identical across repeated runs, and so was `decomp --all` on gzip (3 runs). SIGINT/SIGTERM mid-run on bash exit in 0.01 s with no orphan workers. A timed-out row loses its name (#1999, P3). Not a PASS for `verify` on real binaries: #2002 (below). |
| Installation | **CONDITIONAL PASS** | Linux x86-64 only: `install.sh` (v0.8.0 release), the `.deb` and `scripts/install-resources.sh` all work, checksums are verified, and a corrupt archive is refused (section below). macOS, Windows, rpm, Homebrew and Scoop were not exercised. |
| Documentation | **CONDITIONAL PASS** | Re-checked on 50900773. The tested-target line in the `call`/sandbox section (`docs/CLI.md:1004`: ELF x86-64, x86-32, AArch64; PE x64, x86) is true only for statically linked ELF32: x86-32 ground truth works from edb2e0ae on static builds, but a dynamically linked ELF32 (the default `gcc -m32` output) is refused by `call`, `fuzz` and `verify` with `dynamic-link path supports ELF64 little-endian images only`, and neither the docs nor `fuzz --help` say so (#2040). `README.md:287` says ELF ARM32 is tested, and the probe it links (`docs/roadmap/1.0-criteria.md:268-300`) says it measures "does it work at all", not correctness, so it is not false. What is missing: the `verify` section (`docs/CLI.md:769+`) does not say which ISAs the ground-truth tier supports, and ELF ARM32/Thumb, a promised 1.0 cell (`docs/roadmap/1.0-criteria.md:36,327`), gets `harness` on 48 of 48 functions (`EmulatorSetupFailed(Register r13 not found in register_map)`, #1978) with no note in the docs. |
| Known issues | **CONDITIONAL PASS** | Every defect found is filed with a reproduction (list below). `verify` counts shifted after #1916, which needs a release note (see "Verify counts"). |

Bottom line: **not release-ready for a "correct on x86-64" claim.** The blockers are the P0 wrong-code issues. Most predate v0.8.0. Three are regressions merged on 2026-12-07 despite QA findings: #2057 (from #2048), #2063 (from #2046) and #2064 (from #2053). The #2048 and #2053 findings were posted only after those PRs merged; the #2063 finding was posted on #2047, #2046's duplicate, before #2046 merged. They are open soundness debt on the cell the project promises first. `equivalent` is not evidence of correct output either: 38 of 340 scalar `equivalent` builds print wrong C (#2032). A release claim that rests on `verify` verdicts alone is therefore unsupported.

## Correctness sweep, x86-64 ELF (20 binaries: 2 programs × {gcc, clang} × {O0, O1, O2, O3, Os})

User functions only (CRT stubs excluded), `verify --all --tier ground-truth`:

| version | functions | equivalent | diverged | inconclusive | suspect | harness | unsupported |
|---|---|---|---|---|---|---|---|
| `main` d45bb4e0 | 853 | 426 | 138 | 220 | 34 | 20 | 15 |
| v0.8.0 157cab2d | 853 | 640 | 144 | 2 | 32 | 20 | 15 |

Of the 138 `diverged` on `main`, 78 have at least one **native-admissible** divergence (a state the machine code could really be called with). The other 60 diverge only under the synthetic memory model.

Regression check, function by function, `main` vs v0.8.0: **0 functions moved from equivalent to diverged.** 214 moved from equivalent to inconclusive. That is the intended policy of #1916 (partial sampled agreement is no longer reported as `equivalent`), not a decompiler change. clang -O0 `nested` and `overflow_add` moved from diverged to equivalent.

Triage of the 129 x86-64 `diverged` results on `main` 58e8fbe5 (20 binaries; one `bswap16` moved to equivalent with #1997, and the 8 `out_param` builds moved to inconclusive with #1990). Each row is one function across builds:

| attribution | results | functions (builds) |
|---|---:|---|
| filed wrong code, native-admissible counterexamples | 60 | `clamp` 4, `do_while` 5, `cont_loop` 4, `nested_loop` 5 (#1968); `popc` gcc -O2/-O3, `list_len` gcc -O2/-O3 (#2022); `bswap16` 8 (#1985); `find_max` gcc -O2/-O3 and `bsearch_i` -O3 (#2012), gcc -O0 (#2023), clang -O1/-Os (#1968: the `cmovg` condition is dropped), clang -O2/-O3 (#2018); `sum_arr` clang -O2/-O3 (#2018, #2012) and gcc -O3 (#2027, #2012); `fib_iter` 4 (#1976, #1986); `nested` 4 (#1969); `sum_to` 3 (#1972, #1973); `gcd`, `hash_str` and `fact` -Os (#2015); `overflow_add` -O0 (#2016); `sign` -O1 (#1962); `fact` clang -O2/-O3/-Os (#2018) |
| verifier false positive | 10 | `umulhi` (#1964) |
| evaluator artifact (#1835), printed C right under compile-and-run | 6 | `sum_arr` gcc -O0/-O2/-Os and clang -O1/-Os, `idx2d` gcc -O0 |
| tree and printed C disagree on bits 63:32 of an `int` result printed as `unsigned long long`; every counterexample is the machine value sign-extended (low 32 bits right) | 10 | `call_in_loop` clang 4, `list_sum` clang 3, `call_cond` gcc 3 (#2019) |
| synthetic-only, **wrong code** by native execution or compile-and-run, filed | 25 | `parse_int` clang 5 (#2020); `reverse_inplace` clang -O1…-Os 4 (#1976); `list_sum` gcc -O2/-O3 2 (#2022); `fact` gcc -O1 (#2021); `call_cond` gcc -O0 (#2016); `rec_init` gcc -O0 (#2024); `fill` clang -Os (#2018), clang -O2/-O3 (#2012) and gcc -O3 (#1503: the printed C does not compile); `copy_n` clang -O2/-O3 (#2012: a phantom 4th parameter, and #2018); `bubble` gcc -O1/-O2/-O3 (#2012) and gcc -O0 (#2023); `copy_n` gcc -O3 (#2027: the epilogue's `rdi`/`edx` reads bind to defs older than the last 32-bit writes at 1372–1377; 51 of 71 lengths wrong) |
| synthetic-only, printed C right under compile-and-run | 11 | `call_in_loop` gcc 3, `call_chain` 3, `bubble` clang -O1/-Os and gcc -Os 3, `memcmp_like`, `reverse_inplace` gcc -O0 |
| synthetic-only, not checked | 6 | `main` gcc -O2/-O3/-Os × 2 programs (calls into libc) |
| correct value, undefined C (an unassigned variable read in `x \| -1`) | 1 | `bsearch_i` gcc -Os (#2017) |

So 85 of the 129 are confirmed wrong code under filed issues, and every native-admissible result is attributed. A synthetic-only verdict is not evidence of wrong code by itself: those runs read memory that only the verifier's lazy model defined, or a stubbed call's value. It is not evidence of right code either. #2020 (`parse_int`) agreed on about 150 runs per build because a random string seldom starts with a digit.

**Compile-and-run oracle** (independent of `verify`; `compile-and-run/` next to this report). For each synthetic-only result with a pointer or call argument, the printed HIR is compiled verbatim as C (gcc 13 `-O0 -fwrapv`, a typedef prelude, the function renamed `printed_<fn>`) and called next to the source function on fixed inputs: real arrays, lists, structs and strings, and the real callee for calls. The driver is calibrated by the builds that print correctly: `reverse_inplace` gcc -O0/-O1/-O2 and clang -O0 `rec_init` (whose text keeps the `(long long)` cast) give 0 wrong under the same driver. Of the 36 synthetic-only results checked, 25 are wrong code now filed or commented under an issue, and 11 are right on every input. The 10 #2019 results give 0 wrong under the same drivers, which agrees with that issue: their low 32 bits are right.

**Compile-and-run sweep over every build, whatever `verify` says.** The same oracle, run over all 10 x86-64 builds of the 29 corpus functions that take a pointer or make a call: 290 function builds, with drivers of 19–1001 inputs each. It compares the printed function with the source on real data; it is not a sample of synthetic memory.

| | `main` 58e8fbe5 | v0.8.0 157cab2d |
|---|---:|---:|
| printed C right on every input | 212 | 212 |
| printed C wrong (a value, memory, or a crash) | 73 | 73 |
| printed C does not compile | 5 | 5 |

The same 78 function builds fail on both versions, so there is no regression and no fix. The failure counts differ in 9 of them, only where the printed code reads uninitialized values.

Against the `verify` verdict of the same build:

| `verify` | right | wrong or does not compile |
|---|---:|---:|
| equivalent | 19 | **0** |
| diverged | 28 | 43 |
| inconclusive | 150 | **30** |
| unsupported | 10 | 5 |
| suspect | 5 | 0 |

- **No `equivalent` is contradicted.**
- 30 wrong functions sit in `inconclusive`, with 0 diverging runs, where the 256-run sample missed the inputs that matter:
  - `byte_add` ×8 and `narrow_store` ×4 (#2025);
  - `rec_init` ×8 and `sum_arr` gcc -O1 (#2024);
  - `state_machine` ×6 (#1969, #2012; gcc -O2/-O3 also #2027);
  - `find_max` gcc -O1 (#2015, #2023);
  - `bsearch_i` gcc -O0, -O2 (#2023).
- 28 `diverged` builds print correct C. They are verifier artifacts (#1835, #2019) or synthetic-only results.

New issues from it: #2023, #2024, #2025, #2026, #2027, #2028. New evidence was added to #1503, #1968, #1969, #2012, #2015 and #2018.

Every failure of the sweep is now traced to the machine code. The last six were `bubble` gcc -O2/-O3 and `bsearch_i` gcc -O3, where a loop-head value is split into an entry-only and a back-edge-only variable (#2012), `find_max` gcc -O3 (`pcmpgtd` lane writes read as the data, #2018; its loop end is also typed `int` and truncated, seen in this build only and not filed), `sum_arr` and `copy_n` gcc -O3 (#2027, a read after a zero-extending 32-bit write binds to the older def), and `bsearch_i` clang -O1 (#2028, a load re-printed at its use after its operands were redefined; 77 of 1001 wrong, `verify` `unsupported`). Also, the printer declares its own intrinsics as externals (`extern bool __sborrow(unsigned int, int); /* inferred from calls */`), which conflicts with any real definition. The harness drops those lines. Some of them are known-wrong for other reasons (`call_in_loop` and `bubble` #2006 on x86-32; `out_param`, which left this group with #1990, is still wrong on x86-32 -O2 under #1998).

**Compile-and-run sweep over the scalar-argument functions** (`compile-and-run/scalar.py`, `scalar-jobs.txt`). The 43 functions of `qa1.c`/`qa2.c` whose arguments are all integers, in all 10 x86-64 builds: 430 function builds. The reference here is the machine code of the same build: the source compiled to an object with the same compiler and flags, size-checked against the binary's symbol, its function renamed `ref_<fn>` and every other symbol made local. The printed function is compiled verbatim and declared with its printed return type, as a caller of the printed prototype sees it. Its result is then converted to the source's return type before comparing. The inputs are fixed grids: boundary values, ranges, 300 random 32-bit values, every `uint16_t` for `bswap16`, and small ranges for loops.

| | `main` 58e8fbe5 | v0.8.0 157cab2d |
|---|---:|---:|
| printed C right on every input | 350 | 345 |
| wrong | 71 | 75 |
| loops past 60 s (`fib_iter` clang -O0/-O2/-O3 #1976, `do_while` gcc -O3, `nested_loop` gcc -Os #1968) | 5 | 6 |
| does not compile, or does not return a value (`tail_call` void ×3 #2025, `out_param` clang -Os `rsp` #2031) | 4 | 4 |

No build is right on v0.8.0 and wrong on `main`. Five are fixed on `main`: gcc -O0 `bswap16`, clang -O0 `overflow_add`, clang -O1/-O2/-O3 `out_param`.

Against `verify` on `main`:

| `verify` | right | wrong, no value or does not compile |
|---|---:|---:|
| equivalent | 302 | **38** |
| diverged | 17 | 35 |
| inconclusive | 31 | 7 |

The 38 contradicted `equivalent` builds, each traced to the machine code:
- `sat_sub` ×10 and `smod16` gcc -O0…-O3 ×4 (#2029, new): an unsigned compare, mask or shift prints over `int`.
- `sign` ×9 (#1962): OpenSSL's prototype taken by name.
- `sum_to` clang ×4 (#2024): a 64-bit multiply prints as an `int` multiply.
- `sw` clang ×4 (#2030, new): a lookup table prints as `"\n"`.
- `sw` gcc ×3 (#1835, the printed side): `&table + k` scaled by a 40-byte struct.
- `bswap16` gcc -Os (#2018): `xchg %ah,%al` loses a byte.
- `tail_call` ×3 (#2025): printed `void`.

17 builds are right at the source's return type but `diverged`:
- `umulhi` ×10 (#1964), a verifier artifact.
- `bswap16` ×7. These print `int bswap16(uint)` as `(ushort)x << 8 | (ushort)x >> 8`, which sets bits 16–23 that the machine leaves clear. The harness converts the result to the source's `uint16_t`, so it counts them right. They are wrong under the printed prototype, and they stay in the #1985 triage row.

So this sweep under-counts defects that only show above the source type's width (#2019 too). The 7 wrong `inconclusive` builds are `out_param` gcc -O1…-Os and clang -Os (#2031: an unassigned `fs_offset` or an undeclared `rsp`) and `do_while` gcc -O2/-Os (#1968).

## Cross-ISA sweep (static freestanding builds of the same two programs, -O0/-O2)

| cell | result |
|---|---|
| ELF x86-32, ARM32, Thumb | 100% `harness`: the emulator rejects the `"ELF32"` format string (#1978). x86-32 works from edb2e0ae for statically linked builds only; dynamic ELF32 is refused (#2040). ARM32/Thumb is still 281 of 281 `harness` on 50900773 (compile-and-run below) |
| ELF AArch64 (163 functions) | 88 equivalent, 22 diverged, 50 inconclusive, 3 unsupported. Defects filed: #1979, #1980, #1981, #1982, #1988, #1989. `umulhi` is #1964, `fib_iter` -O0 is #1976 and `bswap16` -O0 is #1985. Auto-vectorized (NEON) loops (`fact`, `nested_loop`, `sum_arr`, `fill`, `find_max`, `copy_n`) and `cont_loop` also diverge and are **not yet triaged**. The same loops diverge on x86-64 clang -O2/-O3 (SSE) and on PE x64 -O2. Vector lanes are `unsigned __int128` in the HIR, so these verdicts are confounded by #1964 (and by #1835 for pointer loops). They need the evaluator fixes before they can be attributed. |
| PE x64 (95) / PE x86 (24) | x64: 45 equivalent, 15 diverged. x86: 7 equivalent, 6 diverged. #1982 reproduces on PE x86 (`imul r32`), #1986 on PE x86, and #1985, #1987, #1976 and #1964 on PE x64 -O0. Triaged on 50900773, with `lld-link /map` rebuilds (byte-identical code) to name the functions. PE x64 -O2: `cont_loop` and `nested_loop` are SSE2-vectorized, and a value live into the loop through a join prints as an unassigned variable (commented on #2012). `call_chain`, `main` and `call_cond`'s tail call drop an argument passed in an unchanged incoming register, and `call_chain` prints as `(void)` (#2039; `verify` says `suspect` on `call_chain`, and `diverged` on `call_in_loop`/`call_cond` only through the #2019 width artifact, low 32 bits equal). `parse_int` -O0 on PE x64 and PE x86 is #2020 (clang). PE x86 -O2: `sdiv7` is #1982; `count_char`, `brk_loop` and `hash_str` diverge only on pointer `0xFFFFFFFF` runs (#2041), and `hash_str`'s printed C is right on 262 strings. PE x86 `call_chain` passes the callee-saved `push esi` as a second argument, `ext(param_1, esi)` (the same on a hand-written ELF i386 function; harmless under cdecl, but it reads an unassigned `esi`). Win64 callee-saved XMM spills print as `local_18 = xmm11_qa;` from unassigned variables (dead stores). |

**Compile-and-run on x86-32 and AArch64** (`compile-and-run/scalar.py` with the `gcc32`/`clang32`/`gccA64`/`clangA64` tool sets). These are dynamic builds of `qa1.c`/`qa2.c` at -O0/-O2/-Os: gcc and clang `-m32`, and gcc 13 / clang 18 for `aarch64-linux-gnu`, the latter run under qemu-user. The scalar functions give 510 function builds (`umulhi` is not built on x86-32). The reference is again the build's own machine code. The printed C is compiled for the same target. On AArch64 it uses `-fsigned-char`, because the printer's `char` means a signed byte. On x86-32 the driver stubs the PC thunks that gcc -O0 calls in every function, which the printer emits as external calls (`fission_symbol__x5F__x5F_x86_x2E_get_x5F_pc_x5F_thunk_x2E_ax()`).

| tool set | right on every input, `main` 58e8fbe5 / 50900773 | v0.8.0 |
|---|---|---|
| x86-32 gcc (126) | 75 right, 50 wrong, 1 does not compile | 72 / 53 / 1 |
| x86-32 clang (126) | 74 right, 47 wrong, 5 do not compile or return no value | 73 / 48 / 5 |
| AArch64 gcc (129) | 95 right, 28 wrong, 2 loop past 60 s, 4 do not compile | the same |
| AArch64 clang (129) | 91 right, 32 wrong, 1 loops past 60 s, 5 do not compile | 89 / 35 / 1 / 4 |

**One regression against v0.8.0:** clang AArch64 -O0 `bswap16` is right on v0.8.0 and wrong on `main` (32640 of 65536 inputs).
- A first-parent bisect points to the merge of #1888 (`4cd6b119`, one variable per value web). That change gave the function the register-named copies through which the #1985 HIR cast fold turns a zero-extended `ldrh` into `(int)(short)`. The PreHIR is right.
- `verify` catches it: `diverged`, 3 native-admissible. Reported on #1985.
- Seven builds go the other way, fixed on `main`.

Most failures fall in classes already filed:
- the 64-bit `edx:eax` values on x86-32: `mul64`, `neg64`, `mix64`, 6 builds each (#2005);
- multiply constants with bit 31 set: `sdiv7` and `umod10` (#1982);
- the `cmov`/`csel` default dropped: `iabs`, `imin`, `umax`, `clamp` (#1968);
- unsigned compares printed signed: `sat_sub`, `umax` and `cmp_u_s` on both ISAs (#2029, commented);
- `sign` (#1962), `sw` (#2030, #1835) and `tail_call` (#2025).

Traced afterwards (on `main` 50900773):

- x86-32 `gcd` (6 builds) and `cont_loop` (gcc -Os, clang -O0) take the `idiv` remainder of the quotient, which is #2005. gcc -O0 `cont_loop` drops the one-operand `imul` high half (`edx` read unassigned), the `imul` member of #2005. clang -Os `cont_loop` is the `cmov` default being dropped (#1968).
- x86-32 `char_sign` is #2004.
- x86-32 `fib_iter`: -O0 is a harsher form of #1976 (the loop tests the PC thunk's `eax`, and `n--` on the stack argument is dropped). clang -O2/-Os is #1986.
- AArch64 gcc -Os `fib_iter` is a lost copy in the rotation `t = a + b; a = b; b = t`, filed as **#2034**. AArch64 clang -O2/-Os `do_while` is `umull` printed as a 32-bit `int` multiply (#1982).

- AArch64 clang -O2/-Os `popc` returns the argument, and the accumulator that reuses `w0` is dropped (#1988). clang -O2/-Os `sum_to` is `umull` again (#1982). gcc/clang -O0 `nested` and `nested_loop` print the signed flag compare `x - y < 0 != __sborrow(x, y)` over `uint` operands, so `< 0` / `>= 0` is constant (#2023). gcc/clang -O0 `mixed_args` zero-extends the `short` (#1989).

Comments with the measurements are on #2005, #1976, #2023, #1988, #1982, #1972 and #2020.

**Dropped loops.** `loop-drop-scan.py` compares each function's raw p-code CFG (back edges by dominance, from `pcode-topology`) with its printed C (a loop keyword or a backward `goto`). Over the 107 binaries, after the false positives are traced out (the recursive `fact`, and `out_param`'s fall-through past `__stack_chk_fail`), these loops are missing from the output:

- gcc -O2 `sum_to` on x86-64 and `-m32` (#1972);
- clang `-m32 -O2` and i386 -O2 `cont_loop`, an unroll-by-2 counted loop, the #1972 shape from clang;
- clang -O0 `parse_int` on x86-64, `-m32` and i386 (#2020).

Each is wrong on more than 400 of 428 inputs where compile-and-run applies. v0.8.0 gives the identical hit list (23 hits, the same functions, false positives included), so none of these is a regression. Still not traced: x86-32 clang -O2 `cont_loop`. (`sext8`, listed earlier as untraced, is right in all 12 x86-32 and AArch64 builds on both `main` and v0.8.0.) AArch64 `ctz` does not link, because the printer calls `__lzcnt` without defining it.


**Compile-and-run on ARM32/Thumb** (`main` 50900773). The builds are the freestanding `cross arm`/`cross thumb` builds of `build-and-verify.sh`. An earlier revision of that script left out `-mcpu=cortex-a15`, which the corpus was built with. The script now records it, and the 8 binaries rebuild byte-identical. The printed C is compiled with `arm-linux-gnueabihf-gcc -fsigned-char` and run under `qemu-arm`.

| build set (168 scalar function builds) | right | wrong | crash | do not link or compile |
|---|---|---|---|---|
| A32 -O0 / -O2 (qa1 + qa2) | 25 / 24 | 11 / 6 | 3 / 7 | 3 / 5 |
| Thumb -O0 / -O2 (qa1 + qa2) | 24 / 27 | 10 / 6 | 2 / 3 | 6 / 6 |
| **total** | **100** | **33** | **15** | **20** |

Two of the 100 "right" (A32 -O0 `char_sign`, `bool_not`) read a variable that is never assigned, because the predicated default is dropped (#1968 shape). They pass only by what the uninitialized stack holds. The 20 that do not link use `__lzcnt`, `__carry` or `setISAMode`, which the harness does not define (a harness limit), or print a `void` call as a value.

Attribution of the wrong and crashing builds:
- **#2036 (new):** every `pop {…, pc}` epilogue prints `pc = *(sp + 4)` through an unassigned local `sp`. That is 40 of 44 such functions, and the cause of the `mul64`, `mix64` and `out_param` crashes. Deleting only those 4 lines makes `mul64` and `out_param` right on every input. v0.8.0 is the same.
- **#2029:** unsigned compares and shifts over `int`: `umax`, `sat_sub`, `bitfield`, `smod16`, `umod10`, `udiv7`, `rotl` (19 builds).
- **#1989:** Thumb -O0 `sext8`/`sext16` (`ldrsb.w`/`ldrsh.w` reload of a word-stored slot prints `return param_1`).
- **#1976:** A32/Thumb -O0 `fib_iter`.
- **#1985:** A32 -O0 `bswap16`.
- **#1982:** A32 -O2 `sdiv7` (`smmla` constant printed unsigned).
- **#1962:** `sign`.
- `sw`: at -O2 it is a value lookup table (#2030 / #1835 shape, crash). At -O0, the inline jump tables print wrong switches silently, filed as **#2038**: A32 `add pc, r0, r1` drops all ten cases to `return 0`, and Thumb `tbb` shifts the labels after a repeated entry and reads past the table. v0.8.0 is the same.
- **#2034:** A32 -O2 `gcd` (divides by zero after the lost copy).
- A32 -O2 `many_args` reads its stack arguments through the same unassigned `sp` (#2036, commented).
- Traced afterwards:
  - `nested` -O2 (A32/Thumb) and A32 -O0 `short_circuit` are #1968. In `nested`, both the constant default and the predicated write are lost.
  - Thumb -O2 `mix64` is #2029: the `sbc` borrow is compared as `int`. With a `(uint)` cast it is right on 0 of 6828.
  - A32 -O0 `overflow_add` is a printer precedence bug, filed as **#2037**: `(c ? 0 : 1) ? X : Y` prints as `c ? 0 : 1 ? X : Y`. With the parentheses added it is right on 0 of 3156.
  - A32 `cont_loop` -O2 is fully accounted for. The printed C is corrected in three steps:
    1. delete the shrink-wrapped `push`, printed as stores through the unassigned `sp` (#2036): crash → 414 of 428 wrong;
    2. widen two `umull`s printed as 32-bit `int` multiplies (#1982): → 210 wrong;
    3. start the tail loop from the main loop's bound, whose value through the join is lost (#2012): → 0 wrong.
  - Thumb `cont_loop` -O2: deleting the `push` stores (#2036) and widening three `umull` products (#1982, one with both operands already `uint`) gives 0 of 428 wrong.
  - With that, every wrong or crashing ARM32/Thumb build in the sweep is attributed to a filed issue.

Checked against `verify`, which needs #1978's register names fixed (a local rename, not pushed):
- **23 builds read `equivalent` on 256 of 256 runs while the printed C is wrong (16) or crashes (7).** All are the tree-versus-text gap of #2032.
- 14 `diverged` verdicts on functions the oracle finds right are Thumb IT blocks, where the emulator is wrong (#2035).
- So no ARM32/Thumb `verify` verdict can be used yet in either direction.

## Filed issues (all with minimal repro, machine code, verdict and acceptance criteria)

| issue | priority | component | summary |
|---|---|---|---|
| #1962 | P0 | decompiler facts | A function defined in the binary takes a library prototype by name alone |
| #1968 | P0 | NIR build | A default value before `cmp`/`cmovCC` is dropped; the variable is read uninitialized |
| #1969 | P0 | NIR build | `sete` read after a later `cmp` is rebuilt from the later flag |
| #1970 | P0 | normalize | Magic unsigned division after a zero-extending `dec` prints a 32-bit `int` multiply |
| #1972 | P0 | NIR build | gcc -O2 unroll-by-2 counted loop dropped entirely; no return on a path. **Fixed by #2043** (merged): on `main` eb8b547d the reproducer's three gcc -O2 builds (x86-64, `-m32`, `-m32 -static`) go from 2,003/2,011 wrong to 0/2,011 under compile-and-run; the issue is still open, closure left to the maintainers |
| #1973 | P0 | NIR build | Two loop-carried registers with equal initial values merged into one variable |
| #1976 | P0 | NIR build | `while (n-- > 0)` at -O0 tests the decremented value |
| #1982 | P0 | normalize/lift | Signed 32×32→64 multiply by a constant with bit 31 set prints it unsigned (AArch64 `smull`, x86-32 `imul`) |
| #1985 | P0 | render | `sar` of a zero-extended 16-bit value prints as `(int)(short)x >> n` (PreHIR correct, HIR wrong) |
| #1986 | P0 | NIR build | clang unroll-by-8 remainder loop loses its counter and a loop-carried assignment |
| #1998 | P0 | NIR build (x86-32) | `-O2` address-taken local in the outgoing-argument area loses its initialization (`f(&v)` → `f(&local, a)`) |
| #1964 | P1 | verify | The interpreter truncates `__int128` to 64 bits (false `diverged`) |
| #1978 | P1 | verify/emulator | Every 32-bit ELF is refused (no ground truth on promised cells) |
| #1979 | P1 | NIR build (AArch64) | `adrp`+offset global read-modify-write dropped at -O2 |
| #1980 | P1 | typing (AArch64) | A 4-byte store prints as a 16-byte `__int128` assignment |
| #1981 | P1 | verify | False `equivalent` for an over-wide store into zero-initialized memory |
| #1988 | P1 | NIR build (AArch64) | An argument register reused as a loop accumulator keeps the argument's value |
| #1989 | P1 | NIR build / verify (AArch64) | `ldrsh` prints as zero-extension (-O0); `add …uxtb` evaluates at 8 bits (-O2) |
| #2006 | P0 | NIR build (x86-32) | `-O2` loop with a call: the counter prints as `&arg_slot + 1`, and the accumulator is never initialized (also `bubble`) |
| #2015 | P0 | NIR build | gcc -Os head-test loop returns the result register's pre-loop copy (`gcd(12, 8)` prints 12; `hash_str` always 5381; `fact` always 1) |
| #2016 | P0 | NIR build | gcc -O0 diamond: a constant written to the return register in one arm is lost (`overflow ? 0x7fffffff : r` prints the flag) |
| #2018 | P0 | NIR build | A full-width XMM read after narrower lane writes (`pmuludq`, `pshufd`) binds to the last full-width def: clang SSE2 multiply reductions return a stale or unwritten register (`fact(15)` prints 0). The same on AArch64 NEON (`ext` of a `v0` written lane by lane reads an unwritten `q0`); that build's scalar tail is #1988 (`fact(8)` prints 2) |
| #2012 | P0 | NIR build | A value live into a loop through a join is lost: gcc -O2 `find_max` never initializes its loop pointer; AArch64 -O2 (NEON) drops `dup` and returns a variable only the vector path assigns. Also gcc -O1 `bubble`: the inner pointer is never set on the entry edge, and the printed C crashes |
| #2020 | P0 | NIR build | clang `parse_int` returns 0 for every input: the loop is dropped at -O0, and its accumulator and the sign select are lost at -O1…-Os. `verify` sees only synthetic divergences (pointer to string) |
| #2021 | P0 | NIR build | gcc -O1 `fact`: the multiply after the self-call is applied twice (`n * n * fact(n - 1)`, `fact(2)` = 4) |
| #2023 | P0 | render / type recovery | A signed compare (`jl`/`jge`/`cmovl`) prints as `<` over a `uint` operand, so the C compares unsigned. gcc -O0 HIR load inlining takes the `uint` element type (PreHIR right); gcc -O1/-O2 cast a signed-compared value or flag to `uint` (`find_max`, `bsearch_i`, `bubble`) |
| #2024 | P0 | render | A 64-bit shift prints over a 32-bit operand without a widening cast (`param_2 << 33` on `int`, `uVar2 << 32` on `uint`): undefined C, 42 occurrences in 23 of 290 builds, invisible to `verify`'s 64-bit tree |
| #2025 | P1 | prototype recovery | A function returning `uint8_t`/`int16_t` prints as `void` at -O1+, while its callers in the same output declare and use the return |
| #2050 | P0 | call-site return modelling / prototype recovery | gcc -O2 IPA-RA (`-fipa-ra`): a function that computes its result in `eax`, calls a `void` helper the compiler knows leaves `eax` alone, and returns (`call f; ret`) prints as `void` (result lost) or as `return f(...)`; the helper gets two contradictory prototypes in one output. 5 functions in 2 programs, 100% of inputs wrong under compile-and-run; a one-line negative control gives 0 wrong; `-fno-ipa-ra` and -O1 are right. `verify` says `equivalent` 256/256 on two of them (calls are answered with the machine's post-call `rax`) |
| #2057 | P0 | midend-normalize cast folding (regression from #2048) | Since #2048, `movsx`/`sxth`/`movslq` of `char`/`short` arguments added into an `int64_t` print as zero extensions. `mixed_args` goes right → wrong: 6,720/10,000 inputs on gcc x86-64 -O1/-O2/-O3 and 4,320/10,000 on AArch64 gcc/clang -O2/-Os. A control that edits only the three casts gives 0 wrong. `verify`: equivalent → diverged on gcc -O1/-O2 and PE x64 -O0. Reported on the PR 5 minutes after it merged |
| #2063 | P0 | midend-normalize signed return narrowing (regression from #2046) | Since #2046, clang -Os `bsearch_i` prints its signed 64-bit `lo` as `unsigned long long`, so `(int)hi < lo` never ends the loop for `hi == -1`: right on 4779c204, non-terminating on c44e7060. Restoring only the declaration gives 0 wrong. `verify` says equivalent 256/256 on both (it evaluates the tree, which has no declared type) |
| #2064 | P0 | builder SSA emission (regression from #2053) | Since #2053: ARM -O0 `popc` declares its `uint` shift copy as `int`, so `>>=` is arithmetic and the loop never ends (0/935 → hang). AArch64 gcc -O0 `fib_iter` tests a pre-decrement copy as `(uint)x < 0`, which is never true (416/428 → hang). One-edit controls give 0/935 and 0/428. `verify` cannot run ARM32 (#1978) and calls `fib_iter` inconclusive |
| #2026 | P0 | CFG / NIR build | clang conditional tail call `jne <function>`: the condition is dropped and the target prints as an indirect jump through a data global (the printed C does not compile; `verify` says `unsupported`) |
| #2027 | P0 | NIR build | A read after a zero-extending 32-bit write (`r64 = zext(r32)`) binds to the register's older def in straight-line code: gcc -O3 `copy_n` tail copies at the wrong offset, gcc -O3 `sum_arr` adds to the loop pointer, gcc -O2 `state_machine` tests the previous character |
| #2028 | P0 | NIR build / PreHIR | clang -O1 `bsearch_i`: a load is re-printed at its use over operands redefined after it (`param_1[mid(lo, hi)]` with the updated `lo`/`hi`); `verify` refuses the function |
| #2029 | P0 | type recovery / C lowering | An unsigned compare, mask or logical shift prints over `int` operands without a cast, so C evaluates it signed (`sat_sub` in all 10 builds, `smod16` gcc -O0…-O3); the mirror of #2023 |
| #2030 | P0 | render (data references) | clang -O1+ `switch` lookup table `int[10]` prints as the string literal `"\n"` |
| #2031 | P1 | NIR naming / frame lowering | The `%fs` stack-protector base prints as an unassigned local `fs_offset` (gcc, 6 functions), and an address-taken slot as undeclared `rsp` arithmetic (clang -Os) |
| #2032 | P0 | verify | `equivalent` (256/256 native runs) on 38 builds whose printed C is wrong: the printed C's operator signedness, `%`, `int` width, pointer scaling, string literals and `void` returns are not evaluated |
| #2034 | P1 (AArch64 label; P0-class) | NIR build, out-of-SSA coalescing | AArch64 gcc -Os `fib_iter`: the rotation `t = a + b; a = b; b = t` coalesces `t` with `b` while the old `b` is live, so `a` gets the new `b` (416 of 428 inputs wrong; `verify` diverged; v0.8.0 the same) |
| #2035 | P1 | emulator (block translation) | Thumb-2 IT-block instructions run unconditionally: the emulator drops the decoder's `globalset` context commits. Latent behind #1978's register names. With them renamed locally, `call` gives `imin(3,5)` = 5, `iabs(5)` = -5 and `gcd(12,18)` = 12, and 18 of the 21 Thumb functions with an IT block read `diverged` (none `equivalent`) |
| #2036 | P1 | NIR build / normalize (ARM32 epilogue) | `pop {…, pc}` prints `pc = *(sp + 4)` through an unassigned local `sp` in 40 of 44 non-leaf ARM32/Thumb functions. The compiled pseudocode crashes (`mul64`, `mix64`, `out_param`), and deleting the 4 lines fixes it. `verify` reads 7 of them `equivalent`. v0.8.0 is the same |
| #2037 | P1 (rare) | HIR printer (`render/printer/ctx_expr.rs`, `plain.rs`) | A `Select` in another `Select`'s condition slot is printed without parentheses, so C re-associates it (`overflow_add` A32 -O0: wrong on 2569 of 3156; right with the parentheses). The tree is right, so `verify` cannot see it. 1 hit in 45 binaries |
| #2038 | P0-class (ARM32/Thumb) | NIR build, jump-table resolution | A32 -O0 `add pc, r0, r1`: the switch is replaced by `return 0`, with `unsupported_indirect_control_count` 0. Thumb -O0 `tbb`: case labels shift after a repeated entry (the #790 ordinal defect) and entries past the table are read. `verify` catches both; v0.8.0 is the same |
| #2039 | P0 (PE x64, ARM32) | call-site argument recovery | Win64, and ARM32 when the function has no symbol (stripped): an incoming argument register passed unchanged to an internal call is dropped from the call and from the caller's parameters (`f(a)` → `f()`, `(void)`); `pass_mix` is 121/121 wrong when compiled, 0/121 with the arguments restored; `verify` says `equivalent`. The #69 symptom (closed 2026-09) for callees with an inferred prototype; SysV ELF and AArch64 are right, stripped or not; ARM32 with symbols is right; v0.8.0 is the same |
| #2040 | P1 | emulator ELF loading, docs | Dynamically linked ELF32 (x86-32 PIE and non-PIE, ARM32) is refused: `dynamic-link path supports ELF64 little-endian images only`. `verify`, `call` and `fuzz` cannot run an ordinary `gcc -m32` binary (628/628 `harness` on 12 corpus builds); `fuzz --help` and `docs/CLI.md:1004` list ELF x86-32 as supported |
| #2041 | P1 | `verify` (32-bit) | A pointer argument with bit 31 set makes the tree and the emulator read different addresses (64-bit address arithmetic, inferred): `return p[1];` is `diverged`. 63 of 180 `diverged` verdicts on 32-bit builds rest only on such runs; 18 of 19 x86-32 ones print correct C |
| #2022 | P0 | NIR build | gcc -O2/-O3: an accumulator zeroed above the loop guard (`xor %eax,%eax ; test ; je`, two separate `ret`s) is kept only as the skip path's `return 0`; the loop reads it uninitialized (`popc`, `list_len`, `list_sum`, `sum_rec`). clang's single shared `ret` prints correctly |
| #2004 | P0 | NIR build (x86-32) | `movsbl` of a `char` stack argument prints as zero-extension (`c < 0` never true) |
| #2005 | P0 | NIR build (x86-32) | `edx:eax` results: `idiv` remainder printed as `quotient % n`; `int64` return truncated to `int` |
| #2019 | P1 | type recovery / verify | x86-64: a 32-bit `int` result prints as `unsigned long long`; the verified tree sign-extends it while the printed C zero-extends it (10 sweep `diverged` results are the machine value sign-extended) |
| #2003 | P1 | verify (ELF32) | A cdecl callee writing its own incoming argument slot is reported `diverged` (false positive) |
| #2002 | P1 | emulator (`PageMap`) | Each lazily mapped page costs O(n), so `verify` on scattered-access code is quadratic and unbounded in wall time; `verify --all` on gzip did not finish in 30 min |
| #2017 | P2 | normalize | gcc -Os `or $-1,%eax` prints as `x \| -1`, reading an unassigned variable (undefined C; one false `diverged`) |
| #2007 | P2 | CI verify gate | No gate fixture covers any open wrong-code issue, and none is x86-32, ARM32 or PE: 24 known-wrong functions that `verify` detects, 0 gated |
| #1965 | P2 | config | A `fission.toml` in the cwd or up to 5 ancestors silently changes results |
| #1971 | P2 | tests | Passing soundness tests still ignored; failing ones untracked |
| #1987 | P2 | prototype recovery | Win64 clang -O0 `push rax`/`pop rax` alignment is read as a return value |
| #2014 | P3 | verify `--mutate` | Equivalent-by-construction mutants (`__scarry`/`__sborrow` argument swaps; an extension truncated away) count as survivors, and a survivor has no mutant text, so the kill rate cannot be read |
| #1966 | P3 | CLI contract | `list --json` emits `origin`/`kind` = `null` against the schema |
| #1967 | P3 | CLI contract | A directory as input exits `unclassified` (1) instead of `input_not_found` (3) |
| #1999 | P3 | CLI batch rows | A row stopped by `--timeout-ms` reports `"name": ""`; the docs place `_meta.batch_accounting` outside `--benchmark` |

Every P0/P1 decompiler issue also reproduces on v0.8.0. Each issue names whether PreHIR is already wrong (lift/build) or only HIR (presentation), so the owner is known before anyone opens the code. AArch64 issues carry P1 labels because AArch64 is a best-effort cell. Their defects are P0-class.

I also added comments with new evidence to #1835 (pointer-arithmetic evaluator, still present), #1982 (also x86-32, raised to P0; plus an unsigned `mul` case), #1968 (x86-32 drops the cmov default in 8 functions that x86-64 prints correctly) and #1978 (per-cell ELF32 run counts; ARM32/Thumb still refused). From the compile-and-run oracle: #1976 (`reverse_inplace` clang -O1…-Os, a loop test against the updated `rcx`), #2016 (`call_cond` gcc -O0: the odd arm's call result is lost, so every odd input returns 1), #2018 (`fill` clang -Os: lane-predicated stores whose mask registers are all read unwritten), #2019 (`rec_init`: `(int64_t)v << 33` prints as an `int` shift by 33, which the tree evaluates at 64 bits) and #2012 (`bubble` gcc -O1). A probe of loop exits that feed a return (5 functions × gcc/clang -O0/-O1/-O2, compile-and-run, each remaining failure tied to an issue by a negative control that edits only the suspect lines) added instances to #2015 (gcc -O1 pre-loop copy returned), #2025 (clang -O1 `int`-width store-and-return printed `void`; the trigger is not narrow width), #2022 (gcc -O2 `find_store` crash, index never initialized), #1973 (gcc -O2: the two registers are merged even with different initial values), #2030 (clang -O2: the table base printed as absolute address 8196, a crash; `verify` equivalent 256/256) and #2029 (x86-32 clang `shld` printed as a signed `>>`, 2 of 2,011 wrong). The same probe found #2050. `popc` and `list_len` gcc -O2/-O3 were attributed to #1968 in an earlier revision of this report; they are the different shape of #2022.

### Set aside, with reason

- PE x86 without symbols finds 4 functions: the others are unreachable from the entry point, which is expected.
- `sign` (one build): PreHIR diverges, but HIR agrees with the machine. The printed output is right.
- Pointer-indexed loop verdicts: see #1835 above.
- Divergences whose only counterexamples are synthetic wild-pointer runs (for example PE x86 `count_char`, `brk_loop`) were not filed on the verdict alone. `brk_loop` on AArch64 is filed in #1988 because its printed text is visibly wrong.

## Re-verification of later changes (same machine, same corpus)

A fixed **negative-control set** guards every re-check. It started with the 18 functions whose printed output is known wrong (open issues #1962, #1968–#1970, #1972, #1973, #1976, #1979, #1980, #1982, #1985–#1989), the #1964 false-diverged control, and the #1981 blind-spot control (expected `equivalent` until fixed). A verifier change that moves any of them toward `equivalent` is a false pass.

| change | decomp output (44 binaries, 1,815 functions, hashed per function) | verdicts | negative controls |
|---|---|---|---|
| `main` 7f37ef62 (#1955, block target keys) vs d45bb4e0 | 0 changed | spot check: verify JSON byte-identical on two binaries; `fission-dir` untouched | 20/20 as expected |
| open PR #1990 (verify families A/E) at 0e0e2146 vs 7f37ef62 | 29 changed. Inspected and wrong → right: `out_param` (gcc -O2, clang -O0; all 8 changed x86-64 builds also moved diverged → inconclusive) and 2 PE x64 functions. The rest I inspected are temp or slot renames; 4 PE x64 changes not inspected | x86-64 sweep: 8 diverged → inconclusive, nothing else moved; PE x64: 2 diverged → equivalent, both checked against the machine code and justified | **19/20**: #1962 `encrypt` becomes a false `equivalent` 256/256 |
| PR #1990 at d403fa84 (`void` exemption only from DWARF/PDB) vs 0e0e2146 | 0 changed | x86-64 and PE sweeps: the same transitions as 0e0e2146, nothing else moves | **20/20**: `encrypt` is `diverged` again (3/3 native-admissible) |
| `main` edb2e0ae (#1958, #1993, #1977, #1960, #1984) vs 7f37ef62 | 0 changed (1,815 functions) | x86-64 sweep, 993 functions: **no verdict changed**; only the wording of 22 `inconclusive` reasons. CPU 914 s vs 883 s (one run each, within noise) | 20/20 as expected |
| open PR #1997 (verify families B/D) at e0ccc45f vs edb2e0ae | 14 changed (x86-64 gcc only). `bswap16` -O0 wrong → right (checked against `call`); `nested` partly better but still wrong (#1969); `short_circuit` same semantics; `bubble` pointer stride | x86-64: `bswap16` -O0 diverged → equivalent, nothing else. Cross-ISA: no change from this PR | 20/20 as expected |
| `main` 4962bf88 (#1992 inputs read instead of mapped, #2001) vs edb2e0ae | 0 changed (1,815 functions, every `decomp` exit 0) | not re-swept: `fission-dir` gains only `#![forbid(unsafe_code)]`, the emulator is untouched. Malformed-input runs: no exit code changed, no signal or timeout | **25/25** as expected (set extended to 25 with 5 ELF x86-32 controls: #1968, #1985, #2004, #2005, #2006) |
| `main` 6e018406 (#1983 deterministic callee-summary seeding, #1963) vs 4962bf88 | 0 changed (1,815 functions). Real binaries gzip, ls, make, tar: 0 of 1,220 changed, and two runs of 6e018406 byte-identical per function | not re-swept: no change under `fission-dir` or the emulator | **27/27** as expected (set extended with the two #2012 controls) |
| open PR #1995 (unanswered userop → Unknown) at 57fc1b7d, merged onto 4962bf88 | not hashed (verifier-only change) | x86-64, 993 functions: no change. Cross-ISA, 769 functions: 1 change, AArch64 -O2 `find_max` diverged → inconclusive. The emulator does not answer `NEON_smax`/`smaxv`, but the lost counterexamples were the tree reading a `q0` it never wrote, a fault that does not depend on the userop (#2012). Reported on the PR | **26/27**: the new #2012 AArch64 control is lost (inconclusive, not equivalent) |
| PR #1995 at 33381cd8 (only calls made before the first unanswered value are kept as evidence) | not hashed (verifier-only change) | the same sweeps: x86-64 no change; cross-ISA the same single `find_max` transition. A tree reading a variable it never wrote is still not counted. Reported on the PR | **26/27** |
| `main` be7f05c8 (#1997 merged at e9b16891: the declared-return signedness adoption dropped) vs 6e018406 | 14 changed, each byte-identical to the PR output reviewed at e0ccc45f | sweeps at e9b16891 (same `fission-dir` code): x86-64 1 change (gcc -O0 `bswap16` diverged → equivalent, wrong → right); cross-ISA no change | **27/27** |
| `main` 58e8fbe5 (#1990 merged: verify families A/E and the popped-return-address builder change; #1996 emulator float follow-ups) vs be7f05c8 | 29 changed, each byte-identical to the PR #1990 output reviewed at d403fa84 | x86-64, 993 functions: the 8 `out_param` builds diverged → inconclusive, nothing else. Cross-ISA, 769 functions: PE x64 `_start` ×2 diverged → suspect, 2 PE x64 functions diverged → equivalent (both justified at 0e0e2146), PE x64 -O0 `FUN_0x1400012d0` diverged → inconclusive (7 of 256 checked, 249 unknown). Every one of these matches the PR's own sweeps; none is a new `equivalent` I had not checked. `cargo test --profile quick-release -p fission-dir -p fission-emulator`: 880 passed, 0 failed, 17 ignored, each with a stated reason (7 need Lean 4.36, 4 a local corpus or ELF, 4 are measurements, 2 static-CRT halts) | **30/30** (set extended with #2015 ×2 and #2016) |
| open PR #1995 at ae3cf083 (Err branch keeps the calls made before the made-up value), merged onto 58e8fbe5 | not hashed (verifier-only change) | x86-64: no change. Cross-ISA: the same single `find_max` transition (119/256 checked, 136 unknown). The new Err-branch path produced no verdict in either sweep, so this corpus does not exercise it. Reported on the PR | **30/31** (set extended with #2018; only the #2012 AArch64 control is lost, as `inconclusive`) |
| `main` 50900773 (#1995 merged: unanswered userop → Unknown) vs 58e8fbe5 | 0 changed (47 binaries, 1,875 functions) | x86-64, 993 functions: no verdict changed (all 20 runs exit 0). So the compile-and-run sweeps carry over unchanged. | **38/39**: AArch64 -O2 `find_max` (#2012) is `inconclusive`, the lost detection reported on #1995 before it merged. Its expected verdict in `negative-controls.sh` stays `diverged`, because the function is still wrong. |
| open PR #1729 (narrow read of a wider call result is its low part) at d373b0dc, merged onto 50900773 | 88 of 3,027 changed (107 binaries incl. cross-ISA): every one a call-result read; 6 return types go from `int` (the source type) to `long long`, none toward the source | x86-64, 993 functions: 4 `suspect` → `diverged` (`qa1` clang -O1..-Os `main`). Cross-ISA, 10 changed builds / 347 functions: 1 `equivalent` → `diverged` (PE64 -O2 `_start`). All 5 are the #2019 class, reached through the new `long long` return. Pointer/call compile-and-run on 40 `call_*` builds: identical to `main`. A new dirty-upper-`rax` reproducer (`call-result-width/`) confirms the fix: on `main`, 6 build/function pairs are wrong (6 of 10 inputs, `verify` diverged), and with the PR all are right (`verify` equivalent, 256 runs). The CI verify gate passes on the merge. The PR's unit test fails when the fix is disabled (`Var("rax")` instead of `Cast{u32}`) and when the low-part guard is forced true (the `XMM0` case), as the PR states. | 38/39, as `main` |
| open PR #1925 (Unlace SLEIGH import: 9 Wave-3 targets, shared SLEIGH compiler/runtime changes) at 0df5271a, merged onto 50900773 | **0 of 3,027 changed** (107 binaries, every existing ISA). Raw p-code byte-identical on x86-64, x86-32, AArch64, ARM and Thumb | not run (no output change) | not run (no output change) |
| `main` e6942daa (#1925 merged) vs 50900773 | 0 of 3,027 changed: the merged tree is byte-identical (tree `407e145b`) to the local merge 2d463010 measured in the row above | x86-64, 993 functions: **no verdict changed** (all 20 runs exit 0). Cross-ISA, 769 functions (AArch64, ARM, Thumb, i386, PE): 1 change against 58e8fbe5, AArch64 -O2 `find_max` diverged → inconclusive, which is the #1995 effect already recorded above; 0 against 50900773 on the 280 i386/PE functions. Negative controls: **39/40**, the same AArch64 `find_max` miss. The emulator changes of #1925 (guest byte order, fail-closed NaN, float op on a size with no float format) move no verdict on these ISAs. The +15 ms per binary-loading command found on the PR stands |
| PR #1770 (software TLB for RAM page flags) at a4e5ac2a, and open PR #1783 (closure-threaded compact ops) at f1840bf9 on top of it, vs e6942daa (`main` d7ae368e differs only in macOS code) | not hashed (emulator-only change) | x86-64, 993 functions, and cross-ISA, 769 functions: **0 functions differ** in category, `checked`, native/synthetic divergence counts or counterexample count, for each PR. `sandbox --json --max-inst 2e9` on the 8 `testdata/bench` guests: byte-identical JSON on all three builds. Speed (callgrind `Ir` in `run_inner`): main → f1840bf9 −19% to −33% on the 6 guests, as the PR body states; #1770 alone −1.5% on full `collatz` runs (body: −2.7%/−3.0%). Test gap reported on #1770: its TLB guard test still passes with the `rewrite_range` generation bump removed (the PR body says it fails); a single-mapping `mprotect`/unmap test catches it (a write to a page just made read-only succeeds). #1783's byte-order fix: reverting it fails the unit test and 4 end-to-end big-endian oracle tests. #1783's later head b2265466 (e093cf18) is in the next row | **39/40** for each, the same AArch64 `find_max` miss as `main` |
| open PR #1783 at b2265466 (e093cf18: one `compact_path` predicate for runs and op-by-op; merges `main`) | not hashed (emulator-only change) | not re-swept. `cargo test -p fission-emulator`: 0 failed (lib 243, integration 344 + 6 ignored). Controls: dropping the `cmp` condition fails 4 tests (2 `threaded_runs`, 2 `fuzz_support`); dropping the `BoolXor` closure fails the new opcode-walk test and the evaluator-agreement test. 8 bench guests: normalized `sandbox` JSON byte-identical to `main`. Callgrind +0.14% to +0.21% against f1840bf9 (still −19% to −33% against `main`). Nit posted: a misattached doc comment | not run |
| `main` eb8b547d (#1770 TLB, #2043, #1625 observable work in return joins, #1617) vs e6942daa | 5 of 3,027 changed, each byte-identical to #2043's output (0 differ from the PR build); 1 of 186 reproducer functions (#1972 `sum_to`). #1625 changes nothing in the corpus. A new loop-exit probe (5 functions × gcc/clang -O0/-O1/-O2, compile-and-run) finds 7 of 30 function builds wrong → right or fewer wrong under #1625 and **none worse**; every remaining failure is tied to an issue by a negative control (#2015, #2025, #2022, #1973, #2030, and the new #2050) | x86-64, 993 functions: 1 change, qa1 gcc -O2 `sum_to` diverged → inconclusive (right by compile-and-run); 0 worse. Cross-ISA, 769 functions: 0 changes. Every verdict field equal to the #2043 build on all 1,762 functions | **39/41** with the updated set: the #1972 control is `inconclusive` as now expected; misses are AArch64 `find_max` (as before) and #1962 `encrypt`, fixed only later by #2044 (row below). On ec1002d8: **40/41**, only `find_max` |
| `main` aa02d242 (#1614: optimizer keeps direct-RAM accesses) vs eb8b547d | **0 of 3,027** changed, and 0 of 186 reproducer functions (the optimizer runs only in the `render_nir_request` worker path) | not re-swept (no output change; `fission-dir` and the emulator untouched) | not run (no output change) |
| `main` ec1002d8 (#2044: a defined function takes no API prototype from its name alone, part of #1962) vs aa02d242 | 30 of 3,027 changed, all `sign` (OpenSSL's prototype gone in every build), plus 6 of 186 in `names.c`. Compile-and-run: `encrypt` 15/16 → 0/16 wrong; `sign` wrong → right in 8 builds (clang x86-64 ×5, clang `-m32 -O0`, clang AArch64 -O2/-Os); the other 12 `sign` builds stay 459/935 wrong for the #2023 reason (signed `setg` over a `uint` parameter; a two-token control gives 0/935); the other 7 `names.c` functions right before and after. **None worse** | `names` `encrypt` diverged → **equivalent** 256/256 (true: compile-and-run 0 wrong); `sign` stays diverged. Full sweeps not re-run on this commit | the #1962 control now expects `equivalent` (a return of the library prototype reads `diverged`); `names` `sign` added as a #2023 control |
| `main` f57d0323 (#2048: INT_SEXT keeps its source's signed width, #1982) vs ec1002d8 | Tree identical to my local merge of the PR head 43994ec9 (`git diff` empty), so the PR check below is this commit's check. 223 of 3,213 changed; 143 under compile-and-run. **13 wrong → right**: `sdiv7` ×8 (925/935 → 0), `char_sign` clang `-m32 -O0` (128/256 → 0), Thumb -O0 `sext8`/`sext16`, `mixed_args` `-m32 -O2` ×2 (4,000/10,000 → 0). **7 right → wrong: `mixed_args` gcc x86-64 -O1/-O2/-O3 (0 → 6,720/10,000) and AArch64 gcc/clang -O2/-Os (0 → 4,320/10,000), filed as #2057.** 120 unchanged | 80 functions under `verify` (the rest of the 223): 7 wrong → equivalent or inconclusive; equivalent → **diverged** on gcc -O1/-O2 and PE x64 -O0 `mixed_args` (#2057) and PE x64 -O2 `sdiv7` (return retyped to `long long`, the #2019 class); AArch64 gcc -O2/-Os `narrow_store` → diverged on synthetic runs only | PR head: 38/41; the `div` `sdiv7` and i386 `char_sign` controls became true `equivalent` (0/200,000 and 0/256 by compile-and-run). The set now expects that and adds `qa2_gcc_O2` `mixed_args` as the #2057 control: **41/42** on f57d0323 (`mixed_args` diverged with 3 native-admissible; the only miss is AArch64 `find_max`, as before) |
| `main` 4779c204 (#1941: SLEIGH runtime and Wasm loader, wave 2) vs f57d0323 | 7 of 3,027 changed, all AArch64 -O2 NEON (`fact`, `nested_loop`, `fill`); 0 of 186 reproducer functions. Each change is the 64-bit piece of `movi v.4s, #1` (and of the matching vector adds) now lifted as 0x0000000100000001, both lanes set, where it was `1`; that is what the ARM manual specifies, so the lift is now correct. The printed C was wrong in these functions before and is still wrong: vector lanes printed as scalars (#2012). Compile-and-run on the 2 covered builds: unchanged; **none worse** | all 7 diverged before and after, with identical counts | **41/42**, only `find_max` |
| `main` c44e7060 (#2046: signed return narrowing keeps wide assignments, #1970) vs 4779c204 | 274 of 3,213 changed. Compile-and-run: **17 wrong → right** (`umod10` AArch64 ×4 926/935 → 0, `do_while`/`cont_loop` clang AArch64, `sum_to` ×5, gcc AArch64 -Os `gcd` 6,609/7,650 → 0, gcc -Os `nested_loop`, `find_max` clang -O1/-Os, gcc -O1 `sum_arr`); the #1973 reproducer `loop_Os` `sum_to` right (0/3,062). **1 right → wrong: clang -Os `bsearch_i` never terminates (#2063**; restoring one declaration gives 0; `verify` equivalent 256/256 before and after, a false equivalent) | 22 diverged → equivalent or inconclusive (`mul3plus`, every `umod10`, `do_while`, `gcd`). 10 → diverged: `sign` gcc -O2/-O3/-Os and the stripped copy, true (already 459/935 wrong); **`s16`/`s16c` (AArch64 -O0/-O2) and `rec_sum` (AArch64 -O2/-Os) lose a sign extension**, native counterexamples (−1: native 0, printed 65536), added to #2057 | 38/42 with the set before this commit: `mul3plus` and `umod10` true `equivalent`, `loop_Os` `sum_to` inconclusive (right by compile-and-run); the set now expects all three and adds `s16` as a #2057 control |
| `main` 4a6dc289 (#2045 #1985 and #2053 #1624 merged) vs c44e7060 | 189 of 3,213 changed. Compile-and-run: **6 wrong → right** (`bswap16` clang -O0 on x86-64, `-m32` and AArch64, 32,640/65,536 → 0; AArch64 gcc -O0 `nested` 723 → 0; ARM/Thumb -O0 `fib_iter` 416/428 → 0). **ARM -O0 `popc` right → never terminates, and AArch64 gcc -O0 `fib_iter` wrong → never terminates (#2064)**; 96 unchanged | all 189: 6 diverged → equivalent 256/256, all true by compile-and-run (`bswap16` on x86-64, i386 and AArch64 -O0; `bs16` `bswap16`/`hi_byte`); AArch64 `fib_iter` diverged → inconclusive; **none → diverged** (`verify` cannot run ARM32, #1978, so the `popc` hang is invisible to it) | 41/43 (the run used the set before the #1973 update); the #1985 rows are true `equivalent` |
| open PR #2045 (#1985: keep a zero-extension alias under a cast) at b19e8ef2, merged onto ec1002d8 | 122 of 3,213 changed. Compile-and-run: 3 wrong → right, **0 right → wrong**, 52 unchanged; `bs16` exhaustive (all 32,768 inputs) 32,640 → 0 wrong | 4 wrong → right, 63 unchanged, none worse | 37/41: the three #1985 controls become `equivalent`, and compile-and-run confirms all three. The head has since moved to 44dd57ea, which I have not re-checked |
| PR #2052 (#1969: setcc lane order) at d8bc287a, merged onto ec1002d8 (closed unmerged, superseded by #2054) | 50 of 3,213 changed. Compile-and-run: `nested` wrong → right on gcc -O2/-O3, gcc `-m32 -O2`, ARM -O2 (828–1,462/2,071 → 0); `setcc` `nested` 550/1,331 → 0. **Right → wrong**: ARM/Thumb -O2 `sum_to` 0 → 2/428 (the return now reads the copy computed with #2029's signed `>>`; a one-token control gives 0/428); AArch64 gcc -O0 `nested` 723 → 1,122 (`(uint)param_2 >= 0`; dropping that cast restores 723) | 2 diverged → equivalent 256/256; i386 -O0 `memcmp_like` → diverged on synthetic runs only | 39/41; the #1969 control becomes a true `equivalent` |
| PR #2054 (stale terminator re-lowered, #1976/#1969; supersedes #2052) at d67da669 on ec1002d8, and ebe50b5d on f57d0323 | d67da669: 11 changed. `fib_iter` -O0 right on ARM, Thumb and x86-32/x86-64 clang (416/428 → 0), but **AArch64 gcc/clang -O0 `fib_iter` 416/428 → never terminates**: the exit test reads `(uint)xVar < 0`, always false (a one-cast control gives 0/428). ebe50b5d: 75 changed. `nested` gcc -O2/-O3 → 0; but **9 functions `main` prints right are refused** (`popc` clang x86-64 ×4, `list_sum` ×4, `hash_str`: "terminator reads storage its block rewrote"), and **gcc `-m32 -O2` `nested` prints `return eax;` for its `a > 0` branch** (828 → 1,155/2,071; restoring that one branch gives 0). The AArch64 `fib_iter` hang remains | `nested` gcc -O1/-O2/-O3 and `setcc` → equivalent 256/256; `fib_iter` ×8 diverged → inconclusive; `verify --json` on a refused function exits 1 with no JSON | ebe50b5d: 39/42 (#1969 true `equivalent`; #1976 inconclusive). **77dd6ddb on `main` 4a6dc289:** the 9 refusals are gone; `nested` gcc -O2/-O3 → 0 and clang x86-64 -O0 `fib_iter` hang → 0; still **gcc `-m32 -O2` `nested` `return eax;` (828 → 1,155)** and **clang AArch64 -O0 `fib_iter` → never terminates**; 40/43 |
| PR #2047 (#1970: signed return narrowing keeps wide assignments) at af1febea on ec1002d8 | 242 changed. Compile-and-run: 13 wrong → right (`umod10` AArch64 ×4, `do_while`/`cont_loop` clang AArch64 -O2/-Os, `sum_to` ×5, gcc -Os `nested_loop`); **1 right → wrong: clang -Os `bsearch_i` never terminates** (a signed 64-bit local declared `unsigned long long`; restoring only the declaration gives 0). `do_while` clang x86-64 420 → 15/428, the rest #1968 | 21 → equivalent or inconclusive; 4 equivalent → diverged on `sign` gcc -O2/-O3/-Os, all true (compile-and-run 459/935 wrong before and after, #2023) | 37/41 (#1970 `mul3plus` and #1982 `umod10` true `equivalent`). PR #2046 at ce3d9eff (same issue) gives identical outcomes on every shared function, including `bsearch_i` |
| PR #2049 (#1998: an address-taken outgoing-argument slot is not a call argument) at 97d998d4 on ec1002d8 | 98 changed (81 corpus, 17 reproducer). Compile-and-run: `out_param` clang `-m32 -O2` 935/935 → 0; ARM -O0 `mul64` crash → 0; ARM -O0 `out_param` and Thumb -O0 `mul64` crash → wrong values; **none worse** | 0 transitions on all 98 | 40/41. 16916b72 on f57d0323 and 4e891b02 on `main` 4a6dc289: `out_param` `-m32 -O2` 935 → 0, none worse, 0 `verify` transitions; 42/43 |
| PR #2053 (#1624: SSA admits implicit return phis) at 7ad9afd2 on ec1002d8 | 71 changed. Compile-and-run: AArch64 gcc -O0 `nested` 723 → 0; ARM/Thumb -O0 `fib_iter` 416/428 → 0; **ARM -O0 `popc` right → never terminates** (the shifted copy is declared `int`, so `>>=` is arithmetic; restoring `uint` gives 0/935); **AArch64 gcc -O0 `fib_iter` 416/428 → never terminates** (the same `(uint)xVar < 0` exit as #2054; a one-cast control gives 0/428). `sw_sparse` gcc AArch64 -Os moves between 2 and 5 wrong with link layout (#2030), not counted | 1 diverged → inconclusive | consistent with its base (the set had already moved to post-#2048 expectations). Head 73f26180 not yet re-checked |
| PR #2043 (#1972: a one-armed if resumes at its join) at 35d62f56 vs e6942daa | 6 of 3,213 changed; every one run under compile-and-run: `sum_to` qa1 x86-64/x86-32 416/428 → 0/428 wrong; #1972 reproducer gcc -O2 x86-64, `-m32`, `-m32 -static` 2,003/2,011 → 0/2,011 each; `fill` gcc `-m32 -O2` 0 → 0 (its `n <= 0` path now prints `return eax` in a `void` function: unobservable); `find_max` gcc -O2 crashes before and after (#2012). The new test fails with the fix reverted | x86-64: 1 change, qa1 gcc -O2 `sum_to` diverged (3 native-admissible) → inconclusive (0 diverged), right by compile-and-run; 0 worse. Cross-ISA: 0 changes. Found while checking: clang `-m32 -O2` `sum_to` (a closed form, unchanged by the PR) is 2/2,011 wrong from `shld` printed as a signed `>>` (added to #2029; a one-cast control gives 0 wrong) | **38/40**: the #1972 control is no longer `diverged` because #1972 is fixed; its expected verdict in `negative-controls.sh` is now `inconclusive`, so a return of the bug shows as a miss. The other miss is the AArch64 `find_max` one |
The PR #1990 finding was reported on the PR and fixed in d403fa84, which I re-checked (row above). At 0e0e2146, without debug info, `declared_void` took `void` from the decompiler's own output and stopped comparing the return register, so a function wrongly printed `void` could no longer diverge. While checking the PR I found #1998 (x86-32 `-O2` out-parameter). It is pre-existing, the PR does not change it, and no oracle covers it on either x86-32 cell.

All runs, including the v0.8.0 ones, loaded the same tracked `fission.toml` from the repository root (unchanged across the three versions; see #1965).

## Performance (`decomp --all`, same machine and profile, 20 x86-64 binaries × 3 runs, version order alternated)

| version | Σ median wall | Σ median CPU | median peak RSS | max peak RSS | failures |
|---|---|---|---|---|---|
| `main` | 2.80 s | 6.64 s | 171 MB | 204 MB | 0/60 |
| v0.8.0 | 2.74 s | 6.48 s | 171 MB | 198 MB | 0/60 |

The per-binary CPU ratio (main / v0.8.0) has a median of 1.023, with a range of 0.979–1.104. The spread between repeated runs of the same version has a median of 4.1% and a maximum of 12.8%, so the difference is within noise.

`verify --all` over the same 20 binaries used 883 s CPU on main and 847 s on v0.8.0 (+4%), with a peak RSS of 540 MB vs 533 MB. The verify policy changed between the two (#1916), so this is not a like-for-like workload.

The cross-ISA sweep used 409 s CPU and peaked at 807 MB. Its slowest binary was AArch64 -O0 at 110 s.

The binaries are 3–18 KB. None of this predicts behavior on large inputs.

### Larger public binaries (`decomp --all --json`, `main` 4962bf88 vs v0.8.0, 3 runs each, version order alternated per binary and run)

Inputs are the host's stripped system binaries, read only. The cwd has no `fission.toml`. Each cell is the median of 3 runs, [min–max].

| binary | size | functions | main wall / CPU / peak RSS | v0.8.0 wall / CPU / peak RSS | CPU ratio (median) |
|---|---:|---:|---|---|---:|
| gzip | 93 KB | 77 | 4.8 s / 11.9 s [11.9–12.3] / 326 MB | 5.0 s / 12.4 s [11.4–12.5] / 330 MB | 0.964 |
| ls | 142 KB | 188 | 4.2 s / 16.0 s [15.9–17.6] / 384 MB | 4.2 s / 16.1 s [14.7–16.9] / 391 MB | 0.999 |
| make | 260 KB | 346 | 7.6 s / 29.4 s [29.1–30.2] / 394 MB | 7.5 s / 28.5 s [27.1–28.6] / 409 MB | 1.029 |
| tar | 440 KB | 609 | 13.3 s / 51.5 s [49.6–51.6] / 528 MB | 12.9 s / 49.9 s [49.2–50.8] / 530 MB | 1.032 |
| bash | 1.4 MB | 2,345 | 56.5 s / 220.8 s [219.3–224.5] / 1,409 MB [1,402–1,419] | 56.7 s / 221.7 s [211.0–222.1] / 1,369 MB [1,206–1,376] | 0.996 |
| **total of medians** | | 3,565 | 86.4 s / 329.6 s | 86.3 s / 328.6 s | 1.003 |

- 30 runs, all exit 0, the same function count per binary on both versions.
- Paired by run, the main/v0.8.0 CPU ratio ranges from 0.948 to 1.078. The spread between runs of one version (max − min over median) is 2.3–13.3%. No binary differs beyond that noise in either direction.
- An earlier single run (main 7f37ef62) showed +3.0% CPU in total and +7.7% bash peak RSS. With 3 runs, both are gone: CPU +0.3%, bash RSS +2.9% (v0.8.0's own bash RSS ranges 1,206–1,376 MB). The single-run numbers were noise, which is why they were not called a regression.
- #1992 (inputs read into memory instead of mapped) shows no peak-RSS rise at this scale: main's median RSS is lower than v0.8.0's on 4 of 5 binaries.
- In the first single-run pass (main 7f37ef62), all 3,565 rows on both versions are `rust_sleigh` with no `fell_back`, no `timed_out`, no `budget_exhausted` and no empty `code`. Those fields are present when they trip: I forced them with `--timeout-ms 1` and `--work-limit render_work=10`.
- Memory grows with function count: bash peaks at 1.3–1.4 GB.
- `verify --all --tier ground-truth` on gzip (main 7f37ef62) wrote 23 of 77 rows in about a minute, then nothing more before the 30-minute limit. The next function (0x5680) alone was still running at 600 s, at 900 MB. Four `gdb` samples were all in `PageMap::coalesce_mappings`. Mapping *n* scattered pages costs O(n²): 10k pages take 0.23 s and 80k take 14.1 s, while contiguous pages take ≤3 ms. A synthetic scattered walk takes 120 s against 12 s for the same loop over adjacent pages, on main, edb2e0ae and v0.8.0 alike. Filed as #2002 (P1, pre-existing). `verify` has no wall-clock watchdog to contain it.
- Output change is large (first pass, main 7f37ef62): 605 of 3,565 functions print the same text on both versions (17%), against 61% on the synthetic corpus. Nothing here says whether the changes are improvements. That needs `verify` on these binaries (see "Not evaluated").

### Installation (Linux x86-64, scratch `HOME` and prefix)

| path | result |
|---|---|
| `install.sh --prefix` with `FISSION_VERSION=v0.8.0` | rc 0 in 2.2 s, and the release checksum is verified. `--version`, `resources status`, `info`, `list`, `disasm`, `decomp` and `inventory program-metadata` all work |
| release binary vs a local v0.8.0 source build | identical `decomp --all` text on all 1,762 corpus functions |
| `.deb` | the sha256 matches; `Depends: libc6 (>= 2.35)`; the extracted `/usr/bin/fission_cli` runs (host glibc 2.39). `apt install` itself was not run |
| `scripts/install-resources.sh` | `--dest` installs 66 MB and `resources status` reports `fid_present: true`. The default location is found by v0.8.0 and by main. A second run says "already installed". A corrupt `--archive` is refused (rc 1, hash mismatch) |

**Start-up cost of open PR #1925** (warm spec cache, 25 runs, median): `info` goes from 64.7 to 79.6 ms (+14.9 ms; p10 74.2 vs `main` p90 75.0), `languages` from 4.8 to 6.7 ms, and `--version` is unchanged. A first run with an empty spec cache goes from 137 to 406 ms (one-time extraction; 1,668 files and 68 MB, against 715 files and 17 MB). The cause is that every process opens every `.ldefs` file about 3 times: 157 opens on `main` for 52 files, 571 on the PR for 190. The triple parse already exists on `main`. Reported on the PR as non-blocking.

## Verify counts after #1916

The same binaries report 214 fewer `equivalent` and 218 more `inconclusive` on `main` than on v0.8.0. No decompiler output changed. Release notes and any dashboards that compare `equivalent` counts across this boundary should say so. Otherwise the drop reads as a regression.

## Test quality: do the fixes' tests fail without the fix?

Each check breaks the fix on purpose and runs the PR's own test. A test that still passes against a broken fix proves nothing.

| change | mutant | result |
|---|---|---|
| #1995 (merged; `ground_truth_unhandled_userop`, 12 tests, all pass on `main` 50900773) | M1: the tree path ignores unanswered userops (`if false && !machine.unanswered.is_empty()`) | killed by 5 tests |
| | M2: every call trusted, not only those before the first unanswered value | killed by 1 (`a_difference_after_the_unanswered_userop_is_not_a_verdict`) |
| | M3: the failed-run path ignores unanswered userops | killed by 3 |
| | M4: the driver records every call as made before the unanswered value | killed by 1 (`a_call_after_the_unanswered_userop_does_not_survive_a_trap`) |
| open PR #1729 (`a_narrow_read_of_a_wider_call_result_is_its_low_part`) | the narrow read lowered to the bare binding | fails (`Var("rax")` vs `Cast{u32}`) |
| | the low-part guard forced true | fails (the `XMM0` case) |

All 6 mutants are killed. M2 and M4 are each caught by one test only, so those two tests carry the prefix-trust rule alone. Script: `2026-12-06-independent-qa/mutants-1995.py <checkout> <target-dir>`.

## Not evaluated / partial

- Installation on macOS and Windows, and the rpm, Homebrew, Scoop and `apt install` paths (Linux x86-64 `install.sh`, `.deb` contents and `install-resources.sh` were exercised; see above).
- Symbolic tier (`--tier symbolic`). Only ground truth was swept.
- FreshBench M1 (285,875 rows). This pass makes no similarity claim.
- Local tests beyond the six core crates above, doctests (`cargo test --doc`) and the optional-feature suites CI runs.
- Correctness on large or real-world binaries. They were only decompiled, timed, cancelled and run with forced timeouts. A `verify --all` sample on gzip was stopped after 30 minutes with 23/77 rows (#2002), so there is no real-binary verdict comparison against v0.8.0.

## Reproduce

```bash
cargo build --profile quick-release -p fission-cli
docs/validation/2026-12-06-independent-qa/build-and-verify.sh "$PWD/target/quick-release/fission_cli" /tmp/fission-qa
docs/validation/2026-12-06-independent-qa/negative-controls.sh "$PWD/target/quick-release/fission_cli" /tmp/fission-negctl
```

Each issue also carries its own minimal source file, build line and `verify` command. `negative-controls.sh` builds the 40 known-wrong functions in the tables above from `repro/` (plus `qa1.c`, `qa2.c`). It finds each one by symbol name and checks its `verify` verdict: `diverged`, or `equivalent` for the #1981 blind spot. It exits 1 if any verdict moved. A PR that fixes one of these issues should move its control and say so. A verifier PR should move none. On `main` 58e8fbe5 it gives 39/39 from a fresh build (31/31 before the #2020–#2023 and #2027 controls were added). #2024, #2025, #2026 and #2028 have no control: `verify` does not report them as `diverged` (see the compile-and-run sweep), and their repro sources are in `repro/` (`ctc.c`, `ret.c`) and `qa2.c`. On PR #1995 at ae3cf083 it gives 30/31 and exits 1, the #2012 AArch64 control being the one that moves (gcc 13.3.0, clang/lld 18.1.3). `compile-and-run/` holds the compile-and-run oracle used for the synthetic-only triage (its README gives usage and limits).
