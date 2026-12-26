# Juliet checks (Phase 3)

Commands:

```bash
python3 scripts/sast/juliet_build.py --juliet-dir ~/juliet/C --out ~/juliet-build \
  --compilers gcc,clang --opt-levels O0,O2 --debug-modes no-debug,debug \
  --variants 01,02,03,04 --jobs 4
python3 scripts/sast/juliet_score.py --manifest ~/juliet-build/manifest.json \
  --cli /home/fission/Fission/target/quick-release/fission_cli --mode checks --reports-dir ~/juliet-reports \
  --out docs/validation/2026-12-26-juliet-checks.md \
  --json-out ~/juliet-reports/checks.json --jobs 4 \
  --baseline-json ~/juliet-reports/baseline.json
```

Entries: 1552; report failures: 0.
TP = lead-tier results in `bad` functions; FP = lead-tier results in `good*` functions; FN = `bad` functions with no lead or unknown result; unknown = unknown-tier results (kept separate and never folded into TP/FP/FN).

## command-from-input (CWE-78)

| split | compiler | opt | debug | binaries | TP | FP | FN | unknown bad | unknown good | baseline bad sites | baseline good sites |
|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| held_out | clang | O0 | False | 40 | 20 | 0 | 20 | 0 | 0 | 40 | 160 |
| held_out | clang | O0 | True | 40 | 20 | 0 | 20 | 0 | 0 | 40 | 160 |
| held_out | clang | O2 | False | 40 | 8 | 0 | 32 | 0 | 0 | 40 | 80 |
| held_out | clang | O2 | True | 40 | 8 | 0 | 32 | 0 | 0 | 40 | 80 |
| held_out | gcc | O0 | False | 40 | 20 | 0 | 20 | 0 | 0 | 40 | 80 |
| held_out | gcc | O0 | True | 40 | 20 | 0 | 20 | 0 | 0 | 40 | 80 |
| held_out | gcc | O2 | False | 40 | 0 | 0 | 40 | 0 | 0 | 40 | 80 |
| held_out | gcc | O2 | True | 40 | 0 | 0 | 40 | 0 | 0 | 40 | 80 |
| tuning | clang | O0 | False | 40 | 20 | 0 | 20 | 0 | 0 | 40 | 120 |
| tuning | clang | O0 | True | 40 | 20 | 0 | 20 | 0 | 0 | 40 | 120 |
| tuning | clang | O2 | False | 40 | 8 | 0 | 32 | 0 | 0 | 40 | 60 |
| tuning | clang | O2 | True | 40 | 8 | 0 | 32 | 0 | 0 | 40 | 60 |
| tuning | gcc | O0 | False | 40 | 20 | 0 | 20 | 0 | 0 | 40 | 60 |
| tuning | gcc | O0 | True | 40 | 20 | 0 | 20 | 0 | 0 | 40 | 60 |
| tuning | gcc | O2 | False | 40 | 0 | 0 | 40 | 0 | 0 | 40 | 60 |
| tuning | gcc | O2 | True | 40 | 0 | 0 | 40 | 0 | 0 | 40 | 60 |

## command-not-literal (CWE-78)

| split | compiler | opt | debug | binaries | TP | FP | FN | unknown bad | unknown good | baseline bad sites | baseline good sites |
|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| held_out | clang | O0 | False | 40 | 20 | 40 | 20 | 0 | 0 | 40 | 160 |
| held_out | clang | O0 | True | 40 | 20 | 40 | 20 | 0 | 0 | 40 | 160 |
| held_out | clang | O2 | False | 40 | 20 | 40 | 20 | 0 | 0 | 40 | 80 |
| held_out | clang | O2 | True | 40 | 20 | 40 | 20 | 0 | 0 | 40 | 80 |
| held_out | gcc | O0 | False | 40 | 20 | 40 | 20 | 0 | 0 | 40 | 80 |
| held_out | gcc | O0 | True | 40 | 20 | 40 | 20 | 0 | 0 | 40 | 80 |
| held_out | gcc | O2 | False | 40 | 20 | 20 | 20 | 0 | 0 | 40 | 80 |
| held_out | gcc | O2 | True | 40 | 20 | 20 | 20 | 0 | 0 | 40 | 80 |
| tuning | clang | O0 | False | 40 | 20 | 30 | 20 | 0 | 0 | 40 | 120 |
| tuning | clang | O0 | True | 40 | 20 | 30 | 20 | 0 | 0 | 40 | 120 |
| tuning | clang | O2 | False | 40 | 20 | 30 | 20 | 0 | 0 | 40 | 60 |
| tuning | clang | O2 | True | 40 | 20 | 30 | 20 | 0 | 0 | 40 | 60 |
| tuning | gcc | O0 | False | 40 | 20 | 30 | 20 | 0 | 0 | 40 | 60 |
| tuning | gcc | O0 | True | 40 | 20 | 30 | 20 | 0 | 0 | 40 | 60 |
| tuning | gcc | O2 | False | 40 | 20 | 20 | 20 | 0 | 0 | 40 | 60 |
| tuning | gcc | O2 | True | 40 | 20 | 20 | 20 | 0 | 0 | 40 | 60 |

## format-not-literal (CWE-134)

| split | compiler | opt | debug | binaries | TP | FP | FN | unknown bad | unknown good | baseline bad sites | baseline good sites |
|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| held_out | clang | O0 | False | 50 | 50 | 100 | 20 | 0 | 0 | 10 | 140 |
| held_out | clang | O0 | True | 50 | 50 | 100 | 20 | 0 | 0 | 10 | 140 |
| held_out | clang | O2 | False | 50 | 50 | 100 | 20 | 0 | 0 | 10 | 40 |
| held_out | clang | O2 | True | 50 | 50 | 100 | 20 | 0 | 0 | 10 | 40 |
| held_out | gcc | O0 | False | 50 | 50 | 100 | 20 | 0 | 0 | 10 | 40 |
| held_out | gcc | O0 | True | 50 | 50 | 100 | 20 | 0 | 0 | 10 | 40 |
| held_out | gcc | O2 | False | 50 | 50 | 50 | 20 | 0 | 0 | 10 | 20 |
| held_out | gcc | O2 | True | 50 | 50 | 50 | 20 | 0 | 0 | 10 | 20 |
| tuning | clang | O0 | False | 50 | 50 | 75 | 20 | 0 | 0 | 10 | 105 |
| tuning | clang | O0 | True | 50 | 50 | 75 | 20 | 0 | 0 | 10 | 105 |
| tuning | clang | O2 | False | 50 | 50 | 75 | 20 | 0 | 0 | 10 | 30 |
| tuning | clang | O2 | True | 50 | 50 | 75 | 20 | 0 | 0 | 10 | 30 |
| tuning | gcc | O0 | False | 50 | 50 | 75 | 20 | 0 | 0 | 10 | 30 |
| tuning | gcc | O0 | True | 50 | 50 | 75 | 20 | 0 | 0 | 10 | 30 |
| tuning | gcc | O2 | False | 50 | 50 | 40 | 20 | 0 | 0 | 10 | 20 |
| tuning | gcc | O2 | True | 50 | 50 | 40 | 20 | 0 | 0 | 10 | 20 |

## stack-copy-unbounded (CWE-121)

| split | compiler | opt | debug | binaries | TP | FP | FN | unknown bad | unknown good | baseline bad sites | baseline good sites |
|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| held_out | clang | O0 | False | 6 | 0 | 0 | 6 | 0 | 0 | 0 | 0 |
| held_out | clang | O0 | True | 6 | 0 | 0 | 6 | 0 | 0 | 0 | 0 |
| held_out | clang | O2 | False | 6 | 0 | 0 | 6 | 0 | 0 | 0 | 0 |
| held_out | clang | O2 | True | 6 | 0 | 0 | 6 | 0 | 0 | 0 | 0 |
| held_out | gcc | O0 | False | 6 | 0 | 0 | 6 | 0 | 0 | 0 | 0 |
| held_out | gcc | O0 | True | 6 | 0 | 0 | 6 | 0 | 0 | 0 | 0 |
| held_out | gcc | O2 | False | 6 | 0 | 0 | 6 | 0 | 0 | 0 | 0 |
| held_out | gcc | O2 | True | 6 | 0 | 0 | 6 | 0 | 0 | 0 | 0 |
| tuning | clang | O0 | False | 6 | 0 | 0 | 6 | 0 | 0 | 0 | 0 |
| tuning | clang | O0 | True | 6 | 0 | 0 | 6 | 0 | 0 | 0 | 0 |
| tuning | clang | O2 | False | 6 | 0 | 0 | 6 | 0 | 0 | 0 | 0 |
| tuning | clang | O2 | True | 6 | 0 | 0 | 6 | 0 | 0 | 0 | 0 |
| tuning | gcc | O0 | False | 6 | 0 | 0 | 6 | 0 | 0 | 0 | 0 |
| tuning | gcc | O0 | True | 6 | 0 | 0 | 6 | 0 | 0 | 0 | 0 |
| tuning | gcc | O2 | False | 6 | 0 | 0 | 6 | 0 | 0 | 0 | 0 |
| tuning | gcc | O2 | True | 6 | 0 | 0 | 6 | 0 | 0 | 0 | 0 |

## stack-copy-length (CWE-121)

| split | compiler | opt | debug | binaries | TP | FP | FN | unknown bad | unknown good | baseline bad sites | baseline good sites |
|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| held_out | clang | O0 | False | 6 | 0 | 0 | 6 | 0 | 0 | 0 | 0 |
| held_out | clang | O0 | True | 6 | 0 | 0 | 6 | 0 | 0 | 0 | 0 |
| held_out | clang | O2 | False | 6 | 0 | 0 | 6 | 0 | 0 | 0 | 0 |
| held_out | clang | O2 | True | 6 | 0 | 0 | 6 | 0 | 0 | 0 | 0 |
| held_out | gcc | O0 | False | 6 | 0 | 0 | 6 | 0 | 0 | 0 | 0 |
| held_out | gcc | O0 | True | 6 | 0 | 0 | 6 | 0 | 0 | 0 | 0 |
| held_out | gcc | O2 | False | 6 | 0 | 0 | 6 | 0 | 0 | 0 | 0 |
| held_out | gcc | O2 | True | 6 | 0 | 0 | 6 | 0 | 0 | 0 | 0 |
| tuning | clang | O0 | False | 6 | 0 | 0 | 6 | 0 | 0 | 0 | 0 |
| tuning | clang | O0 | True | 6 | 0 | 0 | 6 | 0 | 0 | 0 | 0 |
| tuning | clang | O2 | False | 6 | 0 | 0 | 6 | 0 | 0 | 0 | 0 |
| tuning | clang | O2 | True | 6 | 0 | 0 | 6 | 0 | 0 | 0 | 0 |
| tuning | gcc | O0 | False | 6 | 0 | 0 | 6 | 0 | 0 | 0 | 0 |
| tuning | gcc | O0 | True | 6 | 0 | 0 | 6 | 0 | 0 | 0 | 0 |
| tuning | gcc | O2 | False | 6 | 0 | 0 | 6 | 0 | 0 | 0 | 0 |
| tuning | gcc | O2 | True | 6 | 0 | 0 | 6 | 0 | 0 | 0 | 0 |

## dangerous-routine (CWE-242)

| split | compiler | opt | debug | binaries | TP | FP | FN | unknown bad | unknown good | baseline bad sites | baseline good sites |
|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| held_out | gcc | O0 | False | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| held_out | gcc | O0 | True | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| held_out | gcc | O2 | False | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| held_out | gcc | O2 | True | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| tuning | gcc | O0 | False | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| tuning | gcc | O0 | True | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| tuning | gcc | O2 | False | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| tuning | gcc | O2 | True | 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
