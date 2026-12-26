# Juliet baseline (Phase 1, `leads` only)

Commands:

```bash
python3 scripts/sast/juliet_build.py --juliet-dir ~/juliet/C --out ~/juliet-build \
  --compilers gcc,clang --opt-levels O0,O2 --debug-modes no-debug,debug \
  --variants 01,02,03,04 --jobs 4
python3 scripts/sast/juliet_score.py --manifest ~/juliet-build/manifest.json \
  --cli /home/fission/Fission/target/quick-release/fission_cli --mode leads --reports-dir ~/juliet-reports \
  --out docs/validation/2026-12-26-juliet-baseline.md \
  --json-out ~/juliet-reports/baseline.json --jobs 4
```

Corpus: Juliet C/C++ 1.3, Linux-buildable single-file cases, variants 01,02,03,04; odd variant = tuning, even = held-out. Compilers: gcc,clang; optimisation: O0,O2; debug: no-debug,debug. Entries: 1552; report failures: 0.

Counts are sink call sites reported by `leads`, split by containing function label (`bad` / `good`). `leads` is a lead list for manual review, never a verdict.

| cwe | split | compiler | opt | debug | binaries | bad fns | good fns | sites bad | sites good | source-reached bad | source-reached good | unanalyzed bad | unanalyzed good |
|---|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| all | held_out | clang | O0 | False | 96 | 116 | 480 | 50 | 300 | 30 | 20 | 0 | 0 |
| all | held_out | clang | O0 | True | 96 | 116 | 480 | 50 | 300 | 30 | 20 | 0 | 0 |
| all | held_out | clang | O2 | False | 96 | 116 | 480 | 50 | 120 | 16 | 32 | 0 | 0 |
| all | held_out | clang | O2 | True | 96 | 116 | 480 | 50 | 120 | 16 | 32 | 0 | 0 |
| all | held_out | gcc | O0 | False | 98 | 118 | 486 | 50 | 120 | 30 | 20 | 0 | 0 |
| all | held_out | gcc | O0 | True | 98 | 118 | 486 | 50 | 120 | 30 | 20 | 0 | 0 |
| all | held_out | gcc | O2 | False | 98 | 118 | 486 | 50 | 100 | 0 | 0 | 0 | 0 |
| all | held_out | gcc | O2 | True | 98 | 118 | 486 | 50 | 100 | 0 | 0 | 0 | 0 |
| all | tuning | clang | O0 | False | 96 | 116 | 384 | 50 | 225 | 30 | 15 | 0 | 0 |
| all | tuning | clang | O0 | True | 96 | 116 | 384 | 50 | 225 | 30 | 15 | 0 | 0 |
| all | tuning | clang | O2 | False | 96 | 116 | 384 | 50 | 90 | 16 | 20 | 0 | 0 |
| all | tuning | clang | O2 | True | 96 | 116 | 384 | 50 | 90 | 16 | 20 | 0 | 0 |
| all | tuning | gcc | O0 | False | 98 | 118 | 389 | 50 | 90 | 30 | 15 | 0 | 0 |
| all | tuning | gcc | O0 | True | 98 | 118 | 389 | 50 | 90 | 30 | 15 | 0 | 0 |
| all | tuning | gcc | O2 | False | 98 | 118 | 389 | 50 | 80 | 0 | 0 | 0 | 0 |
| all | tuning | gcc | O2 | True | 98 | 118 | 389 | 50 | 80 | 0 | 0 | 0 | 0 |

Per CWE:

| cwe | split | compiler | opt | debug | binaries | bad fns | good fns | sites bad | sites good | source-reached bad | source-reached good |
|---|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|
| CWE121 | held_out | clang | O0 | False | 6 | 6 | 30 | 0 | 0 | 0 | 0 |
| CWE121 | held_out | clang | O0 | True | 6 | 6 | 30 | 0 | 0 | 0 | 0 |
| CWE121 | held_out | clang | O2 | False | 6 | 6 | 30 | 0 | 0 | 0 | 0 |
| CWE121 | held_out | clang | O2 | True | 6 | 6 | 30 | 0 | 0 | 0 | 0 |
| CWE121 | held_out | gcc | O0 | False | 6 | 6 | 30 | 0 | 0 | 0 | 0 |
| CWE121 | held_out | gcc | O0 | True | 6 | 6 | 30 | 0 | 0 | 0 | 0 |
| CWE121 | held_out | gcc | O2 | False | 6 | 6 | 30 | 0 | 0 | 0 | 0 |
| CWE121 | held_out | gcc | O2 | True | 6 | 6 | 30 | 0 | 0 | 0 | 0 |
| CWE121 | tuning | clang | O0 | False | 6 | 6 | 24 | 0 | 0 | 0 | 0 |
| CWE121 | tuning | clang | O0 | True | 6 | 6 | 24 | 0 | 0 | 0 | 0 |
| CWE121 | tuning | clang | O2 | False | 6 | 6 | 24 | 0 | 0 | 0 | 0 |
| CWE121 | tuning | clang | O2 | True | 6 | 6 | 24 | 0 | 0 | 0 | 0 |
| CWE121 | tuning | gcc | O0 | False | 6 | 6 | 24 | 0 | 0 | 0 | 0 |
| CWE121 | tuning | gcc | O0 | True | 6 | 6 | 24 | 0 | 0 | 0 | 0 |
| CWE121 | tuning | gcc | O2 | False | 6 | 6 | 24 | 0 | 0 | 0 | 0 |
| CWE121 | tuning | gcc | O2 | True | 6 | 6 | 24 | 0 | 0 | 0 | 0 |
| CWE134 | held_out | clang | O0 | False | 50 | 70 | 330 | 10 | 140 | 10 | 20 |
| CWE134 | held_out | clang | O0 | True | 50 | 70 | 330 | 10 | 140 | 10 | 20 |
| CWE134 | held_out | clang | O2 | False | 50 | 70 | 330 | 10 | 40 | 8 | 32 |
| CWE134 | held_out | clang | O2 | True | 50 | 70 | 330 | 10 | 40 | 8 | 32 |
| CWE134 | held_out | gcc | O0 | False | 50 | 70 | 330 | 10 | 40 | 10 | 20 |
| CWE134 | held_out | gcc | O0 | True | 50 | 70 | 330 | 10 | 40 | 10 | 20 |
| CWE134 | held_out | gcc | O2 | False | 50 | 70 | 330 | 10 | 20 | 0 | 0 |
| CWE134 | held_out | gcc | O2 | True | 50 | 70 | 330 | 10 | 20 | 0 | 0 |
| CWE134 | tuning | clang | O0 | False | 50 | 70 | 260 | 10 | 105 | 10 | 15 |
| CWE134 | tuning | clang | O0 | True | 50 | 70 | 260 | 10 | 105 | 10 | 15 |
| CWE134 | tuning | clang | O2 | False | 50 | 70 | 260 | 10 | 30 | 8 | 20 |
| CWE134 | tuning | clang | O2 | True | 50 | 70 | 260 | 10 | 30 | 8 | 20 |
| CWE134 | tuning | gcc | O0 | False | 50 | 70 | 260 | 10 | 30 | 10 | 15 |
| CWE134 | tuning | gcc | O0 | True | 50 | 70 | 260 | 10 | 30 | 10 | 15 |
| CWE134 | tuning | gcc | O2 | False | 50 | 70 | 260 | 10 | 20 | 0 | 0 |
| CWE134 | tuning | gcc | O2 | True | 50 | 70 | 260 | 10 | 20 | 0 | 0 |
| CWE242 | held_out | gcc | O0 | False | 2 | 2 | 6 | 0 | 0 | 0 | 0 |
| CWE242 | held_out | gcc | O0 | True | 2 | 2 | 6 | 0 | 0 | 0 | 0 |
| CWE242 | held_out | gcc | O2 | False | 2 | 2 | 6 | 0 | 0 | 0 | 0 |
| CWE242 | held_out | gcc | O2 | True | 2 | 2 | 6 | 0 | 0 | 0 | 0 |
| CWE242 | tuning | gcc | O0 | False | 2 | 2 | 5 | 0 | 0 | 0 | 0 |
| CWE242 | tuning | gcc | O0 | True | 2 | 2 | 5 | 0 | 0 | 0 | 0 |
| CWE242 | tuning | gcc | O2 | False | 2 | 2 | 5 | 0 | 0 | 0 | 0 |
| CWE242 | tuning | gcc | O2 | True | 2 | 2 | 5 | 0 | 0 | 0 | 0 |
| CWE78 | held_out | clang | O0 | False | 40 | 40 | 120 | 40 | 160 | 20 | 0 |
| CWE78 | held_out | clang | O0 | True | 40 | 40 | 120 | 40 | 160 | 20 | 0 |
| CWE78 | held_out | clang | O2 | False | 40 | 40 | 120 | 40 | 80 | 8 | 0 |
| CWE78 | held_out | clang | O2 | True | 40 | 40 | 120 | 40 | 80 | 8 | 0 |
| CWE78 | held_out | gcc | O0 | False | 40 | 40 | 120 | 40 | 80 | 20 | 0 |
| CWE78 | held_out | gcc | O0 | True | 40 | 40 | 120 | 40 | 80 | 20 | 0 |
| CWE78 | held_out | gcc | O2 | False | 40 | 40 | 120 | 40 | 80 | 0 | 0 |
| CWE78 | held_out | gcc | O2 | True | 40 | 40 | 120 | 40 | 80 | 0 | 0 |
| CWE78 | tuning | clang | O0 | False | 40 | 40 | 100 | 40 | 120 | 20 | 0 |
| CWE78 | tuning | clang | O0 | True | 40 | 40 | 100 | 40 | 120 | 20 | 0 |
| CWE78 | tuning | clang | O2 | False | 40 | 40 | 100 | 40 | 60 | 8 | 0 |
| CWE78 | tuning | clang | O2 | True | 40 | 40 | 100 | 40 | 60 | 8 | 0 |
| CWE78 | tuning | gcc | O0 | False | 40 | 40 | 100 | 40 | 60 | 20 | 0 |
| CWE78 | tuning | gcc | O0 | True | 40 | 40 | 100 | 40 | 60 | 20 | 0 |
| CWE78 | tuning | gcc | O2 | False | 40 | 40 | 100 | 40 | 60 | 0 | 0 |
| CWE78 | tuning | gcc | O2 | True | 40 | 40 | 100 | 40 | 60 | 0 | 0 |
