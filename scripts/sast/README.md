# SAST measurement scripts (RFC 2026-12-05-binary-static-checks)

These scripts build a labelled subset of the NIST SARD Juliet C/C++ 1.3 suite
and score `fission_cli leads` / `fission_cli sast` against it. The Juliet archive
stays off the repository (D6); scripts and result tables are committed.

## Build

```bash
python3 scripts/sast/juliet_build.py \
  --juliet-dir ~/juliet/C \
  --out ~/juliet-build \
  --compilers gcc,clang \
  --opt-levels O0,O2 \
  --debug-modes no-debug,debug \
  --variants 01,02,03,04 \
  --jobs 4
```

The build selects Linux-buildable single-file `.c` test cases whose input
variant matches the default source catalog (`fgets`, `recv`/sockets, file,
environment) for CWE-78, CWE-134 and CWE-121, plus CWE-242. `w32`, `wchar_t`
and multi-file `*_[0-9][0-9][a-z].c` cases are excluded. The flow variant
number is split before any run: odd variants (`01`, `03`, ...) are the tuning
half, even variants (`02`, `04`, ...) the held-out half.

## Score

```bash
# Phase 1 baseline (leads only)
python3 scripts/sast/juliet_score.py \
  --manifest ~/juliet-build/manifest.json \
  --cli ~/Fission/target/quick-release/fission_cli \
  --mode leads \
  --reports-dir ~/juliet-reports \
  --out docs/validation/2026-12-26-juliet-baseline.md \
  --json-out ~/juliet-reports/baseline.json \
  --jobs 4

# Phase 3 checks
python3 scripts/sast/juliet_score.py \
  --manifest ~/juliet-build/manifest.json \
  --cli ~/Fission/target/quick-release/fission_cli \
  --mode checks \
  --reports-dir ~/juliet-reports \
  --out docs/validation/2026-12-26-juliet-checks.md \
  --json-out ~/juliet-reports/checks.json \
  --jobs 4
```

Results are leads for review, never verdicts. `unknown` is reported separately
and never folded into TP/FP/FN.
