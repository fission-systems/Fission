# Juliet emulator observation (Phase 4)

Commands:

```bash
python3 scripts/sast/juliet_observe.py \
  --manifest ~/juliet-build/manifest.json --juliet-dir ~/juliet/C \
  --cli ~/Fission/target/quick-release/fission_cli \
  --config gcc-O0-no-debug --variants 01,02,03,04 \
  --out-dir ~/juliet-observe \
  --checks-reports-dir ~/juliet-reports/checks \
  --out docs/validation/2026-12-26-juliet-observation.md \
  --json-out ~/juliet-observe/observation.json --jobs 4
```

Harness subset: static `-DOMITGOOD` binaries so only the `bad` function runs; console cases use `--stdin-mock TEST_INPUT`, file cases read `/tmp/file.txt`. Results are restricted to the testcase's `bad` function(s).

Config `gcc-O0-no-debug`, variants `01,02,03,04`: 36 console-harness entries, 36 file-harness entries, 124 entries without a harness.

| cwe | source | binaries | compiled | with taint claims | bad-fn results | lead tier | unknown tier | observed tier |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| CWE134 | console | 20 | 20 | 8 | 8 | 0 | 0 | 8 |
| CWE134 | file | 20 | 20 | 8 | 8 | 0 | 0 | 8 |
| CWE78 | console | 16 | 16 | 8 | 16 | 0 | 0 | 16 |
| CWE78 | file | 16 | 16 | 8 | 16 | 0 | 0 | 16 |

Totals: 72/72 compiled, 32 with taint claims, 48 bad-function results (0 lead, 0 unknown, 48 observed).

## Static leads by harness availability (from Phase 3 reports)

| harness | binaries | lead results | unknown results | observed results |
|---|---:|---:|---:|---:|
| console | 36 | 85 | 0 | 0 |
| file | 36 | 85 | 0 | 0 |
| no_harness | 124 | 263 | 0 | 0 |

## Breakdown of the 72 static harness entries

- **32 entries with taint claims (48 observed results, 0 lead, 0 unknown):** `fprintf` (8 entries, 8 `format-not-literal`), `snprintf` (8 entries, 8 `format-not-literal`), `popen` (8 entries, 16 results: `command-from-input` + `command-not-literal`), and `system` (8 entries, 16 results: `command-from-input` + `command-not-literal`).
- **24 entries with 0 claims (`printf`, `vfprintf`, `vprintf` × console/file × 4 variants):** in `-static` glibc binaries, the callee address carries multiple internal aliases (for example `_IO_printf`/`__printf`/`printf`, `_IO_vfprintf`, `__vprintf`). `canonical_import_name` does not normalize `_IO_` or non-`_chk` `__` prefixes, so the static binary pass did not recognize those calls as sink sites even though the dynamic Phase 3 binaries reported them.
- **16 entries with 0 claims (`execl`, `execlp` × console/file × 4 variants):** Juliet invokes `execl(COMMAND_INT_PATH, COMMAND_INT_PATH, COMMAND_ARG1, COMMAND_ARG3, NULL)` and `execlp(COMMAND_INT, COMMAND_INT, COMMAND_ARG1, COMMAND_ARG3, NULL)`, passing the tainted buffer in slot 3 while the default `leads` sink table tracks slots `[0, 1]`. These also had 0 results in dynamic Phase 3.
