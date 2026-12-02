# RE-friction round 1

Gated on `b6c5a4a74740` (fission_cli sha256 `b4ca7840a660`).

## Testers

| target | model | outcome | grade | cost (USD) | turns | wall (s) | fission calls | refused | reports |
|---|---|---|---|---|---|---|---|---|---|
| frame_parser | haiku | solved | emulator-accepts | 0.0232 | 33 | 309.3 | 31 | 0 | 4 |
| serial_check | haiku | solved | emulator-accepts | 0.0218 | 21 | 331.0 | 20 | 0 | 5 |
| tiny_vm | haiku | solved | emulator-accepts | 0.0188 | 17 | 256.0 | 19 | 0 | 4 |
| vault | haiku | solved | emulator-accepts | 0.0204 | 14 | 241.2 | 14 | 0 | 3 |

Total tester cost: USD 0.0842.

## Gate

| verdict | count |
|---|---|
| admitted | 10 |
| already-supported | 0 |
| flaky | 0 |
| not-reproducible | 1 |
| overspecified | 5 |
| unprobeable | 0 |
| unrunnable | 0 |

## Observations

| id | category | verdict | need | title |
|---|---|---|---|---|
| `r001-frame_parser-1` | missing | not-reproducible | — | main is not discovered as a function; only reachable via __libc_start_main argument in _start |
| `r001-frame_parser-2` | wrong | overspecified | — | decomp of sub_10017d4 yields a stub with an uninitialised rax instead of a body matching the push/pop prologue |
| `r001-frame_parser-3` | wrong | overspecified | — | decomp of main reads frame bytes as undeclared tmp_ globals and loses the running checksum |
| `r001-frame_parser-4` | costly | admitted | [disasm-addr-silently-stops-after-1bff8f](../../disasm-addr-silently-stops-after-1bff8f.md) | disasm --addr silently stops after 20 instructions with no truncation marker |
| `r001-serial_check-1` | wrong | admitted | [decomp-license-check-drops-16-bcd75b](../../decomp-license-check-drops-16-bcd75b.md) | decomp of the license check drops 16-bit truncation and invents register-width and sign checks, so the arithmetic reads as unsatisfiable |
| `r001-serial_check-2` | wrong | admitted | [verify-ground-truth-reports-diverged-5786b5](../../verify-ground-truth-reports-diverged-5786b5.md) | verify ground-truth reports Diverged for main because a machine call at its epilogue is missing from the HIR tree, even though all three runs return the same value |
| `r001-serial_check-3` | costly | admitted | [sandbox-json-writes-megabytes-debug-e4bb8b](../../sandbox-json-writes-megabytes-debug-e4bb8b.md) | sandbox --json writes megabytes of DEBUG/INFO logs to stderr for a single run, which floods the tool output |
| `r001-serial_check-4` | missing | overspecified | — | main is not named: the function passed to __libc_start_main is left as sub_1001520 |
| `r001-serial_check-5` | confusing | admitted | [sandbox-guest-output-stdout-array-ca1427](../../sandbox-guest-output-stdout-array-ca1427.md) | sandbox guest_output.stdout is an array of byte integers, not text, so the program's message has to be decoded by hand |
| `r001-tiny_vm-1` | wrong | overspecified | — | list reports interior push instructions as functions (sub_10017f4, sub_10017f6, sub_10017f8) |
| `r001-tiny_vm-2` | wrong | admitted | [decomp-mid-prologue-address-0x10017f4-1a739c](../../decomp-mid-prologue-address-0x10017f4-1a739c.md) | decomp of the mid-prologue address 0x10017f4 returns an empty body with no instructions lifted |
| `r001-tiny_vm-3` | missing | admitted | [main-named-listed-function-even-59a276](../../main-named-listed-function-even-59a276.md) | main is not named or listed as a function, even though __libc_start_main is called with it (0x1001600) |
| `r001-tiny_vm-4` | costly | admitted | [sandbox-json-writes-megabytes-debug-e4bb8b](../../sandbox-json-writes-megabytes-debug-e4bb8b.md) | sandbox --json writes ~450 KB of INFO/DEBUG log lines to stderr, flooding context when not redirected |
| `r001-vault-1` | wrong | admitted | [decomp-main-drops-puts-call-043614](../../decomp-main-drops-puts-call-043614.md) | decomp of main drops the puts() call that prints the verdict, and the 26-byte compare is garbled |
| `r001-vault-2` | wrong | overspecified | — | list reports sleigh-scan-inferred functions at addresses inside main's instruction bytes |
| `r001-vault-3` | confusing | admitted | [decomp-prints-rodata-table-address-5cc5cc](../../decomp-prints-rodata-table-address-5cc5cc.md) | decomp prints the rodata table address as a bare decimal (16778304) instead of 0x1000440 |

Reasons for every non-admitted verdict are in `gate.json`.
