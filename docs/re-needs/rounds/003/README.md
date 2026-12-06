# RE-friction round 3

Gated on `e8e36012b6ac` (fission_cli sha256 `97f23b034a7d`).

## Testers

| target | model | outcome | grade | cost (USD) | turns | wall (s) | fission calls | refused | reports |
|---|---|---|---|---|---|---|---|---|---|
| crc_gate.O0.aarch64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0122 | 18 | 123.4 | 22 | 0 | 3 |
| crc_gate.O0.x86_64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0164 | 34 | 115.0 | 25 | 0 | 4 |
| crc_gate.O2.x86_64 | claude-haiku-5-5 | — | no-report | 0.0857 | 76 | 713.4 | 169 | 1 | 3 |
| crc_gate.Os.aarch64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0166 | 30 | 135.7 | 27 | 0 | 4 |
| crc_gate.Os.x86_64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0113 | 17 | 97.9 | 7 | 0 | 3 |
| dispatch_table.O0.aarch64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0267 | 48 | 224.4 | 37 | 0 | 5 |
| dispatch_table.O0.x86_64 | claude-haiku-5-5 | solved | emulator-accepts | 0.021 | 40 | 155.1 | 29 | 0 | 4 |
| dispatch_table.O2.aarch64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0379 | 68 | 279.2 | 52 | 0 | 5 |
| dispatch_table.O2.x86_64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0455 | 71 | 241.5 | 40 | 0 | 4 |
| dispatch_table.Os.aarch64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0234 | 42 | 199.3 | 31 | 0 | 4 |
| dispatch_table.Os.x86_64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0336 | 51 | 185.0 | 39 | 0 | 3 |
| float_gate.O0.aarch64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0135 | 24 | 102.4 | 25 | 0 | 3 |
| float_gate.O0.x86_64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0116 | 15 | 80.9 | 19 | 0 | 3 |
| float_gate.O2.aarch64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0114 | 19 | 88.7 | 21 | 0 | 3 |
| float_gate.O2.x86_64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0118 | 15 | 76.2 | 16 | 0 | 4 |
| float_gate.Os.aarch64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0115 | 17 | 74.3 | 16 | 0 | 3 |
| float_gate.Os.x86_64 | claude-haiku-5-5 | solved | emulator-accepts | 0.007 | 13 | 45.2 | 12 | 0 | 3 |
| frame_parser.O0.aarch64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0106 | 20 | 81.3 | 24 | 0 | 3 |
| frame_parser.O0.x86_64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0098 | 18 | 65.6 | 15 | 0 | 3 |
| frame_parser.O2.aarch64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0119 | 16 | 73.4 | 11 | 0 | 4 |
| frame_parser.O2.x86_64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0136 | 21 | 77.9 | 17 | 0 | 4 |
| frame_parser.Os.aarch64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0133 | 20 | 89.1 | 17 | 0 | 5 |
| frame_parser.Os.x86_64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0092 | 16 | 66.4 | 16 | 0 | 3 |
| multi_fn.O0.aarch64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0171 | 27 | 113.5 | 26 | 0 | 4 |
| multi_fn.O0.x86_64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0168 | 33 | 126.4 | 36 | 0 | 4 |
| multi_fn.O2.aarch64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0183 | 17 | 106.5 | 16 | 0 | 4 |
| multi_fn.O2.x86_64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0227 | 22 | 147.5 | 24 | 0 | 3 |
| multi_fn.Os.aarch64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0268 | 30 | 258.6 | 30 | 0 | 4 |
| multi_fn.Os.x86_64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0146 | 20 | 103.2 | 22 | 0 | 4 |
| recursion.O0.aarch64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0179 | 30 | 107.8 | 24 | 0 | 3 |
| recursion.O0.x86_64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0067 | 17 | 109.8 | 17 | 0 | 3 |
| recursion.O2.aarch64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0212 | 41 | 186.9 | 33 | 1 | 5 |
| recursion.O2.x86_64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0171 | 27 | 119.8 | 20 | 0 | 4 |
| recursion.Os.aarch64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0105 | 15 | 61.9 | 13 | 0 | 3 |
| recursion.Os.x86_64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0074 | 16 | 56.7 | 12 | 0 | 3 |
| serial_check.O0.x86_64 | claude-haiku-5-5 | solved | emulator-accepts | 0.006 | 15 | 41.9 | 17 | 0 | 3 |
| serial_check.O2.aarch64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0118 | 15 | 66.3 | 17 | 0 | 3 |
| serial_check.O2.x86_64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0094 | 12 | 55.9 | 9 | 0 | 3 |
| serial_check.Os.aarch64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0093 | 15 | 56.4 | 13 | 0 | 3 |
| serial_check.Os.x86_64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0089 | 12 | 45.2 | 7 | 0 | 4 |
| state_machine.O0.aarch64 | claude-haiku-5-5 | solved | emulator-accepts | 0.014 | 19 | 83.4 | 17 | 0 | 3 |
| state_machine.O0.x86_64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0074 | 18 | 45.4 | 18 | 0 | 4 |
| state_machine.O2.aarch64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0078 | 16 | 48.4 | 18 | 0 | 3 |
| state_machine.O2.x86_64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0078 | 16 | 56.6 | 15 | 0 | 3 |
| state_machine.Os.aarch64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0095 | 16 | 50.7 | 14 | 0 | 3 |
| state_machine.Os.x86_64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0071 | 14 | 46.8 | 15 | 0 | 3 |
| strobf.O0.aarch64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0178 | 22 | 99.2 | 21 | 0 | 3 |
| strobf.O0.x86_64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0177 | 34 | 95.5 | 37 | 0 | 3 |
| strobf.O2.aarch64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0164 | 24 | 90.6 | 23 | 0 | 5 |
| strobf.O2.x86_64 | claude-haiku-5-5 | solved | emulator-accepts | 0.015 | 15 | 76.5 | 14 | 0 | 3 |
| strobf.Os.aarch64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0155 | 17 | 95.3 | 16 | 0 | 3 |
| strobf.Os.x86_64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0145 | 20 | 89.7 | 20 | 0 | 3 |
| struct_union.O0.aarch64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0115 | 17 | 60.4 | 17 | 0 | 4 |
| struct_union.O0.x86_64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0099 | 16 | 54.3 | 14 | 0 | 3 |
| struct_union.O2.aarch64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0197 | 16 | 101.9 | 15 | 0 | 3 |
| struct_union.O2.x86_64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0194 | 12 | 121.2 | 11 | 0 | 3 |
| struct_union.Os.aarch64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0109 | 19 | 74.2 | 15 | 0 | 3 |
| struct_union.Os.x86_64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0109 | 16 | 61.9 | 16 | 0 | 3 |
| switch_router.O0.aarch64 | claude-haiku-5-5 | partial | no-answer | 0.0275 | 35 | 158.2 | 23 | 0 | 3 |
| switch_router.O0.x86_64 | claude-haiku-5-5 | partial | no-answer | 0.0297 | 28 | 199.1 | 18 | 0 | 3 |
| switch_router.O2.aarch64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0373 | 43 | 192.5 | 39 | 0 | 5 |
| switch_router.O2.x86_64 | claude-haiku-5-5 | partial | no-answer | 0.0252 | 33 | 157.3 | 23 | 0 | 3 |
| switch_router.Os.aarch64 | claude-haiku-5-5 | partial | no-answer | 0.0187 | 22 | 115.5 | 20 | 0 | 3 |
| switch_router.Os.x86_64 | claude-haiku-5-5 | partial | no-answer | 0.0227 | 27 | 130.7 | 21 | 0 | 3 |
| tiny_vm.O0.aarch64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0136 | 23 | 79.5 | 21 | 0 | 5 |
| tiny_vm.O0.x86_64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0103 | 14 | 61.0 | 14 | 0 | 4 |
| tiny_vm.O2.aarch64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0131 | 18 | 77.2 | 17 | 0 | 4 |
| tiny_vm.O2.x86_64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0133 | 16 | 85.6 | 22 | 0 | 3 |
| tiny_vm.Os.aarch64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0391 | 28 | 219.4 | 26 | 0 | 3 |
| tiny_vm.Os.x86_64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0136 | 15 | 78.7 | 16 | 0 | 3 |
| vault.O0.aarch64 | claude-haiku-5-5 | solved | emulator-accepts | 0.014 | 29 | 69.2 | 24 | 0 | 4 |
| vault.O0.x86_64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0081 | 16 | 49.9 | 14 | 0 | 4 |
| vault.O2.aarch64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0099 | 20 | 54.5 | 22 | 0 | 3 |
| vault.O2.x86_64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0121 | 27 | 66.3 | 26 | 0 | 3 |
| vault.Os.aarch64 | claude-haiku-5-5 | solved | emulator-accepts | 0.0098 | 18 | 55.2 | 21 | 0 | 3 |
| vault.Os.x86_64 | claude-haiku-5-5 | partial | emulator-rejects | 0.0195 | 34 | 109.6 | 31 | 0 | 4 |

Total tester cost: USD 1.2782.

## Gate

| verdict | count |
|---|---|
| admitted | 131 |
| already-supported | 11 |
| flaky | 0 |
| not-reproducible | 62 |
| overspecified | 54 |
| unprobeable | 0 |
| unrunnable | 6 |

## Observations

| id | category | verdict | need | title |
|---|---|---|---|---|
| `r003-crc_gate.O0.aarch64-1` | costly | not-reproducible | — | sandbox --json dumps ~2MB of debug log to stdout/stderr before the result |
| `r003-crc_gate.O0.aarch64-2` | wrong | overspecified | — | decomp of the init_array routine at 0x10109a4 returns only param_1, dropping a ~40-instruction body |
| `r003-crc_gate.O0.aarch64-3` | confusing | admitted | [main-identified-start-passes-main-3c520c](../../main-identified-start-passes-main-3c520c.md) | main is not identified: _start passes main as a literal address, list shows only sub_10105b4 and a bogus global |
| `r003-crc_gate.O0.x86_64-1` | costly | not-reproducible | — | sandbox --json floods output with INFO/DEBUG loader and trace logs (754KB) for a trivial run |
| `r003-crc_gate.O0.x86_64-2` | missing | admitted | [hex-refuses-addresses-inside-pt-c9d1a3](../../hex-refuses-addresses-inside-pt-c9d1a3.md) | hex refuses addresses inside a PT_LOAD segment that has no section header (.bss-like runtime table) |
| `r003-crc_gate.O0.x86_64-3` | wrong | admitted | [decomp-crc-table-builder-drops-aabd55](../../decomp-crc-table-builder-drops-aabd55.md) | decomp of CRC-table builder drops the store into the global table and returns an uninitialised value |
| `r003-crc_gate.O0.x86_64-4` | confusing | admitted | [script-run-discards-script-s-63420c](../../script-run-discards-script-s-63420c.md) | script run discards the script's final expression value and has no documented output call; emit() is unknown |
| `r003-crc_gate.O2.x86_64-1` | costly | not-reproducible | — | sandbox JSON output buries the guest result under ~60KB of INFO/DEBUG log lines on stdout |
| `r003-crc_gate.O2.x86_64-2` | confusing | not-reproducible | — | Rhai script 'print' output is silently dropped; only a thrown error shows values, and machine/emulator API is undiscoverable |
| `r003-crc_gate.O2.x86_64-3` | wrong | overspecified | — | decompiled main drops the else-branch of the hex-digit parse, leaving an empty if-body and a wrong hi-nibble check |
| `r003-crc_gate.Os.aarch64-1` | missing | not-reproducible | — | Function whose address is only taken via adr (main passed to __libc_start_main) is not discovered by list |
| `r003-crc_gate.Os.aarch64-2` | wrong | admitted | [decompiled-table-generation-loop-assigns-ffc06e](../../decompiled-table-generation-loop-assigns-ffc06e.md) | Decompiled table-generation loop assigns x15 (never set) instead of the computed w15 value |
| `r003-crc_gate.Os.aarch64-3` | confusing | not-reproducible | — | script help advertises an emit() function that does not exist; print() output is silently dropped |
| `r003-crc_gate.Os.aarch64-4` | costly | not-reproducible | — | sandbox --json mixes INFO/DEBUG tracing lines into the output stream; the JSON is unusable without 2>/dev/null and grep |
| `r003-crc_gate.Os.x86_64-1` | wrong | admitted | [decomp-crc-table-builder-drops-ffc06e](../../decomp-crc-table-builder-drops-ffc06e.md) | decomp of CRC table builder drops the 0x2f polynomial XOR and the 8-iteration bit loop |
| `r003-crc_gate.Os.x86_64-2` | costly | not-reproducible | — | sandbox --json dumps ~490KB of DEBUG/INFO log lines before the JSON result |
| `r003-crc_gate.Os.x86_64-3` | confusing | admitted | [main-identified-start-passes-main-3c520c](../../main-identified-start-passes-main-3c520c.md) | list only reports eh_frame FDE stubs for main; the real main (0x100152c) is not a named function |
| `r003-dispatch_table.O0.aarch64-1` | wrong | overspecified | — | decomp of main uses strlen's return value as the dispatch accumulator; real accumulator is a stack slot initialised to 42 |
| `r003-dispatch_table.O0.aarch64-2` | wrong | admitted | [decomp-main-drops-puts-call-043614](../../decomp-main-drops-puts-call-043614.md) | decomp of main silently drops the 'dispatch accepted' branch (first-vs-last byte check and puts call) |
| `r003-dispatch_table.O0.aarch64-3` | costly | admitted | [sandbox-json-floods-output-info-404a76](../../sandbox-json-floods-output-info-404a76.md) | sandbox --json floods output with INFO/DEBUG trace lines (one per executed instruction) before the JSON |
| `r003-dispatch_table.O0.aarch64-4` | confusing | not-reproducible | — | script run: print() output is silently dropped from --json; emit() signature is not documented in --help |
| `r003-dispatch_table.O0.aarch64-5` | confusing | overspecified | — | list shows the real functions (main, handlers) as unnamed or eh_frame entries; main is absent by name |
| `r003-dispatch_table.O0.x86_64-1` | wrong | admitted | [decomp-dispatcher-shows-function-pointer-ffc06e](../../decomp-dispatcher-shows-function-pointer-ffc06e.md) | decomp of dispatcher shows the function-pointer table as raw arithmetic instead of resolving table entries |
| `r003-dispatch_table.O0.x86_64-2` | missing | unrunnable | — | tiny leaf handlers (0x1001730..0x10017c0) are unnamed eh_frame-only entries; no function records for them |
| `r003-dispatch_table.O0.x86_64-3` | confusing | unrunnable | — | script run: print() output is discarded and emit() is undefined; no documented way to return results other than throwing |
| `r003-dispatch_table.O0.x86_64-4` | slow | admitted | [script-run-hits-hard-500ms-7c149d](../../script-run-hits-hard-500ms-7c149d.md) | script run hits a hard 500ms / 1M-operation limit on a 262k-iteration search with no partial output or documented budget flag |
| `r003-dispatch_table.O2.aarch64-1` | missing | not-reproducible | — | main is not listed as a function; only reachable via adr in _start's __libc_start_main call |
| `r003-dispatch_table.O2.aarch64-2` | wrong | overspecified | — | decompile of the init routine at 0x1010744 collapses to 'return param_1' though it loops over an init array calling blr |
| `r003-dispatch_table.O2.aarch64-3` | confusing | admitted | [decompile-main-renders-data-rel-a3795c](../../decompile-main-renders-data-rel-a3795c.md) | decompile of main renders the .data.rel.ro dispatch table as raw address arithmetic (16910368 + i<<4) |
| `r003-dispatch_table.O2.aarch64-4` | confusing | not-reproducible | — | script API: emit() only takes non-string types and print() output is not surfaced; only throw() shows data |
| `r003-dispatch_table.O2.aarch64-5` | costly | not-reproducible | — | script run limits (1M ops, 500 ms wall clock) make a 8^5 brute force need many manual slices; limits are not tunable from the CLI |
| `r003-dispatch_table.O2.x86_64-1` | wrong | admitted | [decomp-main-drops-puts-call-043614](../../decomp-main-drops-puts-call-043614.md) | decomp of main drops the puts() accept/refuse message path and returns a bare value |
| `r003-dispatch_table.O2.x86_64-2` | confusing | not-reproducible | — | script emit() takes only a map; emit(string) fails at runtime with 'Function not found' and no usage hint |
| `r003-dispatch_table.O2.x86_64-3` | costly | not-reproducible | — | script engine op budget (1M ops) is hit by a 5-deep nested loop of ~32k iterations with no warning of the budget |
| `r003-dispatch_table.O2.x86_64-4` | wrong | admitted | [decomp-init-array-loop-0x1001780-043614](../../decomp-init-array-loop-0x1001780-043614.md) | decomp of the init-array loop at 0x1001780 is a 2-line stub that drops the loop and indirect calls |
| `r003-dispatch_table.Os.aarch64-1` | wrong | admitted | [decomp-dispatcher-shows-function-pointer-ffc06e](../../decomp-dispatcher-shows-function-pointer-ffc06e.md) | Decompiler drops the second argument of an indirect call loaded from a function-pointer table |
| `r003-dispatch_table.Os.aarch64-2` | wrong | admitted | [main-0x10105ac-function-list-labelled-46190b](../../main-0x10105ac-function-list-labelled-46190b.md) | main at 0x10105ac is not a function in the list; it is labelled as eh_frame data |
| `r003-dispatch_table.Os.aarch64-3` | wrong | overspecified | — | decomp of 0x10106b8 collapses to `return param_1` although the bytes are a multi-block loop |
| `r003-dispatch_table.Os.aarch64-4` | confusing | not-reproducible | — | script run: print() output is silent, emit is not registered, and loops hit an opaque 'Too many operations' limit |
| `r003-dispatch_table.Os.x86_64-1` | wrong | admitted | [decomp-drops-mov-eax-0x2a-cde275](../../decomp-drops-mov-eax-0x2a-cde275.md) | decomp drops the mov EAX,0x2a that seeds the accumulator in main; uses strlen result instead |
| `r003-dispatch_table.Os.x86_64-2` | confusing | admitted | [script-run-discards-script-s-63420c](../../script-run-discards-script-s-63420c.md) | script run --json silently drops print() output; only emit(#{kind,value}) reaches findings, and its signature is undocumented |
| `r003-dispatch_table.Os.x86_64-3` | costly | already-supported | — | sandbox --json puts exit_code and guest stdout at the end of a multi-KB behaviour event log |
| `r003-float_gate.O0.aarch64-1` | wrong | admitted | [aarch64-decompile-main-drops-whole-addc15](../../aarch64-decompile-main-drops-whole-addc15.md) | AArch64 decompile of main drops the whole FP-arithmetic and the 'gate open' branch |
| `r003-float_gate.O0.aarch64-2` | missing | overspecified | — | Function list has no real function for main or the helpers; sub_1010810 (size 0) is a bogus entry |
| `r003-float_gate.O0.aarch64-3` | costly | admitted | [sandbox-json-prints-hundreds-info-bfdb07](../../sandbox-json-prints-hundreds-info-bfdb07.md) | sandbox --json prints hundreds of INFO/DEBUG log lines and a huge event trace; guest stdout is a byte array |
| `r003-float_gate.O0.x86_64-1` | wrong | admitted | [decomp-main-misstates-polynomial-mulsd-5786b5](../../decomp-main-misstates-polynomial-mulsd-5786b5.md) | decomp of main misstates the polynomial: mulsd by x emitted where asm multiplies 2.5 by x only (x*x*2.5 instead of 2.5*x) |
| `r003-float_gate.O0.x86_64-2` | wrong | overspecified | — | Inferred prototype for fabs helper sub_10017c0 is `double sub_10017c0(void)` though it takes a double argument in XMM0 |
| `r003-float_gate.O0.x86_64-3` | costly | admitted | [sandbox-json-writes-megabytes-debug-e4bb8b](../../sandbox-json-writes-megabytes-debug-e4bb8b.md) | sandbox prints ~200 INFO/DEBUG trace lines per run into the tool output even with --json |
| `r003-float_gate.O2.aarch64-1` | missing | not-reproducible | — | Function discovery misses main: entry's __libc_start_main argument 0x10104dc is not listed |
| `r003-float_gate.O2.aarch64-2` | wrong | admitted | [decompiled-main-drops-decimal-digit-132cb3](../../decompiled-main-drops-decimal-digit-132cb3.md) | Decompiled main drops the decimal digit accumulation loop (accumulator never updated) |
| `r003-float_gate.O2.aarch64-3` | confusing | overspecified | — | decomp --addr on a non-main helper (0x1010620) returns a one-line function with no hint it is an init-array walker |
| `r003-float_gate.O2.x86_64-1` | wrong | overspecified | — | decomp of main renders the fabs idiom (xorpd+maxsd on sign mask) as an integer XOR/compare and leaves rodata double constants as unnamed tmp_ symbols |
| `r003-float_gate.O2.x86_64-2` | confusing | overspecified | — | The entry-point main (passed to __libc_start_main, and shown by sandbox as main=0x10014F0) is listed and decompiled as sub_10014f0 with no name 'main' |
| `r003-float_gate.O2.x86_64-3` | costly | admitted | [disasm-addr-silently-stops-after-1bff8f](../../disasm-addr-silently-stops-after-1bff8f.md) | disasm --addr on a function silently truncates at the default 20 instructions; the --function flag that returns the whole body is easy to miss |
| `r003-float_gate.O2.x86_64-4` | costly | admitted | [sandbox-without-json-streams-one-09ccfd](../../sandbox-without-json-streams-one-09ccfd.md) | sandbox without --json streams one DEBUG line per executed instruction to stderr, flooding the output (~120 lines per run) |
| `r003-float_gate.Os.aarch64-1` | wrong | admitted | [aarch64-decompile-renders-fp-constant-ffc06e](../../aarch64-decompile-renders-fp-constant-ffc06e.md) | AArch64 decompile renders FP constant loads (adrp+ldr d / fmov) as string literals, garbling the comparison logic |
| `r003-float_gate.Os.aarch64-2` | missing | overspecified | — | function list misses the real main (0x10104dc, reached via __libc_start_main); only a stub 'sub_1010608' is listed |
| `r003-float_gate.Os.aarch64-3` | costly | admitted | [sandbox-json-writes-megabytes-debug-e4bb8b](../../sandbox-json-writes-megabytes-debug-e4bb8b.md) | sandbox run floods stderr with per-instruction DEBUG trace lines, burying the program output |
| `r003-float_gate.Os.x86_64-1` | wrong | admitted | [decomp-renders-cvttsd2si-range-checks-ffc06e](../../decomp-renders-cvttsd2si-range-checks-ffc06e.md) | decomp renders cvttsd2si range checks as huge magic integer constants |
| `r003-float_gate.Os.x86_64-2` | missing | overspecified | — | decomp does not inline .rodata double constants loaded by movsd/addsd |
| `r003-float_gate.Os.x86_64-3` | confusing | admitted | [ucomisd-comisd-comparisons-decompiled-calls-5cc5cc](../../ucomisd-comisd-comparisons-decompiled-calls-5cc5cc.md) | ucomisd/comisd comparisons decompiled as calls to __isnan with no arguments |
| `r003-frame_parser.O0.aarch64-1` | wrong | admitted | [list-omits-real-main-function-a0dd7c](../../list-omits-real-main-function-a0dd7c.md) | list omits the real main function; _start's __libc_start_main main pointer is not followed, so main appears only as an eh_frame entry with no name |
| `r003-frame_parser.O0.aarch64-2` | wrong | overspecified | — | decomp of a loop-based init function (adr of init_array, indirect calls) collapses to 'return param_1' |
| `r003-frame_parser.O0.aarch64-3` | costly | admitted | [sandbox-json-writes-megabytes-debug-e4bb8b](../../sandbox-json-writes-megabytes-debug-e4bb8b.md) | sandbox --json prints per-ELF-segment DEBUG logs on stderr (~76KB for one run), flooding context |
| `r003-frame_parser.O0.x86_64-1` | confusing | admitted | [entry-decompile-shows-main-bogus-685621](../../entry-decompile-shows-main-bogus-685621.md) | Entry decompile shows main as a bogus global and main is never named in list |
| `r003-frame_parser.O0.x86_64-2` | wrong | admitted | [decompile-prologue-like-address-0x1001a34-fe7c7f](../../decompile-prologue-like-address-0x1001a34-fe7c7f.md) | Decompile of prologue-like address 0x1001a34 yields an empty body with an undefined read |
| `r003-frame_parser.O0.x86_64-3` | costly | admitted | [decompiled-loop-field-struct-output-61ccc9](../../decompiled-loop-field-struct-output-61ccc9.md) | Decompiled loop/field struct output hides the frame layout; no way to name struct fields |
| `r003-frame_parser.O2.aarch64-1` | costly | not-reproducible | — | sandbox run floods output with one DEBUG line per emulated instruction |
| `r003-frame_parser.O2.aarch64-2` | missing | not-reproducible | — | list omits the program's main function (only reachable via __libc_start_main) |
| `r003-frame_parser.O2.aarch64-3` | wrong | overspecified | — | decomp of main names PLT stubs sub_1010890/sub_10108a0 instead of puts/printf and leaves temporaries undefined |
| `r003-frame_parser.O2.aarch64-4` | costly | admitted | [xrefs-pcode-dumps-61kb-json-0fe34e](../../xrefs-pcode-dumps-61kb-json-0fe34e.md) | xrefs --pcode dumps ~61KB of JSON with no filter or per-address option |
| `r003-frame_parser.O2.x86_64-1` | wrong | admitted | [decomp-main-drops-puts-call-043614](../../decomp-main-drops-puts-call-043614.md) | decomp of main drops the XOR-0x5c running checksum and compares the wrong variable against the frame's last byte |
| `r003-frame_parser.O2.x86_64-2` | wrong | admitted | [decomp-main-passes-wrong-argument-5786b5](../../decomp-main-passes-wrong-argument-5786b5.md) | decomp of main passes the wrong argument to puts: string literal addresses are replaced by a register value |
| `r003-frame_parser.O2.x86_64-3` | confusing | admitted | [disasm-addr-function-start-defaults-d3dc37](../../disasm-addr-function-start-defaults-d3dc37.md) | disasm --addr on a function start defaults to 20 instructions, silently truncating; the function size is only shown with --function |
| `r003-frame_parser.O2.x86_64-4` | costly | already-supported | — | sandbox --json dumps the full per-instruction HLE event log and metrics (~10 KB) to answer a one-line stdout question |
| `r003-frame_parser.Os.aarch64-1` | missing | already-supported | — | list omits the real main() although _start passes it to __libc_start_main |
| `r003-frame_parser.Os.aarch64-2` | wrong | overspecified | — | decomp of the init-array loop at 0x101077c drops the loop and the indirect calls entirely |
| `r003-frame_parser.Os.aarch64-3` | confusing | admitted | [decomp-frame-parser-main-goto-5cc5cc](../../decomp-frame-parser-main-goto-5cc5cc.md) | decomp of frame_parser main is goto-soup with a bogus struct s2 for the byte buffer; hex decode and checksum logic are hard to recover |
| `r003-frame_parser.Os.aarch64-4` | costly | already-supported | — | sandbox --json returns a full behavior trace and stdout as a byte array; the answer is buried and DEBUG logs flood stderr |
| `r003-frame_parser.Os.aarch64-5` | confusing | admitted | [disasm-arch-single-arch-elf-715a96](../../disasm-arch-single-arch-elf-715a96.md) | disasm --arch on a single-arch ELF fails with a universal-binary error instead of accepting or checking the arch |
| `r003-frame_parser.Os.x86_64-1` | wrong | overspecified | — | decomp of main: hex-parse loop and jump-table switch come out as goto spaghetti with garbage names and absolute case values |
| `r003-frame_parser.Os.x86_64-2` | missing | admitted | [list-report-real-main-function-59a276](../../list-report-real-main-function-59a276.md) | list does not report the real main function (0x100157c); only eh_frame fragments with empty names and size-0 sub_ stubs appear |
| `r003-frame_parser.Os.x86_64-3` | confusing | already-supported | — | sandbox prints hundreds of DEBUG/INFO lines on stderr and the stdout JSON is buried; the --json flag does not silence logs |
| `r003-multi_fn.O0.aarch64-1` | wrong | overspecified | — | decomp drops the address-of on the out-pointer passed to sub_101078c, so the token pointer is an uninitialised local |
| `r003-multi_fn.O0.aarch64-2` | wrong | overspecified | — | decomp of sub_1010a20 loses the arguments of its second call to sub_1010aac |
| `r003-multi_fn.O0.aarch64-3` | missing | overspecified | — | PLT imports (__libc_start_main, puts) are not named at their call sites in decompiled code |
| `r003-multi_fn.O0.aarch64-4` | costly | admitted | [sandbox-json-writes-megabytes-debug-e4bb8b](../../sandbox-json-writes-megabytes-debug-e4bb8b.md) | sandbox prints a long INFO/DEBUG trace on stderr (one line per executed PC) for every run |
| `r003-multi_fn.O0.x86_64-1` | wrong | admitted | [decomp-sub-1001a10-uses-wrong-64d591](../../decomp-sub-1001a10-uses-wrong-64d591.md) | decomp of sub_1001a10 uses wrong constant multiplier (s+1 instead of k+1); verify diverges |
| `r003-multi_fn.O0.x86_64-2` | wrong | overspecified | — | decomp types sub_1001930 as void although it returns the hash that its caller consumes |
| `r003-multi_fn.O0.x86_64-3` | missing | not-reproducible | — | call cannot pass a byte buffer/string, so string-hashing helpers can't be tested directly |
| `r003-multi_fn.O0.x86_64-4` | confusing | overspecified | — | decomp of entry shows the real main pointer as a bogus global variable declaration |
| `r003-multi_fn.O2.aarch64-1` | wrong | overspecified | — | decomp of the init routine (0x10106dc, passed as __libc_start_main init) collapses to 'return param_1' |
| `r003-multi_fn.O2.aarch64-2` | wrong | not-reproducible | — | decomp of the real main (0x10104c4) drops loop-carried hash state and reads never-assigned registers (w16) |
| `r003-multi_fn.O2.aarch64-3` | missing | admitted | [list-shows-named-function-main-54130b](../../list-shows-named-function-main-54130b.md) | list shows no named function for main (0x10104c4); only an unnamed eh_frame entry, and main is only discoverable by reading _start's adr operands |
| `r003-multi_fn.O2.aarch64-4` | costly | not-reproducible | — | sandbox --json floods the output with per-instruction DEBUG/INFO tracing (~hundreds of lines) before the JSON result |
| `r003-multi_fn.O2.x86_64-1` | wrong | not-reproducible | — | decomp of 0x1001750 (constructor-table loop calling [R12]) yields an empty body with 'return rax' |
| `r003-multi_fn.O2.x86_64-2` | confusing | not-reproducible | — | decomp of main emits invalid pointer arithmetic and uninitialised register variables for the token check |
| `r003-multi_fn.O2.x86_64-3` | confusing | admitted | [disasm-silently-stops-after-20-aa629f](../../disasm-silently-stops-after-20-aa629f.md) | disasm silently stops after 20 instructions by default, truncating function listings |
| `r003-multi_fn.Os.aarch64-1` | missing | not-reproducible | — | list/function discovery misses main; only found by hand-reading _start's adr operand |
| `r003-multi_fn.Os.aarch64-2` | wrong | admitted | [decomp-init-array-loop-0x1001780-043614](../../decomp-init-array-loop-0x1001780-043614.md) | decomp of 0x1010620 (init-array loop, arm64) collapses to a single return of its first argument |
| `r003-multi_fn.Os.aarch64-3` | wrong | admitted | [decomp-main-0x10104bc-garbled-undefined-ffc06e](../../decomp-main-0x10104bc-garbled-undefined-ffc06e.md) | decomp of main (0x10104bc) is garbled: undefined loop variables, goto spaghetti, and a hex-digit expression that is not the digit value |
| `r003-multi_fn.Os.aarch64-4` | confusing | admitted | [sandbox-coverage-reports-block-addresses-79b778](../../sandbox-coverage-reports-block-addresses-79b778.md) | sandbox --coverage reports block addresses as bare decimal integers, and ttd_state registers are decimal too |
| `r003-multi_fn.Os.x86_64-1` | wrong | overspecified | — | decomp of main uses a constant loop bound for the token-hash loop (colon index rcx replaced by iVar0 which is always 0) |
| `r003-multi_fn.Os.x86_64-2` | missing | not-reproducible | — | list omits main (0x10014ac), which is only referenced as the __libc_start_main argument |
| `r003-multi_fn.Os.x86_64-3` | costly | admitted | [disasm-addr-silently-stops-after-1bff8f](../../disasm-addr-silently-stops-after-1bff8f.md) | disasm silently stops after 20 instructions by default, and the first 90-line dumps hid the rest of main |
| `r003-multi_fn.Os.x86_64-4` | costly | admitted | [sandbox-json-prints-whole-info-41b5f8](../../sandbox-json-prints-whole-info-41b5f8.md) | sandbox --json prints the whole INFO/DEBUG loader log and returns guest stdout as a byte array |
| `r003-recursion.O0.aarch64-1` | wrong | admitted | [aarch64-decompile-main-drops-whole-addc15](../../aarch64-decompile-main-drops-whole-addc15.md) | decomp of main (AArch64) drops the whole check body: recursive calls and 'fixed point found' path are missing |
| `r003-recursion.O0.aarch64-2` | missing | not-reproducible | — | list/function discovery misses main and the bl-called helper functions in a binary with no symbols |
| `r003-recursion.O0.aarch64-3` | confusing | not-reproducible | — | script run: print() output is invisible and emit() does not exist; results only surface via thrown errors, ops budget undocumented |
| `r003-recursion.O0.x86_64-1` | confusing | overspecified | — | list names no recursive functions; many entries are unnamed eh_frame stubs or sleigh-scan fragments inside .text |
| `r003-recursion.O0.x86_64-2` | wrong | overspecified | — | main decompile types argv[1] as char** and the entry stub declares a data symbol as a variable |
| `r003-recursion.O0.x86_64-3` | costly | admitted | [sandbox-json-writes-68kb-debug-1ce3de](../../sandbox-json-writes-68kb-debug-1ce3de.md) | sandbox --json writes ~68KB of DEBUG/INFO logs to the terminal, burying the result |
| `r003-recursion.O2.aarch64-1` | costly | admitted | [sandbox-json-writes-megabytes-debug-e4bb8b](../../sandbox-json-writes-megabytes-debug-e4bb8b.md) | sandbox --json dumps tens of KB of DEBUG section/trace logs on stderr before the result |
| `r003-recursion.O2.aarch64-2` | wrong | admitted | [disasm-resolves-adr-operands-libc-e368a9](../../disasm-resolves-adr-operands-libc-e368a9.md) | disasm resolves the adr operands of __libc_csu_init-style init_array loop to 0x1000000 (both bounds identical) |
| `r003-recursion.O2.aarch64-3` | wrong | not-reproducible | — | decomp of the init_array loop at 0x1010604 returns a stub that ignores the indirect blr calls |
| `r003-recursion.O2.aarch64-4` | wrong | admitted | [list-reports-real-main-entry-e05236](../../list-reports-real-main-entry-e05236.md) | list reports the real main (entry's argument, 0x10104c4) as kind eh_frame with no function kind |
| `r003-recursion.O2.aarch64-5` | confusing | not-reproducible | — | script run: emit(int) fails with 'Function not found: emit (i64)' and print() is silently dropped; only emit(map) works |
| `r003-recursion.O2.x86_64-1` | wrong | admitted | [decomp-main-0x10014b0-emits-unstructured-8798d3](../../decomp-main-0x10014b0-emits-unstructured-8798d3.md) | decomp of main (0x10014b0) emits unstructured goto-style control flow with uninitialized variables; the Collatz loop and the gcd loop are not recovered |
| `r003-recursion.O2.x86_64-2` | confusing | unrunnable | — | script run: the emit() API is undocumented; emit(array) and emit(int) fail with 'Function not found' and only emit(map) works |
| `r003-recursion.O2.x86_64-3` | costly | admitted | [sandbox-json-guest-stdout-byte-adf2bd](../../sandbox-json-guest-stdout-byte-adf2bd.md) | sandbox --json: guest stdout is a byte array of integers and the envelope is dominated by a per-instruction trace, so the answer is buried |
| `r003-recursion.O2.x86_64-4` | costly | not-reproducible | — | script run: hard 1M-operation and 500ms budget with no way to raise it; a plain 100k-iteration search aborts with 'Too many operations' |
| `r003-recursion.Os.aarch64-1` | missing | not-reproducible | — | list omits main: the __libc_start_main main pointer in _start is not promoted to a function |
| `r003-recursion.Os.aarch64-2` | wrong | admitted | [decomp-main-drops-final-puts-addc15](../../decomp-main-drops-final-puts-addc15.md) | decomp of main drops the final puts call and its string; control flow of the Collatz and digit-parse loops is garbled |
| `r003-recursion.Os.aarch64-3` | costly | not-reproducible | — | sandbox --json floods output with per-instruction DEBUG/INFO trace lines before the JSON |
| `r003-recursion.Os.x86_64-1` | wrong | overspecified | — | decomp of main renders Collatz/popcount/gcd loops with undefined and misattributed variables |
| `r003-recursion.Os.x86_64-2` | missing | overspecified | — | main is not named or recovered as main; list shows it only as sub_10014ac |
| `r003-recursion.Os.x86_64-3` | costly | already-supported | — | sandbox --json floods stderr with DEBUG/INFO logs on every run |
| `r003-serial_check.O0.x86_64-1` | missing | overspecified | — | Entry-called main is not identified; list shows only sub_ names even though __libc_start_main passes main as first arg |
| `r003-serial_check.O0.x86_64-2` | wrong | admitted | [decompile-key-checker-treats-4-ffc06e](../../decompile-key-checker-treats-4-ffc06e.md) | Decompile of key checker treats 4-byte dword load at param as struct field access (param_1->field_0) and casts bytes oddly |
| `r003-serial_check.O0.x86_64-3` | costly | admitted | [hex-digit-helper-decompile-full-61ccc9](../../hex-digit-helper-decompile-full-61ccc9.md) | Hex-digit helper decompile is full of decompiler temporaries (__gvn_join_*, uVar25/uVar35/uVar47) that obscure a simple range mapping |
| `r003-serial_check.O2.aarch64-1` | wrong | admitted | [decomp-aarch64-main-0x1010544-passed-4df26e](../../decomp-aarch64-main-0x1010544-passed-4df26e.md) | decomp of AArch64 main (0x1010544, passed to __libc_start_main) collapses the whole body to 'return 1/2' |
| `r003-serial_check.O2.aarch64-2` | missing | admitted | [list-info-identify-main-libc-25544b](../../list-info-identify-main-libc-25544b.md) | list/info do not identify main; __libc_start_main's main argument is not surfaced as a function |
| `r003-serial_check.O2.aarch64-3` | confusing | admitted | [disasm-addr-function-start-defaults-d3dc37](../../disasm-addr-function-start-defaults-d3dc37.md) | disasm defaults to 20 instructions and silently truncates long functions; --function flag is not the default |
| `r003-serial_check.O2.x86_64-1` | wrong | admitted | [decomp-crc-table-builder-drops-ffc06e](../../decomp-crc-table-builder-drops-ffc06e.md) | decomp drops 16-bit masking of a rotate-left idiom (rol16 shown as (A<<5)\|(A/2048) on a uint) |
| `r003-serial_check.O2.x86_64-2` | confusing | admitted | [decomp-emits-sign-checks-registers-5cc5cc](../../decomp-emits-sign-checks-registers-5cc5cc.md) | decomp emits sign checks on registers r12-r15 and argv that were never assigned in main |
| `r003-serial_check.O2.x86_64-3` | costly | admitted | [sandbox-json-writes-68kb-debug-1ce3de](../../sandbox-json-writes-68kb-debug-1ce3de.md) | sandbox prints ~230 lines of INFO/DEBUG logs to stderr before the JSON, with no quiet option |
| `r003-serial_check.Os.aarch64-1` | wrong | admitted | [decomp-license-check-drops-16-bcd75b](../../decomp-license-check-drops-16-bcd75b.md) | decomp of main drops the puts() call and mis-lowers the bitfield rotate in the license check |
| `r003-serial_check.Os.aarch64-2` | missing | overspecified | — | list/info report only 3 functions; main is not discovered although _start passes it to __libc_start_main |
| `r003-serial_check.Os.aarch64-3` | confusing | admitted | [sandbox-output-buried-info-debug-ca1427](../../sandbox-output-buried-info-debug-ca1427.md) | sandbox output is buried in INFO/DEBUG log lines on stderr and --json stdout is the only clean channel |
| `r003-serial_check.Os.x86_64-1` | wrong | admitted | [aarch64-decompile-main-drops-whole-addc15](../../aarch64-decompile-main-drops-whole-addc15.md) | Hex-digit decode in main drops the A-F branch: letters reuse previous digit value |
| `r003-serial_check.Os.x86_64-2` | confusing | admitted | [magic-4-byte-compare-shown-8cd9c8](../../magic-4-byte-compare-shown-8cd9c8.md) | Magic 4-byte compare is shown as decimal 760107846 instead of the 'FSN-' string |
| `r003-serial_check.Os.x86_64-3` | confusing | overspecified | — | main is not named: entry's __libc_start_main main argument shows as sub_10014ec with no 'main' name |
| `r003-serial_check.Os.x86_64-4` | costly | not-reproducible | — | sandbox --json interleaves hundreds of DEBUG/INFO trace lines (one per instruction) with the JSON result |
| `r003-state_machine.O0.aarch64-1` | wrong | overspecified | — | decomp of main drops the second acceptance check (counter == 2) and leaves the counter unused |
| `r003-state_machine.O0.aarch64-2` | missing | not-reproducible | — | main (passed to __libc_start_main) is not listed as a function; list shows only _start and a bogus sub_10106e0 |
| `r003-state_machine.O0.aarch64-3` | costly | admitted | [sandbox-json-writes-68kb-debug-1ce3de](../../sandbox-json-writes-68kb-debug-1ce3de.md) | sandbox dumps hundreds of DEBUG/INFO lines per run to stderr, flooding context unless redirected |
| `r003-state_machine.O0.x86_64-1` | missing | admitted | [list-info-identify-main-libc-25544b](../../list-info-identify-main-libc-25544b.md) | main is not identified in function list; entry's __libc_start_main main argument is not followed |
| `r003-state_machine.O0.x86_64-2` | wrong | overspecified | — | Entry stub decompile declares a bogus global 'sub_1001550' and assigns local_8 = rax before rax is defined |
| `r003-state_machine.O0.x86_64-3` | confusing | admitted | [decompiled-main-shows-transition-table-4947d5](../../decompiled-main-shows-transition-table-4947d5.md) | Decompiled main shows the transition table as a raw integer offset with no data annotation |
| `r003-state_machine.O0.x86_64-4` | costly | admitted | [sandbox-json-prints-hundreds-info-bfdb07](../../sandbox-json-prints-hundreds-info-bfdb07.md) | sandbox --json returns guest stdout only as a byte-number array plus a very large event/metrics dump |
| `r003-state_machine.O2.aarch64-1` | wrong | admitted | [aarch64-decompile-drops-state-feedback-de04d8](../../aarch64-decompile-drops-state-feedback-de04d8.md) | AArch64 decompile drops state feedback: x9 (loop state) is never updated from the ldrb w9 result |
| `r003-state_machine.O2.aarch64-2` | wrong | admitted | [unsigned-length-bound-b-hi-ccc982](../../unsigned-length-bound-b-hi-ccc982.md) | Unsigned length bound 'b.hi' (len > 24) decompiled as '>= 24 && != 24' |
| `r003-state_machine.O2.aarch64-3` | confusing | overspecified | — | main is not recognised from __libc_start_main call; list shows only _start and sub_10105f4, real main sub_101052c is unnamed |
| `r003-state_machine.O2.x86_64-1` | wrong | admitted | [decomp-main-uses-wrong-transition-8798d3](../../decomp-main-uses-wrong-transition-8798d3.md) | decomp of main uses wrong transition-table base (0x1000400 instead of 0x1000440) |
| `r003-state_machine.O2.x86_64-2` | confusing | admitted | [main-identified-start-passes-main-3c520c](../../main-identified-start-passes-main-3c520c.md) | main is not named or listed as a function; list shows only unnamed eh_frame entries |
| `r003-state_machine.O2.x86_64-3` | costly | admitted | [sandbox-json-writes-megabytes-debug-e4bb8b](../../sandbox-json-writes-megabytes-debug-e4bb8b.md) | sandbox --json writes INFO/DEBUG log lines to stderr for every run, drowning useful output |
| `r003-state_machine.Os.aarch64-1` | wrong | admitted | [decomp-aarch64-main-loses-loop-8798d3](../../decomp-aarch64-main-loses-loop-8798d3.md) | decomp of AArch64 main loses the loop-carried state: x9 is shown as never reassigned, so table lookup looks stateless |
| `r003-state_machine.Os.aarch64-2` | missing | overspecified | — | list/functions omits the real main (called via __libc_start_main) and names only a stub at 0x10105e0 |
| `r003-state_machine.Os.aarch64-3` | costly | not-reproducible | — | sandbox --json floods the output with INFO/DEBUG tracing (per-instruction 'Executing PC=' lines) before the JSON |
| `r003-state_machine.Os.x86_64-1` | missing | admitted | [list-info-identify-main-libc-25544b](../../list-info-identify-main-libc-25544b.md) | list/info never surface main: real main at 0x100150c is only reachable via __libc_start_main arg in entry stub |
| `r003-state_machine.Os.x86_64-2` | confusing | admitted | [decomp-prints-rodata-table-address-5cc5cc](../../decomp-prints-rodata-table-address-5cc5cc.md) | decomp of main shows jump/transition table lookup as raw decimal address with no data symbol or typed array |
| `r003-state_machine.Os.x86_64-3` | confusing | overspecified | — | same address named sub_100150c from the entry stub but main when decompiled directly |
| `r003-strobf.O0.aarch64-1` | wrong | admitted | [decomp-main-drops-strcmp-match-440a1c](../../decomp-main-drops-strcmp-match-440a1c.md) | decomp of main drops the strcmp-match branches, so two of the five decoded strings never appear |
| `r003-strobf.O0.aarch64-2` | missing | overspecified | — | PLT stubs for imported functions (puts, strcmp) are shown as sub_XXXX instead of their import names |
| `r003-strobf.O0.aarch64-3` | costly | already-supported | — | sandbox --json dumps ~40KB of DEBUG logs on stderr/stdout and guest stdout is a raw byte array |
| `r003-strobf.O0.x86_64-1` | confusing | not-reproducible | — | script run: print() and unknown emit() give no visible output; findings silently empty |
| `r003-strobf.O0.x86_64-2` | missing | admitted | [list-info-identify-main-libc-25544b](../../list-info-identify-main-libc-25544b.md) | list does not name main (0x10015b0); only eh_frame and sub_ names appear |
| `r003-strobf.O0.x86_64-3` | wrong | admitted | [decomp-main-uses-wrong-transition-8798d3](../../decomp-main-uses-wrong-transition-8798d3.md) | decomp of decoder loop leaves the key table as a raw integer offset (16778453) instead of a rodata reference |
| `r003-strobf.O2.aarch64-1` | wrong | overspecified | — | decomp of the init-array loop at 0x1010734 reduces it to 'return param_1' and drops the blr loop |
| `r003-strobf.O2.aarch64-2` | missing | not-reproducible | — | function discovery misses main at 0x101055c (only referenced via adr from _start, passed as a function pointer) |
| `r003-strobf.O2.aarch64-3` | confusing | admitted | [hex-rejects-n-count-flag-b4d751](../../hex-rejects-n-count-flag-b4d751.md) | hex rejects -n (count flag is --count) while disasm takes -n; no hint in the error |
| `r003-strobf.O2.aarch64-4` | costly | not-reproducible | — | sandbox --json returns a multi-KB event log with stdout as a decimal byte array; the verdict is hard to read |
| `r003-strobf.O2.aarch64-5` | confusing | admitted | [decompiled-main-uses-raw-register-5cc5cc](../../decompiled-main-uses-raw-register-5cc5cc.md) | decompiled main uses raw register names (xVar282, x29, sp + 64) instead of stack locals and argv names |
| `r003-strobf.O2.x86_64-1` | wrong | admitted | [decomp-main-uses-never-assigned-ffc06e](../../decomp-main-uses-never-assigned-ffc06e.md) | decomp of main uses a never-assigned 'char rdx' as loop state in the tail loops |
| `r003-strobf.O2.x86_64-2` | costly | admitted | [sandbox-json-writes-68kb-debug-1ce3de](../../sandbox-json-writes-68kb-debug-1ce3de.md) | sandbox prints ~250 lines of INFO/DEBUG trace per run, including per-instruction 'Executing PC' lines, with no quiet option |
| `r003-strobf.O2.x86_64-3` | confusing | admitted | [main-identified-start-passes-main-3c520c](../../main-identified-start-passes-main-3c520c.md) | main is not discovered: list shows only sub_ names and the entry stub decompiles main's address as a global variable |
| `r003-strobf.Os.aarch64-1` | wrong | admitted | [decomp-main-shows-first-decode-ffc06e](../../decomp-main-shows-first-decode-ffc06e.md) | decomp of main shows first decode loop as constant subtract 92, but the machine code updates the subtrahend each iteration (w11 = 5*w11+3) |
| `r003-strobf.Os.aarch64-2` | missing | not-reproducible | — | list/info do not report main for a stripped AArch64 ELF whose entry calls __libc_start_main with a main pointer |
| `r003-strobf.Os.aarch64-3` | costly | admitted | [sandbox-guest-output-stdout-raw-5716e6](../../sandbox-guest-output-stdout-raw-5716e6.md) | sandbox guest_output.stdout is a raw byte array and the event log is very large for a one-line program |
| `r003-strobf.Os.x86_64-1` | wrong | not-reproducible | — | decompiler drops the 0x5c seed of the byte-decode loops, emitting an undefined 'rdx' instead |
| `r003-strobf.Os.x86_64-2` | costly | admitted | [sandbox-json-prints-whole-info-41b5f8](../../sandbox-json-prints-whole-info-41b5f8.md) | sandbox guest_output.stdout is only a decimal byte array; no decoded text field |
| `r003-strobf.Os.x86_64-3` | confusing | admitted | [disasm-addr-function-start-defaults-d3dc37](../../disasm-addr-function-start-defaults-d3dc37.md) | disasm without --function silently stops at 20 instructions, cutting through the middle of main |
| `r003-struct_union.O0.aarch64-1` | missing | overspecified | — | list does not report the real user functions (main, parser, validators) in a stripped AArch64 ELF |
| `r003-struct_union.O0.aarch64-2` | wrong | admitted | [decomp-main-drops-strcmp-match-440a1c](../../decomp-main-drops-strcmp-match-440a1c.md) | decomp of main (0x10105d4) drops the 'packet malformed' branch and the 0x10108dc validator call |
| `r003-struct_union.O0.aarch64-3` | wrong | overspecified | — | _start decompile treats the __libc_start_main main argument as a global data variable instead of main |
| `r003-struct_union.O0.aarch64-4` | costly | admitted | [sandbox-json-writes-68kb-debug-1ce3de](../../sandbox-json-writes-68kb-debug-1ce3de.md) | sandbox --json dumps ~50 lines of INFO/DEBUG logs (PT_LOAD, section list) to stderr on every run |
| `r003-struct_union.O0.x86_64-1` | costly | not-reproducible | — | sandbox --json dumps the full per-instruction trace and every HLE event; no way to get just exit code and guest stdout |
| `r003-struct_union.O0.x86_64-2` | confusing | overspecified | — | list names only eh_frame entries with empty names; the real main (0x10015b0) and its callees are unnamed while sub_1001830..sub_10018a0 size-0 stubs are named |
| `r003-struct_union.O0.x86_64-3` | confusing | admitted | [decomp-address-below-image-base-4444e6](../../decomp-address-below-image-base-4444e6.md) | decomp on an address below the image base gives 'unable to read bytes' with no hint to add the 0x1000000 image base |
| `r003-struct_union.O2.aarch64-1` | missing | not-reproducible | — | main is not recovered as a function; only reachable as __libc_start_main's first argument |
| `r003-struct_union.O2.aarch64-2` | wrong | admitted | [aarch64-decompile-hex-parsing-main-8798d3](../../aarch64-decompile-hex-parsing-main-8798d3.md) | AArch64 decompile of a hex-parsing main drops the per-char offset constants and mis-renders letter/digit paths |
| `r003-struct_union.O2.aarch64-3` | costly | admitted | [sandbox-json-writes-megabytes-debug-e4bb8b](../../sandbox-json-writes-megabytes-debug-e4bb8b.md) | sandbox --json writes ~12KB of INFO/DEBUG per-instruction trace to stderr on every run |
| `r003-struct_union.O2.x86_64-1` | wrong | admitted | [decomp-main-emits-nonsense-popcount-8781dc](../../decomp-main-emits-nonsense-popcount-8781dc.md) | decomp of main emits nonsense (__popcount of argc, rsp % 256, dead iVar/xVar locals) for a simple hex-parsing main |
| `r003-struct_union.O2.x86_64-2` | missing | admitted | [list-info-identify-main-libc-25544b](../../list-info-identify-main-libc-25544b.md) | Entry point's __libc_start_main call target is not identified as main; main is left as sub_1001510 with no name |
| `r003-struct_union.O2.x86_64-3` | confusing | not-reproducible | — | sandbox --json writes INFO/DEBUG tracing lines to the same stream as the JSON result |
| `r003-struct_union.Os.aarch64-1` | wrong | not-reproducible | — | decomp of AArch64 main garbles the hex-parse loop (references undefined w14/w15, reuses x13 as both flag and char) |
| `r003-struct_union.Os.aarch64-2` | confusing | admitted | [main-identified-start-passes-main-3c520c](../../main-identified-start-passes-main-3c520c.md) | main (address passed to __libc_start_main) is listed as an unnamed eh_frame entry, not as a function named main |
| `r003-struct_union.Os.aarch64-3` | costly | admitted | [disasm-addr-silently-stops-after-1bff8f](../../disasm-addr-silently-stops-after-1bff8f.md) | disasm --addr prints only 20 instructions by default with no truncation notice; a function-sized view needs --function |
| `r003-struct_union.Os.x86_64-1` | wrong | admitted | [decomp-main-drops-8-byte-8798d3](../../decomp-main-drops-8-byte-8798d3.md) | decomp of main drops the 8-byte hex-decode loop and invents a do/while around puts() |
| `r003-struct_union.Os.x86_64-2` | confusing | overspecified | — | main is not named; list shows only sub_ names and decomp --addr on a mid-function address silently decompiles the containing function |
| `r003-struct_union.Os.x86_64-3` | confusing | already-supported | — | disasm defaults to 20 instructions with no hint, and --function is undocumented in the usage line |
| `r003-switch_router.O0.aarch64-1` | wrong | overspecified | — | decomp of main drops the 0x1337 accumulator: loop seeds the fold with the strlen() result register |
| `r003-switch_router.O0.aarch64-2` | confusing | admitted | [main-identified-start-passes-main-3c520c](../../main-identified-start-passes-main-3c520c.md) | list/info never names main; the real main (passed to __libc_start_main from _start) is an unnamed eh_frame entry |
| `r003-switch_router.O0.aarch64-3` | costly | unrunnable | — | script run hard-caps Rhai at 1,000,000 ops / 500 ms with no flag to raise it, so a 16^4 meet-in-the-middle table cannot be built |
| `r003-switch_router.O0.x86_64-1` | costly | not-reproducible | — | script run caps Rhai at 1,000,000 ops / 500ms with no override, so a 65k-state meet-in-the-middle cannot run in one script |
| `r003-switch_router.O0.x86_64-2` | confusing | overspecified | — | Caller's extern prototype for a callee disagrees with the callee's own decompiled signature |
| `r003-switch_router.O0.x86_64-3` | missing | admitted | [list-info-identify-main-libc-25544b](../../list-info-identify-main-libc-25544b.md) | main is not recovered as a named function; it appears only as an unnamed eh_frame entry |
| `r003-switch_router.O2.aarch64-1` | wrong | admitted | [decomp-crc-table-builder-drops-ffc06e](../../decomp-crc-table-builder-drops-ffc06e.md) | decomp leaves a byte-indexed jump table unresolved (__fission_branchind) in the dispatch loop of an AArch64 function |
| `r003-switch_router.O2.aarch64-2` | missing | already-supported | — | main is not discovered: list omits 0x1010524, the function whose address _start passes to __libc_start_main |
| `r003-switch_router.O2.aarch64-3` | confusing | not-reproducible | — | script print() output is silently dropped; only emit() reaches findings and nothing reports the discard |
| `r003-switch_router.O2.aarch64-4` | costly | not-reproducible | — | script limits (1M ops, 500 ms, not configurable) and no way to pass parameters make 16^4 meet-in-the-middle impossible; each prefix needs its own script file |
| `r003-switch_router.O2.aarch64-5` | costly | admitted | [sandbox-json-prints-whole-info-41b5f8](../../sandbox-json-prints-whole-info-41b5f8.md) | sandbox --json returns guest stdout as a decimal byte array and buries it after a long events trace |
| `r003-switch_router.O2.x86_64-1` | costly | not-reproducible | — | script run: 1M-operation / 500ms Rhai limits are undocumented in --help and the text error gives no budget or way to chunk |
| `r003-switch_router.O2.x86_64-2` | wrong | admitted | [decomp-crc-table-builder-drops-ffc06e](../../decomp-crc-table-builder-drops-ffc06e.md) | decomp of main renders the 16-way indirect jmp table dispatch as an indirect CALL through a function pointer and loses the loop structure |
| `r003-switch_router.O2.x86_64-3` | confusing | admitted | [main-identified-start-passes-main-3c520c](../../main-identified-start-passes-main-3c520c.md) | list shows main (0x1001530) as an unnamed eh_frame stub while decomp names the same address main |
| `r003-switch_router.Os.aarch64-1` | missing | admitted | [script-run-has-way-raise-31a297](../../script-run-has-way-raise-31a297.md) | script run has no way to raise the Rhai operation limit, so a 17^4 meet-in-the-middle search aborts with 'Too many operations' |
| `r003-switch_router.Os.aarch64-2` | wrong | admitted | [decomp-real-main-0x101051c-drops-8798d3](../../decomp-real-main-0x101051c-drops-8798d3.md) | decomp of the real main (0x101051c) drops the 0x17 jump-table bounds check and the per-letter switch, emitting __fission_branchind with a raw table expression |
| `r003-switch_router.Os.aarch64-3` | missing | admitted | [list-info-find-only-3-20de89](../../list-info-find-only-3-20de89.md) | list/info find only 3 functions: the real main at 0x101051c (passed to __libc_start_main) is not discovered, and the 'function' at 0x1010664 is actually __libc_csu_init-style code |
| `r003-switch_router.Os.x86_64-1` | wrong | admitted | [decomp-real-main-0x101051c-drops-8798d3](../../decomp-real-main-0x101051c-drops-8798d3.md) | decomp renders a jump-table switch dispatch as an indirect function call and drops every case body |
| `r003-switch_router.Os.x86_64-2` | costly | not-reproducible | — | script run hits a hidden 1,000,000-operation cap after ~65k loop iterations and the error gives no partial progress |
| `r003-switch_router.Os.x86_64-3` | confusing | not-reproducible | — | script print() output is silently dropped; status Ok with findings empty gives no sign the script ran |
| `r003-tiny_vm.O0.aarch64-1` | wrong | not-reproducible | — | decomp of AArch64 main drops the 'accepted' print branch (only 'nope' survives) |
| `r003-tiny_vm.O0.aarch64-2` | wrong | overspecified | — | decomp of 0x1010ac0 (init-array style loop) collapses to 'return param_1' |
| `r003-tiny_vm.O0.aarch64-3` | missing | admitted | [list-info-identify-main-libc-25544b](../../list-info-identify-main-libc-25544b.md) | main is not identified: _start passes it to __libc_start_main but no 'main' symbol is recovered |
| `r003-tiny_vm.O0.aarch64-4` | costly | not-reproducible | — | decomp of the bytecode interpreter (0x1010670) is ~280 lines of phantom locals and duplicated goto blocks, no switch/dispatch recovery |
| `r003-tiny_vm.O0.aarch64-5` | costly | admitted | [sandbox-json-prints-whole-info-41b5f8](../../sandbox-json-prints-whole-info-41b5f8.md) | sandbox --json dumps the whole event log and metrics; guest stdout is a raw byte array with no text or stdout-only option |
| `r003-tiny_vm.O0.x86_64-1` | wrong | admitted | [decompiler-emits-tautological-ternary-0-ffc06e](../../decompiler-emits-tautological-ternary-0-ffc06e.md) | Decompiler emits tautological ternary '? 0 : 0' for a two-way return |
| `r003-tiny_vm.O0.x86_64-2` | confusing | admitted | [decomp-prints-rodata-table-address-5cc5cc](../../decomp-prints-rodata-table-address-5cc5cc.md) | Bytecode table in .rodata is shown as a raw integer address, not a named data object |
| `r003-tiny_vm.O0.x86_64-3` | costly | admitted | [decompiling-bytecode-interpreter-emits-goto-61ccc9](../../decompiling-bytecode-interpreter-emits-goto-61ccc9.md) | Decompiling the bytecode interpreter emits a goto-spaghetti dispatch with dozens of duplicated temporaries |
| `r003-tiny_vm.O0.x86_64-4` | costly | not-reproducible | — | sandbox --json dumps a full HLE/trace log (~126KB) for a one-line program run |
| `r003-tiny_vm.O2.aarch64-1` | missing | not-reproducible | — | list/info miss main: only _start and a stub are reported, real main at 0x101055c (passed via adr x0 to __libc_start_main) is not a named function |
| `r003-tiny_vm.O2.aarch64-2` | wrong | admitted | [decomp-vm-dispatcher-0x101055c-goto-1a739c](../../decomp-vm-dispatcher-0x101055c-goto-1a739c.md) | decomp of the VM dispatcher at 0x101055c is goto-spaghetti and drops the pc-advance / jump-target assignments, so the bytecode semantics cannot be read |
| `r003-tiny_vm.O2.aarch64-3` | costly | not-reproducible | — | sandbox --json dumps the entire libc/HLE event trace (~82KB) to stdout when only exit_code and guest stdout are needed |
| `r003-tiny_vm.O2.aarch64-4` | confusing | already-supported | — | hex takes --count, not --len, and the error gives no hint; the section-end clipping message is easy to miss |
| `r003-tiny_vm.O2.x86_64-1` | wrong | admitted | [decomp-aarch64-main-loses-loop-8798d3](../../decomp-aarch64-main-loses-loop-8798d3.md) | decomp of main drops the jump-table bytecode interpreter; dispatch shown as __fission_callind_opaque |
| `r003-tiny_vm.O2.x86_64-2` | costly | admitted | [sandbox-json-writes-megabytes-debug-e4bb8b](../../sandbox-json-writes-megabytes-debug-e4bb8b.md) | sandbox --json floods stderr with INFO/DEBUG loader logs (about 44KB per run) |
| `r003-tiny_vm.O2.x86_64-3` | confusing | admitted | [hex-count-rejects-hexadecimal-literals-b93632](../../hex-count-rejects-hexadecimal-literals-b93632.md) | hex --count rejects hexadecimal literals such as 0xE0 that --addr accepts |
| `r003-tiny_vm.Os.aarch64-1` | missing | not-reproducible | — | Function list misses main (0x1010554), which _start passes to __libc_start_main |
| `r003-tiny_vm.Os.aarch64-2` | wrong | overspecified | — | decomp of _start renders the address of main as a data variable and loses it as a function pointer |
| `r003-tiny_vm.Os.aarch64-3` | costly | admitted | [decompiling-bytecode-interpreter-emits-goto-61ccc9](../../decompiling-bytecode-interpreter-emits-goto-61ccc9.md) | decomp of the bytecode interpreter (main, 133 insns) is goto-soup; the dispatch chain is unreadable |
| `r003-tiny_vm.Os.x86_64-1` | wrong | admitted | [decomp-crc-table-builder-drops-ffc06e](../../decomp-crc-table-builder-drops-ffc06e.md) | Jump-table switch in bytecode VM main is decompiled as an indirect function call returning the call result |
| `r003-tiny_vm.Os.x86_64-2` | wrong | overspecified | — | Decompiler drops the argv-byte load in the VM (opcode 0x11) and shows garbage for it |
| `r003-tiny_vm.Os.x86_64-3` | costly | not-reproducible | — | sandbox --json emits a ~50KB trace (all modelled calls, DEBUG section dump) for a one-line program |
| `r003-vault.O0.aarch64-1` | missing | not-reproducible | — | list omits the real main function (0x101059c) on AArch64 ELF; function discovery only finds _start and an init stub |
| `r003-vault.O0.aarch64-2` | wrong | overspecified | — | decomp --addr 0x101059c names the function sub_101059c and first emits it as a data variable declaration; _start is also garbled |
| `r003-vault.O0.aarch64-3` | wrong | overspecified | — | decomp of sub_10107a8 (a loop calling function pointers through blr) collapses to 'return param_1;' |
| `r003-vault.O0.aarch64-4` | confusing | not-reproducible | — | script run cannot report values: emit() is not found and print() output is silently dropped |
| `r003-vault.O0.x86_64-1` | missing | overspecified | — | list does not name main; entry point's __libc_start_main callback stays sub_ with no main symbol |
| `r003-vault.O0.x86_64-2` | noisy | unrunnable | — | list emits size-0 sleigh-scan-inferred sub_ functions at every byte inside an instruction |
| `r003-vault.O0.x86_64-3` | wrong | overspecified | — | decomp at a mid-function address (0x1001724) emits a bogus stub instead of refusing or resolving to the containing function |
| `r003-vault.O0.x86_64-4` | confusing | admitted | [main-s-argv-access-typed-5cc5cc](../../main-s-argv-access-typed-5cc5cc.md) | main's argv access is typed as integer arithmetic on a long long pointer slot |
| `r003-vault.O2.aarch64-1` | wrong | overspecified | — | decomp of main (AArch64, vector-register XOR/OR loop) produces garbled, non-equivalent C |
| `r003-vault.O2.aarch64-2` | missing | admitted | [list-info-identify-main-libc-25544b](../../list-info-identify-main-libc-25544b.md) | main is not identified: __libc_start_main's first argument is never named, and list shows it as an eh_frame entry |
| `r003-vault.O2.aarch64-3` | confusing | admitted | [hex-subcommand-has-length-flag-b4d751](../../hex-subcommand-has-length-flag-b4d751.md) | hex subcommand has no length flag named -n/--offset; sandbox prints INFO/DEBUG logs to stdout-ish stream before JSON |
| `r003-vault.O2.x86_64-1` | wrong | not-reproducible | — | Decompiled stack byte stores use struct pointer arithmetic (&stack_frame + rax) with 88-byte stride |
| `r003-vault.O2.x86_64-2` | missing | overspecified | — | Function at 0x1001510 (passed to __libc_start_main as main) is not discovered/named; entry decomp shows it as a global variable |
| `r003-vault.O2.x86_64-3` | confusing | not-reproducible | — | script --help advertises an emit function that Rhai scripts cannot call; the only output channel I found was throw |
| `r003-vault.Os.aarch64-1` | missing | not-reproducible | — | list does not discover main, which is only reachable as a function pointer passed to __libc_start_main |
| `r003-vault.Os.aarch64-2` | wrong | admitted | [decomp-main-drops-puts-call-043614](../../decomp-main-drops-puts-call-043614.md) | decomp of main drops the initial value of the rolling-hash accumulator (mov w11,#0xa7) and declares it uninitialized |
| `r003-vault.Os.aarch64-3` | wrong | overspecified | — | decomp of main treats the stack buffer as the bare register 'sp' instead of a local array, and the 26-byte compare loop is unreadable |
| `r003-vault.Os.x86_64-1` | wrong | admitted | [decomp-init-array-loop-0x1001780-043614](../../decomp-init-array-loop-0x1001780-043614.md) | decomp of main drops the loop-carried state update (rdx) in the first key-schedule loop |
| `r003-vault.Os.x86_64-2` | wrong | admitted | [function-discovery-reports-bogus-sub-4a7c3a](../../function-discovery-reports-bogus-sub-4a7c3a.md) | Function discovery reports bogus sub_ entries at mid-instruction addresses (0x10015b8, 0x10015bc, 0x10015be...), and the real main is only found via eh_frame |
| `r003-vault.Os.x86_64-3` | confusing | already-supported | — | sandbox reports 'access denied' for the passphrase that the static key schedule derives (cannot tell emulator bug from analysis error) |
| `r003-vault.Os.x86_64-4` | confusing | unrunnable | — | script run: no visible output channel for computed values (print silent, emit not a function); throw is the only way to see data |

Reasons for every non-admitted verdict are in `gate.json`.
