# RE-friction round 2

Gated on `51346eccb178` (fission_cli sha256 `97f23b034a7d`).

## Testers

| target | model | outcome | grade | cost (USD) | turns | wall (s) | fission calls | refused | reports |
|---|---|---|---|---|---|---|---|---|---|
| crc_gate.O0.aarch64 | haiku | solved | emulator-accepts | 0.0124 | 18 | 76.3 | 17 | 0 | 0 |
| crc_gate.O0.x86_64 | haiku | solved | emulator-accepts | 0.0128 | 20 | 75.1 | 27 | 0 | 0 |
| crc_gate.O2.x86_64 | haiku | solved | emulator-accepts | 0.0221 | 22 | 123.5 | 25 | 0 | 0 |
| crc_gate.Os.aarch64 | haiku | solved | emulator-accepts | 0.0097 | 13 | 65.1 | 14 | 0 | 0 |
| crc_gate.Os.x86_64 | haiku | solved | emulator-accepts | 0.013 | 18 | 87.4 | 18 | 0 | 0 |
| dispatch_table.O0.aarch64 | haiku | partial | no-answer | 0.0108 | 19 | 79.6 | 22 | 0 | 0 |
| dispatch_table.O0.x86_64 | haiku | partial | no-answer | 0.0087 | 17 | 66.3 | 17 | 0 | 0 |
| dispatch_table.O2.aarch64 | haiku | partial | no-answer | 0.0139 | 11 | 113.5 | 13 | 0 | 0 |
| dispatch_table.O2.x86_64 | haiku | solved | emulator-accepts | 0.0184 | 17 | 117.9 | 18 | 0 | 0 |
| dispatch_table.Os.aarch64 | haiku | partial | no-answer | 0.0214 | 15 | 174.8 | 18 | 0 | 0 |
| dispatch_table.Os.x86_64 | haiku | partial | no-answer | 0.0186 | 15 | 138.4 | 14 | 0 | 0 |
| float_gate.O0.aarch64 | haiku | solved | emulator-accepts | 0.0152 | 23 | 100.0 | 26 | 0 | 0 |
| float_gate.O0.x86_64 | haiku | solved | emulator-accepts | 0.0093 | 18 | 71.2 | 22 | 0 | 0 |
| float_gate.O2.aarch64 | haiku | solved | emulator-accepts | 0.0106 | 17 | 84.1 | 19 | 0 | 0 |
| float_gate.O2.x86_64 | haiku | solved | emulator-accepts | 0.009 | 14 | 56.6 | 15 | 0 | 0 |
| float_gate.Os.aarch64 | haiku | solved | emulator-accepts | 0.0103 | 20 | 72.4 | 22 | 0 | 0 |
| float_gate.Os.x86_64 | haiku | solved | emulator-accepts | 0.0107 | 19 | 71.4 | 20 | 0 | 0 |
| frame_parser.O0.aarch64 | haiku | solved | emulator-accepts | 0.0099 | 19 | 105.5 | 9 | 0 | 0 |
| frame_parser.O0.x86_64 | haiku | solved | emulator-accepts | 0.0122 | 18 | 97.3 | 12 | 0 | 0 |
| frame_parser.O2.aarch64 | haiku | solved | emulator-accepts | 0.0111 | 17 | 126.8 | 12 | 0 | 0 |
| frame_parser.O2.x86_64 | haiku | solved | emulator-accepts | 0.0118 | 18 | 117.7 | 17 | 0 | 0 |
| frame_parser.Os.aarch64 | haiku | solved | emulator-accepts | 0.0106 | 17 | 141.6 | 16 | 0 | 0 |
| frame_parser.Os.x86_64 | haiku | solved | emulator-accepts | 0.0115 | 21 | 139.2 | 26 | 0 | 0 |
| multi_fn.O0.aarch64 | haiku | solved | emulator-accepts | 0.0133 | 27 | 123.5 | 20 | 0 | 0 |
| multi_fn.O0.x86_64 | haiku | solved | emulator-accepts | 0.0193 | 37 | 146.2 | 35 | 0 | 0 |
| multi_fn.O2.aarch64 | haiku | solved | emulator-accepts | 0.0324 | 18 | 205.0 | 16 | 0 | 0 |
| multi_fn.O2.x86_64 | haiku | solved | emulator-accepts | 0.0195 | 17 | 129.7 | 12 | 0 | 0 |
| multi_fn.Os.aarch64 | haiku | solved | emulator-accepts | 0.0135 | 19 | 80.6 | 15 | 0 | 0 |
| multi_fn.Os.x86_64 | haiku | solved | emulator-accepts | 0.0142 | 17 | 98.1 | 18 | 0 | 0 |
| recursion.O0.aarch64 | haiku | solved | emulator-accepts | 0.0094 | 19 | 63.4 | 19 | 0 | 0 |
| recursion.O0.x86_64 | haiku | solved | emulator-accepts | 0.0061 | 18 | 41.1 | 17 | 0 | 0 |
| recursion.O2.aarch64 | haiku | solved | emulator-accepts | 0.0081 | 14 | 57.2 | 15 | 0 | 0 |
| recursion.O2.x86_64 | haiku | solved | emulator-accepts | 0.0087 | 16 | 60.1 | 15 | 0 | 0 |
| recursion.Os.aarch64 | haiku | solved | emulator-accepts | 0.0079 | 16 | 65.0 | 20 | 0 | 0 |
| recursion.Os.x86_64 | haiku | solved | emulator-accepts | 0.0092 | 17 | 64.6 | 15 | 0 | 0 |
| serial_check.O0.aarch64 | haiku | solved | emulator-accepts | 0.0091 | 19 | 71.9 | 23 | 0 | 0 |
| serial_check.O0.x86_64 | haiku | solved | emulator-accepts | 0.0061 | 13 | 48.7 | 16 | 0 | 0 |
| serial_check.O2.aarch64 | haiku | solved | emulator-accepts | 0.0147 | 18 | 82.7 | 16 | 0 | 0 |
| serial_check.O2.x86_64 | haiku | solved | emulator-accepts | 0.0115 | 14 | 66.5 | 14 | 0 | 0 |
| serial_check.Os.aarch64 | haiku | solved | emulator-accepts | 0.0092 | 12 | 57.4 | 10 | 0 | 0 |
| serial_check.Os.x86_64 | haiku | solved | emulator-accepts | 0.0075 | 16 | 56.0 | 13 | 0 | 0 |
| state_machine.O0.aarch64 | haiku | solved | emulator-accepts | 0.0101 | 19 | 70.5 | 24 | 0 | 0 |
| state_machine.O0.x86_64 | haiku | solved | emulator-accepts | 0.0057 | 14 | 53.4 | 14 | 0 | 0 |
| state_machine.O2.aarch64 | haiku | solved | emulator-accepts | 0.009 | 19 | 63.8 | 17 | 0 | 0 |
| state_machine.O2.x86_64 | haiku | solved | emulator-accepts | 0.0067 | 14 | 48.1 | 17 | 0 | 0 |
| state_machine.Os.aarch64 | haiku | solved | emulator-accepts | 0.0092 | 19 | 71.1 | 21 | 0 | 0 |
| state_machine.Os.x86_64 | haiku | solved | emulator-accepts | 0.0093 | 16 | 56.9 | 17 | 0 | 0 |
| strobf.O0.aarch64 | haiku | solved | emulator-accepts | 0.0143 | 21 | 94.9 | 19 | 0 | 0 |
| strobf.O0.x86_64 | haiku | solved | emulator-accepts | 0.0093 | 17 | 60.1 | 18 | 0 | 0 |
| strobf.O2.aarch64 | haiku | solved | emulator-accepts | 0.0159 | 19 | 125.0 | 26 | 0 | 0 |
| strobf.O2.x86_64 | haiku | solved | emulator-accepts | 0.0149 | 16 | 103.0 | 19 | 0 | 0 |
| strobf.Os.aarch64 | haiku | solved | emulator-accepts | 0.0136 | 18 | 98.0 | 18 | 0 | 0 |
| strobf.Os.x86_64 | haiku | solved | emulator-accepts | 0.0086 | 14 | 69.3 | 17 | 0 | 0 |
| struct_union.O0.aarch64 | haiku | solved | emulator-accepts | 0.0146 | 15 | 76.9 | 14 | 0 | 0 |
| struct_union.O0.x86_64 | haiku | solved | emulator-accepts | 0.0103 | 17 | 58.3 | 11 | 0 | 0 |
| struct_union.O2.aarch64 | haiku | solved | emulator-accepts | 0.0213 | 18 | 125.8 | 14 | 0 | 0 |
| struct_union.O2.x86_64 | haiku | solved | emulator-accepts | 0.0101 | 11 | 71.3 | 10 | 0 | 0 |
| struct_union.Os.aarch64 | haiku | solved | emulator-accepts | 0.0076 | 13 | 50.6 | 12 | 0 | 0 |
| struct_union.Os.x86_64 | haiku | solved | emulator-accepts | 0.0122 | 18 | 63.4 | 15 | 0 | 0 |
| switch_router.O0.aarch64 | haiku | partial | no-answer | 0.0134 | 13 | 102.3 | 13 | 0 | 0 |
| switch_router.O0.x86_64 | haiku | gave_up | no-answer | 0.0136 | 16 | 92.0 | 14 | 0 | 0 |
| switch_router.O2.aarch64 | haiku | partial | no-answer | 0.0148 | 13 | 93.4 | 19 | 0 | 0 |
| switch_router.O2.x86_64 | haiku | partial | no-answer | 0.0138 | 12 | 89.3 | 12 | 0 | 0 |
| switch_router.Os.aarch64 | haiku | partial | no-answer | 0.046 | 21 | 331.7 | 23 | 0 | 0 |
| switch_router.Os.x86_64 | haiku | partial | no-answer | 0.0116 | 15 | 80.3 | 16 | 0 | 0 |
| tiny_vm.O0.aarch64 | haiku | solved | emulator-accepts | 0.0096 | 15 | 62.3 | 15 | 0 | 0 |
| tiny_vm.O0.x86_64 | haiku | — | no-report | 0.0133 | 21 | 77.5 | 17 | 0 | 0 |
| tiny_vm.O2.aarch64 | haiku | solved | emulator-accepts | 0.0127 | 18 | 100.2 | 19 | 0 | 0 |
| tiny_vm.O2.x86_64 | haiku | solved | emulator-accepts | 0.0132 | 16 | 88.3 | 19 | 0 | 0 |
| tiny_vm.Os.aarch64 | haiku | solved | emulator-accepts | 0.016 | 21 | 111.8 | 20 | 0 | 0 |
| tiny_vm.Os.x86_64 | haiku | solved | emulator-accepts | 0.0139 | 20 | 88.3 | 15 | 0 | 0 |
| vault.O0.aarch64 | haiku | solved | emulator-accepts | 0.0091 | 17 | 57.7 | 18 | 0 | 0 |
| vault.O0.x86_64 | haiku | — | no-report | 0.0144 | 25 | 87.7 | 26 | 0 | 0 |
| vault.O2.aarch64 | haiku | solved | emulator-accepts | 0.0115 | 17 | 83.0 | 14 | 0 | 0 |
| vault.O2.x86_64 | haiku | solved | emulator-accepts | 0.0134 | 16 | 114.5 | 14 | 0 | 0 |
| vault.Os.aarch64 | haiku | solved | emulator-accepts | 0.0095 | 19 | 131.5 | 23 | 0 | 0 |
| vault.Os.x86_64 | haiku | solved | emulator-accepts | 0.0157 | 21 | 165.5 | 27 | 0 | 0 |

Total tester cost: USD 0.9815.

## Gate

| verdict | count |
|---|---|
| admitted | 0 |
| already-supported | 0 |
| flaky | 0 |
| not-reproducible | 0 |
| overspecified | 0 |
| unprobeable | 0 |
| unrunnable | 0 |

## Observations

| id | category | verdict | need | title |
|---|---|---|---|---|

Reasons for every non-admitted verdict are in `gate.json`.
