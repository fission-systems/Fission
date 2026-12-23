# MCLF fixtures

`hello.mclf` is hand-built from the Samsung MobiCore Load Format header layout
with `python3 build_fixture.py`; it is not a toolchain output.

| field | value |
|---|---|
| magic (0x00) | `MCLF` (little-endian header) |
| version (0x04) | 0x00020001 |
| text_va / text_len (0x30 / 0x34) | 0x100000 / 0x110 (file offset 0) |
| data_va / data_len (0x38 / 0x3c) | 0x200000 / 8 (file offset 0x110) |
| bss_len (0x40) | 0x20 (after data at 0x200008) |
| entry (0x44) | 0x100101 (Thumb bit set, code at 0x100100) |
| file size | 0x118 bytes |

The code at text offset 0x100 is little-endian Thumb:

```text
2a 20  movs r0, #42
70 47  bx lr
```

The independent oracle is
`llvm-mc --disassemble --triple=thumbv7-none-eabi` on `2a 20 70 47`: it prints
`movs r0, #42`, `bx lr`. The loader masks the Thumb bit to 0x100100, marks
that entry as low-bit mode, and maps `.text`, `.data` and `.bss`.
