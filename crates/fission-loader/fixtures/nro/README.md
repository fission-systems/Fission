# NRO fixtures

`hello.nro` is hand-built from the Nintendo Switch homebrew NRO0 layout with
`python3 build_fixture.py`; it is not a toolchain output.

| field | value |
|---|---|
| NroStart (0x00) | `0x14000020` = `b #0x80` |
| magic (0x10) | `NRO0` |
| version (0x14) | 0 |
| declared image size (0x18) | 0x90 |
| text offset / size (0x20 / 0x24) | 0 / 0x88 (covers the 0x80-byte header) |
| rodata offset / size (0x28 / 0x2c) | 0x88 / 4 |
| data offset / size (0x30 / 0x34) | 0x8c / 4 |
| BSS size (0x38) | 0x10 |

The code at image offset 0x80 is little-endian AArch64:

```text
52800540  movz w0, #42   # mov w0, #42
d65f03c0  ret
```

The independent oracle is
`llvm-mc --disassemble --triple=aarch64-unknown-none-elf` on
`20 00 00 14 40 05 80 52 c0 03 5f d6`: it prints `b #128`, `mov w0, #42`,
`ret`. The loader maps the segments relative to image base 0x08000000, with
the ABI entry at base + 0 (the branch at file offset 0).
