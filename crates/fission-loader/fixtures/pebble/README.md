# Pebble app fixtures

`hello.pbapp` is hand-built from the Pebble app process-info header layout
with `python3 build_fixture.py`; it is not a toolchain output.

| field | value |
|---|---|
| file size | 0x84 bytes: 0x80-byte header plus 4 bytes of code |
| magic (0x00) | `PBLAPP\0\0` |
| app_size (0x0e, u16) | 0x84 |
| entry offset (0x10, u32) | 0x80 |
| name / company (0x18 / 0x38) | `hello` / `fixture` |
| code at 0x80 | Thumb `movs r0, #42; bx lr` |

The four code bytes are little-endian Thumb:

```text
2a 20  movs r0, #42
70 47  bx lr
```

The independent oracle is
`llvm-mc --disassemble --triple=thumbv7-none-eabi` on `2a 20 70 47`: it prints
`movs r0, #42`, `bx lr`. The loader maps `app_size` bytes at address 0 as one
`.text` section, seeds the entry at 0x80, and marks it low-bit/Thumb mode.
