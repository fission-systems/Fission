# GBA fixtures

`hello.gba` is hand-built from the Game Boy Advance cartridge header layout
with `python3 build_fixture.py`; it is not a toolchain output.

| field | value |
|---|---|
| file size | 0xc8 bytes: 0xc0-byte header plus 8 bytes of code |
| offset 0x00 | ARM branch `2e 00 00 ea`, targeting 0xc0 |
| offset 0x04..0xa0 | 156-byte Nintendo logo |
| offset 0xb2 | fixed byte 0x96 |
| offset 0xc0..0xc8 | `mov r0, #42; bx lr` |

The 12 entry/code bytes are little-endian ARMv4T:

```text
2e 00 00 ea  b     #0xc0
2a 00 a0 e3  mov   r0, #42
1e ff 2f e1  bx    lr
```

The independent oracle is
`llvm-mc --disassemble --triple=armv4t-none-eabi` on
`2e 00 00 ea 2a 00 a0 e3 1e ff 2f e1`: it prints `b #184` (target 0xc0 from
offset 0), `mov r0, #42`, `bx lr`. The loader maps the whole ROM at
0x08000000 as one `.text` section and seeds the entry at 0x08000000.
