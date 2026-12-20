# PSX EXE fixtures

`hello.psx` is hand-built from the Sony PlayStation "PS-X EXE" header layout
with `python3 build_fixture.py`; it is not a toolchain output.

| field | value |
|---|---|
| file size | 0x80c bytes: 0x800-byte header plus 12 bytes of text |
| magic | `PS-X EXE` at offset 0 |
| PC0 (0x10) | 0x80010000, the entry point |
| GP0 (0x14) | 0x80010000 |
| T_ADDR (0x18) | 0x80010000, the load address |
| T_SIZE (0x1c) | 12 bytes at file offset 0x800 |
| other header fields | zero |

The 12-byte text is a little-endian MIPS R3000A function:

```text
2402002a  addiu v0, zero, 42   # li v0, 42
03e00008  jr ra
00000000  nop
```

The independent oracle is
`objdump -D -b binary -m mips:isa32 -EL` over those 12 bytes: it decodes
`li v0,42`, `jr ra`, `nop`. The loader maps `.text` at T_ADDR and seeds the
entry at PC0.
