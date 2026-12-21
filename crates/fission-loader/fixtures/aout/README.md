# a.out fixtures

`hello.out` is hand-built from the 32-bit i386 Linux a.out layout with
`python3 build_fixture.py`; it is not a toolchain output.

| field | value |
|---|---|
| file size | 42 bytes: 32-byte header plus 10 bytes of text |
| a_info (0x00) | `(M_386 << 16) | OMAGIC` = 0x00640107, little-endian |
| a_text (0x04) | 10 |
| a_data / a_bss / a_syms (0x08..0x14) | 0 |
| a_entry (0x14) | 4 |
| text at file offset 32 | four NOPs, then `mov eax, 42; ret` |

The 10 text bytes are i386 (`90` NOP, `b8 2a 00 00 00` `mov eax, 42`, `c3`
`ret`). The independent oracle is `objdump -D -b binary -m i386` over the
text bytes (from offset 4 it prints `mov $0x2a,%eax`, `ret`). The loader maps
`.text` at address 0 from file offset 32, makes it writable for OMAGIC, and
seeds the entry at 4; it loads as `x86:LE:32:default`.
