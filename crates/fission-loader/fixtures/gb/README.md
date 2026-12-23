# Game Boy fixtures

`hello.gb` is hand-built from the Nintendo Game Boy cartridge header layout
with `python3 build_fixture.py`; it is not a toolchain output.

| field | value |
|---|---|
| file size | 0x150 bytes (the minimum header area) |
| entry (0x100) | `ld a, 42; ret` |
| logo (0x104..0x134) | 48-byte Nintendo logo |

The three entry bytes are SM83:

```text
3e 2a  ld a, 42
c9     ret
```

The independent oracle is `objdump -D -b binary -m z80` over those three
bytes: it decodes `ld a,0x2a`, `ret` (these two encodings are shared between
the Z80 and SM83 opcode tables). The loader maps the whole ROM at address 0
as one RX `.text` section and seeds the entry at 0x100.
