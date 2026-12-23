# DOL fixtures

`hello.dol` is hand-built from the Nintendo GameCube/Wii DOL header layout
with `python3 build_fixture.py`; it is not a toolchain output.

| field | value |
|---|---|
| file size | 0x108 bytes: 0x100-byte header plus 8 bytes of text |
| text_0 file offset | 0x100 (header field 0x00, big-endian) |
| text_0 load address | 0x80003100 (header field 0x48) |
| text_0 size | 8 (header field 0x90) |
| data_0..10, other text, BSS | zero |
| entry point | 0x80003100 (header field 0xE0) |

The 8-byte text is big-endian 32-bit PowerPC:

```text
3860002a  li r3, 42
4e800020  blr
```

The independent oracle is
`objdump -D -b binary -m powerpc:common --endian=big` over those 8 bytes: it
decodes `li r3,42` then `blr`. The loader maps `text_0` at 0x80003100 from
file offset 0x100 and seeds the entry there.
