# NES fixtures

`hello.nes` is hand-built from the iNES / NROM-128 layout with
`python3 build_fixture.py`; it is not a toolchain output.

| field | value |
|---|---|
| magic (0x00) | `NES\x1a` |
| PRG banks / CHR banks (0x04 / 0x05) | 1 (16 KiB) / 0 |
| flags (0x06 / 0x07) | mapper 0 (NROM), no trainer |
| file size | 0x4010 bytes (16-byte header + 16 KiB PRG) |
| PRG at CPU 0x8000 | `a9 2a 60` = `lda #$2a; rts` |
| reset vector at PRG offset 0x3ffc | 0x8000 |

The 6502 instructions and reset vector follow the MOS 6502 opcode table:
`a9 2a` is `LDA #$2A` and `60` is `RTS`; the reset vector at CPU 0xFFFC
(PRG offset 0x3FFC in the last bank) is little-endian 0x8000, so the entry is
CPU address 0x8000. The loader maps the 16 KiB PRG at 0x8000 and mirrors it at
0xC000, and loads as `6502:LE:16:default`.
