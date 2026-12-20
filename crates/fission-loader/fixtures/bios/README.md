# BIOS fixtures

`hello.bios` is hand-built from the real-mode x86 reset-vector layout with
`python3 build_fixture.py`; it is not a toolchain output.

| field | value |
|---|---|
| file size | 0x10000 bytes (64 KiB) |
| mapping | final 64 KiB at 0xF0000 |
| reset vector file offset | 0xFFF0 (linear 0xFFFF0) |
| reset bytes | `ea 5b e0 00 f0` = far jump to F000:E05B |
| first byte rule | not `0xcf`/`0x7f`, not `MZ`/`dex` |

The independent oracle is `objdump -D -b binary -m i8086` over the five
reset bytes at offset 0xFFF0: it decodes `EA 5B E0 00 F0` as a far jump to
F000:E05B. The loader maps the last 64 KiB at 0xF0000 as `.text`, seeds the
entry at 0xFFFF0 (offset 0xFFF0 inside `.text`), and loads as
`x86:LE:16:Real Mode`. A 128 KiB image also maps its preceding 64 KiB at
0xE0000.
