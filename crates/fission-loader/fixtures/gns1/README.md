# GNS1 fixtures

`hello.gns1` is hand-built from the Apple C4000 GNS1 segment-table layout
with `python3 build_fixture.py`; it is not a toolchain output.

| field | value |
|---|---|
| file size | 0xb4 bytes |
| segment 0 (table 0x00) | size 0x40, paddr 0x12000000 (region A text), offset 0x64 |
| segment 1 (table 0x0c) | size 0x10, paddr 0x15000100 (region B data), offset 0xa4 |
| terminator (table 0x18) | size/paddr/offset zero, zero padding to 0x64 |
| text at 0x64..0xa4 | `GNS1-TEXT` plus zero padding |
| data at 0xa4..0xb4 | `GNS1-DATA!` plus zero padding |

Region A text translates to `0x10000000 + (paddr & 0xffffff)` = 0x10000000;
region B data keeps 0x15000100. The loader maps the two segments as
`region_a_text_0` (RX at 0x10000000, file offset 0x64) and
`region_b_data_1` (RW at 0x15000100, file offset 0xa4), and seeds the entry
at 0x10000000. Because GNS1 names no processor, loading requires an explicit
`--language`; without one it fails with `LoadSpecNotFound`.
