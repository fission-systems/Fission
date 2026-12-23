# FTAB fixtures

`hello.ftab` is hand-built from the Apple C4000 FTAB container layout with
`python3 build_fixture.py`; it is not a toolchain output.

| field | value |
|---|---|
| file size | 0x134 bytes |
| magic (0x20) | `rkosftab` |
| entry count (0x28) / reserved (0x2c) | 2 / 0 |
| entry 0 (0x30) | tag `rkos`, offset 0x70, size 0x10, reserved 0 |
| entry 1 (0x40) | tag `GNS1`, offset 0x80, size 0xb4, reserved 0 |
| rkos bytes at 0x70..0x80 | `RKOS-CODE-00000` padded |
| GNS1 image at 0x80..0x134 | same segment layout as `../gns1/hello.gns1` |

The loader maps `.ftab_header` (0x0..0x30), `.ftab_entries` (0x30..0x50),
the entry chunks at their file offsets (code-tagged `rkos` is RX, `GNS1` is
readable), and the embedded GNS1 segments:
`region_a_text_0` at 0x10000000 (RX, file offset 0xe4) and
`region_b_data_1` at 0x15000100 (RW, file offset 0x124). The entry is
0x10000000. FTAB names no processor, so loading requires an explicit
`--language`; without one it fails with `LoadSpecNotFound`.
