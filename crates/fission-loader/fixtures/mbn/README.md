# MBN fixtures

`hello.mbn` is hand-built from the legacy Qualcomm MBN version 3 header
layout with `python3 build_fixture.py`; it is not a toolchain output.

| field | value |
|---|---|
| file size | 52 bytes |
| header size | 40 bytes (little-endian u32 fields) |
| image_id (0x00) | 1 |
| version (0x04) | 3 |
| image_src (0x08) | 0 (unused) |
| image_dest (0x0c) | 0x1000 |
| image_size (0x10) | 12 |
| code_size (0x14) | 4 |
| sig_ptr / sig_size (0x18 / 0x1c) | 0x1004 / 4 |
| cert_ptr / cert_size (0x20 / 0x24) | 0x1008 / 4 |
| code at 0x28..0x2c | `2a 20 70 47` (Thumb `movs r0, #42; bx lr`) |
| signature at 0x2c..0x30 | `SIGN` |
| certificate chain at 0x30..0x34 | `CERT` |

The loader maps `.text` (RX at 0x1000, 4 bytes), `.signature` (R at 0x1004,
4 bytes) and `.cert` (R at 0x1008, 4 bytes), and seeds the entry at 0x1000.
The code bytes decode with `llvm-mc --disassemble --triple=thumbv7-none-eabi`
to `movs r0, #42; bx lr`. Because MBN names no processor, loading requires an
explicit `--language`; without one it fails with `LoadSpecNotFound`.
