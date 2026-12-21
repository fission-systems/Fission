# MDT fixtures

`hello.mdt` and its split sibling parts `hello.b00` / `hello.b01` are
hand-built from the Qualcomm MDT layout described in Linux
`drivers/soc/qcom/mdt_loader.c` with `python3 build_fixture.py`; they are not
toolchain output.

`hello.mdt` is a 116-byte ELF32 little-endian ARM descriptor: a 52-byte ELF
header followed by two 32-byte program headers. Its `e_entry` is
`0x10000000`.

| program header | file | p_offset | p_vaddr | p_paddr | p_filesz / p_memsz | p_flags |
|---|---|---|---|---|---|---|
| 0 (layout) | `hello.b00` | 0x1000 | 0x80000000 | 0x10000000 | 8 / 8 | `(7 << 24) \| R \| X` |
| 1 (hash) | `hello.b01` | 0x2000 | 0x80001000 | 0x10001000 | 16 / 16 | `(2 << 24) \| R` |

Both segments' `p_offset + p_filesz` lie past the descriptor file, so the
image is split and the loader reads the sibling files `<base>.bNN` next to the
path passed to the loader. `hello.b00` is the 8-byte ARM code
`2a 00 a0 e3 1e ff 2f e1`; the independent oracle is
`llvm-mc --disassemble --triple=armv7-none-eabi` on those bytes, which prints
`mov r0, #42`, `bx lr`. `hello.b01` is the 16-byte signature marker
`MDT-AUTH-HEADER\0`.

The loader maps `hello.b00` at 0x80000000 (RX, 8 bytes), `hello.b01` at
0x80001000 (R, 16 bytes), translates the ELF header's physical entry
0x10000000 to virtual 0x80000000 via program header 0, and loads as
`ARM:LE:32:v8` (the ELF opinion for `EM_ARM` with zero e_flags). The loader's
`BinaryLoadSpec::source` is `mdt-loader` and the format is `MDT`.
