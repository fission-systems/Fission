# NSO fixtures

`hello.nso` is hand-built from the Nintendo Switch NSO0 header layout with
`python3 build_fixture.py`; it is not a toolchain output.

| field | value |
|---|---|
| magic (0x00) | `NSO0` |
| flags (0x0c) | 0x39: text LZ4-compress + text/rodata/data SHA-256 checks |
| .text (file 0x100, mem 0, size 8) | LZ4 literal-only block `80` + 8 code bytes |
| .rodata (file 0x109, mem 0x1000, size 4) | `RO!!` |
| .data (file 0x10d, mem 0x2000, size 4) | `DATA` |
| BSS (0x3c) | 0x10 bytes after data at memory 0x2004 |
| hashes (0xa0/0xc0/0xe0) | SHA-256 of the uncompressed text/rodata/data |
| file size | 0x111 bytes |

The decompressed 8-byte text is little-endian AArch64:

```text
52800540  movz w0, #42   # mov w0, #42
d65f03c0  ret
```

The independent oracle is
`llvm-mc --disassemble --triple=aarch64-unknown-none-elf` on
`40 05 80 52 c0 03 5f d6`: it prints `mov w0, #42`, `ret`. The loader
decompresses `.text`, checks the three SHA-256 hashes, maps the segments at
image base 0x08000000, and seeds the ABI entry at base + 0.
