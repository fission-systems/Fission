# xz fixtures

Made with xz 5.4 (`xz -lv` lists each file's blocks and check). The original
bytes are committed next to them (or are other fixtures).

```sh
xz -c -9e --check=crc32|crc64|sha256|none ../plt/plt_riscv64.so > riscv_<check>.xz
xz -c -9e --check=crc64 --block-size=8192 -T1 ../upx/elf64_static > elf64_blocks.xz   # 3 blocks
xz -c -0 --check=crc64 random_6000.bin > random_6000.xz   # incompressible: LZMA2 stores it as uncompressed chunks
xz -c --x86 --lzma2=preset=9e --check=crc64 ../upx/elf64_static > elf64_x86bcj.xz     # x86 BCJ + LZMA2
xz -c --arm64 --lzma2=preset=0 --check=crc64 ../plt/plt_riscv64.so > riscv_arm64.xz    # a branch filter that is not read
```

`random_6000.bin` is `random.Random(1).randbytes(6000)`.

Not committed: `xz -9` of a 2.1 MB shared library (single block), the same with
`--block-size=262144` (9 blocks) and `xz -6` of a 31 MB executable; each
expands to the original, byte for byte, as do `xz --x86` of that library and of `/usr/bin/ls`.
