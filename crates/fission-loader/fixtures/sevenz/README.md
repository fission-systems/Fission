# 7z fixtures

Made with p7zip 16.02 / 7-Zip 23.01 (`7z l -slt` lists each file's method). The
sources are committed fixtures: `r.so` = `../plt/plt_riscv64.so`, `a.obj` =
`../coff/reloc_amd64.obj`, `dir/b.obj` = `../coff/reloc_arm64.obj`,
`x.elf` = `../upx/elf64_static`, `n.txt` = `plain text\n`, `empty.txt` empty.

```sh
cd t   # r.so a.obj n.txt empty.txt dir/b.obj
7z a -m0=lzma  -ms=on  lzma_solid.7z .      # solid folder, LZMA-packed header
7z a -m0=lzma2 -ms=off lzma2.7z .           # one LZMA2 folder per file
7z a -m0=copy          copy.7z .
7z a -m0=deflate       deflate.7z .
7z a -m0=lzma2 -mhc=off plain_header.7z .   # header stored, not packed
7z a -m0=bzip2         bzip2.7z .           # method that is not read
7z a -pSECRET -mhe=off encrypted.7z .       # AES-256 (names visible)
7z a -m0=lzma bcj.7z x.elf r.so             # 7-Zip adds the x86 BCJ filter to x.elf itself
```

Not committed: 7z archives of a 2.1 MB shared library and a 142 KB executable
(LZMA, LZMA2, Copy, Deflate, BCJ+LZMA, plain header): every member equals its
original.
