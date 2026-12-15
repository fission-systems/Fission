# COFF object fixtures

`reloc_{amd64,i386,arm64,armnt}.obj` are `reloc.c` compiled by clang (LLVM) for the
four Windows targets, kept byte-for-byte:

```bash
clang --target=x86_64-pc-windows-msvc  -O1 -c reloc.c -o reloc_amd64.obj
clang --target=i686-pc-windows-msvc    -O1 -c reloc.c -o reloc_i386.obj
clang --target=aarch64-pc-windows-msvc -O1 -c reloc.c -o reloc_arm64.obj
clang --target=thumbv7-pc-windows-msvc  -O1 -c reloc.c -o reloc_armnt.obj
```

The expected relocation tables in `tests/integration/coff_relocations.rs` are
the output of `llvm-objdump -r` on these files.
