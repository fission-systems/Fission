# Mach-O kext-like fixture

`kext_like_x86_64.kext` is **not a real kext**. It is `kext_like.c` compiled
with clang (`-mkernel -nostdlib`), linked by lld as an `MH_BUNDLE`, and its
`filetype` patched to `MH_KEXT_BUNDLE` (0xb):

```bash
clang --target=x86_64-apple-macos12 -O1 -nostdlib -fno-builtin -mkernel -c kext_like.c -o k.o
lld -flavor darwin -arch x86_64 -platform_version macos 12.0 12.0 -bundle -undefined dynamic_lookup -o k.bundle k.o
# then set the u32 at offset 12 to 0xb
```

A real kext comes from Apple's `ld -kext`, which this environment does not
have; real ones carry classic `LC_DYSYMTAB` relocations and `__mod_init_func`
that this file does not. The expected symbols are `llvm-nm -m` on the file.

The `LC_DYSYMTAB` relocation test in `tests/integration/macho_kext_filetype.rs`
builds its image in code (a hand-made 1 KB Mach-O), also not a real kext. A
real kext (Lilu 1.7.2, a public release) was measured outside the tree; see
`docs/validation/loader-coverage-2026-12-15.md`.
