# OMF-86 fixtures

```sh
nasm -f obj t16.asm -o t16.obj -l t16.lst   # NASM 2.16.01, 16-bit real mode, use16 segments
nasm -f obj t32.asm -o t32.obj -l t32.lst   # 32-bit, use32 segments
```

The oracle for layout and symbol offsets is NASM's listing (`-l`); for the
patched bytes it is `ndisasm` run over the loaded code: the `call`s must land on
the loader's external slot and the data references on the segment addresses.
