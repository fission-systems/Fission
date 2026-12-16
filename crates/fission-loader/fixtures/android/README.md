# Android-style packed relocation fixtures

`packed.c` built with clang/lld for Android targets (no NDK, no libc):

```bash
F="-O1 -fPIC -shared -nostdlib -fuse-ld=lld -Wl,-z,max-page-size=16384 -Wl,--hash-style=gnu"
clang --target=aarch64-linux-android24     $F -Wl,--pack-dyn-relocs=android packed.c -o aarch64_packed_android.so
clang --target=aarch64-linux-android24     $F -Wl,--pack-dyn-relocs=relr    packed.c -o aarch64_relr.so
clang --target=armv7a-linux-androideabi24  $F -Wl,--pack-dyn-relocs=android packed.c -o armv7_packed_android.so
clang --target=armv7a-linux-androideabi24  $F -Wl,--pack-dyn-relocs=relr    packed.c -o armv7_relr.so
```

These are Android *formats* built by a stock toolchain, not files from an
Android NDK or a device; the NDK's bionic startup objects are absent. The
expected relocations are `llvm-readelf --relocs` (it decodes both packed
forms). It prints no addend for a RELR entry (there is none stored); the
expected addend here is the pointer found in the image at that site, read
from the file bytes and checked against `llvm-nm`'s symbol addresses.
