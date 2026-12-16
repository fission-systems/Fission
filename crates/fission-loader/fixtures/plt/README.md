# PLT fixtures (non-x86, and i386 PIC)

`self_plt.c` (the same source as the crate's `fixtures/self_plt.c`, one directory up) built by clang/lld for
four targets, no libc:

```bash
F="-O1 -fPIC -fsemantic-interposition -shared -nostdlib -fuse-ld=lld -Wl,--hash-style=gnu -Wl,--build-id=none"
clang --target=aarch64-linux-gnu    $F self_plt.c -o plt_aarch64.so
clang --target=aarch64-linux-gnu    $F -mbranch-protection=bti -Wl,-z,force-bti self_plt.c -o plt_aarch64_bti.so
clang --target=armv7-linux-gnueabihf $F self_plt.c -o plt_armv7.so
clang --target=riscv64-linux-gnu    $F self_plt.c -o plt_riscv64.so
clang --target=i686-linux-gnu       $F self_plt.c -o plt_i386.so   # PIC: jmp *disp(%ebx)
```

Each has two `.plt` entries: `self_plt_callee` (defined by the object itself)
and `external_helper` (undefined). The expected slots are the `JUMP_SLOT`
offsets of `readelf -r`; the entry addresses are `llvm-objdump -d -j .plt`.
