/* `.tbss` takes no address space, so the sections after it share its range:
 * with this much thread-local storage it runs over `.data`, where `g` is.
 *
 * clang --target=x86_64-linux-gnu -O2 -fno-inline -fPIE -pie
 *       -ftls-model=local-exec -nostdlib -fuse-ld=lld -Wl,--build-id=none
 *       -Wl,-e,entry -Wl,-z,relro -Wl,-z,now
 * then llvm-strip --strip-all. `old_value` is sub_13a0. */
__thread char tls_buf[16384];
int g = 5;

__attribute__((noinline)) void bump(void) { g += 2; }

/* The value read before the call is the one returned. */
__attribute__((noinline)) int old_value(void) {
    int a = g;
    bump();
    return a;
}

int entry(void) { return old_value(); }
