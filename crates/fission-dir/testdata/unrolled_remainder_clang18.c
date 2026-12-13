/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Issue #1986: clang 18 unrolls this loop by 8 and counts a remainder loop
 * down from `n & 7`. `xor edx, edx` zeroes `a` on two paths into the join.
 * Built (clang 18.1.3, image `fission-qa-clang18:noble`; compile and link
 * only, never run) into the two ELFs checked in next to this file:
 *
 *   clang --target=x86_64-linux-gnu -O2 -fno-pic -nostdlib -static \
 *     -fuse-ld=lld -Wl,--build-id=none -Wl,-e,_start \
 *     -o unrolled_remainder_clang18_x64_o2.elf unrolled_remainder_clang18.c
 *   clang --target=i386-linux-gnu -O2 -fno-pic -nostdlib -static \
 *     -fuse-ld=lld -Wl,--build-id=none -Wl,-e,_start \
 *     -o unrolled_remainder_clang18_x86_o2.elf unrolled_remainder_clang18.c
 */
#define NI __attribute__((noinline, used))
NI int fib_iter(int n) {
    int a = 0, b = 1;
    while (n-- > 0) {
        int t = a + b;
        a = b;
        b = t;
    }
    return a;
}
void _start(void) {
    for (;;)
        fib_iter(3);
}
