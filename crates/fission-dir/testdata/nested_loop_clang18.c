/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Issue #1986: clang 18 unrolls the inner loop by 8 and counts a remainder
 * loop down from `m & 7`. The inner counter is zeroed (`xor ecx, ecx`) at the
 * top of every outer iteration, so the zeroing reaches the join through a
 * phi that the outer loop carries. Built (clang 18.1.3, image
 * `fission-qa-clang18:noble`; compile and link only, never run) into the two
 * ELFs checked in next to this file. The x86-64 build adds `-fno-vectorize`,
 * which keeps the loop scalar (the vectorized form is a different defect).
 *
 *   clang --target=x86_64-linux-gnu -O2 -fno-vectorize -fno-pic -nostdlib \
 *     -static -fuse-ld=lld -Wl,--build-id=none -Wl,-e,_start \
 *     -o nested_loop_clang18_x64_o2.elf nested_loop_clang18.c
 *   clang --target=i386-linux-gnu -O2 -fno-pic -nostdlib -static \
 *     -fuse-ld=lld -Wl,--build-id=none -Wl,-e,_start \
 *     -o nested_loop_clang18_x86_o2.elf nested_loop_clang18.c
 */
#define NI __attribute__((noinline, used))
NI int nested_loop(int n, int m) {
    int s = 0;
    for (int i = 0; i < n; i++)
        for (int j = 0; j < m; j++)
            s += i ^ j;
    return s;
}
void _start(void) {
    for (;;)
        nested_loop(3, 3);
}
