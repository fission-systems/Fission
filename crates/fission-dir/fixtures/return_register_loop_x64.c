/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Issue #2072: a loop-carried counter or sum read only at the return. Its
 * update was dropped and the function returned the value it held before the
 * loop. On x86 the Return's ABI read of `eax` names the register in a
 * different address-space spelling than the lifted p-code, so the scalar SSA
 * plan did not find it and gave the loop's phi no transport obligation.
 * Built (gcc 13.3.0 and clang 18.1.3, image `fission-qa-clang18:noble`;
 * compile and link only, never run) into the two ELFs checked in next to
 * this file:
 *
 *   gcc -Os -fno-pic -fno-pie -no-pie -nostdlib -static \
 *     -fcf-protection=none -fno-inline -Wl,--build-id=none -Wl,-e,_start \
 *     -o return_register_loop_gcc13_x64_os.elf return_register_loop_x64.c
 *   clang --target=x86_64-linux-gnu -O1 -fno-pic -nostdlib -static \
 *     -fcf-protection=none -fno-inline -fuse-ld=lld -Wl,--build-id=none \
 *     -Wl,-e,_start -o return_register_loop_clang18_x64_o1.elf \
 *     return_register_loop_x64.c
 */
#define NI __attribute__((noinline, used))
NI int count_char(const char *s, char c) {
    int n = 0;
    while (*s) {
        if (*s == c)
            n++;
        s++;
    }
    return n;
}
NI int find_index(const int *a, int n, int key) {
    int i;
    for (i = 0; i < n; i++) {
        if (a[i] == key)
            break;
    }
    return i;
}
void _start(void) {
    for (;;) {
        count_char("fission", 'i');
        find_index((const int *)0, 0, 1);
    }
}
