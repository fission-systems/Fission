/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Issue #2073: ground truth must not decide a function's return width from
 * the tree under test. `wide_pass` hands its 64-bit first argument back on
 * the n == 0 path, so a tree that narrows it to `int (int, int)` returns the
 * low half and the machine returns all of it. `narrow_sum` is a genuine
 * 32-bit function: every path writes the 32-bit register, so the machine's
 * high half is zero whatever its arguments' high halves were.
 *
 * Built (clang 18.1.3, image `fission-qa-clang18:noble`; compile and link
 * only, never run) into the two ELFs checked in next to this file:
 *
 *   clang --target=x86_64-linux-gnu -O2 -ffreestanding -fno-inline -fno-pic \
 *     -nostdlib -static -fuse-ld=lld -Wl,--build-id=none -Wl,-e,_start \
 *     -o return_width_x64_o2.elf return_width_fixture.c
 *   clang --target=aarch64-linux-gnu -O2 -ffreestanding -fno-inline -fno-pic \
 *     -nostdlib -static -fuse-ld=lld -Wl,--build-id=none -Wl,-e,_start \
 *     -o return_width_a64_o2.elf return_width_fixture.c
 *
 * and, for the narrow-parameter controls (GCC Ubuntu 13.3.0-6ubuntu2~24.04.1
 * in the same image `fission-qa-clang18:noble`, linux/amd64 host; gcc extends
 * a narrow argument itself, clang on x86-64 relies on the caller doing it):
 *
 *   gcc -O2 -ffreestanding -fno-inline -fno-pic -no-pie -nostdlib -static \
 *     -fno-asynchronous-unwind-tables -Wl,--build-id=none -Wl,-e,_start \
 *     -o return_width_gcc_x64_o2.elf return_width_fixture.c
 */
typedef unsigned long long u64;
typedef unsigned int u32;
#define NI __attribute__((noinline, used))

NI u64 wide_pass(u64 x, u32 n) {
    if (n == 0)
        return x;
    return (n * 0x9e3779b1u) ^ (n >> 7);
}

NI u32 narrow_sum(u32 x, u32 n) {
    if (n == 0)
        return x + 1;
    return ((x ^ n) * 0x9e3779b1u) + (n >> 3);
}

/* Narrower than 32 bits: `setcc %al` and `movb $1,%al` write the low byte alone and
 * leave the rest of the register as the caller had it, so the high bits say
 * nothing about the result (negative controls for #2073). */
NI _Bool lt(int a, int b) { return a < b; }
NI _Bool either(int a, int b) {
    if (a == b)
        return 1;
    return a > 7 && b < 3;
}

/* Narrow parameters (the argument side of #2073). A tree that narrows
 * `narrow_sum`'s `n` or `wide_pass`'s `x` to `bool`/`u8`/`i16` must not agree:
 * ground truth draws the machine's registers without looking at the tree's
 * parameter types. These are the correct narrow functions (negative
 * controls): the machine reads exactly the bits the type has. */
NI u32 sel(_Bool c, u32 x) { return c ? x + 1 : x ^ 0x55u; }
NI int lt_u8(unsigned char a, unsigned char b) { return a < b ? 7 : 9; }
NI int lt_i16(short a, short b) { return a < b ? 7 : 9; }

void _start(void) {
    volatile u64 g = wide_pass(1, 2);
    g = narrow_sum(3, 4);
    g = lt(1, 2);
    g = either(1, 2);
    g = sel(1, 2);
    g = lt_u8(1, 2);
    g = lt_i16(1, 2);
    for (;;) {
    }
}
