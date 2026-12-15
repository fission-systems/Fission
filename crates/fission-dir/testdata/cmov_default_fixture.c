/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Functions for #1968: a register's default value before `cmp`/`cmovCC`.
 * Built into `cmov_default_fixture.elf`, which is checked in next to this file:
 *
 *   clang --target=x86_64-linux-gnu -O2 -fno-inline -fcf-protection=none -fno-pic \
 *     -nostdlib -static -fuse-ld=lld -Wl,--build-id=none -Wl,-e,_start \
 *     -o cmov_default_fixture.elf cmov_default_fixture.c
 *
 * (clang 18.1.3, docker image fission-qa-clang18:noble; compiled, never run.)
 * `clamp` is a chain of two cmovs on one register; `scale_selected` reads the
 * selected value and redefines the register (`imul eax, esi`) after one cmov.
 * `widen_mul` and `widen_add` read the register at 64 bits after a 32-bit cmov.
 */
#define NI __attribute__((noinline, used))

NI int clamp(int v, int lo, int hi)
{
    if (v < lo)
        return lo;
    if (v > hi)
        return hi;
    return v;
}

NI int scale_selected(int n, int m)
{
    int i = 3;
    if (n >= 4)
        i = n;
    return (i - 1) * m;
}

/* The guarded value is zero-extended by the machine (`cmovl eax, edi`, then a
 * 64-bit `imul`/`add` reads rax): a variable shared with a wider default must
 * not sign-extend it. */
NI long widen_mul(int n, int lim, long m)
{
    unsigned i = 3;
    if (n < lim)
        i = n;
    return (long)i * m;
}

NI unsigned long widen_add(int n, int lim, unsigned long m)
{
    unsigned i = 7;
    if (n < lim)
        i = n;
    return i + m;
}

void _start(void)
{
    for (;;) {
    }
}
