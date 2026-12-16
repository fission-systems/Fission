/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * A call's stub rewrites the memory its arguments point at, and the machine
 * and the printed code must hand it the same arguments. `store_then_call`
 * stores through its second pointer, then calls a one-argument function with
 * its first. `rsi` still holds the second pointer when the call is made: the
 * convention allows a callee six integer arguments, and the machine has no
 * way to say that this one takes one. A stub that rewrites memory from all six
 * registers on the machine side but from the printed call's one argument on
 * the tree side overwrites the stored byte for the machine only, and
 * `verify` reports a divergence the printed code does not have.
 *
 * Built (GCC, compile and link only, never run) into the ELF checked in next
 * to this file:
 *
 *   gcc -O2 -ffreestanding -fno-inline -fno-pic -no-pie -nostdlib -static \
 *     -fno-asynchronous-unwind-tables -Wl,--build-id=none -Wl,-e,_start \
 *     -o stub_arity_x64_o2.elf stub_arity_fixture.c
 */
__attribute__((noinline)) void sink(char *p)
{
    *(volatile char *)p = 1;
}

__attribute__((noinline)) int store_then_call(char *a, char *b)
{
    *b = 0x78;
    sink(a);
    return 0;
}

void _start(void)
{
    store_then_call(0, 0);
    for (;;) {
    }
}
