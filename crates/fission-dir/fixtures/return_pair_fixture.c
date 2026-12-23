/*
 * Functions for fission-dir's return-register-pair ground-truth tests, built
 * for x86-32, whose ABI returns a 64-bit integer in edx:eax. The ELF is
 * checked in next to this file:
 *
 *   clang --target=i386-linux-gnu -m32 -O2 -ffreestanding -fno-pic \
 *     -fno-stack-protector -c return_pair_fixture.c -o return_pair_x86.o
 *   ld.lld -m elf_i386 -static -nostdlib --build-id=none \
 *     -e hi_then_lo return_pair_x86.o -o return_pair_x86.elf
 *
 * `hi_then_lo` is the shape of issue #1951: the high half of the result is
 * the sum and the low half is the sum plus one, so a decompilation that drops
 * the high half still has a plausible 32-bit body. `widen_mul` returns a
 * 64-bit product. `narrow_sum` returns one word and leaves the high register
 * of the pair alone.
 */
#include <stdint.h>

uint64_t hi_then_lo(uint32_t a, uint32_t b) {
    uint32_t t = a + b;
    return ((uint64_t)t << 32) | (t + 1);
}

uint64_t widen_mul(uint32_t a, uint32_t b) {
    return (uint64_t)a * b;
}

uint32_t narrow_sum(uint32_t a, uint32_t b) {
    return a + b + 1;
}
