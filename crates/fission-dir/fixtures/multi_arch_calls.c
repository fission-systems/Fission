/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Multi-architecture call-shape fixture (compile and link only, never run
 * natively). Each caller passes more arguments than a 32-bit ABI's argument
 * registers hold, so the remaining ones travel on the stack: six arguments
 * (past ARM/MIPS O32's four registers), ten arguments (past the eight of
 * RISC-V, LoongArch and PowerPC), and a mix of `char`/`short` arguments
 * (sub-word values in word-sized stack slots, which big-endian targets place
 * at the slot's high address). `fission_cli verify` compares the decompiled
 * callers' call arguments against the machine code in Fission's emulator.
 *
 * Built with zig 0.15.2 (`zig cc`) by
 *   scripts/test/build_multi_arch_fixtures.sh \
 *     crates/fission-dir/fixtures/multi_arch_calls.c crates/fission-dir/fixtures
 * which holds the target triples and flags (-O2 -ffreestanding -fno-inline
 * -fno-pic -fno-stack-protector -nostdlib -static, entry _start).
 */
#define NI __attribute__((noinline, used))

NI int callee6(int a, int b, int c, int d, int e, int f) {
    return a + 2 * b + 3 * c + 4 * d + 5 * e + 6 * f;
}

NI int call6(int x) {
    return callee6(x, x + 1, x + 2, x + 3, x + 4, x + 5);
}

NI int callee10(int a0, int a1, int a2, int a3, int a4, int a5, int a6, int a7, int a8,
                int a9) {
    return a0 + 2 * a1 + 3 * a2 + 4 * a3 + 5 * a4 + 6 * a5 + 7 * a6 + 8 * a7 + 9 * a8 +
           10 * a9;
}

NI int call10(int x) {
    return callee10(x, x + 1, x + 2, x + 3, x + 4, x + 5, x + 6, x + 7, x + 8, x + 9);
}

NI int callee_mixed(char c, short s, int i, int j, int k, char d) {
    return c + s + i + j + k + d;
}

NI int call_mixed(int x) {
    return callee_mixed((char)x, (short)(x + 1), x + 2, x + 3, x + 4, (char)(x + 5));
}

NI int _start(int x) {
    return call6(x) + call10(x) + call_mixed(x);
}
