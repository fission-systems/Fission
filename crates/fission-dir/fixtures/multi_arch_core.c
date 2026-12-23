/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Multi-architecture verification fixture (compile and link only, never run
 * natively). Exercises integer arithmetic/branching, counted loops, switch
 * dispatch, and scalar pointer loads/stores across non-x86 architectures so
 * `fission_cli verify` can track parity directly against each ISA's lifted
 * machine code in Fission's emulator.
 *
 * Built with zig 0.15.2 (`zig cc`), one binary per row below:
 *   zig cc -target <triple> -O2 -ffreestanding -fno-inline -fno-pic \
 *     -fno-stack-protector -nostdlib -static -Wl,--build-id=none -Wl,-e,_start \
 *     <extra flags> -o multi_arch_core_<name>_o2.elf multi_arch_core.c
 *
 *   <name>        <triple>                 <extra flags>
 *   arm32         arm-linux-gnueabihf      ARM_FLAGS
 *   thumbv7       thumb-linux-gnueabihf    ARM_FLAGS
 *   riscv32       riscv32-linux-gnu        (none)
 *   loongarch64   loongarch64-linux-gnu    (none)
 *   s390x         s390x-linux-gnu          (none)
 *   ppc64le       powerpc64le-linux-gnu    (none)
 *   ppc32         powerpc-linux-gnu        (none)
 *
 *   ARM_FLAGS = -fno-unwind-tables -fno-asynchronous-unwind-tables
 *               -Wl,-z,max-page-size=4096   (keeps the linked ELF near 3.5 KiB)
 *
 * No CPU or instruction-set flag is passed: zig's default for each triple
 * decides the ISA extensions. Reproducibility: rebuilding with zig 0.15.2 gives byte-identical
 * allocated sections (code, rodata, eh_frame); only the debug/comment strings that
 * name the toolchain build differ (the committed files carry a Homebrew LLD string).
 */
#define NI __attribute__((noinline, used))

NI int clamp_add(int a, int b) {
    int s = a + b;
    if (s < 0) return 0;
    if (s > 100) return 100;
    return s;
}

NI int sum_to(int n) {
    int s = 0;
    for (int i = 1; i <= n; i++) {
        s += i;
    }
    return s;
}

NI int dispatch_op(int op, int x, int y) {
    switch (op) {
        case 0: return x + y;
        case 1: return x - y;
        case 2: return x ^ y;
        case 3: return x & y;
        case 4: return (x << 1) | (y & 1);
        default: return x | y;
    }
}

NI int acc_store(int *dst, int a, int b) {
    int v = (a ^ b) + 7;
    *dst = v;
    return v;
}

NI int _start(int a, int b) {
    int buf = 0;
    return clamp_add(a, b) + sum_to(a & 7) + dispatch_op(b & 7, a, b) + acc_store(&buf, a, b);
}
