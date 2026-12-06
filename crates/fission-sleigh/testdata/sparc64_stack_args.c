/* A SPARC V9 callee with eight integer arguments: the 7th and 8th are
   read with `ldx [%sp+0x8af]` / `ldx [%sp+0x8b7]`.
   Built with
     clang --target=sparcv9-linux-gnu -O2 -ffreestanding -fno-builtin \
       -fno-stack-protector -fno-asynchronous-unwind-tables -fno-unwind-tables \
       -c this.c -o s.o
     ld.lld -static -e _start s.o -o sparc64_stack_args.elf */
__attribute__((noinline)) long eight_args(long a, long b, long c, long d, long e, long f, long g, long h) {
    return a - b + c - d + e - f + g * 100 + h * 1000;
}
long _start(void) { return eight_args(1, 2, 3, 4, 5, 6, 7, 8); }
