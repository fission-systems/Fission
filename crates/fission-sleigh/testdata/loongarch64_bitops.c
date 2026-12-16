/* Each LoongArch64 shift/rotate/bit-insert instruction PR #1921 fixed in
   the spec, alone in a function so `fission_cli call` can run it.
   Built with
     clang --target=loongarch64-unknown-linux-gnu -O2 -ffreestanding -fno-builtin \
       -fno-stack-protector -fno-asynchronous-unwind-tables -fno-unwind-tables \
       -c this.c -o l.o
     ld.lld -static -e _start l.o -o loongarch64_bitops.elf */
typedef unsigned long u64;
typedef unsigned int u32;
#define F __attribute__((noinline))
F u32 rotr_w(u32 x, u32 n) { return (x >> (n & 31)) | (x << ((32 - n) & 31)); }
F u32 rotri_w(u32 x) { return (x >> 25) | (x << 7); }
F u64 rotr_d(u64 x, u64 n) { return (x >> (n & 63)) | (x << ((64 - n) & 63)); }
F u64 rotri_d(u64 x) { return (x >> 37) | (x << 27); }
F u64 slli_d(u64 x) { return x << 37; }
F long srai_d(long x) { return x >> 37; }
F u64 srli_d(u64 x) { return x >> 37; }
/* clang folds the C form to bstrins.d; ask for the 32-bit instruction. */
F int bstrins_w(int d, int s) { __asm__("bstrins.w %0, %1, 11, 4" : "+r"(d) : "r"(s)); return d; }
F u64 bstrins_d(u64 d, u64 s) { return (d & ~0xff00000000ul) | ((s & 0xff) << 32); }
long _start(void) { return 0; }
