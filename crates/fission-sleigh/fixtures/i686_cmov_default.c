/* i686 `cmovcc` whose default value is written earlier in the same block:
   `eax = default; cmp; cmovcc eax, src; ret`. The lift is
   `eax = default; if (!cc) goto next; eax = src;`, and dropping the default
   write left the false path returning an unset local. Built with
     /opt/homebrew/opt/llvm/bin/clang --target=i686-linux-gnu -O2 -ffreestanding \
       -fno-builtin -fno-stack-protector -fno-asynchronous-unwind-tables \
       -fno-unwind-tables -c this.c -o x.o
     ld.lld -m elf_i386 -static -e main -o i686_cmov_default.elf x.o
   Symbols are kept: the test finds the functions by name. */
__attribute__((noinline)) int sel_eq(int a, int b) { return a == 10 ? b : a + 1; }
__attribute__((noinline)) int sel_ge(int a, int b) { return a >= b ? a - b : b + 3; }
__attribute__((noinline)) int branch_fn(int a, int b) {
    int r = a + b;
    if (r > 10)
        r = a * 2;
    return r;
}
__attribute__((noinline)) int clamp(int x) {
    int r = x;
    if (x < 0)
        r = 0;
    if (x > 255)
        r = 255;
    return r;
}
int main(void) { return sel_eq(1, 2) + sel_ge(3, 4) + branch_fn(5, 6) + clamp(7); }
