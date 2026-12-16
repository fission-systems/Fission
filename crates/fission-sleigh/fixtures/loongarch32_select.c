/* LoongArch32 functions whose first argument register is read and rewritten
   in the entry block (`add.w $a0, $a1, $a0`). Decompiling them panicked with
   "validated entry input": the 32-bit ABI's stack-slot rules did not list
   LoongArch32. Built with
     /opt/homebrew/opt/llvm/bin/clang --target=loongarch32-unknown-linux-gnu -O2 \
       -ffreestanding -fno-builtin -c this.c -o x.o
     ld.lld -static -e main -o loongarch32_select.elf x.o
   Symbols are kept: the test finds the functions by name. */
__attribute__((noinline)) int sel_eq(int a, int b) { return a == 10 ? b : a + 1; }
__attribute__((noinline)) int sel_ge(int a, int b) { return a >= b ? a - b : b + 3; }
int main(void) { return sel_eq(1, 2) + sel_ge(3, 4); }
