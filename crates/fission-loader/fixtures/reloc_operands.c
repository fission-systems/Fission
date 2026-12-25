/* Relocation-operand fixtures: the thread-local field of a linked i386 image,
 * whose SHT_REL addend the link overwrote, and the unapplied %lo fields of an
 * RV32 object.
 *
 *   clang -target i386-linux-gnu -c -O1 -fno-pic -ftls-model=local-exec \
 *       -fno-asynchronous-unwind-tables reloc_operands.c -o reloc_operands.o
 *   ld.lld --emit-relocs -static -e read_second reloc_operands.o \
 *       -o x86_tls_emit_relocs.elf
 *   clang -target riscv32 -c -O1 -fno-asynchronous-unwind-tables \
 *       reloc_operands.c -o riscv32_reloc_object.o
 */
__thread int first = 1;
__thread int second[2] = {2, 3};
int table[4];

int read_second(int i) { return second[1] + table[i & 3]; }
