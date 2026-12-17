/* A jump-table dispatch whose block rewrites the index's frame slot after
   reloading it. At -O0 on x64 the index is spilled to the rsp frame and
   reloaded (`mov rax, [rsp]`) in the block that loads the relative table; here
   a store to that same slot follows the reload (`mov qword [rsp], 0x1234`), so
   the slot no longer holds the index when the block ends: the switch must not
   be on that slot's local.
   Hand-written (a compiler does not emit the store). Built with
     clang --target=x86_64-pc-windows-msvc -O0 -c swstore.c -o swstore.obj
     lld-link /entry:main /subsystem:console /nodefaultlib /out:x64_pe_stack_reload_store_switch.pe swstore.obj */
__asm__(
    ".text\n"
    ".globl swstore\n"
    "swstore:\n"
    "  subq $0x18, %rsp\n"
    "  movl %ecx, 0x8(%rsp)\n"
    "  movl 0x8(%rsp), %eax\n"
    "  movq %rax, (%rsp)\n"
    "  subq $5, %rax\n"
    "  ja .Ldef\n"
    "  movq (%rsp), %rax\n"
    "  movq $0x1234, (%rsp)\n"
    "  leaq .Ltab(%rip), %rcx\n"
    "  movslq (%rcx,%rax,4), %rax\n"
    "  addq %rcx, %rax\n"
    "  jmpq *%rax\n"
    ".Lc0: movl $11, %eax\n  jmp .Lend\n"
    ".Lc1: movl $22, %eax\n  jmp .Lend\n"
    ".Lc2: movl $33, %eax\n  jmp .Lend\n"
    ".Lc3: movl $44, %eax\n  jmp .Lend\n"
    ".Lc4: movl $55, %eax\n  jmp .Lend\n"
    ".Lc5: movl $66, %eax\n  jmp .Lend\n"
    ".Ldef: movl $-7, %eax\n"
    ".Lend: addq $0x18, %rsp\n"
    "  retq\n"
    ".section .rdata,\"dr\"\n"
    ".p2align 2\n"
    ".Ltab:\n"
    "  .long .Lc0-.Ltab\n  .long .Lc1-.Ltab\n  .long .Lc2-.Ltab\n"
    "  .long .Lc3-.Ltab\n  .long .Lc4-.Ltab\n  .long .Lc5-.Ltab\n"
    ".text\n");
int swstore(int x);
int main(void) { return swstore(1); }
