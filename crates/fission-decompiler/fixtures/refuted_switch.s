# Two jump tables in one function, for the Rust-Sleigh decode tests
# (`pipeline::rust_sleigh::decode` and `disasm` tests).
#
# The loop's table address is set in rdx before the loop, so its dispatch
# block reads the base from another block: on the CFG the decode loop has
# before the cases are wired, rdx is the table. Case 0 points rdx at another
# table before it loops back, so on the complete CFG rdx is not a constant at
# the dispatch and the table read must be dropped.
#
# The second switch, after the loop, loads its table in its own block.
#
# Built by build_hoisted_switch_fixtures.sh in this directory.
    .intel_syntax noprefix
    .text

    .globl route
    .type route,@function
# unsigned route(const unsigned char *s, unsigned n)
route:
    xor eax, eax
    lea rdx, [rip + .Ltable]
    xor ecx, ecx
.Lloop:
    cmp ecx, esi
    jae .Lpick
    movzx r8d, byte ptr [rdi + rcx]
    inc rcx
    cmp r8d, 2
    ja .Lloop
    movsxd r9, dword ptr [rdx + r8*4]
    add r9, rdx
    jmp r9
    ud2
.Lc0:
    lea rdx, [rip + .Lother]
    jmp .Lloop
.Lc1:
    add eax, 1
    jmp .Lloop
.Lc2:
    add eax, 2
    jmp .Lloop
.Lpick:
    cmp eax, 2
    ja .Ldone
    mov eax, eax
    lea r10, [rip + .Ltable2]
    movsxd r11, dword ptr [r10 + rax*4]
    add r11, r10
    jmp r11
    ud2
.Ld0:
    mov eax, 10
    ret
.Ld1:
    mov eax, 20
    ret
.Ld2:
    mov eax, 30
    ret
.Ldone:
    ret
    .size route, .-route

    .globl _start
    .type _start,@function
_start:
    jmp _start
    .size _start, .-_start

# Each table ends in an entry that points far outside the function, which is
# where a 4-byte table read stops.
    .section .rodata
    .p2align 2
.Ltable:
    .long .Lc0 - .Ltable
    .long .Lc1 - .Ltable
    .long .Lc2 - .Ltable
    .long 0x40000000
.Ltable2:
    .long .Ld0 - .Ltable2
    .long .Ld1 - .Ltable2
    .long .Ld2 - .Ltable2
    .long 0x40000000
.Lother:
    .long .Lc1 - .Lother
    .long .Lc2 - .Lother
    .long .Lc1 - .Lother
    .long 0x40000000
