/*
 * Jump-table fixture for fission-static's integration tests
 * (`tests/integration/jump_table_facts.rs`). Built into `x64_jump_table.elf`,
 * which is checked in next to this file:
 *
 *   clang --target=x86_64-linux-gnu -nostdlib -static -fuse-ld=lld \
 *     -Wl,--build-id=none -Wl,-e,_start \
 *     -o x64_jump_table.elf x64_jump_table.S
 *
 * `dispatch(x)` is a four-case switch: a range check, then a table of signed
 * 32-bit displacements from the table's own address in `.rodata`, read by one
 * `jmp rax`. The expected case targets follow from this source alone: the
 * four instructions labelled `.Lcase0`..`.Lcase3`. `plain` has no table.
 */
        .intel_syntax noprefix
        .text

        .globl  _start
        .type   _start,@function
_start:
        ud2
        .size   _start, .-_start

        .globl  dispatch
        .type   dispatch,@function
dispatch:
        cmp     edi, 3
        ja      .Ldefault
        lea     rdx, [rip + .Ltable]
        movsxd  rax, dword ptr [rdx + rdi*4]
        add     rax, rdx
        jmp     rax
.Lcase0:
        mov     eax, 10
        ret
.Lcase1:
        mov     eax, 20
        ret
.Lcase2:
        mov     eax, 30
        ret
.Lcase3:
        mov     eax, 40
        ret
.Ldefault:
        mov     eax, -1
        ret
        .size   dispatch, .-dispatch

        .globl  plain
        .type   plain,@function
plain:
        lea     eax, [rdi + 1]
        ret
        .size   plain, .-plain

        .section .rodata
        .balign 4
.Ltable:
        .long   .Lcase0 - .Ltable
        .long   .Lcase1 - .Ltable
        .long   .Lcase2 - .Ltable
        .long   .Lcase3 - .Ltable
