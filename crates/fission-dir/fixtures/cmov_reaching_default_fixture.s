# SPDX-License-Identifier: Apache-2.0
#
# A function for #1968: the value a register holds when a `cmovCC` is not taken
# is its reaching definition, however that value was computed. Built into
# `cmov_reaching_default_fixture.elf`, which is checked in next to this file:
#
#   clang --target=x86_64-linux-gnu -nostdlib -static -fuse-ld=lld \
#     -Wl,--build-id=none -o cmov_reaching_default_fixture.elf \
#     cmov_reaching_default_fixture.s
#
# (clang 22.1.8; assembled and linked, never run.)
.intel_syntax noprefix
.text

# The default is computed from the register the guarded move copies.
.globl lea_of_source
.type lea_of_source,@function
lea_of_source:
    mov r9, rsi
    lea rdi, [r9 - 16]
    cmp rdx, 0x10000
    cmovb rdi, r9
    mov rax, rdi
    ret
.size lea_of_source, .-lea_of_source

.globl _start
.type _start,@function
_start:
    jmp _start
.size _start, .-_start
