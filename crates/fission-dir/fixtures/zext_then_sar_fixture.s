# SPDX-License-Identifier: Apache-2.0
#
# Functions for #1985: a 16-bit value zero-extended to 32 bits and then shifted
# right arithmetically. Bit 31 is clear after `movzx`, so `sar` shifts in
# zeros; the result must not depend on bit 15 of the argument. Built into
# `zext_then_sar_fixture.elf`, which is checked in next to this file:
#
#   clang --target=i386-linux-gnu -nostdlib -static -fuse-ld=lld \
#     -Wl,--build-id=none -o zext_then_sar_fixture.elf \
#     zext_then_sar_fixture.s
#
# (clang 22.1.8; assembled and linked, never run.)
.intel_syntax noprefix
.text

# The clang -O0 shape of `(int)(unsigned short)x >> 8`.
.globl zext_load_sar
.type zext_load_sar,@function
zext_load_sar:
    movzx eax, word ptr [esp+4]
    sar eax, 8
    ret
.size zext_load_sar, .-zext_load_sar

# The same extension from a 16-bit register.
.globl zext_reg_sar
.type zext_reg_sar,@function
zext_reg_sar:
    mov ax, word ptr [esp+4]
    movzx eax, ax
    sar eax, 8
    ret
.size zext_reg_sar, .-zext_reg_sar

.globl _start
_start:
    ret
