@ Test fixture: an ARM and a Thumb function, each followed by its literal pool,
@ so the symbol table carries `$a`, `$t` and `$d` mapping symbols.
@
@   arm-linux-gnueabihf-as -march=armv7-a -o arm_literal_pool.o arm_literal_pool.s
@   arm-linux-gnueabihf-ld -nostdlib -static -Ttext=0x10000 --build-id=none \
@       -o arm_literal_pool.elf arm_literal_pool.o
    .syntax unified
    .text
    .arm
    .global _start
    .type _start, %function
_start:
    ldr r0, =0x12345678
    bx lr
    .ltorg

    .thumb
    .global thumb_fn
    .thumb_func
    .type thumb_fn, %function
thumb_fn:
    ldr r0, =0x9abcdef0
    bx lr
    .ltorg

    .arm
    .align 2
    .global after
    .type after, %function
after:
    bx lr
