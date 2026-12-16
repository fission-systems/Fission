/* `jmp .` after a little setup: the other self-loop shape. Emulator only. */
.text
.global _start
.type _start,@function
_start:
    mov $7, %ecx
1:  jmp 1b
.size _start, .-_start
.section .note.GNU-stack,"",@progbits
