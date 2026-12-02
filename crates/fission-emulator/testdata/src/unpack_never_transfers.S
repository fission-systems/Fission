/* Emulated-unpacking fixture: a "stub" that spins forever without writing
 * or reaching any code it wrote. Runs only in Fission; an emulated unpacker
 * must stop it on a budget and produce no image.
 */
.text
.global _start
.type _start,@function
_start:
    jmp _start
.size _start, .-_start
.section .note.GNU-stack,"",@progbits
