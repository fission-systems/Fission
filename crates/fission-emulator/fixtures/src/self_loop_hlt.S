/* A few instructions, then `hlt`, which SLEIGH lifts as a branch to itself.
 * Runs only in Fission's emulator: the self-loop fast path must leave the
 * same machine as spinning one instruction at a time.
 */
.text
.global _start
.type _start,@function
_start:
    mov $0x1234, %eax
    add $1, %rax
    hlt
.size _start, .-_start
.section .note.GNU-stack,"",@progbits
