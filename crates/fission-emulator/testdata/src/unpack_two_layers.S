/* Emulated-unpacking fixture: a two-stage "stub". Runs only in Fission.
 *
 * Stage 1 (_start, in the image) maps an anonymous RWX page, copies stage 2
 * into it and jumps there. Stage 2 (outside the image) copies the payload
 * into the zero-initialised `.payload` section of the image and jumps to it.
 * An emulated unpacker must count stage 2 as one intermediate layer and stop
 * before the payload's first instruction executes.
 */
.text
.global _start
.type _start,@function
_start:
    mov $9, %eax            /* mmap(NULL, 4096, RWX, PRIVATE|ANON, -1, 0) */
    xor %edi, %edi
    mov $4096, %esi
    mov $7, %edx
    mov $0x22, %r10d
    mov $-1, %r8
    xor %r9d, %r9d
    syscall
    mov %rax, %rbx
    lea stage2(%rip), %rsi
    mov %rbx, %rdi
    mov $(stage2_end - stage2), %ecx
    rep movsb
    jmp *%rbx
/* Position-independent by construction: only absolute addresses. */
stage2:
    movabs $payload_src, %rsi
    movabs $payload, %rdi
    mov $(payload_src_end - payload_src), %ecx
    rep movsb
    movabs $payload, %rax
    jmp *%rax
stage2_end:
.size _start, .-_start

.section .rodata
payload_src:
    mov $60, %eax           /* exit(42) */
    mov $42, %edi
    syscall
payload_src_end:

.section .payload,"awx",@nobits
.balign 4096
payload:
    .zero 4096

.section .note.GNU-stack,"",@progbits
