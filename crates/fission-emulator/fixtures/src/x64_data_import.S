/* Safe freestanding x86-64 Linux guest that imports a libc *data* object:
 * it stores 1 to `optind` through its GOT slot (an R_X86_64_GLOB_DAT
 * relocation, as a PIE built against glibc has for optind, stdout,
 * program_invocation_name) and exits 0. Linked against libc.so.6 for the
 * symbol only; nothing of libc runs. Only ever run in Fission's emulator. */
.intel_syntax noprefix
.section .text
.global _start
_start:
    mov rax, [rip + optind@GOTPCREL]
    mov dword ptr [rax], 1
    xor edi, edi
    mov eax, 60
    syscall
