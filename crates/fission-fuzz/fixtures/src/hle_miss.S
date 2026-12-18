/* Fixture for fission-fuzz: a dynamically linked x86-64 Linux PIE that
 * calls an imported function no HLE models -- `fission_fuzz_unmodelled`,
 * from a stub library build.sh makes only to link against -- and stores
 * through what it returns. The emulator answers an unmodelled call with a
 * synthetic 0, so the store faults at address 0: a crash the program would
 * not have, caused by the answer. It is only ever executed inside Fission's
 * emulator, never on the host. */
.intel_syntax noprefix
.section .text
.global _start
_start:
    call fission_fuzz_unmodelled@PLT
    mov dword ptr [rax], 1
    xor edi, edi
    mov eax, 60
    syscall
