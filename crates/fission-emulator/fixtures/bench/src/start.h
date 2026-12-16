/* Freestanding entry: _start calls bench(), exits with (checksum & 0xff).
   No libc; the only syscall is exit. Built for this benchmark only. */
typedef unsigned long u64;
typedef unsigned int u32;
typedef unsigned char u8;
static u32 bench(void);
#if defined(__x86_64__)
__attribute__((noreturn, used)) static void exit_with(u32 status) {
    __asm__ volatile("mov $60, %%eax\n\tsyscall" :: "D"((u64)status) : "rax", "rcx", "r11", "memory");
    __builtin_unreachable();
}
#elif defined(__aarch64__)
__attribute__((noreturn, used)) static void exit_with(u32 status) {
    register u64 x0 __asm__("x0") = status;
    register u64 x8 __asm__("x8") = 93;
    __asm__ volatile("svc #0" :: "r"(x0), "r"(x8) : "memory");
    __builtin_unreachable();
}
#endif
__attribute__((noreturn, used)) void _start_c(void) {
    u32 r = bench();
    exit_with(r & 0xff);
}
#if defined(__x86_64__)
__asm__(".globl _start\n_start:\n\txor %ebp,%ebp\n\tand $-16,%rsp\n\tcall _start_c\n\thlt\n");
#elif defined(__aarch64__)
__asm__(".globl _start\n_start:\n\tmov x29, #0\n\tmov x30, #0\n\tbl _start_c\n\tbrk #0\n");
#endif
