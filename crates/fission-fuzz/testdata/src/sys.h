/* The two I/O wrappers the fission-fuzz fixtures need, for each target:
 * Linux on x86-64, x86-32 or AArch64 with raw syscalls, or Windows (PE)
 * with three kernel32 imports (four with FISSION_FUZZ_INPUT_FILE) and no
 * CRT. Included by planted.c and gated.c; see build.sh. */

#ifndef FISSION_FUZZ_SYS_H
#define FISSION_FUZZ_SYS_H

typedef __SIZE_TYPE__ size_t;

#if defined(_WIN32)
/* Before the ISA checks: a Windows target defines __x86_64__ or __i386__
 * too. kernel32 is the only import; build.sh makes its import library. */
__declspec(dllimport) void *__stdcall GetStdHandle(unsigned int which);
__declspec(dllimport) int __stdcall ReadFile(void *file, void *buf, unsigned int len,
                                             unsigned int *read, void *overlapped);
__declspec(dllimport) __attribute__((noreturn)) void __stdcall ExitProcess(unsigned int code);

#if defined(FISSION_FUZZ_INPUT_FILE)
/* Built with -DFISSION_FUZZ_INPUT_FILE='"name"': read the input from that
 * file instead of standard input, for `fuzz --file name`. */
__declspec(dllimport) void *__stdcall CreateFileA(const char *name, unsigned int access,
                                                  unsigned int share, void *security,
                                                  unsigned int disposition,
                                                  unsigned int flags, void *template_file);

static long sys_read(long fd, void *buf, size_t len) {
    unsigned int n = 0;
    void *file = CreateFileA(FISSION_FUZZ_INPUT_FILE, 0x80000000u /* GENERIC_READ */,
                             1 /* FILE_SHARE_READ */, 0, 3 /* OPEN_EXISTING */,
                             0x80 /* FILE_ATTRIBUTE_NORMAL */, 0);
    (void)fd; /* always the input file */
    if (file == (void *)-1 /* INVALID_HANDLE_VALUE */ ||
        !ReadFile(file, buf, (unsigned int)len, &n, 0))
        return -1;
    return (long)n;
}
#else
static long sys_read(long fd, void *buf, size_t len) {
    unsigned int n = 0;
    (void)fd; /* always standard input */
    if (!ReadFile(GetStdHandle((unsigned int)-10 /* STD_INPUT_HANDLE */), buf,
                  (unsigned int)len, &n, 0))
        return -1;
    return (long)n;
}
#endif

static __attribute__((noreturn)) void sys_exit(long code) {
    ExitProcess((unsigned int)code);
}
#elif defined(__x86_64__)
static long sys_read(long fd, void *buf, size_t len) {
    long ret;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(0L), "D"(fd), "S"(buf), "d"(len)
                     : "rcx", "r11", "memory");
    return ret;
}

static __attribute__((noreturn)) void sys_exit(long code) {
    __asm__ volatile("syscall" : : "a"(60L), "D"(code) : "rcx", "r11", "memory");
    __builtin_unreachable();
}
#elif defined(__i386__)
static long sys_read(long fd, void *buf, size_t len) {
    long ret;
    /* read is 3 in the i386 table; arguments in ebx, ecx, edx. */
    __asm__ volatile("int $0x80"
                     : "=a"(ret)
                     : "a"(3L), "b"(fd), "c"(buf), "d"(len)
                     : "memory");
    return ret;
}

static __attribute__((noreturn)) void sys_exit(long code) {
    /* exit is 1. */
    __asm__ volatile("int $0x80" : : "a"(1L), "b"(code) : "memory");
    __builtin_unreachable();
}
#elif defined(__aarch64__)
static long sys_read(long fd, void *buf, size_t len) {
    register long x0 __asm__("x0") = fd;
    register long x1 __asm__("x1") = (long)buf;
    register long x2 __asm__("x2") = (long)len;
    register long x8 __asm__("x8") = 63; /* read */
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x8) : "memory");
    return x0;
}

static __attribute__((noreturn)) void sys_exit(long code) {
    register long x0 __asm__("x0") = code;
    register long x8 __asm__("x8") = 93; /* exit */
    __asm__ volatile("svc #0" : : "r"(x0), "r"(x8) : "memory");
    __builtin_unreachable();
}
#else
#error "sys.h: x86-64, x86-32, AArch64 or Windows only"
#endif

#endif
