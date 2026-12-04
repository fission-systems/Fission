/* Planted-bug fixture for fission-fuzz.
 *
 * Freestanding Linux, x86-64, x86-32 or AArch64: no libc, raw syscalls, so
 * the image is a few hundred bytes of code and every instruction the fuzzer
 * runs is ours. Only the two syscall wrappers differ between the ISAs.
 * It is only ever executed inside Fission's emulator, never on the host.
 *
 * `parse` hides a write to an unmapped address behind a four-byte magic,
 * checked one byte at a time with a distinct return value per byte so no
 * compiler merges the comparisons into one wide compare. Each byte that
 * matches opens a new edge, which is what coverage feedback climbs; a
 * random input matches all four with probability 2^-32.
 *
 * `checksum` is a second, bug-free function: a loop whose trip count is the
 * input length, for measuring execs/s on a function harness that has no
 * crash to find.
 *
 * Rebuild with build.sh in this directory.
 */

typedef unsigned long size_t;

#if defined(__x86_64__)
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
#error "planted.c: x86-64, x86-32 or AArch64 only"
#endif

/* Read at run time, so the compiler cannot see the store is to page zero
 * and turn it into a trap instruction. */
volatile unsigned long fuzz_bad_address = 0x10;

__attribute__((noinline)) int parse(const unsigned char *buf, size_t len) {
    if (len < 4) return 0;
    if (buf[0] != 'F') return 1;
    if (buf[1] != 'Z') return 2;
    if (buf[2] != '!') return 3;
    if (buf[3] != 0x7f) return 4;
    /* The planted bug. */
    *(volatile unsigned int *)fuzz_bad_address = 0xdead;
    return 5;
}

__attribute__((noinline)) unsigned int checksum(const unsigned char *buf, size_t len) {
    unsigned int h = 2166136261u;
    for (size_t i = 0; i < len; i++) {
        h ^= buf[i];
        h *= 16777619u;
    }
    return h;
}

void _start(void) {
    unsigned char buf[64];
    long n = sys_read(0, buf, sizeof buf);
    if (n < 0) n = 0;
    int r = parse(buf, (size_t)n);
    r += (int)(checksum(buf, (size_t)n) & 0);
    sys_exit(r);
}
