/* Planted-bug fixture for the Windows snapshot harness (fission-fuzz).
 *
 * A freestanding 32-bit Windows DLL: no CRT, six kernel32 imports. It is
 * only ever mapped into Fission's emulator, never run on a host.
 *
 * `parse` reads the file it is given by path, checks a four-byte magic one
 * byte at a time with a distinct return value per byte (so no compiler merges
 * the comparisons), and then trusts the fourth byte as a length when it fills
 * an 8-byte heap block: the planted heap overflow. Under the emulator's page
 * heap the first byte past the block is an unmapped page, so the store faults
 * where it happens.
 *
 * `guarded` installs an x86 SEH frame by hand (no compiler support needed),
 * writes through a null pointer inside it and returns what the handler
 * says: 7 if the exception is delivered to the handler, never reached if a
 * fault ends the run. It measures the emulator's exception delivery.
 *
 * Rebuild with build.sh in this directory.
 */

typedef void *HANDLE;
typedef unsigned int DWORD;

__declspec(dllimport) HANDLE __stdcall CreateFileA(const char *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
__declspec(dllimport) int __stdcall ReadFile(HANDLE, void *, DWORD, DWORD *, void *);
__declspec(dllimport) int __stdcall CloseHandle(HANDLE);
__declspec(dllimport) HANDLE __stdcall GetProcessHeap(void);
__declspec(dllimport) void *__stdcall HeapAlloc(HANDLE, DWORD, DWORD);
__declspec(dllimport) int __stdcall HeapFree(HANDLE, DWORD, void *);

int __stdcall DllMain(HANDLE module, DWORD reason, void *reserved) {
    (void)module; (void)reason; (void)reserved;
    return 1;
}

__declspec(dllexport) __attribute__((noinline)) int __stdcall parse(const char *path) {
    unsigned char buf[64];
    DWORD n = 0;
    HANDLE f = CreateFileA(path, 0x80000000u, 1, 0, 3, 0x80, 0);
    if (f == (HANDLE)-1) return -1;
    ReadFile(f, buf, sizeof buf, &n, 0);
    CloseHandle(f);
    if (n < 5) return 0;
    if (buf[0] != 'F') return 1;
    if (buf[1] != 'Z') return 2;
    if (buf[2] != '!') return 3;
    {
        volatile unsigned char *dst = HeapAlloc(GetProcessHeap(), 0, 8);
        DWORD i, len = buf[3];
        if (!dst) return -2;
        /* The planted bug: `len` is not checked against 8. */
        for (i = 0; i < len; i++) dst[i] = (unsigned char)i;
        HeapFree(GetProcessHeap(), 0, (void *)dst);
    }
    return 4;
}

/* An x86 SEH frame, built by hand so no compiler support is needed:
 * [esp] = previous registration (fs:0), [esp+4] = handler. The handler
 * redirects the faulting thread to the resume label by editing the CONTEXT
 * (Eip at +0xB8, Esp at +0xC4) and returns ExceptionContinueExecution (0),
 * which is how a Windows `__except` resumes after the faulting statement. */
static volatile unsigned int g_resume, g_esp;

static int __cdecl seh_handler(void *record, void *frame, unsigned int *context, void *dispatcher) {
    (void)record; (void)frame; (void)dispatcher;
    context[0xB8 / 4] = g_resume;
    context[0xC4 / 4] = g_esp;
    return 0;
}

/* Returns 7 when the access violation is delivered to the handler above.
 * Where the emulator ends the run at the fault instead (first-chance
 * semantics), it never returns. */
__declspec(dllexport) __attribute__((noinline)) int __stdcall guarded(void) {
    int result;
    __asm__ volatile(
        "movl $2f, %[resume]\n\t"
        "pushl %[handler]\n\t"
        "pushl %%fs:0\n\t"
        "movl %%esp, %%fs:0\n\t"
        "movl %%esp, %[esp_slot]\n\t"
        "xorl %%eax, %%eax\n\t"
        "movl $1, (%%eax)\n\t"          /* the fault */
        "movl $99, %[r]\n\t"            /* reached only if the store did not fault */
        "jmp 3f\n"
        "2:\n\t"                        /* the handler resumed here */
        "movl $7, %[r]\n"
        "3:\n\t"
        "popl %%fs:0\n\t"
        "addl $4, %%esp\n"
        : [r] "=&r"(result), [resume] "=m"(g_resume), [esp_slot] "=m"(g_esp)
        : [handler] "r"(seh_handler)
        : "eax", "memory", "cc");
    return result;
}
