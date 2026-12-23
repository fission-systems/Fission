/* The plugin the host loads with LoadLibraryA: not in the snapshot, so the
 * harness must map it from its file. Built to need every part of that:
 *   - a data table of function pointers      -> base relocations
 *   - HeapAlloc / GetProcessHeap from kernel32 -> import of a system DLL
 *   - Mix from winsnap_rt.dll                 -> import of a snapshot module
 *   - Filter by name, Second by ordinal 2     -> both export lookups
 *   - DllMain sets g_init                     -> the entry point must run
 * Freestanding (no CRT, no memcpy), so every byte of it is in this file. */
#include <windows.h>

int __stdcall Mix(int x);

typedef int (*op_t)(const unsigned char *, int);
static int g_init;

static int op_sum(const unsigned char *b, int n) {
    int s = 0;
    for (int i = 0; i < n; i++) s += b[i];
    return s;
}
static int op_xor(const unsigned char *b, int n) {
    int s = 0;
    for (int i = 0; i < n; i++) s ^= b[i];
    return s;
}
static op_t ops[2] = { op_sum, op_xor };

int __stdcall Filter(const unsigned char *b, int n) {
    if (n >= 4 && b[0] == 'B' && b[1] == 'O' && b[2] == 'O' && b[3] == 'M') {
        /* The planted bug: a write one byte past an 8-byte block. */
        volatile unsigned char *p = HeapAlloc(GetProcessHeap(), 0, 8);
        p[8] = 1;
        return 0;
    }
    return Mix(ops[b[0] & 1](b, n)) + g_init;
}

int __stdcall Second(const unsigned char *b, int n) {
    (void)b;
    return n * 100;
}

BOOL __stdcall DllMain(HINSTANCE h, DWORD reason, LPVOID reserved) {
    (void)h; (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) g_init = 0x1000;
    return TRUE;
}
