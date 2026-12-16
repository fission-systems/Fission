/* The anchor process of the winsnap fixture: a parser that reads one file and
 * chains to a plugin it loads at run time, the way the closed-source filters
 * chain to the next filter. Freestanding; only kernel32. `parse` is the PE
 * entry point, so a test finds it in the header. */
#include <windows.h>

typedef int (__stdcall *filter_fn)(const unsigned char *, int);

int __stdcall parse(const char *path) {
    unsigned char buf[64];
    DWORD n = 0;
    HANDLE f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0);
    if (f == INVALID_HANDLE_VALUE) return -10;
    ReadFile(f, buf, sizeof buf, &n, 0);
    CloseHandle(f);
    if (n < 2) return -11;
    if (buf[0] == 'H') return buf[1];                 /* handled by the host */
    if (buf[0] == 'M') {                              /* a plugin that is not there */
        HMODULE m = LoadLibraryA("missing.dll");
        return m ? -20 : -21;
    }
    if (buf[0] != 'P') return -12;
    HMODULE m = LoadLibraryA("winsnap_plug.dll");
    if (!m) return -1;
    filter_fn f1 = (filter_fn)GetProcAddress(m, "Filter");
    if (!f1) return -2;
    filter_fn f2 = (filter_fn)GetProcAddress(m, (LPCSTR)2);
    if (!f2) return -3;
    if (GetProcAddress(m, "NoSuchExport")) return -4;
    return f1(buf + 1, (int)n - 1) + f2(buf + 1, (int)n - 1);
}

