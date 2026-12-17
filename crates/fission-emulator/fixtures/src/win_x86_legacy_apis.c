/* A freestanding 32-bit Windows program for tests/integration/windows_legacy_apis.rs.
 *
 * It calls the kernel32/user32 "legacy" surface (LocalAlloc, GlobalLock,
 * _lopen, GetPrivateProfileString, LoadString, wsprintf, MulDiv ...) the way
 * the 16-bit-era code in old closed-source filters does, and checks after
 * EVERY `__stdcall` call that ESP is where it was before the call. On a
 * 32-bit guest the callee pops its arguments, so a stub that pops the wrong
 * number of bytes shows up here as exit code 100+step, whatever the API
 * returned. Any other failed check exits with 200+step; success exits 0.
 *
 * MODE 0 (default): every API used is modelled; expected exit code 0.
 * MODE 1: calls GetLogicalDriveStringsA, which no handler models and whose
 *         argument size the stack-cleanup table does not know. The emulator
 *         must stop with an error rather than guess how many bytes to pop.
 *
 * Built with MinGW-w64 GCC 15.2.0 (Homebrew), from this directory:
 *
 *   i686-w64-mingw32-windres win_x86_legacy_apis.rc -o /tmp/legacy_apis_rc.o
 *   i686-w64-mingw32-gcc -O0 -fno-stack-protector -nostdlib -nostartfiles \
 *     -Wl,-e,_start -o ../win_x86_legacy_apis.exe win_x86_legacy_apis.c \
 *     /tmp/legacy_apis_rc.o -lkernel32 -luser32
 *   i686-w64-mingw32-gcc -O0 -fno-stack-protector -nostdlib -nostartfiles -DMODE=1 \
 *     -Wl,-e,_start -o ../win_x86_unknown_stdcall.exe win_x86_legacy_apis.c \
 *     -lkernel32 -luser32
 *   i686-w64-mingw32-strip --strip-debug ../win_x86_legacy_apis.exe \
 *     ../win_x86_unknown_stdcall.exe
 *
 * Run these only inside Fission.
 */
#include <windows.h>

#ifndef MODE
#define MODE 0
#endif

static unsigned esp_now(void)
{
    unsigned v;
    __asm__ volatile("movl %%esp, %0" : "=r"(v));
    return v;
}

/* The call, then the stack check: ESP must be exactly where it was. */
#define BAL(n, call)                                  \
    do {                                              \
        unsigned before_ = esp_now();                 \
        call;                                         \
        if (esp_now() != before_) ExitProcess(100 + (n)); \
    } while (0)

#define CHECK(n, cond)                                \
    do {                                              \
        if (!(cond)) ExitProcess(200 + (n));          \
    } while (0)

static int same(const char *a, const char *b)
{
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}

void start(void)
{
#if MODE == 1
    char drives[16];
    unsigned n;
    BAL(1, n = GetLogicalDriveStringsA(sizeof drives, drives));
    (void)n;
    ExitProcess(0);
#else
    char buf[128];
    char *p, *q;
    HLOCAL local;
    HGLOBAL global;
    HFILE file;
    OFSTRUCT ofs;
    int i, got;

    /* 1: LocalAlloc / LocalSize / LocalReAlloc / LocalFree. */
    BAL(1, local = LocalAlloc(LPTR, 32));
    p = (char *)local;
    CHECK(1, p != 0);
    for (i = 0; i < 32; i++) CHECK(2, p[i] == 0); /* LPTR zero-fills */
    p[0] = 'A'; p[31] = 'Z';
    BAL(2, i = (int)LocalSize(local));
    CHECK(3, i >= 32);
    BAL(3, local = LocalReAlloc(local, 64, LMEM_MOVEABLE | LMEM_ZEROINIT));
    p = (char *)local;
    CHECK(4, p != 0 && p[0] == 'A' && p[31] == 'Z'); /* contents carried over */
    p[63] = 'Q';
    BAL(4, local = LocalFree(local));
    CHECK(5, local == 0);

    /* 2: GlobalAlloc moveable, GlobalLock / GlobalUnlock / GlobalSize. */
    BAL(5, global = GlobalAlloc(GMEM_MOVEABLE, 16));
    CHECK(6, global != 0);
    BAL(6, q = (char *)GlobalLock(global));
    CHECK(7, q != 0);
    q[0] = 'x'; q[15] = 'y';
    BAL(7, i = GlobalUnlock(global));
    CHECK(8, i == 0); /* last unlock: no longer locked */
    BAL(8, i = (int)GlobalSize(global));
    CHECK(9, i >= 16);
    BAL(9, global = GlobalFree(global));
    CHECK(10, global == 0);

    /* 3: MulDiv rounds to nearest, half away from zero; /0 is -1. */
    BAL(10, i = MulDiv(10, 3, 4));
    CHECK(11, i == 8);
    BAL(11, i = MulDiv(-10, 3, 4));
    CHECK(12, i == -8);
    BAL(12, i = MulDiv(1, 1, 0));
    CHECK(13, i == -1);

    /* 4: wsprintfA is cdecl: the caller pops, so nothing here may pop. */
    BAL(13, i = wsprintfA(buf, "%d|%5s|%-4x|%04X|%c|%u", -42, "ab", 255, 0xbeef, 'z', 7));
    CHECK(14, same(buf, "-42|   ab|ff  |BEEF|z|7"));
    CHECK(15, i == 23);

    /* 5: the Win16 file calls, on a file the host registered. */
    BAL(14, file = _lopen("C:\\data\\Input.BIN", OF_READ));
    CHECK(16, file != HFILE_ERROR);
    BAL(15, got = _lread(file, buf, 4));
    CHECK(17, got == 4 && buf[0] == 'F' && buf[3] == 'S');
    BAL(16, i = _llseek(file, 2, 0));
    CHECK(18, i == 2);
    BAL(17, got = _lread(file, buf, 2));
    CHECK(19, got == 2 && buf[0] == 'R' && buf[1] == 'S');
    BAL(18, i = _llseek(file, 0, 2));
    CHECK(20, i == 8); /* the file is 8 bytes */
    BAL(19, got = _lread(file, buf, 4));
    CHECK(21, got == 0); /* at end of file */
    BAL(20, i = _lclose(file));
    CHECK(22, i == 0);
    BAL(21, file = _lopen("missing.bin", OF_READ));
    CHECK(23, file == HFILE_ERROR && GetLastError() == 2);
    BAL(22, file = OpenFile("input.bin", &ofs, OF_READ));
    CHECK(24, file != HFILE_ERROR);
    BAL(23, _lclose(file));
    BAL(24, i = OpenFile("input.bin", &ofs, OF_EXIST));
    CHECK(25, i == 1);
    BAL(25, i = OpenFile("nothing.bin", &ofs, OF_EXIST));
    CHECK(26, i == HFILE_ERROR && ofs.nErrCode == 2);

    /* 6: INI files. */
    BAL(26, i = (int)GetPrivateProfileIntA("net", "port", 80, "cfg.ini"));
    CHECK(27, i == 8080);
    BAL(27, i = (int)GetPrivateProfileIntA("net", "nope", 80, "cfg.ini"));
    CHECK(28, i == 80);
    BAL(28, i = (int)GetPrivateProfileStringA("net", "host", "none", buf, sizeof buf, "cfg.ini"));
    CHECK(29, i == 7 && same(buf, "example"));
    BAL(29, i = (int)GetPrivateProfileStringA("net", "nope", "none", buf, sizeof buf, "cfg.ini"));
    CHECK(30, i == 4 && same(buf, "none"));

    /* 7: string resources. */
    BAL(30, i = LoadStringA(0, 101, buf, sizeof buf));
    CHECK(31, i == 5 && same(buf, "hello"));
    BAL(31, i = LoadStringA(0, 102, buf, sizeof buf));
    CHECK(32, i == 6 && same(buf, "second"));
    BAL(32, i = LoadStringA(0, 103, buf, sizeof buf));
    CHECK(33, i == 0);

    ExitProcess(0);
#endif
}
