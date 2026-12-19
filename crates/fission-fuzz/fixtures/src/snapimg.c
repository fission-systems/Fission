/* snapimg: take a user-mode memory snapshot of a 32-bit process just before a
 * legacy "Graphics Import Filter" (*.FLT) parses its input, in a format
 * `fission-fuzz` loads (docs/proposals/2026-12-04-snapshot-fuzzing-closed-source-windows.md).
 *
 * It repeats what a host application's image loader does up to the parse and stops there:
 *   GetFilterInfo(2, "", &hPref, 0) ; EscapeSetup(hPref, 0x19, 4, cb, 0, 0)
 * then records every committed, readable page of the process plus the call
 * the parse would have been entered with:
 *   ImportGR(0, &FILESPEC, &PICTINFO, hPref)
 * Nothing is written to disk until the last page has been copied, so the file
 * I/O of the tool itself is not part of the image.
 *
 * Build (x86 Developer prompt):  cl /nologo /O1 snapimg.c /link /out:snapimg.exe psapi.lib
 * Run, from the directory that holds the filter and its runtime DLL:
 *   snapimg FILTER.FLT INPUT_PATH OUT.snap
 * INPUT_PATH only names the file in FILESPEC; the fuzzer substitutes the bytes.
 *
 * Format ("FSNP" v1, little-endian):
 *   u32 magic 'FSNP', u32 version
 *   u32 fs_base            TEB of the calling thread
 *   u32 entry              ImportGR
 *   u32 nargs, u32 args[4] stdcall arguments, as the real call passed them
 *   u32 filespec_path      address of the ANSI path string inside FILESPEC
 *   u32 n_modules          (header offset 40)
 *   u32 n_aliases, { u32 handle; u32 locked_ptr; u32 size } * n   (offset 44, n <= 16)
 *     moveable GlobalAlloc handles that exist before the snapshot, with what
 *     GlobalLock returned for them, so a model that cannot see the real heap
 *     can answer GlobalLock/GlobalSize for them
 *   modules at 0x400: { char name[32]; u32 base; u32 size } * n_modules
 *   module paths at 0x8000: { char path[264] } * n_modules (n_modules <= 120): the
 *     full file name GetModuleFileName would return
 *   u32 n_regions, { u32 base; u32 size; u32 protect } * n    (after the modules)
 *   region bytes from file offset 0x10000, in table order
 */
#include <windows.h>
#include <psapi.h>
#include <stdio.h>
#include <string.h>

typedef short (WINAPI *GetFilterInfo_t)(short, char *, HANDLE *, DWORD);
typedef short (WINAPI *ImportGR_t)(HDC, void *, void *, HANDLE);
typedef int   (WINAPI *EscapeSetup_t)(HANDLE, int, int, void *, int, int);

static int WINAPI cb7(int a, int b, int c, int d, int e, int f, int g) { return 0; }

typedef struct { HMETAFILE hmf; RECT bbox; WORD inch; BYTE pad[64]; } PICTINFO;
typedef struct { DWORD base, size, protect; } Region;
typedef struct { char name[32]; DWORD base, size; } Mod;

#define MAXREG 8192
static Region reg[MAXREG];
static int nreg;

static int readable(const MEMORY_BASIC_INFORMATION *m)
{
    if (m->State != MEM_COMMIT) return 0;
    if (m->Protect & (PAGE_NOACCESS | PAGE_GUARD)) return 0;
    return 1;
}

/* Enumerate readable regions, leaving out `skip` (the buffer being filled). */
static void enumerate(BYTE *skip, DWORD skip_len)
{
    BYTE *p = 0;
    MEMORY_BASIC_INFORMATION m;
    nreg = 0;
    while (p < (BYTE *)0x80000000 && VirtualQuery(p, &m, sizeof m)) {
        BYTE *next = (BYTE *)m.BaseAddress + m.RegionSize;
        if (readable(&m) && nreg < MAXREG) {
            BYTE *b = (BYTE *)m.BaseAddress;
            if (!(b >= skip && b < skip + skip_len)) {
                reg[nreg].base = (DWORD)b;
                reg[nreg].size = (DWORD)m.RegionSize;
                reg[nreg].protect = m.Protect;
                nreg++;
            }
        }
        if (next <= p) break;
        p = next;
    }
}

static void put32(BYTE **w, DWORD v) { memcpy(*w, &v, 4); *w += 4; }

int main(int argc, char **argv)
{
    HMODULE h;
    GetFilterInfo_t gfi; ImportGR_t igr; EscapeSetup_t esc;
    static BYTE fs[0x11c]; static PICTINFO pi; HANDLE hPref = NULL; short v;
    DWORD total = 0, i; BYTE *buf, *w, *img; DWORD cap;
    HMODULE mods[256]; DWORD need; int nm = 0;
    FILE *f;
    DWORD alias_h = 0, alias_p = 0, alias_n = 0;

    if (argc < 4) { fprintf(stderr, "usage: snapimg FILTER.FLT INPUT_PATH OUT.snap\n"); return 2; }
    h = LoadLibraryA(argv[1]);
    if (!h) { fprintf(stderr, "LoadLibrary failed: %lu\n", GetLastError()); return 2; }
    gfi = (GetFilterInfo_t)GetProcAddress(h, "GetFilterInfo");
    igr = (ImportGR_t)GetProcAddress(h, "ImportGR");
    esc = (EscapeSetup_t)GetProcAddress(h, "EscapeSetup");
    if (!gfi || !igr) { fprintf(stderr, "missing exports\n"); return 2; }

    *(DWORD *)fs |= 1;
    strncpy((char *)fs + 0xc, argv[2], MAX_PATH - 1);
    v = gfi(2, "", &hPref, 0);
    if (v != 2) { fprintf(stderr, "GetFilterInfo returned %d\n", v); return 2; }
    if (esc) esc(hPref, 0x19, 4, (void *)cb7, 0, 0);
    {
        void *lp = GlobalLock(hPref);
        alias_h = (DWORD)hPref; alias_p = (DWORD)lp; alias_n = (DWORD)GlobalSize(hPref);
        if (lp) GlobalUnlock(hPref);
    }

    /* Size the buffer from a first pass, allocate it, then enumerate again so
     * the buffer's own pages are the only difference between the two. */
    enumerate(0, 0);
    for (i = 0; i < (DWORD)nreg; i++) total += reg[i].size;
    cap = total + (total >> 3) + (1 << 20);
    buf = (BYTE *)VirtualAlloc(0, cap, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!buf) { fprintf(stderr, "no memory for %lu bytes\n", cap); return 2; }
    memset(buf, 0, cap);

    /* Everything allocated from here on is outside the image. */
    if (!EnumProcessModules(GetCurrentProcess(), mods, sizeof mods, &need)) need = 0;
    enumerate(buf, cap);
    img = buf;
    w = buf + (1 << 16); /* header and tables live in the first 64 KiB */
    {
        BYTE *hd = buf;
        MODULEINFO mi; char path[MAX_PATH];
        Mod *ml = (Mod *)(buf + 0x400);
        int ni = (int)(need / sizeof(HMODULE));
        if (ni > 256) ni = 256;
        for (i = 0; i < (DWORD)ni && nm < 120; i++) {
            const char *base;
            if (!GetModuleInformation(GetCurrentProcess(), mods[i], &mi, sizeof mi)) continue;
            if (!GetModuleFileNameA(mods[i], path, sizeof path)) continue;
            base = strrchr(path, '\\'); base = base ? base + 1 : path;
            strncpy(ml[nm].name, base, 31); ml[nm].name[31] = 0;
            ml[nm].base = (DWORD)mi.lpBaseOfDll; ml[nm].size = mi.SizeOfImage;
            if (nm < 120) { strncpy((char *)buf + 0x8000 + nm * 264, path, 263); }
            nm++;
        }
        /* header */
        put32(&hd, 0x504E5346); put32(&hd, 1);
        put32(&hd, (DWORD)NtCurrentTeb());
        put32(&hd, (DWORD)igr);
        put32(&hd, 4);
        put32(&hd, 0); put32(&hd, (DWORD)fs); put32(&hd, (DWORD)&pi); put32(&hd, (DWORD)hPref);
        put32(&hd, (DWORD)fs + 0xc);
        put32(&hd, (DWORD)nm);
        put32(&hd, 1);
        put32(&hd, alias_h); put32(&hd, alias_p); put32(&hd, alias_n);
        hd = buf + 0x400 + sizeof(Mod) * nm;
        put32(&hd, (DWORD)nreg);
        for (i = 0; i < (DWORD)nreg; i++) { put32(&hd, reg[i].base); put32(&hd, reg[i].size); put32(&hd, reg[i].protect); }
        if ((DWORD)(hd - buf) > (1 << 16)) { fprintf(stderr, "tables overflow\n"); return 2; }
    }
    for (i = 0; i < (DWORD)nreg; i++) {
        SIZE_T got = 0;
        if (w + reg[i].size > buf + cap) { fprintf(stderr, "buffer too small\n"); return 2; }
        if (!ReadProcessMemory(GetCurrentProcess(), (void *)reg[i].base, w, reg[i].size, &got) || got != reg[i].size)
            memset(w + got, 0, reg[i].size - got);
        w += reg[i].size;
    }
    f = fopen(argv[3], "wb");
    if (!f) { fprintf(stderr, "cannot write %s\n", argv[3]); return 2; }
    fwrite(img, 1, (1 << 16), f);
    fwrite(img + (1 << 16), 1, (size_t)(w - (img + (1 << 16))), f);
    fclose(f);
    fprintf(stderr, "snapshot: %d regions, %lu bytes, %d modules, ImportGR=%p fs=%p\n",
            nreg, (unsigned long)(w - img), nm, (void *)igr, (void *)NtCurrentTeb());
    return 0;
}
