# compress_o2_stripped.elf

- Source: ncompress 4.2.4 (https://github.com/vapier/ncompress, tag v4.2.4), `compress42.c`. Public domain. This is the version before the fix for CVE-2001-1413.
- Target: x86-64 Linux ELF, `-O2`, stripped. Built with zig 0.15.2; another compiler or version changes the addresses.
- sha256: `e5750a5ea4cc8f5569a7b2dbb15382af3ee2acddb76e06b6713e3ec05dd805fb` (19,976 bytes)

Build (the flags only make 1992 C compile with a current compiler):

```sh
zig cc -target x86_64-linux-gnu -O2 -std=gnu89 -w \
  -include unistd.h -include stdlib.h \
  -DNOFUNCDEF=1 -DDIRENT=1 -DLSTAT=1 -DUTIME_H=1 -DUSERMEM=800000 -DREGISTERS=3 \
  '-DCOMPILE_DATE="2026-12-16"' \
  -o compress.debug compress42.c
llvm-objcopy --strip-all compress.debug compress
```

Recorded outcomes used by `tests/integration/compress_debug.rs`: a first
argument of 900 or 1,100 bytes exits 1 with "File name too long"; 1,500 or
5,000 bytes overflows a fixed buffer and ends in SIGSEGV.
