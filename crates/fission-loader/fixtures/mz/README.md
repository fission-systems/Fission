# MZ fixtures

`hello_mz.exe` is hand-built from the Microsoft DOS EXE ("MZ") header layout
with `python3 build_fixture.py`; it is not a toolchain output.

| field | value |
|---|---|
| total file size | 0x60 bytes (1 page, e_cblp 0x60, e_cp 1) |
| header (e_cparhdr) | 4 paragraphs = 0x40 bytes |
| image | 0x20 bytes at file offset 0x40 |
| relocation table | 1 entry at e_lfarlc 0x1e: offset 1, segment 0 |
| entry (e_cs:e_ip) | 0000:0000, so linear image base + 0 |
| e_minalloc / e_maxalloc | 0 / 0xFFFF, not file-backed |

The load module prints `Hi$` with INT 21h/09h and exits with INT 21h/4Ch:

```text
b8 00 00       mov ax, 0000h   ; word at image offset 1 is the relocation target
8e d8          mov ds, ax
ba 14 00       mov dx, 0014h   ; "Hi$" in the same segment
b4 09          mov ah, 09h
cd 21          int 21h
b8 00 4c       mov ax, 4c00h
cd 21          int 21h
...
14: 48 69 24   "Hi$"
```

The loader adds its chosen load segment (0x1000, linear image base 0x10000) to
the word at image offset 1, so the first instruction becomes `mov ax, 1000h`.
The oracle for the patched bytes is `objdump -D -b binary -m i8086` over the
0x20-byte image after that addition. It prints (AT&T syntax)
`mov $0x1000,%ax; mov %ax,%ds; mov $0x14,%dx; mov $0x9,%ah; int $0x21;
mov $0x4c00,%ax; int $0x21`, followed from offset 0x11 by the padding bytes
and the `Hi$` string at image offset 0x14.
