# CGC fixtures

`hello.cgc` is hand-built from the DARPA Cyber Grand Challenge ELF32-like
header layout with `python3 build_fixture.py`; it is not a toolchain output.

| field | value |
|---|---|
| magic | `\x7fCGC`, class 1 (32-bit), data 1 (little-endian) |
| e_type / e_machine | 2 (`ET_EXEC`) / 3 (`EM_386`) |
| e_entry | 0x08048000 |
| e_phoff / e_phentsize / e_phnum | 52 / 32 / 1 |
| PT_LOAD | file offset 0x100, vaddr 0x08048000, filesz 6, memsz 0x1000, flags 5 (`PF_R|PF_X`) |
| file size | 0x106 bytes |

The six text bytes are i386:

```text
b8 2a 00 00 00  mov eax, 42
c3              ret
```

The independent oracle is `objdump -D -b binary -m i386` over those six
bytes: it decodes `mov $0x2a,%eax`, `ret`. The loader maps one `.text`
section at 0x08048000 from file offset 0x100 and seeds the entry there.
