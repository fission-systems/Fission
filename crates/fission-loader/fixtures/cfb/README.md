# Compound file fixture

`t.msi` is a real Windows Installer database (an OLE2 compound file) made by
msitools 0.103:

```sh
msibuild t.msi -s "T" "Me" "{12345678-1234-1234-1234-123456789012};" "x64;1033" 200
msibuild t.msi -a payload.elf ../upx/elf64_static -a small.so ../plt/plt_riscv64.so -a notes ../coff/reloc.c
```

`payload.elf` (21,176 bytes) lives in the FAT, `small.so` (3,040) and `notes`
(200) in the mini stream. `msiinfo extract t.msi <name>` writes the same bytes as
the loader reads. Windows Installer stores a stream's name in a packed form
(base-64 digits in U+3800..U+4840), so a listing shows those raw names; the
loader does not decode them.

Not committed: a 9 MB `.msi` with 139 FAT sectors (so the DIFAT is read), made
the same way; its 9,000,000-byte stream equals `msiinfo extract`.
