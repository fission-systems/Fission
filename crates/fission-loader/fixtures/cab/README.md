# Cabinet fixtures

Members are committed fixtures, so the oracle for the expanded bytes is the
original file (and `cabextract -d`, which extracts the same bytes).

| file | made by | holds |
|---|---|---|
| `mszip_gcab.cab` | `gcab -c -z mszip_gcab.cab reloc_amd64.obj notes.txt reloc_arm64.obj sub/r.so` (gcab 1.6) | MSZIP folder, 4 files |
| `stored_gcab.cab` | `gcab -c stored_gcab.cab` with the same files | stored folder |
| `mszip_history.cab` | `python3 -I mkcab.py mszip_history.cab a.elf=… b.elf=… c.elf=…` | MSZIP folder of three ELF files (`a.elf`, `b.elf` is a copy of it, `c.elf`), 2 blocks |

`gcab` compresses each MSZIP block on its own, so its cabinets never use the
preceding block as the DEFLATE dictionary; `makecab` does. `mkcab.py` writes a
cabinet whose second block is compressed with the first as its dictionary
(`zlib.compressobj(zdict=…)`), which is what a reader has to undo.
`cabextract` extracts it to the original bytes. It is made by a script, not by
Microsoft's `makecab`, and is labelled so.

Sources: `reloc_*.obj` = `../coff/`, `r.so` = `../plt/plt_riscv64.so`,
`a.elf`/`b.elf` = `../upx/elf64_static`, `c.elf` = `../upx/elf32_static`,
`notes.txt` = `plain text\n`.
