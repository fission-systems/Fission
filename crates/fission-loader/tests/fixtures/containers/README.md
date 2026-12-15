# Container fixtures

Built with Info-ZIP `zip` and GNU `gzip`; members are the committed COFF and ELF
fixtures, so the oracle for the extracted bytes is the original file.

```sh
zip -9 members.zip a.obj notes.txt      # a.obj = ../coff/reloc_amd64.obj, deflated
zip -0 members.zip b.obj                # b.obj = ../coff/reloc_arm64.obj, stored
zip -9 -r members.zip sub               # sub/r.so = ../plt/plt_riscv64.so
gzip -9 -c -n ../coff/reloc_amd64.obj > reloc_amd64.obj.gz   # no name in the header
gzip -9 -k n.obj                        # n.obj = reloc_amd64.obj; the name is stored
```
