# PA-RISC execution fixture

`semantics.elf` is `semantics.s` assembled and linked with GNU binutils for hppa;
`expected.txt` is its standard output under `qemu-hppa`, one 32-bit word per line.

```bash
hppa-linux-gnu-as -o semantics.o semantics.s
hppa-linux-gnu-ld -static -s -o semantics.elf semantics.o
qemu-hppa-static ./semantics.elf | xxd -p -c4 > expected.txt
```
