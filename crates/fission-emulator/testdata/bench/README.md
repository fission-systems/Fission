# Emulator speed guests

Freestanding `-O2` guests written for measuring the emulator's speed: no libc,
the only syscall is `exit`, and the exit status is a checksum, so every engine
can be checked for the same result. Run them only in an emulator.

| guest | x86-64 instructions | AArch64 instructions | exit status |
|---|---:|---:|---:|
| `hash` (integer mixing over a 64 KiB buffer) | 32,798,704 | 29,533,798 | 163 |
| `collatz` (branchy loops, a small bubble sort) | 65,187,144 | 52,959,723 | 219 |
| `memtab` (byte copies and table lookups) | 20,026,681 | 25,791,805 | 61 |
| `trivial` (exits at once: the CLI's fixed cost) | 8 | 6 | 42 |

The instruction counts are `metrics.instructions` from
`fission_cli sandbox <guest> --json --max-inst 2000000000`; Unicorn 2.1.2
counted the same.

Measure with retired host instructions and user CPU (`/usr/bin/time -l` on
macOS, `perf stat -e instructions` or `/usr/bin/time -v` on Linux),
interleaving the builds under comparison.

Build from `src/`:

```sh
for w in hash collatz memtab trivial; do
  zig cc -target x86_64-linux-musl -static -nostdlib -fno-pie -no-pie -O2 \
    -Wl,-e,_start -Wl,--build-id=none -o ../$w.x64.elf $w.c
  zig cc -target aarch64-linux-musl -static -nostdlib -fno-pie -no-pie -O2 \
    -Wl,-e,_start -Wl,--build-id=none -o ../$w.a64.elf $w.c
done
```
