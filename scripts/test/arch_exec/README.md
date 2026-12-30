# Cross-architecture execution harness

`t.c` is a freestanding program that runs 34 integer, memory, call and
floating-point functions over 24 operand pairs and prints one line per result
(816 lines). `build.sh` cross-compiles it for each architecture and records what
QEMU prints; `run.sh` runs the same binaries in `fission_cli sandbox` and
compares. QEMU is the expected side. It is not wired into CI.

## Packages (Ubuntu 24.04)

```bash
sudo apt-get install qemu-user-static \
  gcc-x86-64-linux-gnu gcc-i686-linux-gnu gcc-aarch64-linux-gnu \
  gcc-arm-linux-gnueabihf gcc-arm-linux-gnueabi gcc-14-loongarch64-linux-gnu \
  gcc-m68k-linux-gnu gcc-hppa-linux-gnu gcc-sh4-linux-gnu gcc-alpha-linux-gnu \
  gcc-sparc64-linux-gnu gcc-powerpc-linux-gnu gcc-powerpc64-linux-gnu \
  gcc-powerpc64le-linux-gnu gcc-s390x-linux-gnu gcc-riscv64-linux-gnu \
  gcc-mips-linux-gnu gcc-mipsel-linux-gnu gcc-mipsisa32r6-linux-gnu \
  gcc-mips64-linux-gnuabi64 gcc-mips64el-linux-gnuabi64 \
  libc6.1-dev-alpha-cross
```

`libc6.1-dev-alpha-cross` is there because the Alpha build links `-lc` for its
division routines.

## Use

```bash
cargo build -p fission-cli --profile quick-release
scripts/test/arch_exec/build.sh /tmp/arch-exec O1            # O0 O1 O2 Os
scripts/test/arch_exec/run.sh target/quick-release/fission_cli /tmp/arch-exec O1
```

`run.sh` prints one row per architecture (exit code, lines produced out of
expected, wrong lines, the failing functions, and why output stopped) and exits
1 when any architecture has a wrong or missing line. An architecture the
emulator does not support yet shows up as 0 lines with its refusal, so read the
table against a run of the base build instead of expecting exit 0.

Each run leaves `<arch>-<opt>.run`, `.err` and `.got` in the output directory.
