# Emulator testdata sources

## Dyn HLE fixtures (checked in, CI)

```bash
zig cc -target x86_64-linux-musl -Os -dynamic -s \
  -o testdata/x64_dyn_printf_malloc.elf testdata/src/printf_malloc.c
```

`x64_dyn_open_read_close.elf` imports libc `open`, `fstat`, `lseek`, `read`,
and `close`; it checks the opened file's length and contents. The integration
test seeds `pass.txt` in the guest VFS, so it does not read a host file.

```bash
zig cc -target x86_64-linux-musl -Os -dynamic -s \
  -o testdata/x64_dyn_open_read_close.elf testdata/src/open_read_close.c
```

The AArch64 dynamic fixture is a safe shared-object image that calls the HLE
`puts` procedure and exits. It is only executed by Fission's emulator test; it
is not intended to run on the host.

```bash
zig cc -target aarch64-linux-musl -nostdlib -fPIC -shared \
  -Wl,-e,_start -Wl,--build-id=none \
  -o testdata/aarch64_dyn_import.elf testdata/src/aarch64_dyn_import.S
```

## Static musl (opt-in: `--run-ignored only smoke_static`)

```bash
zig cc -target x86_64-linux-musl -O1 -static -s \
  -o testdata/x64_static_printf_malloc.elf testdata/src/printf_malloc.c
```

## Tiny syscall-only concolic fixture

`x64_concolic_branch_sys.elf` is a freestanding hand-built ELF (read/cmp/exit).
Regenerate with the Python snippet in the smoke test history or:
`testdata/src/build_concolic_sys.py` (if present).

# Linux guest task fixture

`linux_guest_futex.S` is a libc-free x86-64 Linux ELF that clones one guest
thread and coordinates with `FUTEX_WAIT_PRIVATE` / `FUTEX_WAKE_PRIVATE`. Build
it from this directory with:

```sh
zig cc -target x86_64-linux-musl -static -nostdlib -fno-pie -no-pie \
  -Wl,-e,_start -Wl,--build-id=none -o ../linux_guest_futex.elf \
  linux_guest_futex.S
```

The test runs the checked-in ELF only inside Fission; it does not execute the
fixture on the host.

## AArch64 generic `readlinkat` fixture

`linux_aarch64_readlinkat.S` checks the `/proc/self/exe` guest symlink and
stores the returned byte count and path in exported data for the smoke test.
Build the checked-in static guest with:

```sh
zig cc -target aarch64-linux-musl -nostdlib -static -fno-pie -no-pie \
  -Wl,-e,_start -Wl,--build-id=none -o ../linux_aarch64_readlinkat.elf \
  linux_aarch64_readlinkat.S
```

Execute it only in Fission's emulator.

## HLE runtime-guard fixture

`linux_hle_guard.S` bypasses host libc and imports only HLE startup and
stack-check failure. Its main saves/checks the FS guard and deliberately corrupts
the saved value when argv[1] starts with `!`. Execute this shared ELF only in
Fission. Build it with LLVM:

```sh
clang --target=x86_64-linux-gnu -c linux_hle_guard.S -o /tmp/linux_hle_guard.o
ld.lld -shared -e _start --build-id=none -o ../linux_hle_guard.elf /tmp/linux_hle_guard.o
```

## Linux guest ABI fixtures

`linux_x86_32_abi.S` is a libc-free i386 Linux guest: `writev` with two
8-byte `struct iovec`s, then `fstat64` into a 96-byte `struct stat64` with a
guard word after it, both through `int 0x80`.

```sh
zig cc -target x86-linux-musl -static -nostdlib -fno-pie -no-pie \
  -Wl,-e,_start -Wl,--build-id=none -o ../linux_x86_32_abi.elf \
  linux_x86_32_abi.S
```

`x64_prelinked_lib.c` is a shared object linked at `0x7000000` (its lowest
`PT_LOAD` is not at 0, as a prelinked library's is), and
`x64_needs_prelinked.S` a guest that depends on it and exits with
`answer() + (*answer_ptr)()`, i.e. 84 when both were bound where the library
is mapped. Build the library first; the guest links against it.

```sh
zig cc -target x86_64-linux-musl -shared -nostdlib -Os -Wl,--build-id=none \
  -Wl,-soname,x64_prelinked_lib.so -Wl,-T,x64_prelinked_lib.ld \
  -o ../x64_prelinked_lib.so x64_prelinked_lib.c
zig cc -target x86_64-linux-musl -nostdlib -Wl,-e,_start -Wl,--build-id=none \
  -Wl,-z,now -Wl,--export-dynamic -o ../x64_needs_prelinked.elf \
  x64_needs_prelinked.S ../x64_prelinked_lib.so
```

All three run only inside Fission's emulator.

`x64_data_import.S` is a PIE that stores to glibc's `optind` through its GOT
slot (one `R_X86_64_GLOB_DAT`) and exits 0; `tests/unmodelled_data_import.rs`
runs it on the HLE-GOT path. It is linked against a glibc `libc.so.6` for
the symbol only (any x86-64 glibc; the checked-in one used Debian's), and
nothing of libc runs:

```sh
gcc -nostdlib -nostartfiles -pie -fPIE -Wl,-e,_start -Wl,--build-id=none \
  -Wl,-z,now -Wl,--no-as-needed -o ../x64_data_import.elf \
  x64_data_import.S /lib/x86_64-linux-gnu/libc.so.6
```


## Dynamic ELF32 fixtures (x86-32 and ARM32/Thumb)

`elf32_dyn.c` is a small position-independent guest that imports `puts` from
libc through a PLT/GOT slot. The checked-in binaries exercise the ELF32 HLE
dynamic-link path:
- `x86_32_dyn_pie.elf` / `x86_32_dyn_nopie.elf` are clang/lld i386 builds
  (`R_386_JUMP_SLOT` and `R_386_RELATIVE`/PIC fixups).
- `arm32_dyn_arm.elf` / `arm32_dyn_thumb.elf` are ARMv7/Thumb musl-cross
  builds (`R_ARM_RELATIVE`, `R_ARM_GLOB_DAT`, `R_ARM_JUMP_SLOT`).

The x86-32 link uses a tiny link-time stub library so lld records a
`DT_NEEDED: libc.so.6` and a `puts` PLT slot without needing a 32-bit libc:

```sh
clang --target=i386-linux-gnu -O2 -fPIC -c -o /tmp/elf32_dyn_stub.o src/elf32_dyn_stub.c
ld.lld -m elf_i386 -shared -soname libc.so.6 -o /tmp/libc_stub.so /tmp/elf32_dyn_stub.o
clang --target=i386-linux-gnu -O2 -fno-inline -fno-stack-protector -fPIC -c \
  -o /tmp/elf32_dyn_i386.o src/elf32_dyn.c
ld.lld -m elf_i386 -pie --dynamic-linker /lib/ld-linux.so.2 -e main --build-id=none \
  -o ../x86_32_dyn_pie.elf /tmp/elf32_dyn_i386.o -L/tmp -lc_stub
clang --target=i386-linux-gnu -O2 -fno-inline -fno-stack-protector -fno-pic -c \
  -o /tmp/elf32_dyn_i386_nopie.o src/elf32_dyn.c
ld.lld -m elf_i386 -no-pie --dynamic-linker /lib/ld-linux.so.2 -e main --build-id=none \
  -o ../x86_32_dyn_nopie.elf /tmp/elf32_dyn_i386_nopie.o -L/tmp -lc_stub
arm-linux-musleabihf-gcc -O2 -fno-inline -fno-stack-protector -marm -fPIE -pie \
  -Wl,--build-id=none -o ../arm32_dyn_arm.elf src/elf32_dyn.c
arm-linux-musleabihf-gcc -O2 -fno-inline -fno-stack-protector -mthumb -march=armv7-a+fp -fPIE -pie \
  -Wl,--build-id=none -o ../arm32_dyn_thumb.elf src/elf32_dyn.c
```

Run these only inside Fission's emulator; the x86-32 executables reference a
link-time-only stub soname and are not host programs.

## Golden-path fixtures

`aarch64_control_flow.elf` and `x86_control_flow.exe` are run in
`tests/interpreter_golden.rs`, which pins their instruction path; the program
returns 27. `tests/ttd_travel.rs`
also time-travels the AArch64 one. From `testdata/`:

```sh
zig cc -target aarch64-linux-musl -O0 -static -s -o aarch64_control_flow.elf src/control_flow.c
zig cc -target x86-windows-gnu -O0 -s -o x86_control_flow.exe src/control_flow.c
```

## Indirect dispatch (ADR 0020)

`indirect_dispatch.c` calls and tail-jumps through a two-entry function table.
`argc` selects the entry: no argument reaches `op_increment` (exit status 39),
one argument reaches `op_triple` (exit status 97). Symbols are kept. Build the
checked-in guests from this directory with:

```sh
for target in x86_64:x64 aarch64:aarch64; do
  zig cc -target ${target%%:*}-linux-musl -O1 -g0 -static -nostdlib -fno-pie -no-pie \
    -fno-stack-protector -fno-sanitize=undefined -Wl,-e,_start -Wl,--build-id=none \
    -o ../indirect_dispatch_${target##*:}.elf indirect_dispatch.c
done
```

## Self-loop fixtures

`self_loop_hlt.S` (`hlt`, lifted as a branch to itself) and `self_loop_jmp.S`
(`jmp .`) end in an instruction that only branches to itself. The run-loop
test compares the self-loop fast path with spinning one instruction at a
time. Build from this directory with:

```sh
for f in self_loop_hlt self_loop_jmp; do
  zig cc -target x86_64-linux-musl -static -nostdlib -fno-pie -no-pie \
    -Wl,-e,_start -Wl,--build-id=none -o ../$f.elf $f.S
done
```
