# Compile-and-run oracle

This is a check of the printed C that does not use `fission_cli verify`. For each `(binary, function)` it:

1. takes the `decomp` output and renames the function to `printed_<fn>`;
2. compiles it verbatim with `prelude.h` (typedefs, `__sborrow`/`__scarry`) and `driver.c` (gcc, `-O0 -fwrapv -fno-strict-aliasing`);
3. calls it next to the source function on fixed inputs, using real arrays, lists, structs, strings and the real callee `ext`;
4. prints `bad=<n>`, the number of inputs whose result (or memory) differs.

Usage, from a scratch directory (it writes `p_*.c` and `x_*` there):

```bash
cp <this dir>/{prelude.h,driver.c} .
printf '%s\n' "/abs/qa2_gcc_O2 list_sum" "/abs/qa1_gcc_O2 popc" | python3 <this dir>/run.py /abs/fission_cli
```

Each line of stdin is `binary function`. `jobs.txt` is the 290-build sweep of the report: build `qa1.c`/`qa2.c` with `gcc`/`clang` at `-O0 -O1 -O2 -O3 -Os` (`-fno-inline -fcf-protection=none`), name them `qa<N>_<cc>_<opt>`, and replace `CORPUS/` with their directory. Drivers exist for the 29 functions in `jobs.txt` (sources: `../qa1.c`, `../qa2.c`).

Limits:

- `run.py` drops the printer's own `extern … __sborrow(…)`/`__scarry(…)` prototypes, which conflict with `prelude.h`; nothing else in the printed text is changed.

- `__sborrow`/`__scarry` are 32-bit only.
- Undefined C in the printed text (an unassigned variable, a shift by at least the width) gives whatever gcc -O0 makes of it. A failure is a reason to trace the function to the machine code, not a verdict by itself; the report counts a result as wrong code only after that trace.
- Calibration: the builds that print a function correctly must give `bad=0`. `reverse_inplace` gcc -O0/-O1/-O2 and clang -O0 `rec_init` do.
- x86-32: the same script with `'-m32'` added after `'gcc'` in the compile command runs the static i386 builds of `../build-and-verify.sh` (`corpus/x/qa*_i386_*`). That was used for #2041: 19 pointer-function builds that `verify` calls `diverged` only on pointer `0xFFFFFFFF` runs, 18 `bad=0`, `qa2` -O0 `rec_init` `bad=4` (#2024).

## Scalar functions (`scalar.py`)

`scalar.py` covers the functions whose arguments are all integers, which `driver.c` does not.

- **Reference:** the machine code of the build itself. The source is compiled to an object with the build's compiler and flags (`-fno-inline -fcf-protection=none`), and its symbol size is checked against the binary. The function is renamed `ref_<fn>` (`objcopy --redefine-sym`) and every other symbol is made local (`-G`). So the reference wraps exactly as the machine does; it is not the C abstract machine.
- **Printed function:** declared with its printed return type, and its result converted to the source's return type before comparing. Bits above the source type's width are therefore not compared.
- **Inputs:** fixed grids.

```bash
python3 scalar.py /abs/fission_cli /abs/docs/validation/2026-12-06-independent-qa /abs/corpus /abs/outdir < scalar-jobs.txt
```

Jobs are `<build> <fn>`; builds are named `qa<N>_<cc>_<opt>` in the corpus directory. A function that references a binary global (`set_global`, `table_lookup`, `bump`, `acc`, `store_bytes`) is not in the list.

Cross-ISA builds use the cc tokens `gcc32` and `clang32` (`-m32`, needs gcc-multilib) and `gccA64` and `clangA64` (needs gcc-aarch64-linux-gnu and qemu-user). They are built with the same `-fno-inline`, plus `-fcf-protection=none` on x86. `scalar-jobs-cross.txt` lists those 510 jobs, for builds named `qa<N>_<cc>_<opt>` at -O0/-O2/-Os. For x86-32, the driver defines the gcc PC-thunk symbols that the printer emits as calls, returning 0. A printed function that uses that value to address data (gcc -O0 `sw`) is therefore not meaningful under this harness.

ARM32/Thumb builds use the cc tokens `arm` and `thumb`. They are the freestanding `cross arm` / `cross thumb` builds of `../build-and-verify.sh` (`clang --target=armv7a-linux-gnueabihf -mcpu=cortex-a15 -marm|-mthumb -ffreestanding -fno-stack-protector -fno-inline`, rebuilt byte-identical). They need gcc-arm-linux-gnueabihf and qemu-user. `scalar-jobs-arm.txt` lists the 168 jobs. Thumb symbols carry bit 0, which is masked off before `decomp --addr`. Three SLEIGH user operations that the printer emits as calls (`__lzcnt`, `__carry`, `setISAMode`) have no definition in `prelude.h`, so a printed function that uses one does not link. That is a limit of this harness, not a verdict.

## PE builds (`pescalar.py`)

`pescalar.py` runs the scalar check on the PE builds of `../build-and-verify.sh` (clang `--target=x86_64-pc-windows-msvc` / `i686-pc-windows-msvc`, `lld-link /nodefaultlib`).

- **Reference:** the PE build's own machine code. `pe.py` reads the sections. The harness maps each section at ImageBase+VA (`MAP_FIXED_NOREPLACE`, so a collision fails rather than relocating) and calls the function through a pointer declared `ms_abi` (x64) or `cdecl` (x86). The x86 harness is built `-m32 -no-pie`. Nothing is recompiled, so the reference is exactly the shipped bytes.
- **Addresses:** PE builds carry no symbols. Relink with `/map:<build>.map` and use the map: the sections come out byte-identical, and only the header timestamp differs. x86 names carry a leading `_`.
- **Printed function:** the function at that address, renamed to `printed_<fn>`, whatever the printer called it (`sub_<addr>`).
- **Limits:** a printed function that calls a callee by its `sub_<addr>` name does not link (`tail_call`, `out_param`). PE32 `umulhi` has no map symbol.

```bash
python3 pescalar.py /abs/fission_cli /abs/<this dir>/scalar.py /abs/pe-dir-with-exe-and-map /abs/outdir < jobs-pe.txt
```

Jobs are `<build> <fn>`, e.g. `qa1_pe64_O0 sw`.
