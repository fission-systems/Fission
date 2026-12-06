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

Each line of stdin is `binary function`. A driver exists for `bubble`, `fill`, `copy_n`, `memcmp_like`, `rec_init`, `list_sum`, `reverse_inplace`, `call_in_loop`, `call_cond`, `call_chain` and `fact` (sources: `../qa1.c`, `../qa2.c`).

Limits:

- `__sborrow`/`__scarry` are 32-bit only.
- Undefined C in the printed text (an unassigned variable, a shift by at least the width) gives whatever gcc -O0 makes of it. A failure is a reason to trace the function to the machine code, not a verdict by itself; the report counts a result as wrong code only after that trace.
- Calibration: the builds that print a function correctly must give `bad=0`. `reverse_inplace` gcc -O0/-O1/-O2 and clang -O0 `rec_init` do.
