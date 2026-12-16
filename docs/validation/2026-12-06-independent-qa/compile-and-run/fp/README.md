# FP-internal integer-ABI compile-and-run (2026-12-07)

These are int-ABI functions that use float/double internally (`fpi.c`). `fpscalar.py` is `../scalar.py` with three changes:
- its own signature table;
- input domains that keep every float→int conversion in range (no C UB);
- two switches:
  - `FILL_CONST=1` gives the printed C's bare constant-pool globals (`double tmp_2018;`) their `.rodata` values from the binary;
  - `SIGNED_PARAMS=1` is the one-edit control for #2093 Class A (`uint param_N` → `int param_N` in the printed signature only).

Build the binaries (`<build>` = `fpi_<cc>_<opt>`):

```
gcc|clang -O{0,1,2,3} -fno-inline -fcf-protection=none -o corp/fpi_<cc>_<opt> fpi.c
aarch64-linux-gnu-gcc -O{0,2} -fno-inline -o corp/fpi_gccA64_<opt> fpi.c
```

Run, with one `<build> <fn>` per line on stdin:

```
FILL_CONST=1 [SIGNED_PARAMS=1] python3 fpscalar.py <fission_cli> <srcdir> <corpdir> <outdir> < jobs.txt
```

`<srcdir>` must hold `fpi.c` and `compile-and-run/prelude.h`.

Results on `main` 95368c61, 120 jobs:

| setting | right | wrong | do not compile | crash |
|---|---|---|---|---|
| `FILL_CONST=1` | 21 | 91 | 5 | 3 |
| `FILL_CONST=1 SIGNED_PARAMS=1` | 64 | 48 | 5 | 3 |

Of the 48 wrong with `SIGNED_PARAMS=1`, 8 are `f_u2f`, which takes `unsigned`, so the edit itself makes it wrong.

Correction: an earlier version of this table (048ca568: 16/79/22/3 and 53/42/22/3) came from a harness that cleared bit 0 of every function address, which only Thumb needs. 17 gcc -O0/-O1 functions that start at an odd address were decompiled at the wrong address and counted as "do not compile". Both harnesses now clear bit 0 only for `arm`/`thumb` builds.

See #2093, and #2091 for verify on the same functions.
