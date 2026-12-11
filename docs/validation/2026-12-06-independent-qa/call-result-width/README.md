# Narrow read of a wider call result (PR #1729)

A callee whose result leaves bits 63:32 of `rax` nonzero: `g` (C, returns `long`) and `h` (asm, returns `int` in `eax` with `rax` dirty). The callers `f_trunc` and `f_h` test only `eax` (`call; test eax,eax; sete`). The controls are `f_ctl` (`test rax,rax`), `f_neg` (`shr eax,31`) and `f_add` (`add $1,%eax`).

```bash
for cc in gcc clang; do for o in O0 O2; do
  $cc -$o -fno-inline -fcf-protection=none nr.c lib.c h.s -o nr_${cc}_$o
done; done
cp ../compile-and-run/prelude.h .
python3 nrrun.py <fission_cli A> <fission_cli B>    # compile-and-run, 10 inputs per function
fission_cli verify nr_gcc_O2 --all --tier ground-truth   # one JSON line per function
```

`nrrun.py` compiles each printed function verbatim, links it against the real `g`/`h`, calls it through its printed return type, and compares the result as `int` with the source function. The printed text declares the callee itself (`extern unsigned long long h(void); /* inferred from calls */`).

Results, `main` 50900773 vs `main` + PR #1729 (merge 4290db43):

| build | function | compile-and-run `main` | compile-and-run PR | `verify` `main` | `verify` PR |
|---|---|---|---|---|---|
| gcc -O0, gcc -O2, clang -O2 | `f_trunc`, `f_h` | 6 of 10 wrong | 0 of 10 | diverged (256 runs) | equivalent (256) |
| all 4 | `f_ctl`, `f_neg` | 0 | 0 | equivalent | equivalent |
| gcc -O2 | `f_add` | 0 | 0 | diverged (21) | equivalent (256) |
| clang -O0 | `f_add` | 0 | 0 | equivalent (256) | diverged (21) |

The clang -O0 `f_add` change comes from its return type: it goes from `int` to `long long`, which is the #2019 class.
