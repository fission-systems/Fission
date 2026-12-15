#!/usr/bin/env bash
# Negative controls of the 2026-12-06 independent QA pass: functions whose
# printed output is known wrong under an open issue. Each must stay `diverged`
# under any verifier change until its issue is fixed; a fix moves it, and the
# PR that fixes it should say so. `store_bss` was the known blind spot (#1981),
# a false pass until #2070; its output is right since #2067, so it is `equivalent` now.
#
# Usage: negative-controls.sh <fission_cli> <workdir>
# Needs gcc 13, aarch64-linux-gnu-gcc 13, clang/ld.lld/lld-link 18 (the versions in the report). The
# sources are in repro/ next to this script, plus qa1.c and qa2.c.
# Functions are found by symbol name, so a different toolchain still finds them
# (its code may differ, and then so may the verdict: say which toolchain you used).
set -euo pipefail
cli=$1
work=$2
here=$(cd "$(dirname "$0")" && pwd)
src=$here/repro
mkdir -p "$work"
cd "$work"

x64() { # out cc opt src [extra...]
  local out=$1 cc=$2 o=$3 s=$4; shift 4
  $cc -$o -fno-inline -fcf-protection=none "$@" -o "$out" "$s"
}
a64() { # out opt src
  clang --target=aarch64-linux-gnu -$2 -ffreestanding -fno-inline -fno-stack-protector -c "$3" -o "$1.o"
  ld.lld -m aarch64linux -e main -o "$1" "$1.o"
  rm -f "$1.o"
}
a64gcc() { # out opt src
  aarch64-linux-gnu-gcc -$2 -fno-inline -o "$1" "$3"
}
i386() { # out opt src
  clang --target=i386-linux-gnu -$2 -ffreestanding -fno-inline -fno-stack-protector -c "$3" -o "$1.o"
  ld.lld -m elf_i386 -e main --no-undefined -o "$1" "$1.o"
  rm -f "$1.o"
}

x64 cmov clang O2 "$src/cmov.c"
x64 setcc gcc O2 "$src/setcc.c"
x64 udiv clang O2 "$src/udiv.c"
x64 loop_O2 gcc O2 "$src/loop.c"
x64 loop_Os gcc Os "$src/loop.c"
gcc -O0 -fcf-protection=none -o fib "$src/fib.c"
clang -O2 -o fib_O2 "$src/fib.c"
x64 names gcc O1 "$src/names.c"
x64 umulhi gcc O2 "$src/umulhi.c"
clang -O0 -o bs16 "$src/bs16.c"
clang --target=x86_64-pc-windows-msvc -O0 -fno-inline -fno-stack-protector -c "$src/w64v.c" -o w64v.obj
lld-link /entry:main /subsystem:console /nodefaultlib /out:w64v.exe w64v.obj >/dev/null
rm -f w64v.obj
a64 a64g O2 "$src/a64g.c"
a64 div O2 "$src/div.c"
a64 a64z O2 "$src/a64z.c"
a64 a64s_O0 O0 "$src/a64s.c"
a64 a64s_O2 O2 "$src/a64s.c"
i386 qa1_i386_O0 O0 "$here/qa1.c"
i386 qa1_i386_O2 O2 "$here/qa1.c"
i386 qa2_i386_O2 O2 "$here/qa2.c"
x64 fm_gcc_O2 gcc O2 "$src/fm.c"
a64 fm_a64_O2 O2 "$src/fm.c"
a64gcc qa1_gccA64_Os Os "$here/qa1.c"
x64 acc_gcc_O0 gcc O0 "$src/acc.c"
x64 acc_gcc_Os gcc Os "$src/acc.c"
x64 qa2_gcc_Os gcc Os "$here/qa2.c"
x64 vec_clang_O2 clang O2 "$src/vec.c"
x64 pint_clang_O0 clang O0 "$src/pint.c"
x64 qa1_gcc_O1 gcc O1 "$here/qa1.c"
x64 qa1_gcc_O2 gcc O2 "$here/qa1.c"
gcc -O0 -fno-inline -fcf-protection=none -o sg_gcc_O0 "$src/sg.c"
x64 sr_gcc_O2 gcc O2 "$src/sr.c"
x64 qa1_gcc_O3 gcc O3 "$here/qa1.c"
x64 qa2_gcc_O3 gcc O3 "$here/qa2.c"
x64 qa2_gcc_O2 gcc O2 "$here/qa2.c"

python3 - "$cli" <<'EOF'
import json, subprocess, sys
cli = sys.argv[1]
# binary, function (or @address where the binary has no symbols), issue, expected
CTL = [
    ('cmov', 'clamp', '#1968', 'diverged'),
    ('setcc', 'nested', '#1969', 'diverged'),
    # #2046 fixed mul3plus (#1970) and AArch64 umod10 (#1982; compile-and-run 926/935 -> 0);
    # #2045 fixed the #1985 rows (bs16 exhaustive 32,640/32,768 -> 0). Diverged again = regression.
    ('udiv', 'mul3plus', '#1970 fixed by #2046', 'equivalent'),
    # #1972 was fixed by #2043 (compile-and-run 0/2,011 wrong on the reproducer); this row
    # now guards against its return: diverged again means the loop is dropped again.
    ('loop_O2', 'sum_to', '#1972 fixed by #2043', 'inconclusive'),
    # Right on main c44e7060 since #2046 (compile-and-run 0/3,062); verify cannot finish its long
    # loops, so inconclusive is the expected verdict and diverged would mean the shape is back.
    ('loop_Os', 'sum_to', '#1973 reproducer, right since #2046', 'inconclusive'),
    ('fib', 'fib_iter', '#1976', 'diverged'),
    # #1962's encrypt was fixed by #2044 (compile-and-run 15/16 -> 0/16 wrong); a
    # return of the library prototype reads diverged again.
    ('names', 'encrypt', '#1962 fixed by #2044', 'equivalent'),
    ('names', 'sign', '#2023', 'diverged'),
    ('umulhi', 'umulhi', '#1964 (verifier false positive)', 'diverged'),
    ('bs16', 'hi_byte', '#1985 fixed by #2045', 'equivalent'),
    ('bs16', 'bswap16', '#1985 fixed by #2045', 'equivalent'),
    # #2058 fixed fib_iter (printed C never terminated -> 0/2,005 wrong) and sum_rec (1,998/2,005 -> 0) and gcc -O2 popc
    # (932/935 -> 0) by compile-and-run; verify reaches only `inconclusive` on the first two.
    ('fib_O2', 'fib_iter', '#1986 fixed by #2058', 'inconclusive'),
    ('w64v.exe', '@0x140001000', '#1987 (bump; PE without symbols)', 'diverged'),
    # #2071 fixed bump (an empty body became the global update; run next to the source, 0 of 64 differ).
    ('a64g', 'bump', '#1979 fixed by #2071', 'equivalent'),
    # #2067 fixed #1980: the 4-byte `str w0` prints as `*(uint *)(&g) = v` instead of a 16-byte `__int128` store
    # (checked against the instruction stream). #2070 fixed the #1981 blind spot: with #2067 reverted in a scratch
    # build of main 5e88293c2, verify reports both stores `diverged` (3 of 20 / 3 of 3 runs) where the pre-#2070
    # verify had passed the same over-wide store into .bss 64/64. Diverged again means the wide store is back.
    ('a64g', 'store_data', '#1980 fixed by #2067', 'equivalent'),
    ('a64g', 'store_bss', '#1980 fixed by #2067; #1981 fixed by #2070', 'equivalent'),
    # #2048 fixed sdiv7 (compile-and-run 199,995/200,000 -> 0 wrong) and char_sign (128/256 -> 0);
    # diverged again means the sign of the widening multiply or of movsbl is lost again.
    ('div', 'sdiv7', '#1982 fixed by #2048', 'equivalent'),
    ('div', 'umod10', '#1982 fixed by #2046', 'equivalent'),
    ('a64z', 'popc', '#1988', 'diverged'),
    ('a64s_O0', 'u8s16', '#1989', 'diverged'),
    ('a64s_O2', 'u8s16', '#1989', 'diverged'),
    ('qa1_i386_O2', 'imin', '#1968 (x86-32)', 'diverged'),
    ('qa1_i386_O0', 'char_sign', '#2004 fixed by #2048', 'equivalent'),
    ('qa1_i386_O0', 'smod16', '#2005', 'diverged'),
    # Since #2058 the accumulator is back, but the counter is still read from `&local_20 + 1` and the printed C never
    # terminates; verify says `inconclusive`, so the expectation stays `diverged`.
    ('qa2_i386_O2', 'call_in_loop', '#2006', 'diverged'),
    ('qa1_i386_O0', 'bswap16', '#1985 (x86-32) fixed by #2045', 'equivalent'),
    ('fm_gcc_O2', 'find_max', '#2012', 'diverged'),
    # Since #1995 verify reports this one `inconclusive` (136/256 runs unknown), but the printed code is still
    # wrong (uninitialized `x10`/`q0`, returns a vector-path-only variable), so the expectation stays `diverged`.
    ('fm_a64_O2', 'find_max', '#2012 (AArch64 NEON)', 'diverged'),
    ('qa1_gccA64_Os', 'fib_iter', '#2034 (AArch64 lost copy)', 'diverged'),
    ('acc_gcc_Os', 'gcd', '#2015', 'diverged'),
    ('qa2_gcc_Os', 'hash_str', '#2015', 'diverged'),
    ('acc_gcc_O0', 'overflow_add', '#2016', 'diverged'),
    ('vec_clang_O2', 'fact', '#2018', 'diverged'),
    ('pint_clang_O0', 'parse_int', '#2020 (pointer arg: synthetic-only evidence)', 'diverged'),
    ('qa1_gcc_O1', 'fact', '#2021 (stubbed call: synthetic-only)', 'diverged'),
    ('qa1_gcc_O2', 'popc', '#2022 fixed by #2058', 'equivalent'),
    # #2058 regression: the list counter is dropped and 0 returned (compile-and-run 0 -> 9 wrong).
    ('qa2_gcc_Os', 'list_len', '#2072 (regression from #2058)', 'diverged'),
    ('sr_gcc_O2', 'sum_rec', '#2022 fixed by #2058', 'inconclusive'),
    ('sg_gcc_O0', 'cnt_desc', '#2023', 'diverged'),
    ('sg_gcc_O0', 'max_el', '#2023', 'diverged'),
    ('qa2_gcc_O3', 'copy_n', '#2027 (pointer args: synthetic-only evidence)', 'diverged'),
    ('qa1_gcc_O3', 'sum_arr', '#2027, #2012', 'diverged'),
    ('qa2_gcc_O2', 'mixed_args', '#2057 (regression from #2048)', 'diverged'),
    ('a64s_O2', 's16', '#2057 (since #2046 on top of #2048)', 'diverged'),
]

def addr_of(binary, fn):
    if fn.startswith('@'):
        return fn[1:]
    out = subprocess.run(['nm', binary], capture_output=True, text=True, check=True).stdout
    hits = {l.split()[0] for l in out.splitlines()
            if len(l.split()) == 3 and l.split()[1] in 'tT' and l.split()[2] == fn}
    if len(hits) != 1:
        raise SystemExit(f'{binary}: {fn} resolves to {sorted(hits)}')
    return hex(int(hits.pop(), 16))

def ground_truth(o):
    if isinstance(o, dict):
        if 'category' in o and 'native_admissible_divergences' in o:
            return o
        o = list(o.values())
    if isinstance(o, list):
        for v in o:
            g = ground_truth(v)
            if g:
                return g
    return None

bad = 0
for binary, fn, issue, expected in CTL:
    a = addr_of(binary, fn)
    p = subprocess.run([cli, 'verify', binary, '--addr', a, '--tier', 'ground-truth', '--json'],
                       capture_output=True, text=True)
    try:
        g = ground_truth(json.loads(p.stdout))
        got = g['category']
        extra = f"checked={g.get('checked')} native_div={g.get('native_admissible_divergences')}"
    except Exception:
        got, extra = 'ERROR', (p.stderr.strip().splitlines() or ['no output'])[-1][:80]
    ok = got == expected
    bad += not ok
    print(f"{'OK ' if ok else 'BAD'} {binary:14s} {fn:14s} {a:12s} {issue:34s} {got:12s} {extra}")
print(f'{len(CTL) - bad}/{len(CTL)} as expected')
sys.exit(1 if bad else 0)
EOF
