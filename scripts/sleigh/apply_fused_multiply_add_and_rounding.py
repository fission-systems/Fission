#!/usr/bin/env python3
"""Round once in fused multiply-adds, round to integral as the ISA says, box RISC-V singles.

- Fused multiply-add. RISC-V `F[N]M{ADD,SUB}` (unprivileged ISA, "F", Computational
  Instructions), LoongArch `F[N]M{ADD,SUB}` (Volume 1, FP{32,64}_fusedMultiplyAdd) and Power
  `f[n]m{add,sub}[s]` (Power ISA 2.07 B, Book I 4.6.6.2 and 4.5.2) round the exact
  `a * b +- c` once. The lift rounded the product too. SLEIGH has no fused operator, so the
  result is one of two user operations: `fused_multiply_add(a, b, c)` = a*b + c and
  `fused_multiply_sub(a, b, c)` = a*b - c, rounded to the size of the output.
  Power's `fmsub.` and `fnmsub.` (doubles) also went through single precision.
- Float to integral. SLEIGH has `floor`, `ceil` and `round` (halves away from zero) only, so
  nearest even is the user operation `roundeven(x)`, and a rounding mode read from a register
  is `round_to_integral(x, mode)`. MIPS `CVT.{W,L}` and `RINT` (MD00087) round by FCSR.RM, and `ROUND`
  to nearest even, not away from zero; LoongArch `FTINT` and `FRINT` round by FCSR.RM,
  `FTINTRM/RP/RNE` down, up and to nearest even; Power `fctid`/`fctiw` (4.6.7.2) round by
  FPSCR.RN. All three encode the mode alike: 0 nearest even, 1 zero, 2 up, 3 down.
- The 64-bit results of LoongArch `FTINT*.L.S` and MIPS `TRUNC.L.S` kept 32 bits, and
  `FFINT.S.L` read its destination.
- RISC-V NaN boxing ("D", NaN Boxing of Narrower Values): a single written to a wider
  f register sets all upper bits.

An out-of-range value is left to `trunc`, whose result is the emulator's rule for the ISA.

Usage: apply_fused_multiply_add_and_rounding.py RISCV LOONGARCH POWERPC MIPS
       (the four language directories, in place; idempotent)
"""
import re
import sys
from pathlib import Path

MARK = "# Fission: fused multiply-add and rounding to integral"
FUSED = """# a * b + c and a * b - c, rounded once
define pcodeop fused_multiply_add;
define pcodeop fused_multiply_sub;
"""
ROUNDING = """# x rounded to an integral value of the same format, a NaN quieted
define pcodeop roundeven;
# mode 0 nearest even, 1 zero, 2 up, 3 down
define pcodeop round_to_integral;
"""


def replace(text, old, new):
    assert text.count(old) == 1, (text.count(old), old)
    return text.replace(old, new)


def sub(text, pattern, new, count):
    text, n = re.subn(pattern, new, text, flags=re.M)
    assert n == count, (n, count, pattern)
    return text


# ---- RISC-V -----------------------------------------------------------------------------


def riscv_table(text):
    text = replace(text, "define pcodeop fence.i;\n", f"define pcodeop fence.i;\n\n{MARK}\n{FUSED}")
    boxed = "\t# Fission: NaN boxing, the upper bits are all 1s\n\tdest[0,32] = src;\n\tdest[32,32] = 0xffffffff;\n"
    return sub(text, r"(macro fassignS\(dest, src\) \{\n(?:.*\n){3})\tdest = zext\(src\);\n", lambda m: m[1] + boxed, 1)


def riscv_fused(text):
    a, b, c = (rf"(frs{i}[SD])" for i in (1, 2, 3))
    op = {"+": "add", "-": "sub"}
    text = sub(text, rf"= \({a} f\* {b}\) f([+-]) {c};", lambda m: f"= fused_multiply_{op[m[3]]}({m[1]}, {m[2]}, {m[4]});", 2)
    return sub(
        text,
        rf"= \(f- \({a} f\* {b}\)\) f([+-]) {c};",
        lambda m: f"= fused_multiply_{op[m[3]]}(f- {m[1]}, {m[2]}, {m[4]});",
        2,
    )


def riscv_rv32d(text):
    text = replace(text, "\tlocal tmp:4 = float2float(frs1D);\n\tfrd = zext(tmp);\n", "\tlocal tmp:4 = float2float(frs1D);\n\tfassignS(frd, tmp);\n")
    return riscv_fused(text)


# ---- LoongArch --------------------------------------------------------------------------


def loongarch_main(text):
    return replace(text, "define pcodeop round_even;\n", f"define pcodeop round_even;\n\n{MARK}\n{FUSED}{ROUNDING}")


def loongarch_convert(text, n):
    """The FTINT and FRINT families of the source format of `n` bytes."""
    s, src = ("s", "frJ") if n == 4 else ("d", "drJ")
    by_mode = f"\tlocal rm:1 = fcsr[8,2];\n\tlocal r:{n} = round_to_integral({src}, rm);\n"
    rounded = {
        "rm": f"\tlocal r:{n} = floor({src});\n",
        "rp": f"\tlocal r:{n} = ceil({src});\n",
        "rz": f"\tlocal r:{n} = {src};\n",
        "rne": f"\tlocal r:{n} = roundeven({src});\n",
        "": by_mode,
    }

    def convert(m):
        head = m["head"]
        if m["width"] == "l":
            head, tail = head.replace("frD", "drD"), "\tdrD = trunc(r);\n"
        elif n == 4:
            tail = "\tfrD = trunc(r);\n"
        else:
            tail = "\tlocal val:4 = trunc(r);\n\tdrD = zext(val);\n"
        return f"{head}{{\n{rounded[m['kind']]}{tail}}}\n"

    text = sub(text, rf"^(?P<head>:ftint(?P<kind>r[mpz]|rne|)\.(?P<width>[wl])\.{s} [^{{\n]*)\{{\n(?:\t.*\n)+\}}\n", convert, 10)
    dst = "frD" if n == 4 else "drD"
    return sub(text, rf"^(:frint\.{s} [^{{\n]*)\{{\n(?:\t.*\n)+\}}\n", lambda m: f"{m[1]}{{\n{by_mode}\t{dst} = r;\n}}\n", 1)


def loongarch_fused(text, r):
    op = {"+": "add", "-": "sub"}
    call = lambda sign: f"fused_multiply_{op[sign]}({r}J, {r}K, {r}A)"
    text = sub(text, rf"= \({r}J f\* {r}K\) f([+-]) {r}A;", lambda m: f"= {call(m[1])};", 2)
    return sub(text, rf"= f- \(\({r}J f\* {r}K\) f([+-]) {r}A\);", lambda m: f"= f- {call(m[1])};", 2)


def loongarch_float(text):
    text = sub(text, r"^(:ffint\.s\.l  frD, )drD( .*& )drD \{\n\tfrD = int2float\(drD\);", r"\1drJ\2drJ {\n\tfrD = int2float(drJ);", 1)
    return loongarch_fused(loongarch_convert(text, 4), "fr")


def loongarch_double(text):
    return loongarch_fused(loongarch_convert(text, 8), "dr")


# ---- PowerPC ----------------------------------------------------------------------------


def ppc_common(text):
    first = "define pcodeop clearHistory;\n"
    return replace(text, first, f"{MARK}\n{FUSED}{ROUNDING}\n{first}")


def ppc_instructions(text):
    op = {"+": "add", "-": "sub"}
    call = lambda sign: f"fused_multiply_{op[sign]}(fA, fC, fB)"
    # Rc = 1 of the double forms: a double result, like Rc = 0
    text = sub(
        text,
        r"^(:fn?msub\. .*\n(?:.*\n)*?)\ttmp2:4 = float2float\(tmp f- fB\);\n\tfD = (f- )?float2float\(tmp2\);\n",
        lambda m: f"{m[1]}\tfD = {'f- (tmp f- fB)' if m[2] else 'tmp f- fB'};\n",
        2,
    )
    product = r"\ttmp:8 = fA f\* fC;\n"
    text = sub(text, product + r"\tfD = tmp f([+-]) fB;\n", lambda m: f"\tfD = {call(m[1])};\n", 4)
    text = sub(text, product + r"\tfD = f- \(tmp f([+-]) fB\);\n", lambda m: f"\tfD = f- {call(m[1])};\n", 4)
    text = sub(text, product + r"\ttmp2:4 = float2float\(tmp f([+-]) fB\);\n", lambda m: f"\ttmp2:4 = {call(m[1])};\n", 8)

    def convert(m):
        body = m[2].replace("fB", "fi_r")
        return f"{m[1]}\tlocal fi_r:8 = round_to_integral(fB, (fp_rn0 << 1) | fp_rn1);\n{body}"

    guard = r"(^:fcti[dw]\.? .*\n(?:.*\n)*?\t# Fission: FPToFixed.*\n)((?:\t.*\n)+)"
    return sub(text, guard, convert, 4)


# ---- MIPS -------------------------------------------------------------------------------


def mips_main(text):
    first = "@ifdef NEEDCAST\nmacro MemSrcCast(dest,src) {\n"
    return replace(text, first, f"{MARK}\n{ROUNDING}\n{first}")


def mips_rint(text, forms):
    """`forms`: size -> (source, destination assignment)."""
    for n, (src, dst) in forms.items():
        kind = "S" if n == 4 else "D"
        body = f"""    rm_tmp:1 = fcsr[0,2]; # Get RM rounding mode bits
    fd_tmp:{n} = round_to_integral({src}, rm_tmp);
    {dst};
"""
        text = sub(text, rf"^(:rint\.{kind} [^{{\n]*\{{\n)(?:    .*\n)+\}}", lambda m: f"{m[1]}{body}}}", 1)
    return text


def mips_rounding(text):
    block = (
        r"(?:    fs_cvt_tmp:4 = 0;\n)?    if \(rm_tmp == 0\) goto <do_round>;\n"
        r" +(?P<dst>\w+)(?::8)? = floor\((?P<src>\w+)\);.*\n +goto <done>;\n"
        r"    <do_round>\n +\w+ = round\((?P=src)\);.*\n    <done>\n"
    )
    size = lambda m: 4 if m["src"] == "fs_tmp" else 8
    by_mode = lambda m: f"    {m['dst']}:{size(m)} = round_to_integral({m['src']}, rm_tmp);\n"
    text = sub(text, block, by_mode, 4)
    return sub(text, r"^(    \w+:[48] = )round\(", r"\1roundeven(", 4)


def mips_float(text):
    text = mips_rint(text, {4: ("fs:4", "fd[0,32] = fd_tmp"), 8: ("fsD", "fdD = fd_tmp")})
    text = mips_rounding(text)
    # a 32-bit result is the low word of fd, a 64-bit one the pair fdD
    text = sub(text, r"^(:(?:floor|round)\.w\.S .*\n(?:    .*\n)*?)    fd = trunc", r"\1    fd[0,32] = trunc", 2)
    return sub(text, r"^(:trunc\.l\.S .*\n(?:    .*\n)*?)    fd = trunc", r"\1    fdD = trunc", 1)


def mips_micro(text):
    text = mips_rint(text, {4: ("mic_fs_5:4", "mic_fd = zext(fd_tmp)"), 8: ("mic_fsD_5", "mic_fdD = fd_tmp")})
    text = mips_rounding(text)
    text = sub(
        text,
        r"^(:(?:floor|round)\.w\.S .*\n(?:    .*\n)*?)    mic_ft_5 = trunc\(fd_tmp\);.*\n",
        r"\1    fd_int:4 = trunc(fd_tmp);\n    mic_ft_5 = zext(fd_int);\n",
        2,
    )
    old = r"^(:trunk\.l\.S .*& mic_fs)( ;.*\n)    mic_ft_5 = trunc"
    return sub(text, old, r"\1 & mic_ftD_5\2    mic_ftD_5 = trunc", 1)


FILES = [
    {
        "riscv.table.sinc": riscv_table,
        "riscv.rv32f.sinc": riscv_fused,
        "riscv.rv32d.sinc": riscv_rv32d,
    },
    {
        "loongarch_main.sinc": loongarch_main,
        "loongarch_float.sinc": loongarch_float,
        "loongarch_double.sinc": loongarch_double,
    },
    {"ppc_common.sinc": ppc_common, "ppc_instructions.sinc": ppc_instructions},
    {"mips.sinc": mips_main, "mipsfloat.sinc": mips_float, "mipsmicro.sinc": mips_micro},
]


def main():
    changed = False
    for root, files in zip(map(Path, sys.argv[1:]), FILES, strict=True):
        read = lambda name: open(root / name, encoding="utf-8", newline="").read()
        if MARK in read(next(iter(files))):
            continue
        fixed = {name: fix(read(name)) for name, fix in files.items()}
        for name, text in fixed.items():
            open(root / name, "w", encoding="utf-8", newline="").write(text)
        changed = True
    print("applied" if changed else "already applied")


if __name__ == "__main__":
    main()
