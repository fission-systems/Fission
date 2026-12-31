#!/usr/bin/env python3
"""PowerPC negated multiply-add results and single-precision loads and stores.

Power ISA 2.07 B, Book I:

- 4.6.6.2 (fnmadd, fnmsub and their single forms) and 7.6.3 (xsnmadd*, xsnmsub*): the rounded
  result is negated unless it is a NaN. The constructors used FLOAT_NEG, which flips the sign of
  a QNaN too.
- 4.6.2 (lfs*, DOUBLE()) and 4.6.3 (stfs*, SINGLE()), and 7.6.3 (lxssp*, stxssp*): these move a
  single between its memory and register formats. They are not conversions: a signaling NaN
  stays signaling, and a store takes bits of the register without rounding. The constructors used
  FLOAT_FLOAT2FLOAT, which quiets an SNaN and rounds by FPSCR.RN. They become the user
  operations ppc_double_from_single and ppc_single_from_double.
- 4.6.8 (mtfsfi): U is bits 16-19 of the instruction. The field was read one bit off, so
  `mtfsfi 7,RN` did not set RN. 3.0 (mffscrni): RM is moved to FPSCR.RN as is; the two bits
  were swapped.

Usage: apply_ppc_fnm_nan_and_single_format.py POWERPC_LANG_DIR   (in place; idempotent)
After it, recompile the PowerPC slaspecs and refresh compiled.sha256 and MANIFEST.sha256.json
(specs/README.md, "Changing a spec").
"""
import re
import sys
from pathlib import Path


def edit(path, old, new, count):
    """Replace `old` with `new`, which must apply `count` times, or have been applied."""
    with open(path, newline="") as f:
        text = f.read()
    found = len(re.findall(old, text))
    if found == 0:
        return
    assert found == count, (path.name, old, found, count)
    with open(path, "w", newline="") as f:
        f.write(re.sub(old, new, text))


def negate_unless_nan(value, size):
    return "%s ^ (zext(!nan(%s)) << %d)" % (value, value, size * 8 - 1)


def main(directory):
    common = directory / "ppc_common.sinc"
    with open(common, newline="") as f:
        text = f.read()
    if "ppc_double_from_single" not in text:
        anchor = "define pcodeop round_to_integral;"
        assert text.count(anchor) == 1
        newline = "\r\n" if "\r\n" in text else "\n"
        added = newline.join([
            anchor,
            "# Fission: the single-precision memory format, moved without conversion",
            "define pcodeop ppc_double_from_single;",
            "define pcodeop ppc_single_from_double;",
        ])
        with open(common, "w", newline="") as f:
            f.write(text.replace(anchor, added))

    scalar = directory / "ppc_instructions.sinc"
    for form in ("add", "sub"):
        edit(scalar,
             r"fD = f- fused_multiply_%s\(fA, fC, fB\);" % form,
             "local r:8 = fused_multiply_%s(fA, fC, fB);\n\tfD = %s;"
             % (form, negate_unless_nan("r", 8)),
             2)
    edit(scalar, r"fD = f- float2float\(tmp2\);",
         "local r:8 = float2float(tmp2);\n\tfD = %s;" % negate_unless_nan("r", 8), 4)
    edit(scalar, r"fD = float2float\(\*:4\(([^;]*)\)\);",
         r"fD = ppc_double_from_single(*:4(\1));", 4)
    edit(scalar, r"tmp:4 = float2float\(fS\);", "tmp:4 = ppc_single_from_double(fS);", 4)

    edit(scalar, r"\bIMM4\b", "BITS_12_15", 12)
    edit(directory / "ppc_isa.sinc",
         r"fp_rn0=_tmpRM\[0,1\];(\r?\n\t)fp_rn1=_tmpRM\[1,1\];",
         r"fp_rn0=_tmpRM[1,1];\1fp_rn1=_tmpRM[0,1];", 1)

    vsx = directory / "vsx.sinc"
    edit(vsx, r"local r_0:8 = f- x_0;",
         "local r_0:8 = %s;" % negate_unless_nan("x_0", 8), 4)
    edit(vsx, r"local r_0:8 = f- float2float\(x_0\);",
         "local y_0:8 = float2float(x_0);\n\tlocal r_0:8 = %s;" % negate_unless_nan("y_0", 8), 4)
    edit(vsx, r"(XT|vrD)\[64,64\] = float2float\(\*:4 ea\);",
         r"local wide:8 = ppc_double_from_single(*:4 ea);" "\n\t" r"\1[64,64] = wide;", 2)
    edit(vsx, r"local narrow:4 = float2float\(value\);",
         "local narrow:4 = ppc_single_from_double(value);", 2)


if __name__ == "__main__":
    main(Path(sys.argv[1]))
