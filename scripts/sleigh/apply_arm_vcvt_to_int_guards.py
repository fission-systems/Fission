#!/usr/bin/env python3
"""Guard the ARM32 VCVT float-to-integer constructors that use a raw FLOAT_TRUNC.

Arm ARM (DDI 0487), F6.1.61 VCVT (between floating-point and integer, VFP), pseudocode
`FPToFixed(..., unsigned, FPRounding_ZERO)` (`FPToFixed` saturates):
- signed:   NaN -> 0, below -2^31 -> 0x80000000, at or above 2^31 -> 0x7FFFFFFF;
- unsigned: NaN and negative -> 0, at or above 2^32 -> 0xFFFFFFFF.

Upstream Ghidra writes these as `trunc` (FLOAT_TRUNC), whose result for a float with no
integer of the output width is undefined in p-code. `vcvt.u32.f32` expresses unsigned as
`zext(Sm f> 0) * trunc(Sm)` at four bytes, so every value in [2^31, 2^32) leaves the
signed range; the f64 forms truncate to eight bytes and keep the low four, which is
modular, not saturating. Each constructor now selects the architectural result itself
(the same shape as the AArch64 `# Fission: FPToFixed` blocks), so no guest depends on
what the evaluator does with an out-of-range FLOAT_TRUNC.

Files: ARMv8.sinc (vcvt .u32.f32 / .s32.f32 / .u32.f64 / .s32.f64) and ARMneon.sinc
(vcvt<r> .s32.f16 / .s32.f32; the `.u32` forms there are user ops, not a trunc).

Usage: apply_arm_vcvt_to_int_guards.py ARMv8.sinc ARMneon.sinc   (edited in place; idempotent)
After it, recompile the ARM6/7/8/8m slaspecs and refresh compiled.sha256 and
MANIFEST.sha256.json (specs/README.md, "Changing a spec").
"""
import sys

S32 = (
    "\tlocal cl:1 = {x} f< 0xcf000000:4;\n"
    "\tlocal cg:1 = {x} f>= 0x4f000000:4;\n"
    "\tlocal ci:1 = !(nan({x}) || cl || cg);\n"
    "\tlocal cv:4 = (trunc({x}) * zext(ci)) | (zext(cg) * 0x7fffffff:4) | (zext(cl) * 0x80000000:4);\n"
    "\tSd = cv;"
)

V8 = [
    (
        "\t{ build COND; Sd = zext(Sm f> 0) * (trunc(Sm)); }",
        "\t{\n\tbuild COND;\n"
        "\t# Fission: FPToFixed (F6.1.61 VCVT, unsigned: NaN and negative -> 0, >= 2^32 -> 0xFFFFFFFF).\n"
        "\t# A signed 4-byte trunc cannot hold [2^31, 2^32): subtract 2^31 first, then restore the bit.\n"
        "\tlocal cl:1 = Sm f< 0:4;\n"
        "\tlocal cg:1 = Sm f>= 0x4f800000:4;\n"
        "\tlocal cb:1 = Sm f>= 0x4f000000:4;\n"
        "\tlocal ci:1 = !(nan(Sm) || cl || cg);\n"
        "\tlocal ct:4 = trunc(Sm f- (zext(cb) * 0x4f000000:4)) ^ (zext(cb) * 0x80000000:4);\n"
        "\tlocal cv:4 = (ct * zext(ci)) | (zext(cg) * 0xffffffff:4);\n"
        "\tSd = cv;\n\t}",
    ),
    (
        "\t{ build COND; Sd = trunc(Sm);  }",
        "\t{\n\tbuild COND;\n"
        "\t# Fission: FPToFixed (F6.1.61 VCVT, signed: NaN -> 0, saturate to the 32-bit range).\n"
        + S32.format(x="Sm")
        + "\n\t}",
    ),
    (
        "\t{ build COND; local tmp:8 = zext(Dm f> 0) * (trunc(Dm)); Sd = tmp:4; }",
        "\t{\n\tbuild COND;\n"
        "\t# Fission: FPToFixed (F6.1.61 VCVT, unsigned: NaN and negative -> 0, >= 2^32 -> 0xFFFFFFFF).\n"
        "\tlocal cg:1 = Dm f>= 0x41f0000000000000:8;\n"
        "\tlocal ci:1 = !(nan(Dm) || (Dm f< 0:8) || cg);\n"
        "\tlocal ct:8 = trunc(Dm) * zext(ci);\n"
        "\tSd = ct:4 | (zext(cg) * 0xffffffff:4);\n\t}",
    ),
    (
        "\t{ build COND; local tmp:8 = trunc(Dm); Sd = tmp:4; }",
        "\t{\n\tbuild COND;\n"
        "\t# Fission: FPToFixed (F6.1.61 VCVT, signed: NaN -> 0, saturate to the 32-bit range).\n"
        "\tlocal cl:1 = Dm f< 0xc1e0000000000000:8;\n"
        "\tlocal cg:1 = Dm f>= 0x41e0000000000000:8;\n"
        "\tlocal ci:1 = !(nan(Dm) || cl || cg);\n"
        "\tlocal ct:8 = trunc(Dm) * zext(ci);\n"
        "\tSd = ct:4 | (zext(cg) * 0x7fffffff:4) | (zext(cl) * 0x80000000:4);\n\t}",
    ),
]

NEON = [
    (
        "    local Sm16:2 = Sm(0);\n\tSd = trunc(Sm16);#VectorFloatToSigned(Sm16,roundMode);",
        "    local Sm16:2 = Sm(0);\n"
        "\t# Fission: FPToFixed (signed: NaN -> 0, saturate to the 32-bit range; only an infinity can leave it)\n"
        "\tlocal Sx:4 = float2float(Sm16);\n"
        + S32.format(x="Sx"),
    ),
    (
        "\tbuild roundMode;\n\tSd = trunc(Sm);#VectorFloatToSigned(Sm16,roundMode);",
        "\tbuild roundMode;\n"
        "\t# Fission: FPToFixed (signed: NaN -> 0, saturate to the 32-bit range)\n"
        + S32.format(x="Sm"),
    ),
]


def apply(path, pairs):
    text = open(path, encoding="utf-8").read()
    for old, new in pairs:
        if new in text and old not in text:
            continue
        assert text.count(old) == 1, f"{path}: expected 1 of {old[:50]!r}, got {text.count(old)}"
        text = text.replace(old, new, 1)
    open(path, "w", encoding="utf-8", newline="\n").write(text)


def main():
    v8, neon = sys.argv[1:3]
    apply(v8, V8)
    apply(neon, NEON)
    print("applied")


if __name__ == "__main__":
    main()
