#!/usr/bin/env python3
"""PowerPC 4xx/440 16x16 multiply and multiply-accumulate instructions.

PPC440 processor user's manual, "Integer Multiply-Accumulate" and "Multiply Halfword":
- mullhw, mulhhw and mulchw multiply the low halves, the high halves, or the low half of rA by
  the high half of rB, signed or unsigned, into rD.
- macchw, machhw and maclhw add such a product to rD: modulo (`w`, `wu`), saturating signed
  (`ws`) or saturating unsigned (`wsu`). The nmac forms subtract it, modulo or saturating signed.
- The `o` forms set XER[OV] when the accumulation does not fit, and XER[SO] with it.

All of them were opaque user operations.

Usage: apply_ppc_halfword_multiply.py mulhwInstructions.sinc   (in place; idempotent)
After it, recompile the PowerPC slaspecs and refresh compiled.sha256 and MANIFEST.sha256.json
(specs/README.md, "Changing a spec").
"""
import re
import sys

# pair -> (half of rA, half of rB), 0 the low one and 2 the high one.
PAIRS = {"chw": (0, 2), "hhw": (2, 2), "lhw": (0, 0)}


def product(pair, unsigned):
    a, b = PAIRS[pair]
    extend = "zext" if unsigned else "sext"
    part = lambda offset: ":2" if offset == 0 else "(2)"
    return [
        "local ra:4 = ra_in;",
        "local rb:4 = rb_in;",
        "local x:2 = ra%s;" % part(a),
        "local y:2 = rb%s;" % part(b),
        "local prod:4 = %s(x) * %s(y);" % (extend, extend),
    ]


def body(operation):
    """The p-code of one operation: `res` from `acc`, `ra_in`, `rb_in`; `ovf` on overflow."""
    match = re.fullmatch(r"(mul|mac|nmac)(chw|hhw|lhw|llw)(s|su|u)?", operation)
    assert match, operation
    kind, pair, mode = match.groups()
    pair = "lhw" if pair == "llw" else pair
    mode = mode or ""
    out = product(pair, mode in ("u", "su"))
    if kind == "mul":
        return out + ["res = prod;", "ovf = 0;"]
    sign = "-" if kind == "nmac" else "+"
    extend = "zext" if mode in ("u", "su") else "sext"
    # `res` is the 32-bit sum, so a modulo form reads as plain 32-bit arithmetic; only the
    # overflow and saturation tests need the exact 64-bit value.
    out += ["res = acc %s prod;" % sign,
            "local wide:8 = %s(acc) %s %s(prod);" % (extend, sign, extend)]
    if mode in ("u", "su"):
        out += ["ovf = wide > 0xffffffff;"]
        if mode == "su":
            out += ["local keep:4 = 0 - zext(ovf);", "res = res | keep;"]
        return out
    out += ["ovf = wide != sext(res);"]
    if mode == "s":
        out += ["if (ovf == 0) goto <done>;",
                "res = 0x7fffffff;",
                "if (wide s>= 0) goto <done>;",
                "res = 0x80000000;",
                "<done>"]
    return out


def macro(operation):
    lines = body(operation)
    text = "macro %s_op(res, acc, ra_in, rb_in, ovf) {\n" % operation
    return text + "".join("\t%s\n" % line for line in lines) + "}\n"


def rewrite(text):
    if "_op(res, acc" in text:
        return text
    operations = []
    pattern = re.compile(r"^(:(\w+)\.? D,A,B[^\n]*)\n\{\n(.*?)\n\}\n?", re.M | re.S)

    def constructor(match):
        head, inner = match.group(1), match.group(3)
        call = re.search(r"D = (\w+)\((?:D, )?A, B\);", inner)
        assert call, head
        operation = call.group(1)
        if operation not in operations:
            operations.append(operation)
        out = ["local res:4 = 0;", "local ovf:1 = 0;", "local acc:4 = D:4;",
               "local ra:4 = A:4;", "local rb:4 = B:4;",
               "%s_op(res, acc, ra, rb, ovf);" % operation]
        if "xer_mac_update" in inner:
            out += ["xer_ov = ovf;", "xer_so = xer_so | ovf;"]
        text = "".join("\t%s\n" % line for line in out)
        text += ('@if REGISTER_SIZE == "4"\n\tD = res;\n@else\n\tD = zext(res);\n@endif\n')
        if "cr0flags" in inner:
            text += "\tcr0flags(D);\n"
        return "%s\n{\n%s}\n" % (head, text)

    text, count = pattern.subn(constructor, text)
    assert count == len(re.findall(r"^:", text, re.M)) and count, count
    assert "(D, A, B)" not in text and "(A, B)" not in text
    return "".join(macro(name) for name in operations) + "\n" + text


if __name__ == "__main__":
    path = sys.argv[1]
    with open(path, newline="") as f:
        text = f.read()
    text = rewrite(text)
    with open(path, "w", newline="") as f:
        f.write(text)
