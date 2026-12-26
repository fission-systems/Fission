#!/usr/bin/env python3
"""Hexagon circular addressing (CS0/CS1) and the predicate of `decbin`.

Hexagon V68 Programmer's Reference Manual:

- Circular addressing with `Mu` uses the start register `CSu` (CS0 with M0, CS1 with M1) when
  the K field of Mu is zero. `circularAdd` was given only the pointer, the increment and Mu, so
  the start of the buffer was lost. It is now `circularAdd(Rx, inc, Mu, CSu)`.
- With `Rx++I:circ(Mu)` the increment is I = Mu[31:28]:Mu[23:17], an 11-bit signed number scaled
  by the access size. It was assembled in one byte, which dropped the high bits, the sign and the
  scale. It is now a signed 32-bit value shifted by the access size.
- `decbin` (S2_decbin) writes the decoded bit to P0 as well as the pair Rdd. Only Rdd was
  written. P0 is now `decbinPredicate(Rss, Rtt)`, ANDed into P0.new as every predicate write of
  a packet is.

Usage: apply_hexagon_circular_and_decbin.py hexagon.sinc hexagon.slaspec   (edited in place;
idempotent)
After it, recompile the Hexagon slaspec and refresh compiled.sha256 and MANIFEST.sha256.json
(specs/README.md, "Changing a spec").
"""
import re
import sys

CIRCULAR = ("LdAddrAIS4CircMuC9", "LdAddrAIICircMuC9", "StAddrAIS4CircMuC10", "StAddrAIICircMuC10")
# Access-size suffix of the `++I` wrappers and the shift it scales I by.
ACCESS_SHIFT = {"d": 3, "w": 2, "h": 1, "b": 0}


def replace(text, old, new, count):
    found = text.count(old)
    assert found == count, "%r: %d matches, expected %d" % (old, found, count)
    return text.replace(old, new)


def circular(text):
    if "circularAdd(rx5, inc:1, mu, csmu)" in text:
        return text
    # The constructors name the start register.
    head = re.compile(
        r"^((?:%s): [^\n]*& rx5 & rx5_ & mu)\b" % "|".join(CIRCULAR), re.M
    )
    text, count = head.subn(r"\1 & csmu", text)
    assert count == 8, "%d circular constructors" % count
    text = replace(
        text, "circularAdd(rx5, inc:1, mu);", "circularAdd(rx5, inc:1, mu, csmu);", 4
    )
    # `++I`: the whole increment, signed and scaled. The shift is a subtable over the context
    # the wrapper sets: a disassembly-action operand would have to be displayed.
    text, count = re.subn(
        r"^((?:LdAddrAIICircMuC9|StAddrAIICircMuC10): [^\n]*?) \{\n"
        r"\tlocal i = \(mu\[28,4\] << 7\) \| mu\[17,7\]; [^\n]*\n"
        r"\ttmp:4 = circularAdd\(rx5, i, mu\);\n",
        r"\1 & CircIScale {\n"
        r"\t# Fission: I is Mu[31:28]:Mu[23:17], signed, scaled by the access size (V68 PRM,\n"
        r"\t# circular addressing with an I register)\n"
        r"\tlocal i:4 = (mu s>> 21) & 0xffffff80;\n"
        r"\ti = (i | zext(mu[17,7])) << CircIScale;\n"
        r"\ttmp:4 = circularAdd(rx5, i, mu, csmu);\n",
        text,
        flags=re.M,
    )
    assert count == 4, "%d ++I constructors" % count
    anchor = "# Class-9 Load Memory: Rx++I:circ(Mu)"
    scales = "".join("CircIScale: is shift=%d { export %d:4; }\n" % (n, n) for n in range(4))
    text = replace(
        text,
        anchor,
        "# Fission: log2 of the access size, which scales the I of `++I:circ(Mu)`.\n" + scales + "\n" + anchor,
        1,
    )
    for base in ("LdMemAIICircMuC9", "StMemAIICircMuC10"):
        address = base.replace("Mem", "Addr")
        for suffix, shift in ACCESS_SHIFT.items():
            name = base + suffix
            old = "%s: %s\tis %s { " % (name, address, address)
            new = "%s: %s\tis %s [ shift = %d; ] { " % (name, address, address, shift)
            text = replace(text, old, new, 1)
    return text


def decbin(text):
    if "define pcodeop decbinPredicate;" in text:
        return text
    text = replace(
        text,
        "define pcodeop decbin;\n",
        "define pcodeop decbin;\ndefine pcodeop decbinPredicate;\n",
        1,
    )
    text = replace(
        text,
        "& Rdd5 & rss5 & rtt5 & $(END_PACKET) {\n\tRdd5 = decbin(rss5, rtt5);\n",
        "& Rdd5 & rss5 & rtt5 & P0dest & $(END_PACKET) {\n"
        "\tRdd5 = decbin(rss5, rtt5);\n"
        "\t# Fission: P0 is the decoded bit (V68 PRM, decbin); predicate writes are ANDed\n"
        "\tlocal bit:1 = decbinPredicate(rss5, rtt5);\n"
        "\tP0dest = P0dest & bit;\n",
        1,
    )
    return text


def start_register_field(text):
    if "csmu" in text:
        return text
    mu = "  mu\t\t\t= (13,13)  # M0/M1 reg\n"
    text = replace(text, mu, mu + "  csmu\t\t\t= (13,13)  # CS0/CS1, paired with mu\n", 1)
    attach = "attach variables [ mu ] [ M0 M1 ];\n"
    return replace(text, attach, attach + "attach variables [ csmu ] [ CS0 CS1 ];\n", 1)


def rewrite(path, *steps):
    with open(path, newline="") as f:
        text = f.read()
    for step in steps:
        text = step(text)
    with open(path, "w", newline="") as f:
        f.write(text)


if __name__ == "__main__":
    sinc, slaspec = sys.argv[1:3]
    rewrite(sinc, circular, decbin)
    rewrite(slaspec, start_register_field)
