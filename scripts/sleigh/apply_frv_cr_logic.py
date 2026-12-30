#!/usr/bin/env python3
"""FR-V condition-register logic computes in p-code instead of a user operation.

A CC register holds 2 (false) or 3 (true); 0 and 1 are undefined. The nine operations andcr,
orcr, xorcr, nandcr, norcr, andncr, orncr, nandncr and norncr follow the truth tables of the
GNU sim (binutils-gdb sim/frv/frv.c, `cr_logic`; read for behaviour only), which are not the
two-valued ones: several leave the result undefined unless one operand is a given value. An
undefined result is written as 0. Each operation is `defined` and `value` over d = v >> 1 and
t = d & v. GCC -O2 emits andncr and refused to run.

Usage: apply_frv_cr_logic.py frv.slaspec   (in place; idempotent)
After it, recompile frv.slaspec and refresh compiled.sha256 and MANIFEST.sha256.json
(specs/README.md, "Changing a spec").
"""
import sys

# name: (defined, value) over di, ti (CRi) and dj, tj (CRj).
OPERATIONS = {
    "andcr": ("ti & dj", "tj"),
    "orcr": ("di | dj", "ti | tj"),
    "xorcr": ("di & (dj | ti)", "ti ^ tj"),
    "nandcr": ("ti & dj", "tj ^ 1"),
    "norcr": ("di | dj", "(ti | tj) ^ 1"),
    "andncr": ("(di ^ ti) & dj", "tj"),
    "orncr": ("di | dj", "(di ^ ti) | tj"),
    "nandncr": ("(di ^ ti) & dj", "tj ^ 1"),
    "norncr": ("di | dj", "((di ^ ti) | tj) ^ 1"),
}


def rewrite(text):
    for name, (defined, value) in OPERATIONS.items():
        old = "{ frv_%s(f_cri, f_crj, f_crk); }" % name
        new = (
            "{ local di:1 = (f_cri >> 1) & 1; local ti:1 = di & f_cri; "
            "local dj:1 = (f_crj >> 1) & 1; local tj:1 = dj & f_crj; "
            "local d:1 = %s; f_crk = (d << 1) | (d & (%s)); }" % (defined, value)
        )
        start = text.index("\n:%s^o_pack " % name) + 1
        end = text.index("\n", start)
        line = text[start:end]
        assert (old in line) != (new in line), "%s: unexpected body" % name
        text = text[:start] + line.replace(old, new) + text[end:]
    return text


if __name__ == "__main__":
    path = sys.argv[1]
    with open(path, newline="") as f:
        text = f.read()
    with open(path, "w", newline="") as f:
        f.write(rewrite(text))
