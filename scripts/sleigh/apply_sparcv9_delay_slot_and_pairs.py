#!/usr/bin/env python3
"""Fix six SPARC V9 lifts whose p-code gives another result than the manual.

The SPARC Architecture Manual, Version 9 (SAV09R1459912):

- A.3 `BPr`, A.6 `Bicc`, A.7 `BPcc`: the branch tests the register or the condition codes as
  they are before the delay instruction runs. The non-annulled `brz`..`brgez` tested RS1
  after `delayslot(1)`, so `brz %o0, L; mov 1, %o0` never branched. The `cs`, `neg` and
  `vs` conditions exported the flag register itself, which the branch then read after a
  flag-setting delay instruction; the other conditions already export a temporary.
- A.9 `CASA`/`CASXA`: ASI 0x80 (`ASI_PRIMARY`, what `cas` and `casx` assemble to) is the
  plain address space, so the address is RS1. Upstream added the user op `segment(0x80)`,
  which has no value. Other ASIs and the `%asi` form still go through `segment`.
- A.18 `FdTOi` writes a single-precision register and `FsTOx` a double-precision one;
  upstream had the two destinations swapped.
- A.27/A.28 `LDD`/`LDDA` and A.52/A.53 `STD`/`STDA`: the doubleword is two 32-bit words in
  an even/odd register pair, the even register taking the word at the lower address,
  zero-extended. SparcV9_64 moved all 64 bits through the even register, and
  `clrd` (`std %g0`) stored 0 for the odd half instead of %g1. SparcV9_32 did the same in
  `ldda`/`stda` only (4 bytes instead of 8).

Usage: apply_sparcv9_delay_slot_and_pairs.py SparcV9.sinc   (in place; idempotent)
"""
import re
import sys

MARK = "# Fission: the branch condition is read before the delay slot"

BR = re.compile(
    r"^(:br\w+\^predict RS1,d16off +is op=0 & a=0 [^{\n]*)"
    r"\{ delayslot\(1\); if \((RS1 [^)]*)\) +goto d16off;\}$",
    re.M,
)
FLAG = re.compile(r"^((?:m_)?[ix]cc: \"(?:cs|neg|vs)\" +is \w+=0x\d) \{ export ([ix]_[cnv]f); \}$", re.M)

REPLACEMENTS = [
    (
        "\trd_d     = (25,29)\n",
        "\trd_d     = (25,29)\n\trd_odd   = (25,29)\n",
    ),
    (
        "attach variables [ fccn fccn2 fccn_4 ] [ fcc0 fcc1 fcc2 fcc3 ];\n",
        "# the odd register of the pair ldd, ldda, std and stda name by its even one\n"
        "attach variables [ rd_odd ] [\n"
        "                                  g1 _ g3 _ g5 _ g7 _\n"
        "                                  o1 _ o3 _ o5 _ o7 _\n"
        "                                  l1 _ l3 _ l5 _ l7 _\n"
        "                                  i1 _ i3 _ i5 _ i7 _\n"
        "                                  ];\n\n"
        "attach variables [ fccn fccn2 fccn_4 ] [ fcc0 fcc1 fcc2 fcc3 ];\n",
    ),
    (
        ":ldd ea,RD                           is op=3 & RD & op3=0x03 & ea { RD = *:$(SIZE) ea; }\n",
        ":ldd ea,RD                           is op=3 & RD & rd_odd & op3=0x03 & ea\n"
        "{\n\tlocal pair:8 = *:8 ea;\n\tRD = pair >> 32;\n\trd_odd = pair & 0xffffffff;\n}\n",
    ),
    (
        ":ldda ea_alt,RD                      is op=3 & RD & op3=0x13 & ea_alt  { RD = *:$(SIZE) ea_alt; }\n",
        '@if SIZE=="8"\n'
        ":ldda ea_alt,RD                      is op=3 & RD & rd_odd & op3=0x13 & ea_alt\n"
        "{\n\tlocal pair:8 = *:8 ea_alt;\n\tRD = pair >> 32;\n\trd_odd = pair & 0xffffffff;\n}\n"
        "@else\n"
        ":ldda ea_alt,RD                      is op=3 & RD & rd_d & op3=0x13 & ea_alt  { rd_d = *:8 ea_alt; }\n"
        "@endif\n",
    ),
    (
        ":std RD,ea                           is op=3 & RD & op3=0x07 & ea { *ea = RD; }\n",
        ":std RD,ea                           is op=3 & RD & rd_odd & op3=0x07 & ea"
        " { *:8 ea = (RD << 32) | (rd_odd & 0xffffffff); }\n",
    ),
    (
        ":clrd ea                             is op=3 & rd=0 & op3=0x07 & ea { *ea = 0:8; }\n",
        ":clrd ea                             is op=3 & rd=0 & op3=0x07 & ea { *:8 ea = zext(g1:4); }\n",
    ),
    (
        ":stda RD,ea_alt                      is op=3 & RD & op3=0x17 & ea_alt { *ea_alt = RD; } \n",
        '@if SIZE=="8"\n'
        ":stda RD,ea_alt                      is op=3 & RD & rd_odd & op3=0x17 & ea_alt"
        " { *:8 ea_alt = (RD << 32) | (rd_odd & 0xffffffff); }\n"
        "@else\n"
        ":stda RD,ea_alt                      is op=3 & RD & rd_d & op3=0x17 & ea_alt { *:8 ea_alt = rd_d; }\n"
        "@endif\n",
    ),
    (
        "casa_ea: [RS1]%ASI     is i=1 & RS1 & ASI     {",
        "# ASI_PRIMARY, the ASI of `cas` and `casx`: no segment\n"
        "casa_ea: [RS1]\"0x80\"   is i=0 & RS1 & imm_asi=0x80 { export RS1; }\n"
        "casa_ea: [RS1]%ASI     is i=1 & RS1 & ASI     {",
    ),
    (
        ":fdtoi  fdrs2,fdrd                   is op=0x2 & fdrd & op3=0x34 & opf=0xd2 & fdrs2 { fdrd = trunc(fdrs2); }\n",
        ":fdtoi  fdrs2,fsrd                   is op=0x2 & fsrd & op3=0x34 & opf=0xd2 & fdrs2 { fsrd = trunc(fdrs2); }\n",
    ),
    (
        ":fstox  fsrs2,fsrd                   is op=0x2 & fsrd & op3=0x34 & opf=0x81 & fsrs2 { fsrd = trunc(fsrs2); }\n",
        ":fstox  fsrs2,fdrd                   is op=0x2 & fdrd & op3=0x34 & opf=0x81 & fsrs2 { fdrd = trunc(fsrs2); }\n",
    ),
]


def main():
    path = sys.argv[1]
    text = open(path, encoding="utf-8", newline="").read()
    if MARK in text:
        assert all(new in text for _, new in REPLACEMENTS), "partly applied"
        print("already applied")
        return
    text, n = BR.subn(r"\1{ local taken:1 = (\2); delayslot(1); if (taken) goto d16off;}", text)
    assert n == 6, n
    text, n = FLAG.subn(r"\1 { tmp:1=\2; export tmp; }", text)
    assert n == 12, n
    first = ":brz^predict RS1,d16off "
    assert text.count(first) == 1
    text = text.replace(first, MARK + "\n" + first)
    for old, new in REPLACEMENTS:
        assert text.count(old) == 1, (text.count(old), old)
        text = text.replace(old, new)
    open(path, "w", encoding="utf-8", newline="").write(text)
    print("applied")


if __name__ == "__main__":
    main()
