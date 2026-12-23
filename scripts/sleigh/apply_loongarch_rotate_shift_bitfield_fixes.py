#!/usr/bin/env python3
"""Fix LoongArch SLEIGH rotate, 64-bit immediate shift, and bstrins bugs.

Upstream Ghidra 12.2 LoongArch SLEIGH defects (LoongArch Reference Manual Vol. 1 v1.10,
2.2.2.1-2.2.2.4 and 2.2.3.8; checked with Fission's emulator on raw blobs):
1. rotr.w / rotri.w / rotr.d / rotri.d used arithmetic right shift (`s>>`) and integer
   addition (`+`) instead of logical right shift (`>>`) and bitwise OR (`|`), corrupting
   negative (MSB=1) operands (e.g. `rotri.w(-1, 25)` produced `0xffffff7f` instead of `0xffffffff`).
2. slli.d / srai.d / srli.d masked the 6-bit shift immediate `imm10_6` with `& 0x1f`
   instead of `& 0x3f`, breaking shifts in `32..=63`.
3. bstrins.w / bstrins.d extracted `[msb:lsb]` from RJ and wrote RD[len-1:0] (a copy-paste
   of bstrpick) instead of inserting the low `len` bits of RJ into `RD[msb:lsb]`.

Usage: apply_loongarch_rotate_shift_bitfield_fixes.py LANG_DIR
It is idempotent.
"""
import pathlib
import sys

LOONG32_PATCHES = [
    (
        """:rotr.w  RD, RJ32src, RK32src  is op15_31=0x36 & RD & RJ32src & RK32src {
\tlocal shift:1 = RK32src(0) & 0x1f;
\tlocal tmp1:4 = RJ32src s>> shift;
\tlocal tmp2:4 = RJ32src << (32 - shift);
\tlocal result = tmp1 + tmp2;""",
        """:rotr.w  RD, RJ32src, RK32src  is op15_31=0x36 & RD & RJ32src & RK32src {
\tlocal shift:1 = RK32src(0) & 0x1f;
\tlocal tmp1:4 = RJ32src >> shift;
\tlocal tmp2:4 = RJ32src << (32 - shift);
\tlocal result:4 = tmp1 | tmp2;""",
    ),
    (
        """:rotri.w  RD, RJ32src, imm10_5 is op15_31=0x99 & RD & RJ32src & imm10_5 {
\tlocal shift:1 = imm10_5;
\tlocal tmp1:4 = RJ32src s>> shift;
\tlocal tmp2:4 = RJ32src << (32 - shift);
\tlocal result = tmp1 + tmp2;""",
        """:rotri.w  RD, RJ32src, imm10_5 is op15_31=0x99 & RD & RJ32src & imm10_5 {
\tlocal shift:1 = imm10_5;
\tlocal tmp1:4 = RJ32src >> shift;
\tlocal tmp2:4 = RJ32src << (32 - shift);
\tlocal result:4 = tmp1 | tmp2;""",
    ),
    (
        """:bstrins.w RD, RJ32src, imm16_5, imm10_5  is op21_31=0x3 & op15_15=0x0 & RD & RD32 & RJ32src & imm10_5 & imm16_5 {
\tlocal msb:1 = imm16_5;
\tlocal lsb:1 = imm10_5;
\tlocal len:1 = msb + 1 - lsb;
\tlocal mask:4 = (1 << len) - 1;
\tlocal repl:4 = (RJ32src & (mask << lsb)) >> lsb;
\tRD = sext((RD32 & (~mask)) | repl);
}""",
        """:bstrins.w RD, RJ32src, imm16_5, imm10_5  is op21_31=0x3 & op15_15=0x0 & RD & RD32 & RJ32src & imm10_5 & imm16_5 {
\tlocal msb:1 = imm16_5;
\tlocal lsb:1 = imm10_5;
\tlocal len:1 = msb + 1 - lsb;
\tlocal mask:4 = 0xffffffff:4 >> (32 - len);
\tlocal repl:4 = (RJ32src & mask) << lsb;
\tRD = sext((RD32 & (~(mask << lsb))) | repl);
}""",
    ),
]

LOONG64_PATCHES = [
    (
        """:rotr.d RD, RJsrc, RKsrc              is op15_31=0x37 & RD & RJsrc & RKsrc {
\tlocal shift:1 = RKsrc(0) & 0x3f;
\tlocal tmp1:8 = RJsrc s>> shift;
\tlocal tmp2:8 = RJsrc << (64 - shift);
\tRD = tmp1 + tmp2;
}""",
        """:rotr.d RD, RJsrc, RKsrc              is op15_31=0x37 & RD & RJsrc & RKsrc {
\tlocal shift:1 = RKsrc(0) & 0x3f;
\tlocal tmp1:8 = RJsrc >> shift;
\tlocal tmp2:8 = RJsrc << (64 - shift);
\tRD = tmp1 | tmp2;
}""",
    ),
    (
        """:rotri.d RD, RJsrc, imm10_6           is op16_31=0x4d & RD & RJsrc & imm10_6 {
\tlocal shift:1 = imm10_6 & 0x3f;
\tlocal tmp1:8 = RJsrc s>> shift;
\tlocal tmp2:8 = RJsrc << (64 - shift);
\tRD = tmp1 + tmp2;
}""",
        """:rotri.d RD, RJsrc, imm10_6           is op16_31=0x4d & RD & RJsrc & imm10_6 {
\tlocal shift:1 = imm10_6 & 0x3f;
\tlocal tmp1:8 = RJsrc >> shift;
\tlocal tmp2:8 = RJsrc << (64 - shift);
\tRD = tmp1 | tmp2;
}""",
    ),
    (
        """:slli.d RD, RJsrc, imm10_6            is op16_31=0x41 & RD & RJsrc & imm10_6 {
\tlocal shift:1 = imm10_6 & 0x1f;
\tRD = RJsrc << shift;
}""",
        """:slli.d RD, RJsrc, imm10_6            is op16_31=0x41 & RD & RJsrc & imm10_6 {
\tlocal shift:1 = imm10_6 & 0x3f;
\tRD = RJsrc << shift;
}""",
    ),
    (
        """:srai.d RD, RJsrc, imm10_6            is op16_31=0x49 & RD & RJsrc & imm10_6 {
\tlocal shift:1 = imm10_6 & 0x1f;
\tRD = RJsrc s>> shift;
}""",
        """:srai.d RD, RJsrc, imm10_6            is op16_31=0x49 & RD & RJsrc & imm10_6 {
\tlocal shift:1 = imm10_6 & 0x3f;
\tRD = RJsrc s>> shift;
}""",
    ),
    (
        """:srli.d RD, RJsrc, imm10_6            is op16_31=0x45 & RD & RJsrc & imm10_6 {
\tlocal shift:1 = imm10_6 & 0x1f;
\tRD = RJsrc >> shift;
}""",
        """:srli.d RD, RJsrc, imm10_6            is op16_31=0x45 & RD & RJsrc & imm10_6 {
\tlocal shift:1 = imm10_6 & 0x3f;
\tRD = RJsrc >> shift;
}""",
    ),
    (
        """:bstrins.d RD, RJsrc, imm16_6, imm10_6  is op22_31=0x2 & RD & RJsrc & imm10_6 & imm16_6 {
\tlocal msb:1 = imm16_6;
\tlocal lsb:1 = imm10_6;
\tlocal len:1 = msb + 1 - lsb;
\tlocal mask:8 = (1 << len) - 1;
\tlocal repl:8 = (RJsrc & (mask << lsb)) >> lsb;

\tRD = (RD & (~mask)) | repl;
}""",
        """:bstrins.d RD, RJsrc, imm16_6, imm10_6  is op22_31=0x2 & RD & RJsrc & imm10_6 & imm16_6 {
\tlocal msb:1 = imm16_6;
\tlocal lsb:1 = imm10_6;
\tlocal len:1 = msb + 1 - lsb;
\tlocal mask:8 = 0xffffffffffffffff:8 >> (64 - len);
\tlocal repl:8 = (RJsrc & mask) << lsb;

\tRD = (RD & (~(mask << lsb))) | repl;
}""",
    ),
]


def apply_patches(path: pathlib.Path, patches: list[tuple[str, str]]) -> str:
    text = path.read_text()
    applied = 0
    for old, new in patches:
        if new in text:
            continue
        assert old in text, f"missing expected hunk in {path}:\n{old}"
        assert text.count(old) == 1, f"multiple matches in {path}"
        text = text.replace(old, new, 1)
        applied += 1
    if applied:
        path.write_text(text)
        return f"{path.name}: applied {applied} hunks"
    return f"{path.name}: already applied"


def main() -> None:
    lang_dir = pathlib.Path(sys.argv[1])
    print(apply_patches(lang_dir / "loongarch32_instructions.sinc", LOONG32_PATCHES))
    print(apply_patches(lang_dir / "loongarch64_instructions.sinc", LOONG64_PATCHES))


if __name__ == "__main__":
    main()
