"""Scalar LoongArch instructions that computed something else, or nothing."""
import re

EXTREMA = (("fmax", "numberMaximum"), ("fmin", "numberMinimum"), ("fmaxa", "magnitudeMaximum"), ("fmina", "magnitudeMinimum"))
FORMATS = (("s", "f", "Single", 4, "loongarch_float.sinc"), ("d", "d", "Double", 8, "loongarch_double.sinc"))


def with_body(text, name, body):
    pattern = rf"^(:{re.escape(name)} [^{{]*\{{\n)[^}}]*\}}"
    text, count = re.subn(pattern, lambda m: f"{m[1]}\t{body}\n}}", text, flags=re.M)
    assert count == 1, (name, count)
    return text


def edit(path, change):
    path.write_text(change(path.read_text()))


def floats(directory):
    for x, r, kind, n, file in FORMATS:
        def change(text):
            for name, macro in EXTREMA:
                text = with_body(text, f"{name}.{x}", f"local r:{n} = 0; {macro}{kind}(r, {r}rJ, {r}rK); {r}rD = r;")
            for name, macro in (("fclass", "floatClass"), ("flogb", "floatExponent")):
                text = with_body(text, f"{name}.{x}", f"local r:{n} = 0; {macro}{kind}(r, {r}rJ); {r}rD = r;")
            # Less or greater: false for unordered operands
            p = "D" if x == "d" else "F"
            old = f'"ne"   is ccf=0x8 & {"dSNaN" if x == "d" else "SNaN"} {{ {p}CMPR = {p}CMP1 f!= {p}CMP2; }}'
            assert text.count(old) == 1, old
            return text.replace(old, old.replace(f"{p}CMP1 f!= {p}CMP2", f"({p}CMP1 f< {p}CMP2) || ({p}CMP2 f< {p}CMP1)"))
        edit(directory / file, change)


def integers(directory):
    edit(directory / "loongarch_float.sinc", lambda t: with_body(t, "movcf2gr", "RD = zext(fccJ & 1);"))
    path = directory / "loongarch64_instructions.sinc"
    text = path.read_text()
    start = text.index(":ldle.d ")
    old, new = "RD = sext(*[ram]:1 vaddr);", "RD = *[ram]:8 vaddr;"
    at = text.index(old, start)
    assert at < text.index("}", start)
    path.write_text(text[:at] + new + text[at + len(old):])


FAMILIES = (floats, integers)
