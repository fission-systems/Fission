"""Vector string instructions of s390x (chapter 23 of the Principles of Operation)."""
from itertools import product

from s390x_bodies import condition, lane

ELEMENTS = (("b", 1), ("h", 2), ("f", 4))
# The byte index of the leftmost true element, 16 for none
INDEX = "lzcount({mask}) >> 3"


def index_of(name, mask):
    return f"local {name}:8 = {INDEX.format(mask=mask)};"


def found(zero):
    """The condition code of a search, from the index `hit` of an element found and `end` of a zero one."""
    if not zero:
        return condition(one="hit != 16", three="hit == 16")
    return condition("(end != 16) && (end <= hit)", "(hit != 16) && (end == 16)", "(hit < end) && (end != 16)", "(hit == 16) && (end == 16)")


def least(zero):
    return "local at:8 = hit; if (hit <= end) goto <done>; at = end; <done> D = zext(at) << 64;" if zero else "D = zext(hit) << 64;"


def zeros(n, zero):
    return f"local zero:16 = {lane('eq', 'a', '0:16', n=n)}; {index_of('end', 'zero')}" if zero else ""


def variants(name, x):
    """The mnemonics with a zero search and with a condition code."""
    return ((f"{name}{z}{x}{s}", z, s) for z, s in product(("", "z"), ("", "s")))


def compared(zero):
    """The condition code of a search for an unequal element: everything left of it is equal, so it orders the whole."""
    nul, first = ("end < hit", "(end >= hit) && ") if zero else ("0", "")
    return condition(nul, f"{first}(a < b)", f"{first}(a > b)", f"{first}(hit == 16)")


def find_element(spec):
    for (x, n), (name, inverted) in product(ELEMENTS, (("vfee", ""), ("vfene", "~"))):
        for mnemonic, zero, code in variants(name, x):
            body = f"local a:16 = A; local b:16 = B; local mask:16 = {inverted}{lane('eq', 'a', 'b', n=n)}; {index_of('hit', 'mask')} {zeros(n, zero)}"
            condition_code = compared(zero) if inverted else found(zero)
            spec.add(mnemonic, " ".join([body, condition_code if code else "", least(zero)]))


def flags(zero, code):
    """The invert-result and result-type flags, from the operand that a mnemonic has for the rest of its mask."""
    if not code:
        return "local m:1 = c_x20_23; local inverted:1 = (m >> 3) & 1; local whole:1 = (m >> 2) & 1;"
    field, shift = ("c_x22_23", 0) if zero else ("c_x21_23", 1)
    return f"local m:1 = {field}; m = m >> {shift}; local inverted:1 = (m >> 1) & 1; local whole:1 = m & 1;"


def search(n, zero, code):
    """The result and the code of a search whose true elements are `mask`."""
    index = least(zero).replace("D = zext(at) << 64;", "").replace("D = zext(hit) << 64;", "local at:8 = hit;")
    return f"""{flags(zero, code)} mask = mask ^ -zext(inverted); {index_of('hit', 'mask')} {zeros(n, zero)} {found(zero) if code else ''}
        {index} D = (mask & -zext(whole)) | ((zext(at) << 64) & -zext(!whole));"""


def find_any(spec):
    for x, n in ELEMENTS:
        tests = " ".join(f"local b_{i}:{n} = b({i * n}); mask = mask | {lane('eq', 'a', lane('splat', f'b_{i}', n=n), n=n)};" for i in range(16 // n))
        for mnemonic, zero, code in variants("vfae", x):
            spec.add(mnemonic, f"local a:16 = A; local b:16 = B; local mask:16 = 0; {tests} {search(n, zero, code)}")


def ranges(n):
    """Every element against the ranges: a pair of limits in B, whose controls (=, <, >) are in C."""
    lines = []
    for i in range(16 // n):
        lines.append(f"""local b_{i}:{n} = b({i * n}); local limit_{i}:16 = {lane('splat', f'b_{i}', n=n)}; local c_{i}:1 = c({i * n + n - 1});
            local in_{i}:16 = ({lane('eq', 'a', f'limit_{i}', n=n)} & -zext(c_{i} >> 7))
                | ({lane('lt_u', 'a', f'limit_{i}', n=n)} & -zext((c_{i} >> 6) & 1))
                | ({lane('lt_u', f'limit_{i}', 'a', n=n)} & -zext((c_{i} >> 5) & 1));""")
        if i % 2:
            lines.append(f"mask = mask | (in_{i} & in_{i - 1});")
    return " ".join(lines)


def range_compare(spec):
    for x, n in ELEMENTS:
        for mnemonic, zero, code in variants("vstrc", x):
            spec.add(mnemonic, f"local a:16 = A; local b:16 = B; local c:16 = C; local mask:16 = 0; {ranges(n)} {search(n, zero, code)}")


def isolate(spec):
    for x, n in ELEMENTS:
        body = f"local a:16 = A; {zeros(n, True)} local rest:16 = ~0; D = a & ~(rest >> (end << 3));"
        spec.add(f"vistr{x}", body)
        spec.add(f"vistr{x}s", body + condition("end != 16", three="end == 16"))


def substring(n, zero):
    """Figures 23-2 and 23-3: the leftmost place where the substring matches, wholly or as far as the vector goes."""
    start = "local a:16 = A; local b:16 = B; local c:16 = C; local length:1 = c(8); local len:8 = zext(length); local end:8 = 16;"
    if zero:
        start += f"""local bz:16 = {lane('eq', 'b', '0:16', n=n)}; {index_of('own', 'bz')} if (len <= own) goto <kept>; len = own; <kept>
            local az:16 = {lane('eq', 'a', '0:16', n=n)}; end = lzcount(az) >> 3;"""
    start += "local ones:16 = ~0; local used:16 = ~(ones >> (len << 3)); local matches:2 = 0; local differs:16; local fits:1;"
    steps = [f"""differs = ((a << {8 * k}) ^ b) & used & (ones << {8 * k}); fits = (end == 16) | (({k} + len) <= end);
        matches = matches | (zext((differs == 0) & fits) << {15 - k});""" for k in range(0, 16, n)]
    code = condition("(at == 16) && (end == 16)", "(at == 16) && (end != 16)", "(at != 16) && ((at + len) <= 16)", "(at != 16) && ((at + len) > 16)")
    return f"{start} {' '.join(steps)} local at:8 = lzcount(matches); {code} D = zext(at) << 64;"


def string_search(spec):
    for x, n in ELEMENTS:
        spec.add(f"vstrs{x}", substring(n, False))
        spec.add(f"vstrsz{x}", substring(n, True))


STRING = (find_element, find_any, range_compare, isolate, string_search)
