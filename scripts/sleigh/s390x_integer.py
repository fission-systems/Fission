"""Vector integer instructions of s390x in the lane operations of ADR 0036."""
from itertools import product

from s390x_bodies import LANE, condition, lane




def lanes(letters):
    return ((x, LANE[x]) for x in letters)


def arithmetic(spec):
    for x, n in lanes("bhfg"):
        top = 8 * n - 1
        spec.add(f"va{x}", f"D = {lane('add', 'A', 'B', n=n)};")
        spec.add(f"vs{x}", f"D = {lane('sub', 'A', 'B', n=n)};")
        for sign, op in (("", "s"), ("l", "u")):
            spec.add(f"vmx{sign}{x}", f"D = {lane('max_' + op, 'A', 'B', n=n)};")
            spec.add(f"vmn{sign}{x}", f"D = {lane('min_' + op, 'A', 'B', n=n)};")
            shift = lane(f"shr_{op}", "(A ^ B)", "1:1", n=n)
            spec.add(f"vavg{sign}{x}", f"local half:16 = {shift}; D = {lane('sub', '(A | B)', 'half', n=n)};")
        spec.add(f"vacc{x}", f"local sum:16 = {lane('add', 'A', 'B', n=n)}; local carried:16 = {lane('lt_u', 'sum', 'A', n=n)}; "
                             f"D = {lane('shr_u', 'carried', f'{top}:1', n=n)};")
        spec.add(f"vscbi{x}", f"local borrowed:16 = {lane('lt_u', 'A', 'B', n=n)}; D = {lane('shr_u', '(~borrowed)', f'{top}:1', n=n)};")


def quadword(spec):
    spec.add("vaccq", "D = zext(carry(A, B));")
    spec.add("vscbiq", "D = zext(A >= B);")
    for name, operand in (("vac", "B"), ("vsb", "~B")):
        start = f"local other:16 = {operand}; local in:16 = C & 1; local sum:16 = A + other;"
        carry = "vacccq" if name == "vac" else "vsbcbiq"
        spec.add("vacq" if name == "vac" else "vsbiq", f"{start} D = sum + in;")
        spec.add(carry, f"{start} D = zext(carry(A, other) | carry(sum, in));")


def comparisons(spec):
    tests = {"vceq": ("eq", "A", "B"), "vch": ("lt_s", "B", "A"), "vchl": ("lt_u", "B", "A")}
    code = condition("all == ~0", "(all != 0) && (all != ~0)", three="all == 0")
    for (name, test), (x, n) in product(tests.items(), lanes("bhfg")):
        spec.add(f"{name}{x}", f"D = {lane(*test, n=n)};")
        spec.add(f"{name}{x}s", f"local all:16 = {lane(*test, n=n)}; D = all; {code}")
    for x, n in lanes("bhfg"):
        for name, macro in (("vec", "ccCmpS"), ("vecl", "ccCmpU")):
            # Element 7, 3, 1 or 0: the lowest of the left doubleword
            spec.add(f"{name}{x}", f"local a:16 = D; local b:16 = A; local x:{n} = a(8); local y:{n} = b(8); {macro}(x, y);")
    spec.add("vtm", "local tested:16 = D & A; local mask:16 = A; "
             + condition("tested == 0", "(tested != 0) && (tested != mask)", three="(tested != 0) && (tested == mask)"))


def parts(value, n, signed):
    """The even (left) and the odd elements of `value`, widened in place."""
    wide, bits = 2 * n, f"{8 * n}:1"
    op = "shr_s" if signed else "shr_u"
    return lane(op, value, bits, n=wide), lane(op, lane("shl", value, bits, n=wide), bits, n=wide)


def multiplication(spec):
    for (x, n), sign in product(lanes("bhf"), ("", "l")):
        wide = 2 * n
        start = []
        for name, value in (("a", "A"), ("b", "B")):
            even, odd = parts(value, n, not sign)
            start.append(f"local {name}e:16 = {even}; local {name}o:16 = {odd};")
        start += [f"local e:16 = {lane('mul', 'ae', 'be', n=wide)};", f"local o:16 = {lane('mul', 'ao', 'bo', n=wide)};"]
        start = " ".join(start)
        ce, co = parts("C", n, not sign)
        summed = f"e = {lane('add', 'e', ce, n=wide)}; o = {lane('add', 'o', co, n=wide)};"
        bits = f"{8 * n}:1"
        high = f"local high:16 = {lane('shr_u', 'e', bits, n=wide)}; D = {lane('shl', 'high', bits, n=wide)} | {lane('shr_u', 'o', bits, n=wide)};"
        spec.add(f"vm{sign}h{x}", f"{start} {high}")
        spec.add(f"vma{sign}h{x}", f"{start} {summed} {high}")
        for half in "eo":
            spec.add(f"vm{sign}{half}{x}", f"{start} D = {half};")
            spec.add(f"vma{sign}{half}{x}", f"{start} D = {lane('add', half, 'C', n=wide)};")
    for name, n in (("b", 1), ("hw", 2), ("f", 4)):
        spec.add(f"vml{name}", f"D = {lane('mul', 'A', 'B', n=n)};")
        spec.add(f"vmal{name}", f"local product:16 = {lane('mul', 'A', 'B', n=n)}; D = {lane('add', 'product', 'C', n=n)};")
    spec.add("vmslg", """local m:1 = c_x20_23; local double_e:1 = (m >> 3) & 1; local double_o:1 = (m >> 2) & 1;
        local a:16 = A; local b:16 = B; local ae:8 = a(8); local be:8 = b(8); local ao:8 = a:8; local bo:8 = b:8;
        local e:16 = zext(ae) * zext(be); local o:16 = zext(ao) * zext(bo); D = (e << double_e) + (o << double_o) + C;""")


def galois(spec):
    for x, n in lanes("bhfg"):
        wide, products = 2 * n, []
        lines = ["local a:16 = A; local b:16 = B;"]
        for i in range(16 // n):
            lines.append(f"local a_{i}:{n} = a({i * n}); local b_{i}:{n} = b({i * n}); local p_{i}:{wide} = carryless_multiply(a_{i}, b_{i});")
        for i in range(16 // wide):
            lines.append(f"local q_{i}:{wide} = p_{2 * i} ^ p_{2 * i + 1};")
            products.append(f"(zext(q_{i}) << {8 * wide * i})" if i else ("zext(q_0)" if wide < 16 else "q_0"))
        total = " | ".join(products)
        spec.add(f"vgfm{x}", f"{' '.join(lines)} D = {total};")
        spec.add(f"vgfma{x}", f"{' '.join(lines)} D = ({total}) ^ C;")


def counts(spec):
    for x, n in lanes("bhfg"):
        spec.add(f"vclz{x}", f"D = {lane('clz', 'A', n=n)};")
        spec.add(f"vpopct{x}", f"D = {lane('popcount', 'A', n=n)};")
        one = f"local one:{n} = 1; local ones:16 = {lane('splat', 'one', n=n)};"
        spec.add(f"vctz{x}", f"{one} local below:16 = ~A & {lane('sub', 'A', 'ones', n=n)}; D = {lane('popcount', 'below', n=n)};")


def sums(spec):
    def across(n, to):
        """Every lane of `to` bytes is the sum of its elements of A, and its rightmost element of B."""
        code, width = "local s:16 = A;", n
        while width < to:
            even, odd = parts("s", width, False)
            code += f" s = {lane('add', even, odd, n=2 * width)};"
            width *= 2
        return f"{code} D = {lane('add', 's', 'last', n=to)};"

    def last(n, to):
        bits = f"{8 * (to - n)}:1"
        return f"local last:16 = {lane('shr_u', lane('shl', 'B', bits, n=to), bits, n=to)};"

    for name, n, to in (("vsumb", 1, 4), ("vsumh", 2, 4), ("vsumgh", 2, 8), ("vsumgf", 4, 8), ("vsumqf", 4, 16), ("vsumqg", 8, 16)):
        spec.add(name, f"{last(n, to)} {across(n, to)}")
    words = " ".join(f"local w{i}:4 = a({4 * i});" for i in range(4))
    spec.add("vcksm", f"""local a:16 = A; local b:16 = B; {words} local w4:4 = b(8);
        local s:8 = zext(w0) + zext(w1) + zext(w2) + zext(w3) + zext(w4);
        s = (s & 0xffffffff) + (s >> 32); s = (s & 0xffffffff) + (s >> 32); D = zext(s) << 64;""")


def element_shifts(spec):
    for x, n in lanes("bhfg"):
        bits = 8 * n
        for name, op in (("vesl", "shl"), ("vesrl", "shr_u"), ("vesra", "shr_s")):
            spec.add(f"{name}{x}", f"local count:8 = SHV; local n:1 = count:1 & {bits - 1}; D = {lane(op, 'A', 'n', n=n)};")
            each = {"shl": "shlv", "shr_u": "shrv_u", "shr_s": "shrv_s"}[op]
            mask = f"local mask:{n} = {bits - 1}; local counts:16 = B & {lane('splat', 'mask', n=n)};"
            spec.add(f"{name}v{x}", f"{mask} D = {lane(each, 'A', 'counts', n=n)};")
        spec.add(f"verll{x}", f"local count:8 = SHV; local n:1 = count:1 & {bits - 1}; local back:1 = {bits} - n; "
                              f"D = {lane('shl', 'A', 'n', n=n)} | {lane('shr_u', 'A', 'back', n=n)};")
        spec.add(f"verllv{x}", f"local mask:{n} = {bits - 1}; local masks:16 = {lane('splat', 'mask', n=n)}; local counts:16 = B & masks; "
                               f"local back:16 = ~counts & masks; "
                               f"D = {lane('shlv', 'A', 'counts', n=n)} | {lane('shr_u', lane('shrv_u', 'A', 'back', n=n), '1:1', n=n)};")
        spec.add(f"verim{x}", f"local n:1 = c_x16_23; n = n & {bits - 1}; local back:1 = {bits} - n; "
                              f"local turned:16 = {lane('shl', 'A', 'n', n=n)} | {lane('shr_u', 'A', 'back', n=n)}; D = (turned & B) | (D & ~B);")


INTEGER = (arithmetic, quadword, comparisons, multiplication, galois, counts, sums, element_shifts)
