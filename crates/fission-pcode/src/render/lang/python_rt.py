# fission_rt api 1
"""Runtime for Python printed by Fission (`fission_cli decomp --lang python`).

Printed functions compute what the C print computes. Python integers have no
width and Python has no pointers, so the printed code spells C's semantics
through the names defined here:

- ``u8`` .. ``u128`` / ``s8`` .. ``s128`` wrap an ``int`` to a C width
  (unsigned or two's complement); ``ptr`` wraps to the pointer width.
- ``sdiv`` / ``smod`` divide the way C does (toward zero); ``shl`` / ``shr`` /
  ``sar`` give the p-code result for shift counts at or past the width.
- ``f32`` rounds to single precision; ``fdiv`` / ``fmod`` / ``ftoi`` return
  the IEEE / p-code result where Python would raise.
- ``mem`` is a sparse, byte-addressed memory with typed views
  (``mem.u32[p]``, ``mem.f64[p] = v``); ``frame.slot`` gives stack storage
  for locals whose address is taken; ``define`` / ``addr`` name global
  addresses; ``cstr`` places string literals; ``icall`` calls through a
  function pointer.

The caller supplies memory contents (``mem.map``) and the external functions
a printed function calls (as names in the printed function's module, or
with ``register`` for addresses). Standard library only.
"""

import math
import struct
import sys

API = 1

__all__ = [
    "API",
    "u8", "u16", "u32", "u64", "u128",
    "s8", "s16", "s32", "s64", "s128",
    "ptr", "f32", "f64", "f80",
    "sdiv", "smod", "shl", "shr", "sar", "carry", "scarry", "sborrow",
    "fdiv", "fmod", "ftoi",
    "f32_bits", "f32_from_bits", "f64_bits", "f64_from_bits",
    "Unmapped", "Memory", "mem", "frame",
    "define", "addr", "cstr", "register", "icall", "va_start",
]


# --- integers ---------------------------------------------------------------

def _unsigned(x, bits):
    return x & ((1 << bits) - 1)


def _signed(x, bits):
    x &= (1 << bits) - 1
    return x - (1 << bits) if x >> (bits - 1) else x


def u8(x): return x & 0xFF
def u16(x): return x & 0xFFFF
def u32(x): return x & 0xFFFFFFFF
def u64(x): return x & 0xFFFFFFFFFFFFFFFF
def u128(x): return _unsigned(x, 128)
def s8(x): return _signed(x, 8)
def s16(x): return _signed(x, 16)
def s32(x): return _signed(x, 32)
def s64(x): return _signed(x, 64)
def s128(x): return _signed(x, 128)


def ptr(x):
    """Wrap an address to the configured pointer width."""
    return _unsigned(x, mem.ptr_bits)


def sdiv(a, b):
    """C signed division: truncates toward zero."""
    q = abs(a) // abs(b)
    return -q if (a < 0) != (b < 0) else q


def smod(a, b):
    """C signed remainder: has the sign of the dividend."""
    return a - b * sdiv(a, b)


def shl(x, n, bits):
    """Left shift; 0 when the count is the width or more (p-code INT_LEFT).
    A negative count is a huge unsigned one."""
    return _unsigned(x << n, bits) if 0 <= n < bits else 0


def shr(x, n, bits):
    """Logical right shift of the unsigned value; 0 past the width."""
    return _unsigned(x, bits) >> n if 0 <= n < bits else 0


def sar(x, n, bits):
    """Arithmetic right shift of the signed value; sign fill past the width."""
    x = _signed(x, bits)
    return x >> n if 0 <= n < bits else (-1 if x < 0 else 0)


def carry(a, b, bits):
    """Unsigned addition carry (p-code INT_CARRY)."""
    return (_unsigned(a, bits) + _unsigned(b, bits)) >= (1 << bits)


def scarry(a, b, bits):
    """Signed addition overflow (p-code INT_SCARRY)."""
    s = _signed(a, bits) + _signed(b, bits)
    limit = 1 << (bits - 1)
    return s < -limit or s >= limit


def sborrow(a, b, bits):
    """Signed subtraction overflow (p-code INT_SBORROW)."""
    d = _signed(a, bits) - _signed(b, bits)
    limit = 1 << (bits - 1)
    return d < -limit or d >= limit


# --- floats -----------------------------------------------------------------

def f32(x):
    """Round to IEEE binary32 (overflow gives an infinity)."""
    if isinstance(x, int) and not isinstance(x, bool) and abs(x) >= 1 << 53:
        # Round the integer to 24 significant bits once, half to even, as C
        # does; converting through a double first would round twice.
        sign = -1 if x < 0 else 1
        magnitude = abs(x)
        shift = magnitude.bit_length() - 24
        kept, rest = divmod(magnitude, 1 << shift)
        half = 1 << (shift - 1)
        if rest > half or (rest == half and kept & 1):
            kept += 1
        if (kept << shift).bit_length() > 128:
            return math.copysign(math.inf, sign)
        x = sign * float(kept << shift)
    try:
        return struct.unpack("<f", struct.pack("<f", x))[0]
    except OverflowError:
        return math.copysign(math.inf, x)


def f64(x):
    return float(x)


def f80(x):
    """x87 extended values are held as Python floats (binary64)."""
    return float(x)


def fdiv(a, b):
    """IEEE division: dividing by zero gives an infinity or a NaN."""
    a, b = float(a), float(b)
    if b == 0.0:
        if a == 0.0 or math.isnan(a):
            return math.nan
        return math.copysign(math.inf, a) * math.copysign(1.0, b)
    return a / b


def fmod(a, b):
    """C fmod: NaN where Python's math.fmod would raise."""
    a, b = float(a), float(b)
    if b == 0.0 or math.isinf(a) or math.isnan(a) or math.isnan(b):
        return math.nan
    return math.fmod(a, b)


_I64_MIN = -(1 << 63)
_I64_MAX = (1 << 63) - 1


def ftoi(x, bits, signed):
    """Float to integer, truncating. A NaN, an infinity or an out-of-range
    value follows the emulator's default rule: saturate to the i64 range
    (NaN is 0), then keep the low ``bits`` bits."""
    x = float(x)
    if math.isnan(x):
        value = 0
    elif x >= 2.0 ** 63:
        value = _I64_MAX
    elif x < -(2.0 ** 63):
        value = _I64_MIN
    else:
        value = int(x)
    return _signed(value, bits) if signed else _unsigned(value, bits)


def f32_bits(x): return struct.unpack("<I", struct.pack("<f", f32(x)))[0]
def f32_from_bits(n): return struct.unpack("<f", struct.pack("<I", _unsigned(n, 32)))[0]
def f64_bits(x): return struct.unpack("<Q", struct.pack("<d", x))[0]
def f64_from_bits(n): return struct.unpack("<d", struct.pack("<Q", _unsigned(n, 64)))[0]


def _f80_encode(x):
    """binary64 -> x87 extended: (mantissa with explicit integer bit, sign|exponent)."""
    sign = 0x8000 if math.copysign(1.0, x) < 0 else 0
    if math.isnan(x):
        return 0xC000000000000000, 0x7FFF
    if math.isinf(x):
        return 0x8000000000000000, sign | 0x7FFF
    if x == 0.0:
        return 0, sign
    m, e = math.frexp(abs(x))  # abs(x) = m * 2**e, 0.5 <= m < 1
    mantissa = int(m * 2.0 ** 53) << 11  # exact: m has at most 53 bits
    return mantissa, sign | (e - 1 + 16383)


def _f80_decode(mantissa, sign_exp):
    sign = -1.0 if sign_exp & 0x8000 else 1.0
    exp = sign_exp & 0x7FFF
    if exp == 0x7FFF:
        return math.nan if mantissa & 0x7FFFFFFFFFFFFFFF else sign * math.inf
    if mantissa == 0:
        return sign * 0.0
    unbiased = (exp if exp else 1) - 16383
    try:
        return sign * math.ldexp(float(mantissa), unbiased - 63)
    except OverflowError:
        return sign * math.inf


# --- memory -----------------------------------------------------------------

class Unmapped(LookupError):
    """A read of memory the caller never mapped, or a call to an address
    nothing is registered or defined at."""

    def __init__(self, address):
        super().__init__(f"unmapped address 0x{address:x}")
        self.address = address


_PAGE = 4096


class _IntView:
    def __init__(self, memory, size, signed):
        self._mem, self._size, self._signed = memory, size, signed

    def __getitem__(self, address):
        data = self._mem.read(address, self._size)
        return int.from_bytes(data, self._mem._order(), signed=self._signed)

    def __setitem__(self, address, value):
        value = _unsigned(int(value), self._size * 8)
        self._mem.write(address, value.to_bytes(self._size, self._mem._order()))


class _PtrView:
    def __init__(self, memory):
        self._mem = memory

    def _size(self):
        return self._mem.ptr_bits // 8

    def __getitem__(self, address):
        return int.from_bytes(self._mem.read(address, self._size()), self._mem._order())

    def __setitem__(self, address, value):
        size = self._size()
        self._mem.write(address, _unsigned(int(value), size * 8).to_bytes(size, self._mem._order()))


class _FloatView:
    def __init__(self, memory, code, size):
        self._mem, self._code, self._size = memory, code, size

    def _fmt(self):
        return (">" if self._mem.big_endian else "<") + self._code

    def __getitem__(self, address):
        return struct.unpack(self._fmt(), self._mem.read(address, self._size))[0]

    def __setitem__(self, address, value):
        value = f32(value) if self._code == "f" else float(value)
        self._mem.write(address, struct.pack(self._fmt(), value))


class _F80View:
    def __init__(self, memory):
        self._mem = memory

    def __getitem__(self, address):
        data = self._mem.read(address, 10)
        if self._mem.big_endian:
            data = data[::-1]
        return _f80_decode(int.from_bytes(data[:8], "little"), int.from_bytes(data[8:], "little"))

    def __setitem__(self, address, value):
        mantissa, sign_exp = _f80_encode(float(value))
        data = mantissa.to_bytes(8, "little") + sign_exp.to_bytes(2, "little")
        self._mem.write(address, data[::-1] if self._mem.big_endian else data)


class _BoolView:
    def __init__(self, memory):
        self._mem = memory

    def __getitem__(self, address):
        return self._mem.read(address, 1)[0] != 0

    def __setitem__(self, address, value):
        self._mem.write(address, b"\x01" if value else b"\x00")


class Memory:
    """Sparse byte-addressed memory. Writes map pages on demand; a read of an
    unmapped byte raises ``Unmapped``. Addresses wrap to ``ptr_bits``."""

    def __init__(self):
        self.ptr_bits = 64
        self.big_endian = False
        self._pages = {}
        for bits in (8, 16, 32, 64, 128):
            setattr(self, f"u{bits}", _IntView(self, bits // 8, False))
            setattr(self, f"s{bits}", _IntView(self, bits // 8, True))
        self.f32 = _FloatView(self, "f", 4)
        self.f64 = _FloatView(self, "d", 8)
        self.f80 = _F80View(self)
        self.ptr = _PtrView(self)
        self.bool = _BoolView(self)

    def configure(self, *, ptr_bits, big_endian):
        """Set the target's pointer width and byte order."""
        if ptr_bits not in (16, 32, 64):
            raise ValueError(f"unsupported pointer width {ptr_bits}")
        self.ptr_bits = ptr_bits
        self.big_endian = bool(big_endian)
        frame._reset()
        _data._reset()
        _strings.clear()

    def _order(self):
        return "big" if self.big_endian else "little"

    def _wrap(self, address):
        return _unsigned(address, self.ptr_bits)

    def read(self, address, size):
        out = bytearray()
        for i in range(size):
            a = self._wrap(address + i)
            page = self._pages.get(a // _PAGE)
            if page is None:
                raise Unmapped(a)
            out.append(page[a % _PAGE])
        return bytes(out)

    def write(self, address, data):
        for i, byte in enumerate(data):
            a = self._wrap(address + i)
            page = self._pages.get(a // _PAGE)
            if page is None:
                page = self._pages[a // _PAGE] = bytearray(_PAGE)
            page[a % _PAGE] = byte

    def map(self, address, data):
        """Place ``data`` at ``address`` (the caller's memory image)."""
        self.write(address, data)


class _Region:
    """A bump allocator in a reserved address range, zero-filled.

    It never hands out a page the caller mapped (``mem.map`` or a plain
    write), and the frame (growing down) and the literal data (growing up)
    never meet: either raises ``MemoryError`` instead of overwriting."""

    def __init__(self, base64, base32, downward):
        self._bases = {64: base64, 32: base32, 16: base32 >> 16}
        self._downward = downward
        self._cursor = None
        self._owned = set()

    def _reset(self):
        self._cursor = None

    def allocate(self, size):
        if self._cursor is None:
            self._cursor = self._bases[mem.ptr_bits]
        size = max(16, (size + 15) // 16 * 16)
        address = self._cursor - size if self._downward else self._cursor
        if address < 0:
            raise MemoryError("fission_rt: the frame region is exhausted")
        _check_regions(self, address, size)
        pages = range(address // _PAGE, (address + size - 1) // _PAGE + 1)
        for page in pages:
            if page in mem._pages and page not in frame._owned and page not in _data._owned:
                raise MemoryError(
                    f"fission_rt: allocation at {address:#x} would overwrite memory the caller mapped"
                )
        self._cursor = address if self._downward else address + size
        self._owned.update(pages)
        mem.write(address, bytes(size))
        return address


def _check_regions(region, address, size):
    """Raise if the frame and the literal data would overlap."""
    if region is frame:
        low = _data._cursor
        if low is not None and address < low:
            raise MemoryError("fission_rt: the frame grew into the literal data")
    else:
        high = frame._cursor
        if high is not None and address + size > high:
            raise MemoryError("fission_rt: the literal data grew into the frame")


class _Frame(_Region):
    def slot(self, size):
        """Zero-filled, 16-byte aligned storage for one local."""
        return self.allocate(size)

    def reset(self):
        """Release every slot (call between top-level calls of a harness)."""
        self._reset()


frame = _Frame(0x7FFF_F000_0000, 0xBFF0_0000, downward=True)
_data = _Region(0x7FFE_0000_0000, 0xBF00_0000, downward=False)
mem = Memory()


# --- symbols, literals, calls -----------------------------------------------

_symbols = {}
_by_address = {}
_strings = {}
_callables = {}


def define(name, address):
    """Name the address of a global or a function."""
    _symbols[name] = address
    _by_address.setdefault(ptr(address), name)


def addr(name):
    """The address of a global; ``KeyError`` when it was never defined."""
    try:
        return _symbols[name]
    except KeyError:
        raise KeyError(f"no address defined for {name!r}") from None


def cstr(data):
    """The address of a string literal (``data`` carries its terminator)."""
    data = bytes(data)
    if data not in _strings:
        address = _data.allocate(len(data))
        mem.write(address, data)
        _strings[data] = address
    return _strings[data]


def register(address, fn):
    """Make ``icall(address, ...)`` call ``fn``."""
    _callables[ptr(address)] = fn


def icall(address, *args):
    """Call through a function pointer: a registered callable, else the
    function defined at that address, looked up in the caller's module."""
    address = ptr(address)
    fn = _callables.get(address)
    if fn is None:
        name = _by_address.get(address)
        if name is not None:
            fn = sys._getframe(1).f_globals.get(name)
    if fn is None:
        raise Unmapped(address)
    return fn(*args)


def va_start(va):
    """The variadic arguments after the fixed parameters, in order."""
    return list(va)
