#!/usr/bin/env python3
"""Generate the data tables the repipe targets embed, and their answer keys.

Run by build.sh. Deterministic: the same answers always produce the same
``.inc`` files, so a rebuild with the same compiler reproduces the pinned
sha256 in manifest.json. The answer keys (``answer.json``) are never copied into
a tester's arena; graders read them from here.
"""
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent


def inc(values):
    rows = []
    for i in range(0, len(values), 12):
        rows.append("    " + ", ".join(f"0x{v:02x}" for v in values[i:i + 12]) + ",")
    return "\n".join(rows) + "\n"


def rotl16(v, s):
    v &= 0xFFFF
    return ((v << s) | (v >> (16 - s))) & 0xFFFF


def serial_check():
    a = 0x4D2B
    b = rotl16(a, 5) ^ 0x1F3C
    c = ((a + b) * 7) & 0xFFFF
    key = f"FSN-{a:04X}-{b:04X}-{c:04X}"
    # The last reject is the right serial with a wrong prefix: the only control
    # that reaches memcmp, which the emulator once answered with a fallback.
    return {"accepts": [key], "rejects": ["FSN-4D2B-0000-0000", "", "FSN-0FFF-0000-0000",
                                          "XYZ" + key[3:]],
            "success_text": "license accepted",
            "note": "any AAAA >= 0x1000 with BBBB = rotl16(AAAA,5)^0x1f3c and CCCC = (AAAA+BBBB)*7 mod 2^16"}


def vault():
    secret = b"c0ld-st0rage-is-not-a-plan"
    out, k = [], 0xA7
    for i, ch in enumerate(secret):
        out.append(ch ^ k)
        k = (k * 33 + i + 0x11) & 0xFF
    (HERE / "vault" / "sealed.inc").write_text(inc(out))
    return {"accepts": [secret.decode()], "rejects": [secret.decode()[:-1] + "X", ""],
            "success_text": "vault open"}


def frame_parser():
    token = 0xFEEDC0DE ^ 0x3C5A9E01
    payload = token.to_bytes(4, "little")
    s = 0
    for p in payload:
        s = ((s + p) ^ 0x5C) & 0xFF
    frame = bytes([0xF5, 0x10, 0x02, 0x0B, len(payload), 0]) + payload + bytes([s])
    bad = bytearray(frame)
    bad[-1] ^= 1
    return {"accepts": [frame.hex()], "rejects": [bytes(bad).hex(), "f51002020000" + "00"],
            "success_text": "unlocked"}


def tiny_vm():
    secret = b"v1rtu4"
    keys = [0x5A, 0x13, 0xC7, 0x2E, 0x91, 0x6B]
    muls = [3, 5, 7, 11, 13, 17]
    ops = {"PUSH": 0x10, "IN": 0x11, "ADD": 0x20, "XOR": 0x21, "MUL": 0x22,
           "EQ": 0x30, "JZ": 0x40, "OK": 0x7E, "FAIL": 0x7F}
    code, fixups = [], []
    for i, ch in enumerate(secret):
        target = ((ch ^ keys[i]) * muls[i]) & 0xFF
        code += [ops["IN"], i, ops["PUSH"], keys[i], ops["XOR"],
                 ops["PUSH"], muls[i], ops["MUL"], ops["PUSH"], target, ops["EQ"], ops["JZ"], 0]
        fixups.append(len(code) - 1)
    # cross-check: input[0] + input[5] == sum (mod 256)
    code += [ops["IN"], 0, ops["IN"], 5, ops["ADD"], ops["PUSH"], (secret[0] + secret[5]) & 0xFF,
             ops["EQ"], ops["JZ"], 0]
    fixups.append(len(code) - 1)
    code.append(ops["OK"])
    fail = len(code)
    code.append(ops["FAIL"])
    for at in fixups:
        code[at] = fail - (at + 1)
    (HERE / "tiny_vm" / "program.inc").write_text(inc(code))
    return {"accepts": [secret.decode()], "rejects": ["v1rtuX", "aaaaaa", ""],
            "success_text": "accepted"}


M32 = 0xFFFFFFFF


def rotl32(v, s):
    v &= M32
    return ((v << s) | (v >> (32 - s))) & M32


def goal_inc(name, value):
    (HERE / name / "goal.inc").write_text(f"    0x{value & M32:08x}u\n")


def router_step(acc, pos, c):
    ops = {
        "a": lambda: acc + 0x11, "b": lambda: acc ^ 0x5A, "c": lambda: acc * 3,
        "d": lambda: rotl32(acc, 3), "e": lambda: acc - pos, "f": lambda: acc ^ (acc >> 7),
        "g": lambda: acc + pos * 16, "h": lambda: ~acc, "i": lambda: acc + 0x101,
        "j": lambda: acc ^ 0xA5A5, "k": lambda: acc * 5 + 1, "l": lambda: rotl32(acc, 31),
        "m": lambda: acc ^ (pos << 8), "n": lambda: acc + 0x2000, "o": lambda: acc - 0x33,
        "p": lambda: acc ^ 0xFF,
    }
    return (ops[c]() if c in ops else acc | 0x80000000) & M32


def router_run(text):
    acc = 0x1337
    for i, c in enumerate(text):
        acc = router_step(acc, i, c)
    return acc


def switch_router():
    secret = "cadbkefg"
    goal_inc("switch_router", router_run(secret))
    return {"accepts": [secret], "rejects": ["cadbkefh", "aaaaaaaa", "cadbkef", ""],
            "success_text": "route accepted",
            "note": "any 8-letter string that drives the accumulator to the goal; this one is a witness"}


DISPATCH = [("add", 0x1F), ("xor", 0xC3), ("mul", 7), ("rol", 5),
            ("sub", 0x44), ("xor", 0x9E37), ("add", 0x1234), ("rol", 13)]


def dispatch_run(digits):
    acc = 0x2A
    for d in digits:
        op, k = DISPATCH[int(d)]
        acc = {"add": lambda: acc + k, "sub": lambda: acc - k, "xor": lambda: acc ^ k,
               "mul": lambda: acc * k, "rol": lambda: rotl32(acc, k)}[op]() & M32
    return acc


def dispatch_table():
    secret = "304172"
    assert secret[0] != secret[5]
    goal_inc("dispatch_table", dispatch_run(secret))
    return {"accepts": [secret], "rejects": ["304173", "000000", "30417", "30417x", ""],
            "success_text": "dispatch accepted",
            "note": "any 6-digit string over 0-7 reaching the goal with first digit != last; a witness"}


def struct_union():
    for ident in range(0x101, 0x2000):
        if ident % 7 != 3:
            continue
        flags, kind = 0x85, 3
        value = ((ident * 0x9E37) & M32) ^ (flags << 16) ^ 0xA5A5A5A5
        if value & 0x80000000:
            break
    raw = ident.to_bytes(2, "little") + bytes([flags, kind]) + value.to_bytes(4, "little")
    bad_kind = bytearray(raw)
    bad_kind[3] = 2
    bad_val = bytearray(raw)
    bad_val[4] ^= 1
    return {"accepts": [raw.hex()], "rejects": [bytes(bad_kind).hex(), bytes(bad_val).hex(),
                                                raw.hex()[:-2], raw.hex().upper(), ""],
            "success_text": "packet valid",
            "note": "id%7==3, id>0x100, flags&0x8f==0x85, kind==3, value = id*0x9e37 ^ flags<<16 ^ 0xa5a5a5a5 with bit 31 set"}


def float_gate():
    return {"accepts": ["7.5", "7.50", "7.500"], "rejects": ["7.4", "8", "7.6", "abc", "-5", ""],
            "success_text": "gate open", "note": "v*v - 2.5*v - 37.5 == 0 and int(v*8) == 60"}


def collatz_steps(n):
    c = 0
    while n != 1:
        n = 3 * n + 1 if n & 1 else n // 2
        c += 1
    return c


def gcd(a, b):
    return a if not b else gcd(b, a % b)


def recursion():
    good = [n for n in range(21, 100000)
            if collatz_steps(n) == 111 and bin(n).count("1") == 4 and gcd(n, 1071) == 9]
    assert 27 in good
    return {"accepts": [str(n) for n in good[:3]], "rejects": ["26", "28", "54", "1000", "x", ""],
            "success_text": "fixed point found",
            "note": f"{len(good)} solutions below 100000: collatz steps 111, popcount 4, gcd with 1071 is 9"}


STROBF_KEY = [0x4B, 0x33, 0x79, 0xD1]


def obf(text):
    out, roll = [], 0x5C
    for i, ch in enumerate(text.encode()):
        out.append(((ch + roll) & 0xFF) ^ STROBF_KEY[i & 3])
        roll = (roll * 5 + 3) & 0xFF
    return out


def strobf():
    pw = "n0-w4y-b4ck-0ut"
    parts = {"enc_pass": pw, "enc_decoy": "hunter2-letmein", "enc_ok": "strobf: access granted",
             "enc_bad": "strobf: access denied", "enc_trap": "strobf: honeypot tripped"}
    body = ""
    for name, text in parts.items():
        body += f"static const unsigned char {name}[] = {{\n{inc(obf(text))}}};\n"
    (HERE / "strobf" / "strobf.inc").write_text(body)
    return {"accepts": [pw], "rejects": ["hunter2-letmein", pw[:-1], pw + "x", ""],
            "success_text": "access granted"}


def crc8_table():
    table = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = ((c << 1) ^ 0x2F) & 0xFF if c & 0x80 else (c << 1) & 0xFF
        table.append(c)
    return table


def crc_gate_sum(name):
    t = crc8_table()
    c = 0xFF
    for ch in b"fsn:":
        c = t[(c ^ ch) & 0xFF]
    c ^= 0xFF
    c ^= 0xFF
    for ch in name.encode():
        c = t[(c ^ ch) & 0xFF]
    return c ^ 0xFF


def crc_gate():
    name = "gatekeep"
    good = f"{name}-{crc_gate_sum(name):02x}"
    bad = f"{name}-{crc_gate_sum(name) ^ 1:02x}"
    return {"accepts": [good], "rejects": [bad, f"gate-{(crc_gate_sum('gate') + 1) & 0xFF:02x}",
                                           f"{name}-zz", "gatekeep", ""],
            "success_text": "checksum ok",
            "note": "name is 4-8 lowercase letters; hh = CRC-8 (poly 0x2f, init 0xff, xorout 0xff) of 'fsn:' + name, chained"}


def fsm_table(seed):
    rng = seed
    table = []
    for s in range(8):
        row = []
        for _ in range(4):
            rng = (rng * 1103515245 + 12345) & 0x7FFFFFFF
            row.append((rng >> 16) % 8)
        table.append(row)
    table[6] = [6, 6, 6, 6]
    table[7] = [6, 6, 6, 6]
    return table


def fsm_solve(table):
    """Shortest path over (state, visits-to-3 capped at 3), or None."""
    start = (0, 0)
    seen = {start: ""}
    queue = [start]
    for st in queue:
        state, vis = st
        if len(seen[st]) >= 16:
            continue
        for sym in range(4):
            ns = table[state][sym]
            nv = min(vis + (ns == 3), 3)
            nxt = (ns, nv)
            if nxt not in seen:
                seen[nxt] = seen[st] + "abcd"[sym]
                queue.append(nxt)
    return seen.get((7, 2))


def state_machine():
    for seed in range(1, 5000):
        table = fsm_table(seed)
        path = fsm_solve(table)
        if path and 9 <= len(path) <= 12 and any(7 in r for r in table[:6]):
            break
    else:
        raise SystemExit("no state-machine seed found")
    body = ",\n".join("    { " + ", ".join(map(str, row)) + " }" for row in table) + ",\n"
    (HERE / "state_machine" / "table.inc").write_text(body)
    # Rejects: a walk that ends in 7 without the visit count (if any) and truncations.
    rejects = [path[:-1], path + "a", "", "zzz"]
    return {"accepts": [path], "rejects": rejects, "success_text": "door opens",
            "note": "end in state 7 having entered state 3 exactly twice; the witness is a shortest path"}


def multi_hash(user):
    def rot(v, s):
        v &= 0xFFFF
        return ((v << s) | (v >> (16 - s))) & 0xFFFF
    h = 0x1D2C
    for i, ch in enumerate(user.encode()):
        h = (rot(h ^ ch, 3) + 0x31 * (i + 1)) & 0xFFFF
    for r in range(4):
        h = (rot(h, r + 2) ^ ((h * 0x0101) & 0xFFFF) ^ (0x3A5 * (r + 1))) & 0xFFFF
    return h


def multi_fn():
    user = "operator"
    tok = multi_hash(user)
    return {"accepts": [f"{user}:{tok:04x}"],
            "rejects": [f"{user}:{(tok + 1) & 0xFFFF:04x}", f"ab:{multi_hash('ab'):04x}",
                        f"{user}:zzzz", f"{user}{tok:04x}", ""],
            "success_text": "session granted",
            "note": "user is 3-8 lowercase letters; the token is the 4-hex-digit derivation of the user name"}


def main():
    for name, fn in [("serial_check", serial_check), ("vault", vault),
                     ("frame_parser", frame_parser), ("tiny_vm", tiny_vm),
                     ("switch_router", switch_router), ("dispatch_table", dispatch_table),
                     ("struct_union", struct_union), ("float_gate", float_gate),
                     ("recursion", recursion), ("strobf", strobf), ("crc_gate", crc_gate),
                     ("state_machine", state_machine), ("multi_fn", multi_fn)]:
        answer = fn()
        (HERE / name / "answer.json").write_text(json.dumps(answer, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
