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
    return {"accepts": [key], "rejects": ["FSN-4D2B-0000-0000", "", "FSN-0FFF-0000-0000"],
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


def main():
    for name, fn in [("serial_check", serial_check), ("vault", vault),
                     ("frame_parser", frame_parser), ("tiny_vm", tiny_vm)]:
        answer = fn()
        (HERE / name / "answer.json").write_text(json.dumps(answer, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
