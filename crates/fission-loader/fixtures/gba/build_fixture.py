#!/usr/bin/env python3
"""Write hello.gba: a hand-built Game Boy Advance ROM header for loader tests.

The 0xC0-byte header has the Nintendo logo at 0x04, the fixed 0x96 byte at
0xB2, and an ARM branch at offset 0 to the 8-byte function at 0xC0.
"""

from pathlib import Path

LOGO = bytes.fromhex(
    "24 ff ae 51 69 9a a2 21 3d 84 82 0a 84 e4 09 ad "
    "11 24 8b 98 c0 81 7f 21 a3 52 be 19 93 09 ce 20 "
    "10 46 4a 4a f8 27 31 ec 58 c7 e8 33 82 e3 ce bf "
    "85 f4 df 94 ce 4b 09 c1 94 56 8a c0 13 72 a7 fc "
    "9f 84 4d 73 a3 ca 9a 61 58 97 a3 27 fc 03 98 76 "
    "23 1d c7 61 03 04 ae 56 bf 38 84 00 40 a7 0e fd "
    "ff 52 fe 03 6f 95 30 f1 97 fb c0 85 60 d6 80 25 "
    "a9 63 be 03 01 4e 38 e2 f9 a2 34 ff bb 3e 03 44 "
    "78 00 90 cb 88 11 3a 94 65 c0 7c 63 87 f0 3c af "
    "d6 25 e4 8b 38 0a ac 72 21 d4 f8 07"
)
assert len(LOGO) == 156

# 2e 00 00 ea  b     0xC0        (pc+8 + 184)
# 2a 00 a0 e3  mov   r0, #42
# 1e ff 2f e1  bx    lr
CODE = bytes.fromhex("2a 00 a0 e3 1e ff 2f e1")


def build() -> bytes:
    image = bytearray(0xC0 + len(CODE))
    image[0:4] = bytes.fromhex("2e 00 00 ea")
    image[0x04 : 0x04 + len(LOGO)] = LOGO
    image[0xB2] = 0x96
    image[0xC0 : 0xC0 + len(CODE)] = CODE
    return bytes(image)


if __name__ == "__main__":
    out = Path(__file__).with_name("hello.gba")
    out.write_bytes(build())
    print(f"wrote {out} ({out.stat().st_size} bytes)")
