#!/usr/bin/env python3
"""Write hello.gb: a hand-built Nintendo Game Boy ROM header for loader tests.

The 0x150-byte image has the 48-byte Nintendo logo at 0x104 and three SM83
instructions at the entry point 0x100: `ld a, 42; ret`.
"""

from pathlib import Path

LOGO = bytes.fromhex(
    "ce ed 66 66 cc 0d 00 0b 03 73 00 83 00 0c 00 0d "
    "00 08 11 1f 88 89 00 0e dc cc 6e e6 dd dd d9 99 "
    "bb bb 67 63 6e 0e ec cc dd dc 99 9f bb b9 33 3e"
)
assert len(LOGO) == 48

# 3e 2a  ld a, 42
# c9     ret
CODE = bytes.fromhex("3e 2a c9")


def build() -> bytes:
    image = bytearray(0x150)
    image[0x100 : 0x100 + len(CODE)] = CODE
    image[0x104 : 0x104 + len(LOGO)] = LOGO
    return bytes(image)


if __name__ == "__main__":
    out = Path(__file__).with_name("hello.gb")
    out.write_bytes(build())
    print(f"wrote {out} ({out.stat().st_size} bytes)")
