#!/usr/bin/env python3
"""Write hello.avr: a hand-built AVR flash image for loader tests.

The first four words are RJMP interrupt vectors (reset target 0x20); the code
at 0x20 is `ldi r16, 42; ret`. The image is 0x40 bytes.
"""

from pathlib import Path

SIZE = 0x40
TARGETS = [0x20, 0x30, 0x34, 0x38]
CODE = bytes.fromhex("0a e2 08 95")  # ldi r16, 42; ret


def rjmp_word(offset: int, target: int) -> bytes:
    k = (target - (offset + 2)) // 2
    return ((k & 0x0FFF) | 0xC000).to_bytes(2, "little")


def build() -> bytes:
    image = bytearray(SIZE)
    offset = 0
    for target in TARGETS:
        image[offset : offset + 2] = rjmp_word(offset, target)
        offset += 2
    image[0x20 : 0x20 + len(CODE)] = CODE
    return bytes(image)


if __name__ == "__main__":
    out = Path(__file__).with_name("hello.avr")
    out.write_bytes(build())
    print(f"wrote {out} ({out.stat().st_size} bytes)")
