#!/usr/bin/env python3
"""Write hello.bios: a hand-built 64 KiB real-mode BIOS image for loader tests.

The final 64 KiB maps at 0xF0000; the reset vector at offset 0xFFF0 is a far
jump to F000:E05B (`ea 5b e0 00 f0`).
"""

from pathlib import Path

SIZE = 0x10000


def build() -> bytes:
    image = bytearray(SIZE)
    image[0xFFF0:0xFFF5] = bytes.fromhex("ea 5b e0 00 f0")
    return bytes(image)


if __name__ == "__main__":
    out = Path(__file__).with_name("hello.bios")
    out.write_bytes(build())
    print(f"wrote {out} ({out.stat().st_size} bytes)")
