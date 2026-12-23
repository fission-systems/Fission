#!/usr/bin/env python3
"""Write hello.gns1: a hand-built Apple C4000 GNS1 segment image for tests.

Segment table at file offset 0 (12-byte entries, little-endian):
  seg 0: size 0x40, paddr 0x12000000 (region A text), file offset 0x64
  seg 1: size 0x10, paddr 0x15000100 (region B data), file offset 0xa4
  terminator: size/paddr/offset zero, followed by zero padding to 0x64
"""

from pathlib import Path

DATA_START = 0x64
TEXT_SIZE = 0x40
DATA_SIZE = 0x10
TOTAL = DATA_START + TEXT_SIZE + DATA_SIZE


def build_gns1() -> bytes:
    image = bytearray(TOTAL)

    def put32(offset: int, value: int) -> None:
        image[offset : offset + 4] = value.to_bytes(4, "little")

    # segment 0: region A text (paddr low 24 bits are zero)
    put32(0, TEXT_SIZE)
    put32(4, 0x12000000)
    put32(8, DATA_START)
    # segment 1: region B data (paddr low 24 bits are non-zero)
    put32(12, DATA_SIZE)
    put32(16, 0x15000100)
    put32(20, DATA_START + TEXT_SIZE)
    # terminator entry at 24 is all zero; zero pad through DATA_START
    image[DATA_START : DATA_START + 9] = b"GNS1-TEXT"
    image[DATA_START + TEXT_SIZE : DATA_START + TEXT_SIZE + 10] = b"GNS1-DATA!"
    return bytes(image)


if __name__ == "__main__":
    out = Path(__file__).with_name("hello.gns1")
    out.write_bytes(build_gns1())
    print(f"wrote {out} ({out.stat().st_size} bytes)")
