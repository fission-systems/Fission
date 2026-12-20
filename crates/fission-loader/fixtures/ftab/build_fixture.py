#!/usr/bin/env python3
"""Write hello.ftab: a hand-built Apple C4000 FTAB firmware container for tests.

Header: magic `rkosftab` at 0x20, entry count 2 at 0x28, entries at 0x30:
  `rkos` at file offset 0x70, size 0x10 (a code-tagged entry)
  `GNS1` at file offset 0x80, size 0xb4 (the GNS1 fixture image)
"""

from pathlib import Path

DATA_START = 0x64
TEXT_SIZE = 0x40
DATA_SIZE = 0x10
GNS1_SIZE = DATA_START + TEXT_SIZE + DATA_SIZE  # 0xb4


def build_gns1() -> bytes:
    image = bytearray(GNS1_SIZE)

    def put32(offset: int, value: int) -> None:
        image[offset : offset + 4] = value.to_bytes(4, "little")

    put32(0, TEXT_SIZE)
    put32(4, 0x12000000)
    put32(8, DATA_START)
    put32(12, DATA_SIZE)
    put32(16, 0x15000100)
    put32(20, DATA_START + TEXT_SIZE)
    image[DATA_START : DATA_START + 9] = b"GNS1-TEXT"
    image[DATA_START + TEXT_SIZE : DATA_START + TEXT_SIZE + 10] = b"GNS1-DATA!"
    return bytes(image)


def build() -> bytes:
    rkos_offset = 0x70
    gns1_offset = 0x80
    total = gns1_offset + GNS1_SIZE
    image = bytearray(total)

    def put32(offset: int, value: int) -> None:
        image[offset : offset + 4] = value.to_bytes(4, "little")

    image[0x20:0x28] = b"rkosftab"
    put32(0x28, 2)  # entry count
    put32(0x2C, 0)  # reserved / must be zero
    # entry 0: rkos code-tagged chunk
    image[0x30:0x34] = b"rkos"
    put32(0x34, rkos_offset)
    put32(0x38, 0x10)
    put32(0x3C, 0)
    # entry 1: GNS1 image
    image[0x40:0x44] = b"GNS1"
    put32(0x44, gns1_offset)
    put32(0x48, GNS1_SIZE)
    put32(0x4C, 0)
    image[rkos_offset : rkos_offset + 0x10] = b"RKOS-CODE-00000".ljust(16, b"\x00")
    image[gns1_offset : gns1_offset + GNS1_SIZE] = build_gns1()
    return bytes(image)


if __name__ == "__main__":
    out = Path(__file__).with_name("hello.ftab")
    out.write_bytes(build())
    print(f"wrote {out} ({out.stat().st_size} bytes)")
