#!/usr/bin/env python3
"""Write hello.psx: a hand-built Sony PlayStation PS-X EXE for loader tests.

The header is the standard 0x800 bytes; the three-word little-endian MIPS
R3000A function at file offset 0x800 sets v0 = 42 and returns to ra.
"""

from pathlib import Path

HEADER_SIZE = 0x800
LOAD_ADDRESS = 0x80010000

# 2402002a  addiu v0, zero, 42   (li v0, 42)
# 03e00008  jr ra
# 00000000  nop
CODE = bytes.fromhex("2a 00 02 24 08 00 e0 03 00 00 00 00")


def build() -> bytes:
    header = bytearray(HEADER_SIZE)

    def put32(offset: int, value: int) -> None:
        header[offset : offset + 4] = value.to_bytes(4, "little")

    header[0:8] = b"PS-X EXE"
    put32(0x10, LOAD_ADDRESS)  # PC0: entry point
    put32(0x14, LOAD_ADDRESS)  # GP0
    put32(0x18, LOAD_ADDRESS)  # T_ADDR: load address
    put32(0x1C, len(CODE))  # T_SIZE: bytes at file offset 0x800

    return bytes(header) + CODE


if __name__ == "__main__":
    out = Path(__file__).with_name("hello.psx")
    out.write_bytes(build())
    print(f"wrote {out} ({out.stat().st_size} bytes)")
