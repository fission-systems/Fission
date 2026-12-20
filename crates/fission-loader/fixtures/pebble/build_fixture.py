#!/usr/bin/env python3
"""Write hello.pbapp: a hand-built Pebble app process image for loader tests.

The 0x80-byte process-info header has `PBLAPP\0\0`, app_size 0x84 and entry
offset 0x80; the four bytes at 0x80 are Thumb `movs r0, #42; bx lr`.
"""

from pathlib import Path

MAGIC = b"PBLAPP\x00\x00"
HEADER_SIZE = 0x80

# 2a 20  movs r0, #42
# 70 47  bx lr
CODE = bytes.fromhex("2a 20 70 47")


def build() -> bytes:
    image = bytearray(HEADER_SIZE + len(CODE))

    def put16(offset: int, value: int) -> None:
        image[offset : offset + 2] = value.to_bytes(2, "little")

    def put32(offset: int, value: int) -> None:
        image[offset : offset + 4] = value.to_bytes(4, "little")

    image[0:8] = MAGIC
    image[8:10] = bytes([2, 0])  # header/struct version
    image[10:12] = bytes([2, 0])  # sdk version
    image[12:14] = bytes([1, 0])  # app version
    put16(0x0E, len(image))  # app_size: header + app binary
    put32(0x10, HEADER_SIZE)  # entry offset
    put32(0x14, 0)  # crc (not checked by the loader)
    image[0x18:0x38] = b"hello".ljust(32, b"\x00")
    image[0x38:0x58] = b"fixture".ljust(32, b"\x00")
    put32(0x5C, 0)  # sym_table_addr
    put32(0x60, 0)  # flags
    image[HEADER_SIZE:] = CODE
    return bytes(image)


if __name__ == "__main__":
    out = Path(__file__).with_name("hello.pbapp")
    out.write_bytes(build())
    print(f"wrote {out} ({out.stat().st_size} bytes)")
