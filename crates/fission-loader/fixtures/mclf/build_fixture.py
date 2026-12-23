#!/usr/bin/env python3
"""Write hello.mclf: a hand-built MobiCore MCLF trustlet image for tests.

Text is the image from file offset 0 (header included) at 0x100000; data
follows at file offset 0x110 and loads at 0x200000; BSS follows data in
memory. Entry is 0x100101 (Thumb bit set) pointing at two Thumb instructions.
"""

from pathlib import Path

TEXT_VA = 0x100000
TEXT_LEN = 0x110
DATA_VA = 0x200000
DATA_LEN = 8
BSS_LEN = 0x20
ENTRY = 0x100101  # text_va + 0x100 + Thumb bit

# 2a 20  movs r0, #42
# 70 47  bx lr
CODE = bytes.fromhex("2a 20 70 47")
DATA = b"DATA1234"


def build() -> bytes:
    image = bytearray(TEXT_LEN + DATA_LEN)

    def put32(offset: int, value: int) -> None:
        image[offset : offset + 4] = value.to_bytes(4, "little")

    image[0:4] = b"MCLF"
    put32(0x04, 0x00020001)  # version
    put32(0x30, TEXT_VA)
    put32(0x34, TEXT_LEN)
    put32(0x38, DATA_VA)
    put32(0x3C, DATA_LEN)
    put32(0x40, BSS_LEN)
    put32(0x44, ENTRY)
    image[0x100 : 0x100 + len(CODE)] = CODE
    image[TEXT_LEN : TEXT_LEN + DATA_LEN] = DATA
    return bytes(image)


if __name__ == "__main__":
    out = Path(__file__).with_name("hello.mclf")
    out.write_bytes(build())
    print(f"wrote {out} ({out.stat().st_size} bytes)")
