#!/usr/bin/env python3
"""Write hello.nro: a hand-built Nintendo Switch homebrew NRO0 for loader tests.

The ABI entry branch is at image offset 0 and jumps to the code at 0x80.
The text segment covers the header (offset 0), followed by 4 bytes of rodata,
4 bytes of data and a 0x10-byte BSS.
"""

from pathlib import Path

MAGIC = b"NRO0"
SIZE = 0x90
TEXT_SIZE = 0x88
RO_OFFSET = 0x88
DATA_OFFSET = 0x8C


def build() -> bytes:
    image = bytearray(SIZE)

    def put32(offset: int, value: int) -> None:
        image[offset : offset + 4] = value.to_bytes(4, "little")

    put32(0x00, 0x14000020)  # b #0x80
    image[0x10:0x14] = MAGIC
    put32(0x14, 0)  # version
    put32(0x18, SIZE)  # declared image size
    put32(0x20, 0)  # text file/memory offset
    put32(0x24, TEXT_SIZE)  # text size (covers the 0x80-byte header)
    put32(0x28, RO_OFFSET)  # rodata offset
    put32(0x2C, 4)  # rodata size
    put32(0x30, DATA_OFFSET)  # data offset
    put32(0x34, 4)  # data size
    put32(0x38, 0x10)  # BSS size

    # 52800540  movz w0, #42   (mov w0, #42)
    # d65f03c0  ret
    put32(0x80, 0x52800540)
    put32(0x84, 0xD65F03C0)
    image[RO_OFFSET : RO_OFFSET + 4] = b"RO!!"
    image[DATA_OFFSET : DATA_OFFSET + 4] = b"DATA"
    return bytes(image)


if __name__ == "__main__":
    out = Path(__file__).with_name("hello.nro")
    out.write_bytes(build())
    print(f"wrote {out} ({out.stat().st_size} bytes)")
