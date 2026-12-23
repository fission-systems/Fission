#!/usr/bin/env python3
"""Write hello.nso: a hand-built Nintendo Switch NSO0 executable for tests.

The 0x100-byte header describes a 8-byte `.text` at memory offset 0 stored
LZ4-compressed as a single literal sequence at file offset 0x100, 4 bytes of
`.rodata` at 0x1000, 4 bytes of `.data` at 0x2000 and 0x10 bytes of BSS. All
three SHA-256 hash flags are set and the header hashes match the uncompressed
bytes.
"""

from hashlib import sha256
from pathlib import Path

HEADER_SIZE = 0x100

# 52800540  movz w0, #42   (mov w0, #42)
# d65f03c0  ret
TEXT = bytes.fromhex("40 05 80 52 c0 03 5f d6")
RODATA = b"RO!!"
DATA = b"DATA"

TEXT_FILE = 0x100
RO_FILE = TEXT_FILE + 1 + len(TEXT)  # one literal-sequence token byte + text
DATA_FILE = RO_FILE + len(RODATA)


def build() -> bytes:
    image = bytearray(DATA_FILE + len(DATA))

    def put32(offset: int, value: int) -> None:
        image[offset : offset + 4] = value.to_bytes(4, "little")

    image[0:4] = b"NSO0"
    put32(0x04, 0)
    put32(0x08, 0)
    put32(0x0C, 0x39)  # text compress + text/ro/data SHA-256 checks
    put32(0x10, TEXT_FILE)
    put32(0x14, 0)  # text memory offset
    put32(0x18, len(TEXT))
    put32(0x1C, 0)
    put32(0x20, RO_FILE)
    put32(0x24, 0x1000)  # ro memory offset
    put32(0x28, len(RODATA))
    put32(0x2C, 0)
    put32(0x30, DATA_FILE)
    put32(0x34, 0x2000)  # data memory offset
    put32(0x38, len(DATA))
    put32(0x3C, 0x10)  # BSS size
    put32(0x60, 1 + len(TEXT))  # compressed .text size
    put32(0x64, len(RODATA))
    put32(0x68, len(DATA))
    image[0xA0:0xC0] = sha256(TEXT).digest()
    image[0xC0:0xE0] = sha256(RODATA).digest()
    image[0xE0:0x100] = sha256(DATA).digest()

    # One LZ4 literal-only sequence: token 0x80 (8 literals), then the text.
    image[TEXT_FILE] = 0x80
    image[TEXT_FILE + 1 : TEXT_FILE + 1 + len(TEXT)] = TEXT
    image[RO_FILE : RO_FILE + len(RODATA)] = RODATA
    image[DATA_FILE : DATA_FILE + len(DATA)] = DATA
    return bytes(image)


if __name__ == "__main__":
    out = Path(__file__).with_name("hello.nso")
    out.write_bytes(build())
    print(f"wrote {out} ({out.stat().st_size} bytes)")
