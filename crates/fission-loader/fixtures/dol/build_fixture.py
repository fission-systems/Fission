#!/usr/bin/env python3
"""Write hello.dol: a hand-built Nintendo GameCube/Wii DOL for loader tests.

The 0x100-byte big-endian header describes one 8-byte text section at file
offset 0x100, loaded at 0x80003100 and entered there.
"""

from pathlib import Path

HEADER_SIZE = 0x100
TEXT_OFFSET = 0x100
TEXT_ADDRESS = 0x80003100

# 3860002a  li r3, 42
# 4e800020  blr
CODE = bytes.fromhex("38 60 00 2a 4e 80 00 20")


def build() -> bytes:
    header = bytearray(HEADER_SIZE)

    def put32(offset: int, value: int) -> None:
        header[offset : offset + 4] = value.to_bytes(4, "big")

    put32(0x00, TEXT_OFFSET)  # text_0 file offset
    put32(0x48, TEXT_ADDRESS)  # text_0 load address
    put32(0x90, len(CODE))  # text_0 size
    put32(0xE0, TEXT_ADDRESS)  # entry point
    # The other six text sections, eleven data sections and BSS stay zero.

    return bytes(header) + CODE


if __name__ == "__main__":
    out = Path(__file__).with_name("hello.dol")
    out.write_bytes(build())
    print(f"wrote {out} ({out.stat().st_size} bytes)")
