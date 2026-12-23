#!/usr/bin/env python3
"""Write hello_mz.exe: a hand-built DOS MZ executable for loader tests.

The image prints "Hi$" with INT 21h/09h and exits through INT 21h/4Ch. The
one relocation entry points at the segment immediate of `mov ax, <seg>`,
which the DOS loader adds the load segment to; the tests use load segment
0x1000.
"""

from pathlib import Path

HEADER_SIZE = 0x40
IMAGE_SIZE = 0x20

# b8 00 00       mov ax, 0000h   ; relocation target: word at image offset 1
# 8e d8          mov ds, ax
# ba 14 00       mov dx, 0014h   ; "Hi$" in this image
# b4 09          mov ah, 09h
# cd 21          int 21h
# b8 00 4c       mov ax, 4c00h
# cd 21          int 21h
CODE = bytes.fromhex("b8 00 00 8e d8 ba 14 00 b4 09 cd 21 b8 00 4c cd 21")
MESSAGE = b"Hi$"


def build() -> bytes:
    total_size = HEADER_SIZE + IMAGE_SIZE
    header = bytearray(HEADER_SIZE)

    def put16(offset: int, value: int) -> None:
        header[offset : offset + 2] = value.to_bytes(2, "little")

    header[0:2] = b"MZ"
    put16(0x02, total_size % 512 or 512)  # e_cblp: bytes in the last page
    put16(0x04, (total_size + 511) // 512)  # e_cp: pages
    put16(0x06, 1)  # e_crlc: one relocation entry
    put16(0x08, HEADER_SIZE // 16)  # e_cparhdr: header length in paragraphs
    put16(0x0A, 0)  # e_minalloc
    put16(0x0C, 0xFFFF)  # e_maxalloc
    put16(0x0E, 0)  # e_ss
    put16(0x10, 0x80)  # e_sp
    put16(0x12, 0)  # e_csum
    put16(0x14, 0)  # e_ip
    put16(0x16, 0)  # e_cs
    put16(0x18, 0x1E)  # e_lfarlc: relocation table starts here
    put16(0x1A, 0)  # e_ovno
    put16(0x1E, 0x0001)  # relocation: offset 1
    put16(0x20, 0x0000)  # relocation: segment 0 (relative to load segment)
    header[0x3C:0x40] = (0).to_bytes(4, "little")  # e_lfanew

    image = bytearray(IMAGE_SIZE)
    image[0 : len(CODE)] = CODE
    assert len(CODE) <= 0x14
    image[0x14 : 0x14 + len(MESSAGE)] = MESSAGE

    return bytes(header) + bytes(image)


if __name__ == "__main__":
    out = Path(__file__).with_name("hello_mz.exe")
    out.write_bytes(build())
    print(f"wrote {out} ({out.stat().st_size} bytes)")
