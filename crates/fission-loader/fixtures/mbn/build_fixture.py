#!/usr/bin/env python3
"""Write hello.mbn: a hand-built legacy Qualcomm MBN version 3 image for tests.

40-byte little-endian header (all fields u32):
  image_id      1
  version       3
  image_src     0 (ignored by the loader)
  image_dest    0x1000 (load address)
  image_size    12 (code + signature + certificate)
  code_size     4
  sig_ptr       0x1004 (image_dest + code_size)
  sig_size      4
  cert_ptr      0x1008 (sig_ptr + sig_size)
  cert_size     4

Payload at file offset 40: Thumb code `movs r0, #42; bx lr`, then a 4-byte
signature and 4-byte certificate chain.
"""

from pathlib import Path

HEADER_SIZE = 40
IMAGE_DEST = 0x1000
CODE_SIZE = 4
SIGN_SIZE = 4
CERT_SIZE = 4
IMAGE_SIZE = CODE_SIZE + SIGN_SIZE + CERT_SIZE


def build_mbn() -> bytes:
    image = bytearray(HEADER_SIZE + IMAGE_SIZE)

    def put32(offset: int, value: int) -> None:
        image[offset : offset + 4] = value.to_bytes(4, "little")

    put32(0, 1)  # image_id
    put32(4, 3)  # version
    put32(8, 0)  # image_src (unused)
    put32(12, IMAGE_DEST)
    put32(16, IMAGE_SIZE)
    put32(20, CODE_SIZE)
    put32(24, IMAGE_DEST + CODE_SIZE)  # sig_ptr
    put32(28, SIGN_SIZE)
    put32(32, IMAGE_DEST + CODE_SIZE + SIGN_SIZE)  # cert_ptr
    put32(36, CERT_SIZE)
    image[HEADER_SIZE : HEADER_SIZE + 4] = bytes([0x2A, 0x20, 0x70, 0x47])
    image[HEADER_SIZE + 4 : HEADER_SIZE + 8] = b"SIGN"
    image[HEADER_SIZE + 8 : HEADER_SIZE + 12] = b"CERT"
    return bytes(image)


if __name__ == "__main__":
    out = Path(__file__).with_name("hello.mbn")
    out.write_bytes(build_mbn())
    print(f"wrote {out} ({out.stat().st_size} bytes)")
