#!/usr/bin/env python3
"""Write hello.nes: a hand-built NES NROM-128 (16 KiB PRG) iNES image for tests.

Mapper 0 with one 16 KiB PRG bank and no CHR ROM (CHR RAM). The PRG bytes
open with `lda #42; rts` at CPU address 0x8000, and the reset vector at PRG
offset 0x3ffc is 0x8000.
"""

from pathlib import Path

PRG_SIZE = 0x4000


def build() -> bytes:
    image = bytearray(16 + PRG_SIZE)
    image[0:4] = b"NES\x1a"
    image[4] = 1  # 1 x 16 KiB PRG bank
    image[5] = 0  # no CHR ROM
    image[6] = 0  # mapper 0 low nibble + flags
    image[7] = 0  # mapper 0 high nibble
    prg = 16
    # a9 2a  lda #$2a
    # 60     rts
    image[prg : prg + 3] = bytes.fromhex("a9 2a 60")
    # NMI 0x0000, RESET 0x8000, IRQ/BRK 0x8000.
    image[prg + 0x3FFA : prg + 0x3FFC] = (0x0000).to_bytes(2, "little")
    image[prg + 0x3FFC : prg + 0x3FFE] = (0x8000).to_bytes(2, "little")
    image[prg + 0x3FFE : prg + 0x4000] = (0x8000).to_bytes(2, "little")
    return bytes(image)


if __name__ == "__main__":
    out = Path(__file__).with_name("hello.nes")
    out.write_bytes(build())
    print(f"wrote {out} ({out.stat().st_size} bytes)")
