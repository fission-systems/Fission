#!/usr/bin/env python3
"""Write hello.out: a hand-built 32-bit i386 Linux-layout a.out for tests.

OMAGIC header with a_info = (M_386 << 16) | OMAGIC, one 10-byte text segment
starting at file offset 32, and entry 4 (`mov eax, 42; ret` after 4 NOPs).
"""

from pathlib import Path

OMAGIC = 0o407
M_386 = 100
ENTRY = 4
# 4 bytes of NOPs, then b8 2a 00 00 00 (mov eax, 42), c3 (ret).
TEXT = bytes.fromhex("90 90 90 90 b8 2a 00 00 00 c3")


def build() -> bytes:
    header = bytearray(32)

    def put32(offset: int, value: int) -> None:
        header[offset : offset + 4] = value.to_bytes(4, "little")

    put32(0, (M_386 << 16) | OMAGIC)  # a_info: machine M_386, magic OMAGIC
    put32(4, len(TEXT))  # a_text
    put32(8, 0)  # a_data
    put32(12, 0)  # a_bss
    put32(16, 0)  # a_syms
    put32(20, ENTRY)  # a_entry
    put32(24, 0)  # a_trsize
    put32(28, 0)  # a_drsize
    return bytes(header) + TEXT


if __name__ == "__main__":
    out = Path(__file__).with_name("hello.out")
    out.write_bytes(build())
    print(f"wrote {out} ({out.stat().st_size} bytes)")
