#!/usr/bin/env python3
"""Write hello.cgc: a hand-built DARPA CGC ELF32-like executable for tests.

One PT_LOAD segment maps the six-byte i386 `mov eax, 42; ret` text at
0x08048000 from file offset 0x100.
"""

from pathlib import Path

LOAD_ADDRESS = 0x08048000
CODE_OFFSET = 0x100
# b8 2a 00 00 00  mov eax, 42
# c3              ret
CODE = bytes.fromhex("b8 2a 00 00 00 c3")


def build() -> bytes:
    data = bytearray(CODE_OFFSET + len(CODE))

    def put16(offset: int, value: int) -> None:
        data[offset : offset + 2] = value.to_bytes(2, "little")

    def put32(offset: int, value: int) -> None:
        data[offset : offset + 4] = value.to_bytes(4, "little")

    data[0:4] = b"\x7fCGC"
    data[4:8] = bytes([1, 1, 1, 0x43])  # ELFCLASS32, ELFDATA2LSB, EV_CURRENT, CGC OSABI
    put16(16, 2)  # e_type = ET_EXEC
    put16(18, 3)  # e_machine = EM_386
    put32(20, 1)  # e_version
    put32(24, LOAD_ADDRESS)  # e_entry
    put32(28, 52)  # e_phoff
    put16(40, 52)  # e_ehsize
    put16(42, 32)  # e_phentsize
    put16(44, 1)  # e_phnum

    ph = 52
    put32(ph + 0, 1)  # p_type = PT_LOAD
    put32(ph + 4, CODE_OFFSET)  # p_offset
    put32(ph + 8, LOAD_ADDRESS)  # p_vaddr
    put32(ph + 12, LOAD_ADDRESS)  # p_paddr
    put32(ph + 16, len(CODE))  # p_filesz
    put32(ph + 20, 0x1000)  # p_memsz
    put32(ph + 24, 5)  # p_flags = PF_R | PF_X
    put32(ph + 28, 0x1000)  # p_align

    data[CODE_OFFSET : CODE_OFFSET + len(CODE)] = CODE
    return bytes(data)


if __name__ == "__main__":
    out = Path(__file__).with_name("hello.cgc")
    out.write_bytes(build())
    print(f"wrote {out} ({out.stat().st_size} bytes)")
