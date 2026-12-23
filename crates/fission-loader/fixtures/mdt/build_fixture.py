#!/usr/bin/env python3
"""Write hello.mdt and its split sibling parts hello.b00 / hello.b01.

hello.mdt is a hand-built ELF32 little-endian ARM MDT layout descriptor with
two program headers; neither segment is embedded in the descriptor:

  phdr 0: layout segment (p_flags type 7), p_filesz 8, p_memsz 8,
          p_paddr 0x10000000, p_vaddr 0x80000000 -> hello.b00 (RX)
  phdr 1: hash/signature segment (p_flags type 2), p_filesz 16, p_memsz 16,
          p_paddr 0x10001000, p_vaddr 0x80001000 -> hello.b01 (R)

The ELF header entry is 0x10000000 (the physical address of phdr 0), which
the loader maps to virtual address 0x80000000. The split condition follows
the Linux qcom_mdt loader: p_offset + p_filesz lies past the descriptor file.
"""

from pathlib import Path

ELF32_HEADER_SIZE = 52
PHDR_SIZE = 32
PHNUM = 2
MDT_SIZE = ELF32_HEADER_SIZE + PHNUM * PHDR_SIZE

CODE_VA = 0x8000_0000
CODE_PA = 0x1000_0000
CODE_SIZE = 8
SIGN_VA = 0x8000_1000
SIGN_PA = 0x1000_1000
SIGN_SIZE = 16

QCOM_MDT_TYPE_MASK = 7 << 24
QCOM_MDT_TYPE_LAYOUT = 7 << 24
QCOM_MDT_TYPE_HASH = 2 << 24
PF_X = 1
PF_W = 2
PF_R = 4
PT_LOAD = 1

# ARM: mov r0, #42; bx lr
CODE = bytes.fromhex("2a 00 a0 e3 1e ff 2f e1")
SIGNATURE = b"MDT-AUTH-HEADER\x00"


def put16(buf: bytearray, offset: int, value: int) -> None:
    buf[offset : offset + 2] = value.to_bytes(2, "little")


def put32(buf: bytearray, offset: int, value: int) -> None:
    buf[offset : offset + 4] = value.to_bytes(4, "little")


def build_mdt() -> bytes:
    image = bytearray(MDT_SIZE)
    image[0:4] = b"\x7fELF"
    image[4] = 1  # ELFCLASS32
    image[5] = 1  # ELFDATA2LSB
    image[6] = 1  # EV_CURRENT
    put16(image, 0x10, 2)  # e_type = ET_EXEC
    put16(image, 0x12, 40)  # e_machine = EM_ARM
    put32(image, 0x14, 1)  # e_version
    put32(image, 0x18, CODE_PA)  # e_entry (physical address)
    put32(image, 0x1C, ELF32_HEADER_SIZE)  # e_phoff
    put32(image, 0x20, 0)  # e_shoff
    put32(image, 0x24, 0)  # e_flags
    put16(image, 0x28, ELF32_HEADER_SIZE)  # e_ehsize
    put16(image, 0x2A, PHDR_SIZE)  # e_phentsize
    put16(image, 0x2C, PHNUM)  # e_phnum
    put16(image, 0x2E, 0)  # e_shentsize
    put16(image, 0x30, 0)  # e_shnum
    put16(image, 0x32, 0)  # e_shstrndx

    # phdr 0 (0x34): layout code part, split out to hello.b00.
    ph0 = ELF32_HEADER_SIZE
    put32(image, ph0 + 0x00, PT_LOAD)
    put32(image, ph0 + 0x04, 0x1000)  # p_offset past hello.mdt -> split
    put32(image, ph0 + 0x08, CODE_VA)
    put32(image, ph0 + 0x0C, CODE_PA)
    put32(image, ph0 + 0x10, CODE_SIZE)
    put32(image, ph0 + 0x14, CODE_SIZE)
    put32(image, ph0 + 0x18, QCOM_MDT_TYPE_LAYOUT | PF_R | PF_X)
    put32(image, ph0 + 0x1C, 0x1000)

    # phdr 1 (0x54): hash/signature part, split out to hello.b01.
    ph1 = ELF32_HEADER_SIZE + PHDR_SIZE
    put32(image, ph1 + 0x00, PT_LOAD)
    put32(image, ph1 + 0x04, 0x2000)  # p_offset past hello.mdt -> split
    put32(image, ph1 + 0x08, SIGN_VA)
    put32(image, ph1 + 0x0C, SIGN_PA)
    put32(image, ph1 + 0x10, SIGN_SIZE)
    put32(image, ph1 + 0x14, SIGN_SIZE)
    put32(image, ph1 + 0x18, QCOM_MDT_TYPE_HASH | PF_R)
    put32(image, ph1 + 0x1C, 0x1000)

    assert len(CODE) == CODE_SIZE
    assert len(SIGNATURE) == SIGN_SIZE
    return bytes(image)


if __name__ == "__main__":
    root = Path(__file__)
    outputs = {
        "hello.mdt": build_mdt(),
        "hello.b00": CODE,
        "hello.b01": SIGNATURE,
    }
    for name, data in outputs.items():
        out = root.with_name(name)
        out.write_bytes(data)
        print(f"wrote {out} ({out.stat().st_size} bytes)")
