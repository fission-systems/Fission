#!/usr/bin/env python3
"""Independent Unicorn check for the wave7 imported SLEIGH oracles.

Requires the optional `unicorn` Python package (`pip install unicorn`). It is
not a CI dependency; this script records how the expected register/memory
values in `crates/fission-emulator/tests/integration/imported_elf_oracles.rs`
were produced for architectures that Unicorn can execute.

Run from the repository root: `python3 scripts/sleigh/verify_imported_oracles.py`
"""

from __future__ import annotations

import sys


def check_v30mz() -> None:
    from unicorn import UC_ARCH_X86, UC_MODE_16, Uc
    from unicorn.x86_const import UC_X86_REG_AX, UC_X86_REG_CX, UC_X86_REG_DS, UC_X86_REG_IP

    code = bytes(
        [
            0xB8, 0x0A, 0x00,  # mov ax, 10
            0x05, 0x20, 0x00,  # add ax, 32
            0x2D, 0x05, 0x00,  # sub ax, 5
            0x35, 0x03, 0x00,  # xor ax, 3
            0xD1, 0xE0,        # shl ax, 1
            0xD1, 0xE0,        # shl ax, 1
            0xA3, 0x00, 0x03,  # mov [0x0300], ax
            0xA1, 0x00, 0x03,  # mov ax, [0x0300]
            0xB9, 0x07, 0x00,  # mov cx, 7
            0x81, 0xC1, 0x05, 0x00,  # add cx, 5
            0xEB, 0x00,        # jmp next
        ]
    )
    uc = Uc(UC_ARCH_X86, UC_MODE_16)
    uc.mem_map(0, 0x2000)
    uc.mem_write(0x1000, code)
    uc.reg_write(UC_X86_REG_DS, 0)
    uc.reg_write(UC_X86_REG_IP, 0x1000)
    uc.emu_start(0x1000, 0x1000 + len(code))
    ax = uc.reg_read(UC_X86_REG_AX)
    cx = uc.reg_read(UC_X86_REG_CX)
    mem = bytes(uc.mem_read(0x0300, 2))
    assert (ax, cx, mem) == (152, 12, b"\x98\x00"), (ax, cx, mem.hex())
    print(f"V30MZ: AX={ax} CX={cx} [0x300]={mem.hex()}")


def check_n64rsp() -> None:
    from unicorn import UC_ARCH_MIPS, UC_MODE_BIG_ENDIAN, UC_MODE_MIPS32, Uc
    from unicorn.mips_const import (
        UC_MIPS_REG_1, UC_MIPS_REG_2, UC_MIPS_REG_3, UC_MIPS_REG_4, UC_MIPS_REG_5,
        UC_MIPS_REG_6, UC_MIPS_REG_7, UC_MIPS_REG_10, UC_MIPS_REG_11, UC_MIPS_REG_PC,
    )

    words = [
        0x2401_000A, 0x2402_0020, 0x0022_1821, 0x2404_0005, 0x0064_2823, 0x38A6_0003,
        0x0006_3880, 0xAC07_0100, 0x8C09_0100, 0x240A_0005, 0x254A_FFFF, 0x1540_FFFE,
        0x256B_0001, 0x1000_0001, 0x0000_0000,
    ]
    code = b"".join(w.to_bytes(4, "big") for w in words)
    uc = Uc(UC_ARCH_MIPS, UC_MODE_MIPS32 | UC_MODE_BIG_ENDIAN)
    uc.mem_map(0, 0x2000)
    uc.mem_write(0x1000, code)
    uc.reg_write(UC_MIPS_REG_PC, 0x1000)
    uc.emu_start(0x1000, 0x1000 + len(code))
    regs = {
        "r1": uc.reg_read(UC_MIPS_REG_1),
        "r2": uc.reg_read(UC_MIPS_REG_2),
        "r3": uc.reg_read(UC_MIPS_REG_3),
        "r4": uc.reg_read(UC_MIPS_REG_4),
        "r5": uc.reg_read(UC_MIPS_REG_5),
        "r6": uc.reg_read(UC_MIPS_REG_6),
        "r7": uc.reg_read(UC_MIPS_REG_7),
        "r10": uc.reg_read(UC_MIPS_REG_10),
        "r11": uc.reg_read(UC_MIPS_REG_11),
    }
    want = {"r1": 10, "r2": 32, "r3": 42, "r4": 5, "r5": 37, "r6": 38, "r7": 152,
            "r10": 0, "r11": 5}
    assert regs == want, regs
    # Unicorn 2.1.2's MIPS-BE mode stores data little-endian (r9 would read
    # 0x98000000 here). The Rust test checks the architectural big-endian
    # bytes [00,00,00,98] and r9=152 directly.
    print("N64RSP:", " ".join(f"{k}={v}" for k, v in regs.items()))


def main() -> int:
    try:
        check_v30mz()
        check_n64rsp()
    except ImportError as exc:
        print(f"unicorn is required for this optional oracle check: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
