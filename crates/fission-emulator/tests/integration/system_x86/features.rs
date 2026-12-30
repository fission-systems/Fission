//! The features that 64-bit mode requires, and CPUID therefore reports: every
//! encoding of MMX, SSE, SSE2 and x87 runs, or is known not to.

use super::*;

/// Where the ModRM byte's operand may be.
#[derive(Clone, Copy, PartialEq)]
enum Operand {
    Either,
    Memory,
    Register,
}
use Operand::{Either, Memory, Register};

/// The first and the last of a range.
type Opcodes = (u8, u8);

fn each(ranges: &[Opcodes]) -> impl Iterator<Item = u8> + '_ {
    ranges.iter().flat_map(|&(first, last)| first..=last)
}

/// The opcodes after `0F` by mandatory prefix (SDM, volume 2, table A-3), but
/// for the opcode extensions in [`EXTENDED`].
const SIMD: &[(&[u8], Operand, &[Opcodes])] = &[
    (
        &[],
        Either,
        &[
            (0x10, 0x12),
            (0x14, 0x16),
            (0x28, 0x2A),
            (0x2C, 0x2F),
            (0x51, 0x6B),
            (0x6E, 0x70),
            (0x74, 0x76),
            (0x7E, 0x7F),
            (0xC2, 0xC2),
            (0xC4, 0xC4),
            (0xC6, 0xC6),
            (0xD1, 0xD5),
            (0xD8, 0xE5),
            (0xE8, 0xEF),
            (0xF1, 0xF6),
            (0xF8, 0xFE),
        ],
    ),
    (
        &[],
        Memory,
        &[
            (0x13, 0x13),
            (0x17, 0x17),
            (0x2B, 0x2B),
            (0xC3, 0xC3),
            (0xE7, 0xE7),
        ],
    ),
    (
        &[],
        Register,
        &[(0x50, 0x50), (0xC5, 0xC5), (0xD7, 0xD7), (0xF7, 0xF7)],
    ),
    (
        &[0x66],
        Either,
        &[
            (0x10, 0x11),
            (0x14, 0x15),
            (0x28, 0x2A),
            (0x2C, 0x2F),
            (0x51, 0x51),
            (0x54, 0x70),
            (0x74, 0x76),
            (0x7E, 0x7F),
            (0xC2, 0xC2),
            (0xC4, 0xC4),
            (0xC6, 0xC6),
            (0xD1, 0xD6),
            (0xD8, 0xE6),
            (0xE8, 0xEF),
            (0xF1, 0xF6),
            (0xF8, 0xFE),
        ],
    ),
    (
        &[0x66],
        Memory,
        &[(0x12, 0x13), (0x16, 0x17), (0x2B, 0x2B), (0xE7, 0xE7)],
    ),
    (
        &[0x66],
        Register,
        &[(0x50, 0x50), (0xC5, 0xC5), (0xD7, 0xD7), (0xF7, 0xF7)],
    ),
    (
        &[0xF3],
        Either,
        &[
            (0x10, 0x11),
            (0x2A, 0x2A),
            (0x2C, 0x2D),
            (0x51, 0x53),
            (0x58, 0x5F),
            (0x6F, 0x70),
            (0x7E, 0x7F),
            (0xC2, 0xC2),
            (0xE6, 0xE6),
        ],
    ),
    (&[0xF3], Register, &[(0xD6, 0xD6)]),
    (
        &[0xF2],
        Either,
        &[
            (0x10, 0x11),
            (0x2A, 0x2A),
            (0x2C, 0x2D),
            (0x51, 0x51),
            (0x58, 0x5A),
            (0x5C, 0x5F),
            (0x70, 0x70),
            (0xC2, 0xC2),
            (0xE6, 0xE6),
        ],
    ),
    (&[0xF2], Register, &[(0xD6, 0xD6)]),
];

/// Opcode and `/digit`: shifts by an immediate, then `FXSAVE`, `FXRSTOR`,
/// `LDMXCSR`, `STMXCSR`, `CLFLUSH` and the prefetches.
const EXTENDED: &[(&[u8], u8, Operand, &[u8])] = &[
    (&[], 0x71, Register, &[2, 4, 6]),
    (&[], 0x72, Register, &[2, 4, 6]),
    (&[], 0x73, Register, &[2, 6]),
    (&[0x66], 0x71, Register, &[2, 4, 6]),
    (&[0x66], 0x72, Register, &[2, 4, 6]),
    (&[0x66], 0x73, Register, &[2, 3, 6, 7]),
    (&[], 0xAE, Memory, &[0, 1, 2, 3, 7]),
    (&[], 0x18, Memory, &[0, 1, 2, 3]),
];

/// `EMMS`, `LFENCE`, `MFENCE` and `SFENCE`.
const FIXED: &[&[u8]] = &[
    &[0x0F, 0x77],
    &[0x0F, 0xAE, 0xE8],
    &[0x0F, 0xAE, 0xF0],
    &[0x0F, 0xAE, 0xF8],
];

/// The x87 opcodes `D8` to `DF`: the `/digit`s that have a memory operand
/// (`FISTTP` is SSE3), and the second bytes that do not (tables A-7 to A-22).
const X87: [(u8, &[u8], &[Opcodes]); 8] = [
    (0xD8, &[0, 1, 2, 3, 4, 5, 6, 7], &[(0xC0, 0xFF)]),
    (
        0xD9,
        &[0, 2, 3, 4, 5, 6, 7],
        &[
            (0xC0, 0xD0),
            (0xE0, 0xE1),
            (0xE4, 0xE5),
            (0xE8, 0xEE),
            (0xF0, 0xFF),
        ],
    ),
    (
        0xDA,
        &[0, 1, 2, 3, 4, 5, 6, 7],
        &[(0xC0, 0xDF), (0xE9, 0xE9)],
    ),
    (
        0xDB,
        &[0, 2, 3, 5, 7],
        &[(0xC0, 0xDF), (0xE2, 0xE3), (0xE8, 0xF7)],
    ),
    (
        0xDC,
        &[0, 1, 2, 3, 4, 5, 6, 7],
        &[(0xC0, 0xCF), (0xE0, 0xFF)],
    ),
    (0xDD, &[0, 2, 3, 4, 6, 7], &[(0xC0, 0xC7), (0xD0, 0xEF)]),
    (
        0xDE,
        &[0, 1, 2, 3, 4, 5, 6, 7],
        &[(0xC0, 0xCF), (0xD9, 0xD9), (0xE0, 0xFF)],
    ),
    (0xDF, &[0, 2, 3, 4, 5, 6, 7], &[(0xE0, 0xE0), (0xE8, 0xF7)]),
];

/// `[rbx]` for register field `digit`.
fn memory(digit: u8) -> u8 {
    digit << 3 | 3
}

/// Register 1 for register field `digit`.
fn register(digit: u8) -> u8 {
    0xC0 | digit << 3 | 1
}

fn encodings() -> Vec<Vec<u8>> {
    let mut found = Vec::new();
    for &(prefix, operand, opcodes) in SIMD {
        for opcode in each(opcodes) {
            for modrm in [memory(2), register(2)] {
                let is_register = modrm >= 0xC0;
                if operand != Either && is_register != (operand == Register) {
                    continue;
                }
                for rex in [&[][..], &[0x48]] {
                    let mut code = [prefix, rex, &[0x0F, opcode, modrm]].concat();
                    if matches!(opcode, 0x70 | 0xC2 | 0xC4..=0xC6) {
                        code.push(1);
                    }
                    found.push(code);
                }
            }
        }
    }
    for &(prefix, opcode, operand, digits) in EXTENDED {
        for &digit in digits {
            found.push(if operand == Register {
                [prefix, &[0x0F, opcode, register(digit), 1]].concat()
            } else {
                [prefix, &[0x0F, opcode, memory(digit)]].concat()
            });
        }
    }
    found.extend(FIXED.iter().map(|code| code.to_vec()));
    for (opcode, digits, others) in X87 {
        found.extend(digits.iter().map(|&digit| vec![opcode, memory(digit)]));
        found.extend(each(others).map(|second| vec![opcode, second]));
    }
    found
}

/// The instructions that stop the run, as `system::x86::cpuid` lists them.
const MISSING: [(&str, &[&[u8]]); 14] = [
    ("PSHUFW", &[&[0x0F, 0x70]]),
    ("MASKMOVQ", &[&[0x0F, 0xF7]]),
    ("MASKMOVDQU", &[&[0x66, 0x0F, 0xF7]]),
    ("MOVDQ2Q", &[&[0xF2, 0x0F, 0xD6]]),
    ("F2XM1", &[&[0xD9, 0xF0]]),
    ("FYL2X and FYL2XP1", &[&[0xD9, 0xF1], &[0xD9, 0xF9]]),
    ("FPTAN", &[&[0xD9, 0xF2]]),
    ("FPATAN", &[&[0xD9, 0xF3]]),
    ("FXTRACT", &[&[0xD9, 0xF4]]),
    ("FPREM and FPREM1", &[&[0xD9, 0xF5], &[0xD9, 0xF8]]),
    (
        "FSINCOS, FSIN and FCOS",
        &[&[0xD9, 0xFB], &[0xD9, 0xFE], &[0xD9, 0xFF]],
    ),
    ("FSCALE", &[&[0xD9, 0xFD]]),
    ("FBLD", &[&[0xDF, 0x23]]),
    ("FBSTP", &[&[0xDF, 0x33]]),
];

fn is_missing(code: &[u8]) -> bool {
    let without_rex: Vec<u8> = code.iter().copied().filter(|&byte| byte != 0x48).collect();
    MISSING
        .iter()
        .any(|(_, starts)| starts.iter().any(|start| without_rex.starts_with(start)))
}

#[test]
fn every_instruction_that_64_bit_mode_requires_runs_or_is_known_not_to() {
    /// `fninit; fld1; fld1`: two values for the x87 instructions.
    const BEFORE: [u8; 6] = [0xDB, 0xE3, 0xD9, 0xE8, 0xD9, 0xE8];
    const BUFFER: u64 = 0x13_0000;
    let mut guest = Guest::new(&BEFORE);
    let encodings = encodings();
    assert!(encodings.len() > 1000);
    for code in &encodings {
        {
            let mut m = guest.machine();
            m.bus.load_phys_bytes(KERNEL + 6, code).unwrap();
            m.bus.load_phys_bytes(BUFFER, &[0; 512]).unwrap();
            m.cpu.halted = false;
        }
        guest.emu.pc = KERNEL;
        for (name, value) in [
            ("RSP", KERNEL_STACK),
            ("RBX", BUFFER),
            ("RDI", BUFFER),
            ("RCX", 1),
            ("MXCSR", 0x1F80),
        ] {
            guest.set(name, value);
        }
        guest.try_run(3).unwrap();
        let result = guest.try_run(1);
        assert_eq!(result.is_err(), is_missing(code), "{code:02X?}: {result:?}");
        let len = if result.is_ok() { code.len() } else { 0 };
        assert_eq!(guest.emu.pc, KERNEL + 6 + len as u64, "{code:02X?}");
    }
}
