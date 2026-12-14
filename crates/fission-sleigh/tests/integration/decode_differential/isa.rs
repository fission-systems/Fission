//! The ISAs compared, each mapped to Fission's language, an `llvm-mc` triple
//! and a GNU `objdump` machine.
//!
//! Feature sets are chosen as close to the SLEIGH spec as each tool allows.
//! Where a tool cannot be narrowed (GNU objdump decodes every PowerPC and
//! AArch64 extension it knows; for raw RISC-V bytes it assumes RV64GC), the
//! difference shows up as INCONCLUSIVE (the oracles disagree) or as a
//! baselined DIVERGED with the spec's feature set as its reason.

/// How `llvm-mc` prints a direct branch's operand, which it prints relative
/// (its instruction printer prints addresses only for llvm-objdump).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LlvmBranch {
    /// Relative to the end of the instruction (`jmp -2`).
    X86,
    /// Relative to the instruction's own address (`b #8`, `beq a0, a1, 8`).
    Own,
    /// A32: relative to the instruction address + 8 (`b #-8`).
    Arm,
    /// T32: relative to the instruction address + 4; `blx` from the
    /// word-aligned PC (`Align(PC, 4)`, ARM ARM A8.8.25).
    Thumb,
    /// MIPS: branches relative to the instruction (the printer already
    /// added the delay-slot 4); `j`/`jal`/`jalx` print the in-region offset,
    /// combined with the delay slot's top four address bits.
    Mips,
    /// PowerPC: `.+N` / `.-N` relative, a bare number absolute (`ba`).
    Ppc,
}

pub struct Isa {
    /// The name used in case ids, the baseline and the environment filter.
    pub name: &'static str,
    /// Fission's SLEIGH language (`RuntimeSleighFrontend::new_for_language`).
    pub language: &'static str,
    /// Decode with the low-bit code mode (Thumb) context set.
    pub thumb: bool,
    pub llvm_triple: &'static str,
    pub llvm_args: &'static [&'static str],
    pub llvm_branch: LlvmBranch,
    pub objdump_machine: &'static str,
    pub objdump_args: &'static [&'static str],
    /// The decode granule: every instruction length is a multiple of it.
    pub unit: usize,
    /// Bytes per random case; also the longest case accepted.
    pub case_len: usize,
    /// Bytes per case in the objdump image: the case, then `pad` repeated.
    /// Variable-length ISAs need room for the case's leftover bytes to
    /// decode as anything and for the pad to bring the stream back in step.
    pub slot: usize,
    /// A short valid instruction (or several) the pad is made of.
    pub pad: &'static [u8],
    /// Address width: targets compare modulo 2^bits.
    pub addr_bits: u32,
    /// Three distinct valid instructions closing each `llvm-mc` block (see
    /// `oracle.rs`): `llvm-mc` prints no addresses, so the marker is what
    /// tells one block's output from the next.
    pub marker: &'static [u8],
    /// Instructions placed before the marker to end any IT block a case
    /// opened (Thumb): a T32 decoder carries IT state across instructions.
    pub marker_flush: &'static [u8],
    pub marker_flush_count: usize,
    /// Comment starts in both tools' output for this ISA.
    pub comments: &'static [&'static str],
    /// Whether a mnemonic (lower case, `.w`/`.n` and hint suffixes kept) is
    /// a direct branch or call whose last operand is its target.
    pub is_branch: fn(&str) -> bool,
}

pub const BASE_ADDRESS: u64 = 0x10000;

const X86_MARKER: &[u8] = &[
    0xb8, 0x55, 0xf1, 0xed, 0x5e, // mov eax, 0x5eedf155
    0xb9, 0x0d, 0xf0, 0xad, 0x0b, // mov ecx, 0x0badf00d
    0xba, 0x01, 0xc0, 0xff, 0xee, // mov edx, 0xeeffc001
];
const NOPS_X86: &[u8] = &[0x90];

fn x86_branch(m: &str) -> bool {
    m.starts_with('j') || m.starts_with("call") || m.starts_with("loop") || m == "xbegin"
}

fn aarch64_branch(m: &str) -> bool {
    matches!(m, "b" | "bl" | "cbz" | "cbnz" | "tbz" | "tbnz")
        || m.starts_with("b.")
        || m.starts_with("bc.")
}

const ARM_CONDITIONS: [&str; 16] = [
    "eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le",
];

fn arm_branch(m: &str) -> bool {
    let m = m
        .strip_suffix(".w")
        .or_else(|| m.strip_suffix(".n"))
        .unwrap_or(m);
    if matches!(m, "b" | "bl" | "blx" | "cbz" | "cbnz") {
        return true;
    }
    ["bl", "b"].iter().any(|stem| {
        m.strip_prefix(stem)
            .is_some_and(|cond| ARM_CONDITIONS.contains(&cond) || cond == "al")
    })
}

fn mips_branch(m: &str) -> bool {
    matches!(m, "j" | "jal" | "jalx") || (m.starts_with('b') && m != "break")
}

fn riscv_branch(m: &str) -> bool {
    matches!(
        m,
        "j" | "jal"
            | "beq"
            | "bne"
            | "blt"
            | "bge"
            | "bltu"
            | "bgeu"
            | "beqz"
            | "bnez"
            | "blez"
            | "bgez"
            | "bltz"
            | "bgtz"
            | "bgt"
            | "ble"
            | "bgtu"
            | "bleu"
            | "c.j"
            | "c.jal"
            | "c.beqz"
            | "c.bnez"
    )
}

fn ppc_branch(m: &str) -> bool {
    m.starts_with('b')
        && !m.contains("lr")
        && !m.contains("ctr")
        && !m.starts_with("bperm")
        && !m.starts_with("brinc")
        && !m.starts_with("br")
}

pub static ISAS: &[Isa] = &[
    Isa {
        name: "x86_64",
        language: "x86:LE:64:default",
        thumb: false,
        llvm_triple: "x86_64-unknown-linux-gnu",
        llvm_args: &[],
        llvm_branch: LlvmBranch::X86,
        objdump_machine: "i386:x86-64",
        objdump_args: &["--insn-width=16"],
        unit: 1,
        case_len: 15,
        slot: 32,
        pad: NOPS_X86,
        addr_bits: 64,
        marker: X86_MARKER,
        marker_flush: &[],
        marker_flush_count: 0,
        comments: &["#"],
        is_branch: x86_branch,
    },
    Isa {
        name: "i386",
        language: "x86:LE:32:default",
        thumb: false,
        llvm_triple: "i386-unknown-linux-gnu",
        llvm_args: &[],
        llvm_branch: LlvmBranch::X86,
        objdump_machine: "i386",
        objdump_args: &["--insn-width=16"],
        unit: 1,
        case_len: 15,
        slot: 32,
        pad: NOPS_X86,
        addr_bits: 32,
        marker: X86_MARKER,
        marker_flush: &[],
        marker_flush_count: 0,
        comments: &["#"],
        is_branch: x86_branch,
    },
    Isa {
        name: "aarch64",
        language: "AARCH64:LE:64:v8A",
        thumb: false,
        llvm_triple: "aarch64-unknown-linux-gnu",
        llvm_args: &["-mattr=+all"],
        llvm_branch: LlvmBranch::Own,
        objdump_machine: "aarch64",
        objdump_args: &[],
        unit: 4,
        case_len: 4,
        slot: 4,
        pad: &[],
        addr_bits: 64,
        marker: &[
            0xa0, 0xdd, 0x8b, 0xd2, // movz x0, #0x5eed
            0xa1, 0x2a, 0x9e, 0xd2, // movz x1, #0xf155
            0x02, 0x14, 0x82, 0xd2, // movz x2, #0x10a0
        ],
        marker_flush: &[],
        marker_flush_count: 0,
        comments: &["//", ";"],
        is_branch: aarch64_branch,
    },
    Isa {
        name: "armv7",
        language: "ARM:LE:32:v7",
        thumb: false,
        llvm_triple: "armv7-unknown-linux-gnueabi",
        llvm_args: &["-mcpu=cortex-a15"],
        llvm_branch: LlvmBranch::Arm,
        objdump_machine: "armv7",
        objdump_args: &[],
        unit: 4,
        case_len: 4,
        slot: 4,
        pad: &[],
        addr_bits: 32,
        marker: &[
            0xed, 0x0e, 0x05, 0xe3, // movw r0, #0x5eed
            0x55, 0x11, 0x0f, 0xe3, // movw r1, #0xf155
            0xa0, 0x20, 0x01, 0xe3, // movw r2, #0x10a0
        ],
        marker_flush: &[],
        marker_flush_count: 0,
        comments: &["@", ";"],
        is_branch: arm_branch,
    },
    Isa {
        name: "thumbv7",
        language: "ARM:LE:32:v7",
        thumb: true,
        llvm_triple: "thumbv7-unknown-linux-gnueabi",
        llvm_args: &["-mcpu=cortex-a15"],
        llvm_branch: LlvmBranch::Thumb,
        objdump_machine: "armv7",
        objdump_args: &["-M", "force-thumb"],
        unit: 2,
        case_len: 4,
        slot: 16,
        pad: &[0x00, 0xbf], // nop
        addr_bits: 32,
        marker: &[
            0x45, 0xf6, 0xed, 0x60, // movw r0, #0x5eed
            0x4f, 0xf2, 0x55, 0x11, // movw r1, #0xf155
            0x41, 0xf2, 0xa0, 0x02, // movw r2, #0x10a0
        ],
        // Four nops: an IT block covers at most four instructions.
        marker_flush: &[0x00, 0xbf, 0x00, 0xbf, 0x00, 0xbf, 0x00, 0xbf],
        marker_flush_count: 4,
        comments: &["@", ";"],
        is_branch: arm_branch,
    },
    Isa {
        name: "mips32be",
        language: "MIPS:BE:32:default",
        thumb: false,
        llvm_triple: "mips-unknown-linux-gnu",
        llvm_args: &["-mcpu=mips32r2"],
        llvm_branch: LlvmBranch::Mips,
        objdump_machine: "mips:isa32r2",
        objdump_args: &["-EB"],
        unit: 4,
        case_len: 4,
        slot: 4,
        pad: &[],
        addr_bits: 32,
        marker: &[
            0x3c, 0x08, 0x5e, 0xed, // lui t0, 0x5eed
            0x3c, 0x09, 0xf1, 0x55, // lui t1, 0xf155
            0x3c, 0x0a, 0x10, 0xa0, // lui t2, 0x10a0
        ],
        marker_flush: &[],
        marker_flush_count: 0,
        comments: &["#"],
        is_branch: mips_branch,
    },
    Isa {
        name: "mips32le",
        language: "MIPS:LE:32:default",
        thumb: false,
        llvm_triple: "mipsel-unknown-linux-gnu",
        llvm_args: &["-mcpu=mips32r2"],
        llvm_branch: LlvmBranch::Mips,
        objdump_machine: "mips:isa32r2",
        objdump_args: &["-EL"],
        unit: 4,
        case_len: 4,
        slot: 4,
        pad: &[],
        addr_bits: 32,
        marker: &[
            0xed, 0x5e, 0x08, 0x3c, // lui t0, 0x5eed
            0x55, 0xf1, 0x09, 0x3c, // lui t1, 0xf155
            0xa0, 0x10, 0x0a, 0x3c, // lui t2, 0x10a0
        ],
        marker_flush: &[],
        marker_flush_count: 0,
        comments: &["#"],
        is_branch: mips_branch,
    },
    Isa {
        name: "riscv64",
        language: "RISCV:LE:64:default",
        thumb: false,
        llvm_triple: "riscv64-unknown-linux-gnu",
        // RV64GC as objdump assumes for raw bytes, plus what the spec has.
        llvm_args: &["-mattr=+m,+a,+f,+d,+c,+zicsr,+zifencei,+zba,+zbb,+zbc,+zbs,+v,+zfh"],
        llvm_branch: LlvmBranch::Own,
        objdump_machine: "riscv:rv64",
        objdump_args: &[],
        unit: 2,
        case_len: 4,
        slot: 16,
        pad: &[0x01, 0x00], // c.nop
        addr_bits: 64,
        marker: &[
            0xb7, 0xd2, 0xee, 0x05, // lui t0, 0x5eed
            0x37, 0x53, 0x15, 0x0f, // lui t1, 0xf155
            0xb7, 0x03, 0x0a, 0x01, // lui t2, 0x10a0
        ],
        marker_flush: &[],
        marker_flush_count: 0,
        comments: &["#"],
        is_branch: riscv_branch,
    },
    Isa {
        name: "ppc64be",
        language: "PowerPC:BE:64:default",
        thumb: false,
        llvm_triple: "powerpc64-unknown-linux-gnu",
        llvm_args: &[],
        llvm_branch: LlvmBranch::Ppc,
        objdump_machine: "powerpc:common64",
        objdump_args: &["-EB"],
        unit: 4,
        case_len: 4,
        slot: 4,
        pad: &[],
        addr_bits: 64,
        marker: &[
            0x3c, 0x60, 0x5e, 0xed, // lis r3, 0x5eed
            0x3c, 0x80, 0xf1, 0x55, // lis r4, 0xf155
            0x3c, 0xa0, 0x10, 0xa0, // lis r5, 0x10a0
        ],
        marker_flush: &[],
        marker_flush_count: 0,
        comments: &["#"],
        is_branch: ppc_branch,
    },
];

pub fn by_name(name: &str) -> Option<&'static Isa> {
    ISAS.iter().find(|isa| isa.name == name)
}

impl Isa {
    pub fn mask(&self, value: u64) -> u64 {
        if self.addr_bits >= 64 {
            value
        } else {
            value & ((1u64 << self.addr_bits) - 1)
        }
    }

    /// Whether a case of these bytes fits the harness's layout.
    pub fn accepts_case(&self, bytes: &[u8]) -> bool {
        !bytes.is_empty() && bytes.len() <= self.case_len && bytes.len() % self.unit == 0
    }

    /// x86 only: the prefixes that, rather than the opcode, decide whether
    /// `bytes` is valid, as a key prefix for grouping divergences (`lock+`,
    /// `rex2+`, `rexrex+`; empty elsewhere). From the bytes, because neither
    /// oracle names them reliably (objdump prints no `{rex2}` once an APX
    /// register shows the prefix was used).
    pub fn prefix_family(&self, bytes: &[u8]) -> String {
        if self.llvm_branch != LlvmBranch::X86 {
            return String::new();
        }
        let long_mode = self.addr_bits == 64;
        let (mut lock, mut rex) = (false, 0);
        let mut at = 0;
        while let Some(&byte) = bytes.get(at) {
            match byte {
                0xf0 => lock = true,
                0x26 | 0x2e | 0x36 | 0x3e | 0x64 | 0x65 | 0x66 | 0x67 | 0xf2 | 0xf3 => {}
                0x40..=0x4f if long_mode => rex += 1,
                _ => break,
            }
            at += 1;
        }
        let mut family = String::new();
        // 0xd5 is APX's REX2 in 64-bit mode (AAD, invalid there, otherwise).
        if long_mode && bytes.get(at) == Some(&0xd5) {
            family.push_str("rex2+");
        }
        if lock {
            family.push_str("lock+");
        }
        // Only the REX right before the opcode counts; an earlier one is
        // ignored (SDM Vol. 2A, 2.2.1).
        if rex >= 2 {
            family.push_str("rexrex+");
        }
        family
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn x86_prefix_families_come_from_the_bytes() {
        let x64 = by_name("x86_64").unwrap();
        let x32 = by_name("i386").unwrap();
        let family = |isa: &Isa, hex: &str| {
            let bytes: Vec<u8> = (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect();
            isa.prefix_family(&bytes)
        };
        assert_eq!(family(x64, "f0fc"), "lock+");
        assert_eq!(family(x64, "26f004b6"), "lock+");
        assert_eq!(family(x64, "d57500a4"), "rex2+");
        assert_eq!(family(x64, "67d50089"), "rex2+");
        assert_eq!(family(x64, "4f48094e"), "rexrex+");
        assert_eq!(family(x64, "41f068b0"), "lock+");
        assert_eq!(family(x64, "4148ff86"), "rexrex+");
        assert_eq!(family(x64, "4889c8"), "");
        // Not prefixes in 32-bit mode: INC/DEC and AAD.
        assert_eq!(family(x32, "4f48094e"), "");
        assert_eq!(family(x32, "d50a"), "");
        assert_eq!(family(x32, "f2f04c5a"), "lock+");
        assert_eq!(family(by_name("aarch64").unwrap(), "f0f0f0f0"), "");
    }

    #[test]
    fn branch_predicates_take_branches_and_leave_look_alikes() {
        for m in ["jmp", "jne", "callq", "call", "loop", "jrcxz", "xbegin"] {
            assert!(x86_branch(m), "{m}");
        }
        for m in ["ljmp", "lcall", "movl", "ret"] {
            assert!(!x86_branch(m), "{m}");
        }
        for m in ["b", "b.ne", "bc.eq", "bl", "cbz", "tbnz"] {
            assert!(aarch64_branch(m), "{m}");
        }
        for m in ["bic", "bfi", "blr", "br", "bti"] {
            assert!(!aarch64_branch(m), "{m}");
        }
        for m in [
            "b", "bl", "blx", "beq", "bne.w", "beq.n", "b.w", "blne", "cbz", "cbnz",
        ] {
            assert!(arm_branch(m), "{m}");
        }
        for m in ["bic", "bics", "bfc", "bfi", "bkpt", "bx", "bxj", "blxne"] {
            assert!(!arm_branch(m), "{m}");
        }
        for m in ["b", "bal", "beq", "bgezal", "bc1t", "j", "jal"] {
            assert!(mips_branch(m), "{m}");
        }
        for m in ["break", "jr", "jalr"] {
            assert!(!mips_branch(m), "{m}");
        }
        for m in ["jal", "beqz", "c.j", "c.bnez"] {
            assert!(riscv_branch(m), "{m}");
        }
        for m in ["bclr", "bseti", "binv", "jalr"] {
            assert!(!riscv_branch(m), "{m}");
        }
        for m in ["b", "ba", "bl", "bdnz", "bdnz+", "beq", "bt", "bc"] {
            assert!(ppc_branch(m), "{m}");
        }
        for m in ["blr", "bctr", "bclr", "bcctrl", "bpermd", "brinc", "brh"] {
            assert!(!ppc_branch(m), "{m}");
        }
    }

    /// Every slot holds the longest case plus enough pad to resynchronise,
    /// and every marker/pad is a whole number of units.
    #[test]
    fn layouts_are_consistent() {
        for isa in ISAS {
            assert!(isa.slot >= isa.case_len, "{}", isa.name);
            assert_eq!(isa.slot % isa.unit, 0, "{}", isa.name);
            assert_eq!(isa.marker.len() % isa.unit, 0, "{}", isa.name);
            assert_eq!(isa.marker_flush.len() % isa.unit, 0, "{}", isa.name);
            if isa.slot > isa.case_len {
                assert!(!isa.pad.is_empty(), "{}", isa.name);
                assert_eq!(isa.pad.len() % isa.unit, 0, "{}", isa.name);
            }
            assert!(by_name(isa.name).is_some());
        }
    }
}
