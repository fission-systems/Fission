//! Which registers a Linux syscall uses, and what its numbers mean.
//!
//! Both differ per architecture, and both were hard-coded to x86-64. Every one
//! of the thirty-eight handlers read `RDI`/`RSI`/`RDX` by name and wrote `RAX`
//! by name, and the registry was keyed on x86-64's numbering -- so an aarch64
//! image could not make a single syscall, whatever else worked.
//!
//! # Numbers
//!
//! x86-64's table is historical. Everything newer -- aarch64, riscv, and the
//! 32-bit architectures' `*_time64` variants -- uses the *generic* table in
//! `include/uapi/asm-generic/unistd.h`, where `write` is 64 and not 1.
//!
//! Rather than registering every handler twice, an architecture that uses the
//! generic table translates into the x86-64 numbering the registry already
//! speaks. The direction matters: the registry's keys are an internal
//! identifier, and x86-64's numbers are as good an identifier as any -- what
//! must not happen is two tables of handlers that drift apart.
//!
//! Where the two tables disagree about what exists, the translation says so
//! rather than guessing. aarch64 has no `open`, only `openat`; no `access`,
//! only `faccessat`; no `arch_prctl`, because it puts the thread pointer in a
//! register. A number with no counterpart is left alone and reported unknown,
//! which is the truthful answer.

use crate::arch::ArchInfo;

/// How the Linux kernel reports a syscall error back to userspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyscallErrorConvention {
    /// Standard `-errno` in the result register (`[-4095, -1]`).
    NegativeErrno,
    /// MIPS and Alpha: `a3` nonzero and positive `errno` in `v0` on error;
    /// `a3 = 0` on success.
    A3Flag,
    /// PowerPC: `CR0.SO` (bit 0 of `cr0`) set and positive `errno` in `r3` on error.
    PowerPcCr0So,
    /// SPARC: `i_cf = 1` and positive `errno` in `o0` on error; `i_cf = 0` on success.
    SparcCarryFlag,
}

/// Which Linux syscall numbering table an architecture uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyscallTable {
    /// x86-64 (`arch/x86/entry/syscalls/syscall_64.tbl`), the internal canonical numbering.
    X86_64,
    /// 32-bit x86 (`arch/x86/entry/syscalls/syscall_32.tbl`).
    X86_32,
    /// 32-bit ARM EABI (`arch/arm/tools/syscall.tbl`).
    Arm32,
    /// Generic table (`include/uapi/asm-generic/unistd.h`) used by RISC-V and LoongArch.
    AsmGeneric,
    /// Generic table plus AArch64-mapped entries (`readlinkat`, `clone`).
    AsmGenericAarch64,
    /// IBM s390x 64-bit (`arch/s390/kernel/syscalls/syscall.tbl` / `asm/unistd_64.h`).
    S390x,
    /// PowerPC 32-bit (`asm/unistd_32.h`).
    PowerPc32,
    /// PowerPC 64-bit (`asm/unistd_64.h`).
    PowerPc64,
    /// MIPS O32 (`asm/unistd_o32.h`, base 4000).
    MipsO32,
    /// MIPS N64 (`asm/unistd_n64.h`, base 5000).
    MipsN64,
    /// SPARC 32-bit (`asm/unistd_32.h`).
    Sparc32,
    /// SPARC 64-bit (`asm/unistd_64.h`).
    Sparc64,
    /// PA-RISC 32-bit (`asm/unistd_32.h`).
    PaRisc32,
    /// Alpha, OSF/1 numbering (`asm/unistd_32.h`).
    Alpha,
    /// SuperH 32-bit (`asm/unistd_32.h`).
    SuperH,
    /// m68k (`asm/unistd_32.h`).
    M68k,
}

/// The registers a syscall is made with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyscallAbi {
    /// Canonical ABI identifier (e.g. `"linux_x86_64"`, `"linux_loongarch"`).
    pub abi_name: &'static str,
    /// Which numbering table translates raw guest numbers to canonical handler keys.
    pub table: SyscallTable,
    /// How success vs errno is encoded in guest registers.
    pub error_convention: SyscallErrorConvention,
    /// Where the syscall number is.
    pub number: &'static str,
    /// Where its arguments are, in order.
    pub args: [&'static str; 6],
    /// Where its result goes.
    pub result: &'static str,
    /// Whether this architecture uses the generic (asm-generic) numbering.
    pub generic_numbers: bool,
}

/// x86-64. Note `R10` in the fourth slot: the syscall ABI is deliberately not
/// the SysV *call* ABI, which uses `RCX` there, because `syscall` clobbers it.
const X86_64: SyscallAbi = SyscallAbi {
    abi_name: "linux_x86_64",
    table: SyscallTable::X86_64,
    error_convention: SyscallErrorConvention::NegativeErrno,
    number: "RAX",
    args: ["RDI", "RSI", "RDX", "R10", "R8", "R9"],
    result: "RAX",
    generic_numbers: false,
};

/// 32-bit x86 (i386) Linux `int 0x80` convention (`arch/x86/entry/entry_32.S`).
const X86_32: SyscallAbi = SyscallAbi {
    abi_name: "linux_i386",
    table: SyscallTable::X86_32,
    error_convention: SyscallErrorConvention::NegativeErrno,
    number: "EAX",
    args: ["EBX", "ECX", "EDX", "ESI", "EDI", "EBP"],
    result: "EAX",
    generic_numbers: false,
};

const AARCH64: SyscallAbi = SyscallAbi {
    abi_name: "linux_aarch64",
    table: SyscallTable::AsmGenericAarch64,
    error_convention: SyscallErrorConvention::NegativeErrno,
    number: "x8",
    args: ["x0", "x1", "x2", "x3", "x4", "x5"],
    result: "x0",
    generic_numbers: true,
};

/// ARM 32-bit EABI. `r7` holds the number, and the result comes back in `r0`.
/// Uses `arch/arm/tools/syscall.tbl`, not `asm-generic/unistd.h`.
const ARM32: SyscallAbi = SyscallAbi {
    abi_name: "linux_arm32",
    table: SyscallTable::Arm32,
    error_convention: SyscallErrorConvention::NegativeErrno,
    number: "r7",
    args: ["r0", "r1", "r2", "r3", "r4", "r5"],
    result: "r0",
    generic_numbers: false,
};

/// RISC-V Linux ABI (`ecall`): `a7` holds the asm-generic syscall number,
/// `a0`..`a5` hold arguments, and `a0` receives the return value.
const RISCV: SyscallAbi = SyscallAbi {
    abi_name: "linux_riscv",
    table: SyscallTable::AsmGeneric,
    error_convention: SyscallErrorConvention::NegativeErrno,
    number: "a7",
    args: ["a0", "a1", "a2", "a3", "a4", "a5"],
    result: "a0",
    generic_numbers: true,
};

/// LoongArch Linux ABI (`syscall` instruction): `a7` holds the asm-generic syscall
/// number, `a0`..`a5` hold arguments, and `a0` receives the return value.
const LOONGARCH: SyscallAbi = SyscallAbi {
    abi_name: "linux_loongarch",
    table: SyscallTable::AsmGeneric,
    error_convention: SyscallErrorConvention::NegativeErrno,
    number: "a7",
    args: ["a0", "a1", "a2", "a3", "a4", "a5"],
    result: "a0",
    generic_numbers: true,
};

/// IBM s390x 64-bit Linux ABI (`svc`): `r1` holds the number, `r2..r7` hold
/// arguments, `r2` receives the result with standard negative errno.
const S390X: SyscallAbi = SyscallAbi {
    abi_name: "linux_s390x",
    table: SyscallTable::S390x,
    error_convention: SyscallErrorConvention::NegativeErrno,
    number: "r1",
    args: ["r2", "r3", "r4", "r5", "r6", "r7"],
    result: "r2",
    generic_numbers: false,
};

/// PowerPC 32-bit Linux ABI (`sc`): `r0` holds the number, `r3..r8` hold
/// arguments, `r3` receives the result, `CR0.SO` indicates error.
const PPC32: SyscallAbi = SyscallAbi {
    abi_name: "linux_powerpc32",
    table: SyscallTable::PowerPc32,
    error_convention: SyscallErrorConvention::PowerPcCr0So,
    number: "r0",
    args: ["r3", "r4", "r5", "r6", "r7", "r8"],
    result: "r3",
    generic_numbers: false,
};

/// PowerPC 64-bit Linux ABI (`sc`): `r0` holds the number, `r3..r8` hold
/// arguments, `r3` receives the result, `CR0.SO` indicates error.
const PPC64: SyscallAbi = SyscallAbi {
    abi_name: "linux_powerpc64",
    table: SyscallTable::PowerPc64,
    error_convention: SyscallErrorConvention::PowerPcCr0So,
    number: "r0",
    args: ["r3", "r4", "r5", "r6", "r7", "r8"],
    result: "r3",
    generic_numbers: false,
};

/// MIPS O32 Linux ABI (`syscall`): `v0` holds the number (base 4000),
/// `a0..a3` hold the first four arguments, `v0` receives the result, `a3=1`
/// indicates error. Arguments five and six are on the user stack at `sp+16`
/// and `sp+20` ([`SyscallAbi::stack_arg_offset`]); `args[4..]` only fill the
/// array and are never read as registers.
const MIPS_O32: SyscallAbi = SyscallAbi {
    abi_name: "linux_mips_o32",
    table: SyscallTable::MipsO32,
    error_convention: SyscallErrorConvention::A3Flag,
    number: "v0",
    args: ["a0", "a1", "a2", "a3", "sp", "sp"],
    result: "v0",
    generic_numbers: false,
};

/// MIPS N64 Linux ABI (`syscall`): `v0` holds the number (base 5000),
/// `a0..a5` (where `a4`/`a5` are `$8`/`$9` = `t0`/`t1` in Ghidra's O32 names)
/// hold arguments, `v0` receives result, `a3=1` indicates error.
const MIPS_N64: SyscallAbi = SyscallAbi {
    abi_name: "linux_mips_n64",
    table: SyscallTable::MipsN64,
    error_convention: SyscallErrorConvention::A3Flag,
    number: "v0",
    args: ["a0", "a1", "a2", "a3", "t0", "t1"],
    result: "v0",
    generic_numbers: false,
};

/// SPARC 32-bit Linux ABI (`t 0x10`): `g1` holds the number, `o0..o5` hold
/// arguments, `o0` receives result, `i_cf=1` indicates error.
const SPARC32: SyscallAbi = SyscallAbi {
    abi_name: "linux_sparc32",
    table: SyscallTable::Sparc32,
    error_convention: SyscallErrorConvention::SparcCarryFlag,
    number: "g1",
    args: ["o0", "o1", "o2", "o3", "o4", "o5"],
    result: "o0",
    generic_numbers: false,
};

/// SPARC 64-bit Linux ABI (`t 0x6d`): `g1` holds the number, `o0..o5` hold
/// arguments, `o0` receives result, `i_cf=1` indicates error.
const SPARC64: SyscallAbi = SyscallAbi {
    abi_name: "linux_sparc64",
    table: SyscallTable::Sparc64,
    error_convention: SyscallErrorConvention::SparcCarryFlag,
    number: "g1",
    args: ["o0", "o1", "o2", "o3", "o4", "o5"],
    result: "o0",
    generic_numbers: false,
};

/// PA-RISC 32-bit Linux ABI: a branch to the gateway page address 0x100 with
/// the number in `r20`, arguments in `r26` down to `r21` and `-errno` in `r28`
/// ([`super::parisc`]).
const PARISC32: SyscallAbi = SyscallAbi {
    abi_name: "linux_parisc32",
    table: SyscallTable::PaRisc32,
    error_convention: SyscallErrorConvention::NegativeErrno,
    number: "r20",
    args: ["r26", "r25", "r24", "r23", "r22", "r21"],
    result: "r28",
    generic_numbers: false,
};

/// Generic errno -> PA-RISC errno for the same four (`asm/errno.h`).
const PARISC_ERRNO: [(u64, u64); 4] = [(36, 248), (38, 251), (95, 223), (110, 238)];

/// Alpha Linux (`callsys`): `v0` holds the number, `a0..a5` the arguments,
/// `v0` receives the result and a nonzero `a3` marks an error.
const ALPHA: SyscallAbi = SyscallAbi {
    abi_name: "linux_alpha",
    table: SyscallTable::Alpha,
    error_convention: SyscallErrorConvention::A3Flag,
    number: "v0",
    args: ["a0", "a1", "a2", "a3", "a4", "a5"],
    result: "v0",
    generic_numbers: false,
};

/// Generic errno -> Alpha errno, for every number where they differ
/// (`asm/errno.h` against `asm-generic/errno.h`). The other assigned numbers up
/// to 133 agree.
#[rustfmt::skip]
const ALPHA_ERRNO: [(u64, u64); 93] = [
    (11, 35), (35, 11), (36, 63), (37, 77), (38, 78), (39, 66), (40, 62), (42, 80), (43, 81),
    (44, 88), (45, 89), (46, 90), (47, 91), (48, 93), (49, 94), (50, 95), (51, 96), (52, 97),
    (53, 98), (54, 99), (55, 100), (56, 101), (57, 102), (59, 104), (60, 87), (61, 86), (62, 83),
    (63, 82), (64, 105), (65, 92), (66, 71), (67, 106), (68, 107), (69, 108), (70, 109), (71, 85),
    (72, 110), (73, 111), (74, 84), (75, 112), (76, 113), (77, 114), (78, 115), (79, 122),
    (80, 123), (81, 124), (82, 125), (83, 126), (84, 116), (85, 127), (86, 128), (87, 68),
    (88, 38), (89, 39), (90, 40), (91, 41), (92, 42), (93, 43), (94, 44), (95, 45), (96, 46),
    (97, 47), (98, 48), (99, 49), (100, 50), (101, 51), (102, 52), (103, 53), (104, 54),
    (105, 55), (106, 56), (107, 57), (108, 58), (109, 59), (110, 60), (111, 61), (112, 64),
    (113, 65), (114, 37), (115, 36), (116, 70), (122, 69), (123, 129), (124, 130), (125, 131),
    (126, 132), (127, 133), (128, 134), (129, 135), (130, 136), (131, 137), (132, 138),
    (133, 139),
];

/// SuperH Linux ABI (`trapa #0x1N`): `r3` holds the number, `r4..r7`, `r0`
/// and `r1` the arguments, `r0` receives the result with negative errno.
const SUPERH: SyscallAbi = SyscallAbi {
    abi_name: "linux_sh",
    table: SyscallTable::SuperH,
    error_convention: SyscallErrorConvention::NegativeErrno,
    number: "r3",
    args: ["r4", "r5", "r6", "r7", "r0", "r1"],
    result: "r0",
    generic_numbers: false,
};

/// m68k Linux ABI (`trap #0`): `d0` holds the number, `d1..d5` and `a0` hold
/// arguments, `d0` receives the result (`arch/m68k/kernel/entry.S`).
const M68K: SyscallAbi = SyscallAbi {
    abi_name: "linux_m68k",
    table: SyscallTable::M68k,
    error_convention: SyscallErrorConvention::NegativeErrno,
    number: "D0",
    args: ["D1", "D2", "D3", "D4", "D5", "A0"],
    result: "D0",
    generic_numbers: false,
};

/// Generic errno -> MIPS errno for the values above 34 the emulator can raise
/// (`ENAMETOOLONG`, `ENOSYS`, `EOPNOTSUPP`, `ETIMEDOUT`).
const MIPS_ERRNO: [(u64, u64); 4] = [(36, 78), (38, 89), (95, 122), (110, 145)];

/// Generic errno -> SPARC errno for the same four.
const SPARC_ERRNO: [(u64, u64); 4] = [(36, 63), (38, 90), (95, 45), (110, 60)];

impl SyscallAbi {
    /// Return the registered Linux syscall ABI for `arch`, or `None` when the
    /// architecture has no explicit table.
    ///
    /// Unregistered architectures never fall back to x86-64/i386 register names
    /// or syscall numbers; callers must handle `None` explicitly.
    pub fn try_for_arch(arch: &ArchInfo) -> Option<Self> {
        if arch.name.starts_with("AARCH64") {
            Some(AARCH64)
        } else if arch.name.starts_with("RISCV") {
            Some(RISCV)
        } else if arch.name.starts_with("Loongarch") || arch.name.starts_with("LoongArch") {
            Some(LOONGARCH)
        } else if arch.name.starts_with("ARM") {
            Some(ARM32)
        } else if arch.name.starts_with("68000") {
            Some(M68K)
        } else if arch.name.starts_with("s390x") {
            Some(S390X)
        } else if arch.name.starts_with("SuperH4:") {
            Some(SUPERH)
        } else if arch.name.starts_with("PowerPC") {
            Some(if arch.pointer_size == 8 { PPC64 } else { PPC32 })
        } else if arch.name.starts_with("MIPS") {
            Some(if arch.pointer_size == 8 {
                MIPS_N64
            } else {
                MIPS_O32
            })
        } else if arch.name.starts_with("pa-risc") {
            Some(PARISC32)
        } else if arch.name.starts_with("sparc") {
            Some(if arch.pointer_size == 8 {
                SPARC64
            } else {
                SPARC32
            })
        } else if arch.name.starts_with("21264:") && arch.name.ends_with(":unix") {
            Some(ALPHA)
        } else if arch.name.starts_with("x86:LE:64") {
            Some(X86_64)
        } else if arch.name.starts_with("x86:LE:32") {
            Some(X86_32)
        } else {
            None
        }
    }

    /// How many of the syscall's six arguments travel in registers. MIPS O32
    /// passes only four there; the fifth and sixth are on the user stack.
    pub fn register_arg_count(&self) -> usize {
        match self.table {
            SyscallTable::MipsO32 => 4,
            _ => self.args.len(),
        }
    }

    /// Offset from the user stack pointer of argument `n` when it is not in a
    /// register: O32 keeps the fifth and sixth at `sp + 16` and `sp + 20`
    /// (`arch/mips/kernel/scall32-o32.S` reads them from there), above the
    /// four-word register-argument home area.
    pub fn stack_arg_offset(&self, n: usize) -> Option<u64> {
        match self.table {
            SyscallTable::MipsO32 if (4..6).contains(&n) => Some(16 + 4 * (n as u64 - 4)),
            _ => None,
        }
    }

    /// Whether raw syscall number `raw` is `mmap2`, whose offset argument counts
    /// 4 KiB pages rather than bytes.
    pub fn is_mmap2(&self, raw: u64) -> bool {
        match self.table {
            SyscallTable::X86_32
            | SyscallTable::Arm32
            | SyscallTable::PowerPc32
            | SyscallTable::M68k => raw == 192,
            SyscallTable::MipsO32 => raw == 4210,
            SyscallTable::SuperH => raw == 192,
            SyscallTable::Sparc32 => raw == 56,
            SyscallTable::PaRisc32 => raw == 89,
            _ => false,
        }
    }

    /// The guest's `mmap` `flags` in the generic Linux numbering the handler
    /// speaks, or `None` for a flag this architecture has and the handler
    /// cannot model. MIPS numbers `MAP_ANONYMOUS` 0x800 and `MAP_NORESERVE`
    /// 0x400 (`arch/mips/include/uapi/asm/mman.h`); the other MIPS-specific
    /// bits are refused rather than reinterpreted as generic ones. The type
    /// bits and `MAP_FIXED` agree everywhere.
    pub fn mmap_flags_to_generic(&self, flags: u64) -> Option<u64> {
        const TYPE_AND_FIXED: u64 = 0x1f;
        const MIPS_NORESERVE: u64 = 0x400;
        const MIPS_ANONYMOUS: u64 = 0x800;
        const GENERIC_ANONYMOUS: u64 = 0x20;
        const GENERIC_NORESERVE: u64 = 0x4000;
        match self.table {
            SyscallTable::MipsO32 | SyscallTable::MipsN64 => {
                if flags & !(TYPE_AND_FIXED | MIPS_NORESERVE | MIPS_ANONYMOUS) != 0 {
                    return None;
                }
                let mut generic = flags & TYPE_AND_FIXED;
                if flags & MIPS_ANONYMOUS != 0 {
                    generic |= GENERIC_ANONYMOUS;
                }
                if flags & MIPS_NORESERVE != 0 {
                    generic |= GENERIC_NORESERVE;
                }
                Some(generic)
            }
            // `arch/parisc/include/uapi/asm/mman.h`: MAP_FIXED 0x04,
            // MAP_ANONYMOUS 0x10, MAP_NORESERVE 0x4000.
            SyscallTable::PaRisc32 => {
                const SHARED_PRIVATE: u64 = 0x03;
                if flags & !(SHARED_PRIVATE | 0x04 | 0x10 | GENERIC_NORESERVE) != 0 {
                    return None;
                }
                let mut generic = flags & (SHARED_PRIVATE | GENERIC_NORESERVE);
                if flags & 0x04 != 0 {
                    generic |= 0x10;
                }
                if flags & 0x10 != 0 {
                    generic |= GENERIC_ANONYMOUS;
                }
                Some(generic)
            }
            SyscallTable::Alpha => alpha_mmap_flags_to_generic(flags),
            _ => Some(flags),
        }
    }

    /// The guest's `prlimit` resource number in the generic numbering. Alpha
    /// orders `NOFILE`, `AS`, `NPROC` and `MEMLOCK` differently
    /// (`asm/resource.h`).
    pub fn rlimit_to_generic(&self, resource: u32) -> u32 {
        match (self.table, resource) {
            (SyscallTable::Alpha, 6) => 7,
            (SyscallTable::Alpha, 7) => 9,
            (SyscallTable::Alpha, 8) => 6,
            (SyscallTable::Alpha, 9) => 8,
            _ => resource,
        }
    }

    /// The guest's terminal `ioctl` request in the generic numbering; other
    /// requests are unchanged.
    pub fn ioctl_to_generic(&self, request: u64) -> u64 {
        match (self.table, request) {
            (SyscallTable::Alpha, 0x402c_7413) => 0x5401, // TCGETS
            (SyscallTable::Alpha, 0x802c_7414) => 0x5402, // TCSETS
            (SyscallTable::Alpha, 0x802c_7415) => 0x5403, // TCSETSW
            (SyscallTable::Alpha, 0x802c_7416) => 0x5404, // TCSETSF
            (SyscallTable::Alpha, 0x4004_7477) => 0x540f, // TIOCGPGRP
            (SyscallTable::Alpha, 0x8004_7476) => 0x5410, // TIOCSPGRP
            (SyscallTable::Alpha, 0x4008_7468) => 0x5413, // TIOCGWINSZ
            (SyscallTable::Alpha, 0x8008_7467) => 0x5414, // TIOCSWINSZ
            (SyscallTable::PaRisc32, 0x4024_5410) => 0x5401, // TCGETS
            (SyscallTable::PaRisc32, 0x8024_5411) => 0x5402, // TCSETS
            (SyscallTable::PaRisc32, 0x8024_5412) => 0x5403, // TCSETSW
            (SyscallTable::PaRisc32, 0x8024_5413) => 0x5404, // TCSETSF
            (SyscallTable::PaRisc32, 0x4004_541e) => 0x540f, // TIOCGPGRP
            (SyscallTable::PaRisc32, 0x8004_541d) => 0x5410, // TIOCSPGRP
            _ => request,
        }
    }

    /// The canonical syscall whose result this one also returns, in `a4`:
    /// Alpha's `getxpid`, `getxuid` and `getxgid` answer two questions.
    pub fn second_result(&self, number: u64) -> Option<(&'static str, u64)> {
        match (self.table, number) {
            (SyscallTable::Alpha, 20) => Some(("a4", 110)), // getppid
            (SyscallTable::Alpha, 24) => Some(("a4", 107)), // geteuid
            (SyscallTable::Alpha, 47) => Some(("a4", 108)), // getegid
            _ => None,
        }
    }

    /// The errno number this guest sees for the generic Linux errno `errno`.
    ///
    /// Errnos 1-34 agree on every architecture. Above that MIPS and SPARC have
    /// their own numbers (`arch/{mips,sparc}/include/uapi/asm/errno.h`), so an
    /// errno the table does not list is `None`: handing the guest the generic
    /// number would be a different error, and the caller must say so.
    pub fn errno_to_guest(&self, errno: i64) -> Option<u64> {
        let errno = u64::try_from(errno).ok()?;
        match self.table {
            SyscallTable::MipsO32 | SyscallTable::MipsN64 if errno > 34 => MIPS_ERRNO
                .iter()
                .find(|(generic, _)| *generic == errno)
                .map(|&(_, guest)| guest),
            SyscallTable::Sparc32 | SyscallTable::Sparc64 if errno > 34 => SPARC_ERRNO
                .iter()
                .find(|(generic, _)| *generic == errno)
                .map(|&(_, guest)| guest),
            SyscallTable::PaRisc32 if errno > 34 => PARISC_ERRNO
                .iter()
                .find(|(generic, _)| *generic == errno)
                .map(|&(_, guest)| guest),
            // 41 and 58 are unassigned in the generic numbering.
            SyscallTable::Alpha if errno <= 133 && !matches!(errno, 41 | 58) => Some(
                ALPHA_ERRNO
                    .iter()
                    .find(|(generic, _)| *generic == errno)
                    .map_or(errno, |&(_, guest)| guest),
            ),
            SyscallTable::Alpha => None,
            _ => Some(errno),
        }
    }

    /// The generic Linux errno for the number a guest of this ABI holds.
    pub fn errno_from_guest(&self, guest: u64) -> i64 {
        let table: &[(u64, u64)] = match self.table {
            SyscallTable::MipsO32 | SyscallTable::MipsN64 => &MIPS_ERRNO,
            SyscallTable::Sparc32 | SyscallTable::Sparc64 => &SPARC_ERRNO,
            SyscallTable::PaRisc32 => &PARISC_ERRNO,
            SyscallTable::Alpha => &ALPHA_ERRNO,
            _ => return guest as i64,
        };
        table
            .iter()
            .find(|(_, g)| *g == guest)
            .map_or(guest as i64, |&(generic, _)| generic as i64)
    }

    /// Canonical ABI name matching the selected table (e.g. `"linux_loongarch"`).
    pub fn abi_name(&self) -> &'static str {
        self.abi_name
    }

    /// This number, in the numbering the syscall registry is keyed on.
    pub fn canonical_number(&self, number: u64) -> Option<u64> {
        match self.table {
            SyscallTable::X86_64 => Some(number),
            SyscallTable::X86_32 => x86_32_to_x86_64(number),
            SyscallTable::Arm32 => arm32_to_x86_64(number),
            SyscallTable::AsmGeneric => generic_to_x86_64(number),
            // AArch64 uses the asm-generic clone/readlinkat numbers. The 32-bit
            // ARM EABI syscall table is architecture-specific, so these must not
            // be added to the shared generic translation table without checking.
            SyscallTable::AsmGenericAarch64 => match number {
                78 => Some(267), // readlinkat
                220 => Some(56), // clone
                _ => generic_to_x86_64(number),
            },
            SyscallTable::S390x => s390x_to_x86_64(number),
            SyscallTable::PowerPc32 => ppc32_to_x86_64(number),
            SyscallTable::PowerPc64 => ppc64_to_x86_64(number),
            SyscallTable::MipsO32 => mips_o32_to_x86_64(number),
            SyscallTable::MipsN64 => mips_n64_to_x86_64(number),
            SyscallTable::Sparc32 => sparc32_to_x86_64(number),
            SyscallTable::Sparc64 => sparc64_to_x86_64(number),
            SyscallTable::PaRisc32 => parisc32_to_x86_64(number),
            SyscallTable::Alpha => alpha_to_x86_64(number),
            SyscallTable::SuperH => superh_to_x86_64(number),
            SyscallTable::M68k => m68k_to_x86_64(number),
        }
    }
}

/// PA-RISC 32-bit (`arch/parisc/kernel/syscalls/syscall.tbl`) → x86-64 number.
fn parisc32_to_x86_64(number: u64) -> Option<u64> {
    Some(match number {
        1 => 60,
        3 => 0,
        4 => 1,
        5 => 2,
        6 => 3,
        13 => 201,
        19 => 8,
        20 => 39,
        24 => 102,
        33 => 21,
        37 => 62,
        45 => 12,
        47 => 104,
        49 => 107,
        50 => 108,
        54 => 16,
        59 => 63,
        64 => 110,
        65 => 111,
        78 => 96,
        89 | 90 => 9,
        91 => 11,
        28 | 112 => 5,
        116 => 99,
        120 => 56,
        125 => 10,
        132 => 121,
        146 => 20,
        147 => 124,
        158 => 24,
        173 => 15,
        174 => 13,
        175 => 14,
        206 => 186,
        208 => 200,
        210 => 202,
        222 => 231,
        237 => 218,
        256 => 228,
        259 => 234,
        275 => 257,
        280 => 262,
        285 => 267,
        321 => 302,
        339 => 318,
        _ => return None,
    })
}

/// Alpha `mmap` flags (`asm/mman.h`) in the generic numbering. Alpha numbers
/// `MAP_FIXED` 0x100 and `MAP_ANONYMOUS` 0x10; a bit not listed is refused.
fn alpha_mmap_flags_to_generic(flags: u64) -> Option<u64> {
    const BITS: [(u64, u64); 12] = [
        (0x100, 0x10),          // MAP_FIXED
        (0x10, 0x20),           // MAP_ANONYMOUS
        (0x1000, 0x100),        // MAP_GROWSDOWN
        (0x2000, 0x800),        // MAP_DENYWRITE
        (0x4000, 0x1000),       // MAP_EXECUTABLE
        (0x8000, 0x2000),       // MAP_LOCKED
        (0x1_0000, 0x4000),     // MAP_NORESERVE
        (0x2_0000, 0x8000),     // MAP_POPULATE
        (0x4_0000, 0x1_0000),   // MAP_NONBLOCK
        (0x8_0000, 0x2_0000),   // MAP_STACK
        (0x10_0000, 0x4_0000),  // MAP_HUGETLB
        (0x20_0000, 0x10_0000), // MAP_FIXED_NOREPLACE
    ];
    let mut rest = flags & !0x0f;
    let mut generic = flags & 0x0f;
    for (alpha, other) in BITS {
        if rest & alpha != 0 {
            rest &= !alpha;
            generic |= other;
        }
    }
    (rest == 0).then_some(generic)
}

/// Alpha (`asm/unistd_32.h`) → x86-64 number. The `stat` family and the signal
/// calls are not listed: their structure layouts and signal numbers are
/// Alpha's own and no handler speaks them, so they answer `ENOSYS`.
fn alpha_to_x86_64(number: u64) -> Option<u64> {
    Some(match number {
        1 => 60,    // exit
        3 => 0,     // read
        4 => 1,     // write
        6 => 3,     // close
        17 => 12,   // brk
        19 => 8,    // lseek
        20 => 39,   // getxpid
        24 => 102,  // getxuid
        33 => 21,   // access
        45 => 2,    // open
        47 => 104,  // getxgid
        54 => 16,   // ioctl
        58 => 89,   // readlink
        71 => 9,    // mmap
        73 => 11,   // munmap
        74 => 10,   // mprotect
        121 => 20,  // writev
        334 => 24,  // sched_yield
        339 => 63,  // uname
        359 => 96,  // gettimeofday
        378 => 186, // gettid
        394 => 202, // futex
        405 => 231, // exit_group
        411 => 218, // set_tid_address
        420 => 228, // clock_gettime
        450 => 257, // openat
        460 => 267, // readlinkat
        496 => 302, // prlimit64
        511 => 318, // getrandom
        _ => return None,
    })
}

/// 32-bit x86 (`arch/x86/entry/syscalls/syscall_32.tbl`) → x86-64 number.
fn x86_32_to_x86_64(number: u64) -> Option<u64> {
    Some(match number {
        1 => 60,          // exit
        3 => 0,           // read
        4 => 1,           // write
        5 => 2,           // open
        6 => 3,           // close
        13 => 201,        // time
        19 => 8,          // lseek
        20 => 39,         // getpid
        24 | 199 => 102,  // getuid / getuid32
        33 => 21,         // access
        37 => 62,         // kill
        45 => 12,         // brk
        47 | 200 => 104,  // getgid / getgid32
        49 | 201 => 107,  // geteuid / geteuid32
        50 | 202 => 108,  // getegid / getegid32
        54 => 16,         // ioctl
        64 => 110,        // getppid
        65 => 111,        // getpgrp
        78 => 96,         // gettimeofday
        90 | 192 => 9,    // mmap / mmap2
        91 => 11,         // munmap
        108 | 197 => 5,   // fstat / fstat64
        116 => 99,        // sysinfo
        119 | 173 => 15,  // sigreturn / rt_sigreturn
        120 => 56,        // clone
        122 => 63,        // uname
        125 => 10,        // mprotect
        132 => 121,       // getpgid
        146 => 20,        // writev
        147 => 124,       // getsid
        158 => 24,        // sched_yield
        174 => 13,        // rt_sigaction
        175 => 14,        // rt_sigprocmask
        224 => 186,       // gettid
        238 => 200,       // tkill
        240 => 202,       // futex
        243 | 244 => 158, // set_thread_area / get_thread_area (i386 TLS)
        252 => 231,       // exit_group
        258 => 218,       // set_tid_address
        265 => 228,       // clock_gettime
        270 => 234,       // tgkill
        295 => 257,       // openat
        300 => 262,       // fstatat64
        305 => 267,       // readlinkat
        340 => 302,       // prlimit64
        355 => 318,       // getrandom
        _ => return None,
    })
}

/// SuperH (`arch/sh/kernel/syscalls/syscall.tbl`) → x86-64 number. Most
/// numbers are i386's; the ones that are not are listed or refused.
fn superh_to_x86_64(number: u64) -> Option<u64> {
    match number {
        // 90 is `old_mmap` (a pointer to the arguments); 243, 244, 340 and 355
        // are not i386's `set_thread_area`, `prlimit64` and `getrandom` here.
        90 | 243 | 244 | 340 | 355 => None,
        339 => Some(302), // prlimit64
        373 => Some(318), // getrandom
        _ => x86_32_to_x86_64(number),
    }
}

/// 32-bit ARM EABI (`arch/arm/tools/syscall.tbl`) → x86-64 number.
fn arm32_to_x86_64(number: u64) -> Option<u64> {
    Some(match number {
        1 => 60,         // exit
        3 => 0,          // read
        4 => 1,          // write
        5 => 2,          // open
        6 => 3,          // close
        19 => 8,         // lseek
        20 => 39,        // getpid
        24 | 199 => 102, // getuid / getuid32
        33 => 21,        // access
        37 => 62,        // kill
        45 => 12,        // brk
        47 | 200 => 104, // getgid / getgid32
        49 | 201 => 107, // geteuid / geteuid32
        50 | 202 => 108, // getegid / getegid32
        54 => 16,        // ioctl
        64 => 110,       // getppid
        65 => 111,       // getpgrp
        78 => 96,        // gettimeofday
        91 => 11,        // munmap
        108 | 197 => 5,  // fstat / fstat64
        116 => 99,       // sysinfo
        119 | 173 => 15, // sigreturn / rt_sigreturn
        120 => 56,       // clone
        122 => 63,       // uname
        125 => 10,       // mprotect
        132 => 121,      // getpgid
        146 => 20,       // writev
        147 => 124,      // getsid
        158 => 24,       // sched_yield
        174 => 13,       // rt_sigaction
        175 => 14,       // rt_sigprocmask
        192 => 9,        // mmap2
        224 => 186,      // gettid
        238 => 200,      // tkill
        240 => 202,      // futex
        248 => 231,      // exit_group
        256 => 218,      // set_tid_address
        0x0f0005 => 158, // __ARM_NR_set_tls (private ARM syscall)
        263 => 228,      // clock_gettime
        268 => 234,      // tgkill
        322 => 257,      // openat
        327 => 262,      // fstatat64
        332 => 267,      // readlinkat
        369 => 302,      // prlimit64
        384 => 318,      // getrandom
        _ => return None,
    })
}

/// m68k (`asm/unistd_32.h`) → x86-64 canonical number.
///
/// Absent on purpose: the old `mmap` (90, arguments in a guest struct), the
/// `stat64` family and the signal calls, whose m68k layouts are not modelled.
fn m68k_to_x86_64(number: u64) -> Option<u64> {
    Some(match number {
        1 => 60,    // exit
        3 => 0,     // read
        4 => 1,     // write
        5 => 2,     // open
        6 => 3,     // close
        13 => 201,  // time
        19 => 8,    // lseek
        20 => 39,   // getpid
        33 => 21,   // access
        37 => 62,   // kill
        45 => 12,   // brk
        54 => 16,   // ioctl
        64 => 110,  // getppid
        65 => 111,  // getpgrp
        78 => 96,   // gettimeofday
        91 => 11,   // munmap
        122 => 63,  // uname
        125 => 10,  // mprotect
        132 => 121, // getpgid
        146 => 20,  // writev
        147 => 124, // getsid
        158 => 24,  // sched_yield
        192 => 9,   // mmap2
        199 => 102, // getuid32
        200 => 104, // getgid32
        201 => 107, // geteuid32
        202 => 108, // getegid32
        221 => 186, // gettid
        222 => 200, // tkill
        235 => 202, // futex
        247 => 231, // exit_group
        253 => 218, // set_tid_address
        260 => 228, // clock_gettime
        265 => 234, // tgkill
        288 => 257, // openat
        298 => 267, // readlinkat
        // get_thread_area, set_thread_area, atomic_cmpxchg_32, atomic_barrier:
        // the m68k thread-pointer and atomic calls, answered with arch_prctl.
        333..=336 => 158,
        339 => 302, // prlimit64
        352 => 318, // getrandom
        _ => return None,
    })
}

/// IBM s390x 64-bit (`asm/unistd_64.h`) → x86-64 canonical number.
fn s390x_to_x86_64(number: u64) -> Option<u64> {
    Some(match number {
        1 => 60,    // exit
        3 => 0,     // read
        4 => 1,     // write
        5 => 2,     // open
        6 => 3,     // close
        19 => 8,    // lseek
        20 => 39,   // getpid
        33 => 21,   // access
        37 => 62,   // kill
        45 => 12,   // brk
        54 => 16,   // ioctl
        64 => 110,  // getppid
        65 => 111,  // getpgrp
        78 => 96,   // gettimeofday
        90 => 9,    // mmap
        91 => 11,   // munmap
        108 => 5,   // fstat
        116 => 99,  // sysinfo
        120 => 56,  // clone
        122 => 63,  // uname
        125 => 10,  // mprotect
        132 => 121, // getpgid
        146 => 20,  // writev
        147 => 124, // getsid
        158 => 24,  // sched_yield
        173 => 15,  // rt_sigreturn
        174 => 13,  // rt_sigaction
        175 => 14,  // rt_sigprocmask
        199 => 102, // getuid
        200 => 104, // getgid
        201 => 107, // geteuid
        202 => 108, // getegid
        236 => 186, // gettid
        237 => 200, // tkill
        238 => 202, // futex
        241 => 234, // tgkill
        248 => 231, // exit_group
        252 => 218, // set_tid_address
        260 => 228, // clock_gettime
        288 => 257, // openat
        293 => 262, // newfstatat
        298 => 267, // readlinkat
        334 => 302, // prlimit64
        349 => 318, // getrandom
        _ => return None,
    })
}

/// PowerPC 32-bit (`asm/unistd_32.h`) → x86-64 canonical number.
fn ppc32_to_x86_64(number: u64) -> Option<u64> {
    if number == 192 {
        return Some(9); // mmap2
    }
    ppc64_to_x86_64(number)
}

/// PowerPC 64-bit (`asm/unistd_64.h`) → x86-64 canonical number.
fn ppc64_to_x86_64(number: u64) -> Option<u64> {
    Some(match number {
        1 => 60,    // exit
        3 => 0,     // read
        4 => 1,     // write
        5 => 2,     // open
        6 => 3,     // close
        13 => 201,  // time
        19 => 8,    // lseek
        20 => 39,   // getpid
        24 => 102,  // getuid
        33 => 21,   // access
        37 => 62,   // kill
        45 => 12,   // brk
        47 => 104,  // getgid
        49 => 107,  // geteuid
        50 => 108,  // getegid
        54 => 16,   // ioctl
        64 => 110,  // getppid
        65 => 111,  // getpgrp
        78 => 96,   // gettimeofday
        90 => 9,    // mmap
        91 => 11,   // munmap
        108 => 5,   // fstat
        116 => 99,  // sysinfo
        120 => 56,  // clone
        122 => 63,  // uname
        125 => 10,  // mprotect
        132 => 121, // getpgid
        146 => 20,  // writev
        147 => 124, // getsid
        158 => 24,  // sched_yield
        172 => 15,  // rt_sigreturn
        173 => 13,  // rt_sigaction
        174 => 14,  // rt_sigprocmask
        207 => 186, // gettid
        208 => 200, // tkill
        221 => 202, // futex
        232 => 218, // set_tid_address
        234 => 231, // exit_group
        246 => 228, // clock_gettime
        250 => 234, // tgkill
        286 => 257, // openat
        291 => 262, // newfstatat / fstatat64
        296 => 267, // readlinkat
        325 => 302, // prlimit64
        359 => 318, // getrandom
        _ => return None,
    })
}

/// MIPS O32 (`asm/unistd_o32.h`, base 4000) → x86-64 canonical number.
fn mips_o32_to_x86_64(number: u64) -> Option<u64> {
    Some(match number {
        4001 => 60,  // exit
        4003 => 0,   // read
        4004 => 1,   // write
        4005 => 2,   // open
        4006 => 3,   // close
        4013 => 201, // time
        4019 => 8,   // lseek
        4020 => 39,  // getpid
        4024 => 102, // getuid
        4033 => 21,  // access
        4037 => 62,  // kill
        4045 => 12,  // brk
        4047 => 104, // getgid
        4049 => 107, // geteuid
        4050 => 108, // getegid
        4054 => 16,  // ioctl
        4064 => 110, // getppid
        4065 => 111, // getpgrp
        4078 => 96,  // gettimeofday
        4090 => 9,   // mmap
        4091 => 11,  // munmap
        4108 => 5,   // fstat
        4116 => 99,  // sysinfo
        4120 => 56,  // clone
        4122 => 63,  // uname
        4125 => 10,  // mprotect
        4132 => 121, // getpgid
        4146 => 20,  // writev
        4151 => 124, // getsid
        4162 => 24,  // sched_yield
        4193 => 15,  // rt_sigreturn
        4194 => 13,  // rt_sigaction
        4195 => 14,  // rt_sigprocmask
        4210 => 9,   // mmap2
        4222 => 186, // gettid
        4236 => 200, // tkill
        4238 => 202, // futex
        4246 => 231, // exit_group
        4252 => 218, // set_tid_address
        4263 => 228, // clock_gettime
        4266 => 234, // tgkill
        4288 => 257, // openat
        4293 => 262, // fstatat64
        4298 => 267, // readlinkat
        4338 => 302, // prlimit64
        4353 => 318, // getrandom
        _ => return None,
    })
}

/// MIPS N64 (`asm/unistd_n64.h`, base 5000) → x86-64 canonical number.
fn mips_n64_to_x86_64(number: u64) -> Option<u64> {
    Some(match number {
        5000 => 0,   // read
        5001 => 1,   // write
        5002 => 2,   // open
        5003 => 3,   // close
        5005 => 5,   // fstat
        5008 => 8,   // lseek
        5009 => 9,   // mmap
        5010 => 10,  // mprotect
        5011 => 11,  // munmap
        5012 => 12,  // brk
        5013 => 13,  // rt_sigaction
        5014 => 14,  // rt_sigprocmask
        5015 => 16,  // ioctl
        5019 => 20,  // writev
        5020 => 21,  // access
        5023 => 24,  // sched_yield
        5038 => 39,  // getpid
        5055 => 56,  // clone
        5058 => 60,  // exit
        5060 => 62,  // kill
        5061 => 63,  // uname
        5094 => 96,  // gettimeofday
        5097 => 99,  // sysinfo
        5100 => 102, // getuid
        5102 => 104, // getgid
        5105 => 107, // geteuid
        5106 => 108, // getegid
        5108 => 110, // getppid
        5109 => 111, // getpgrp
        5119 => 121, // getpgid
        5122 => 124, // getsid
        5178 => 186, // gettid
        5192 => 200, // tkill
        5194 => 202, // futex
        5205 => 231, // exit_group
        5211 => 15,  // rt_sigreturn
        5212 => 218, // set_tid_address
        5222 => 228, // clock_gettime
        5225 => 234, // tgkill
        5247 => 257, // openat
        5252 => 262, // newfstatat
        5257 => 267, // readlinkat
        5297 => 302, // prlimit64
        5313 => 318, // getrandom
        _ => return None,
    })
}

/// SPARC 32-bit (`asm/unistd_32.h`) → x86-64 canonical number.
fn sparc32_to_x86_64(number: u64) -> Option<u64> {
    if number == 56 {
        return Some(9); // mmap2
    }
    if number == 231 {
        return Some(201); // time
    }
    sparc64_to_x86_64(number)
}

/// SPARC 64-bit (`asm/unistd_64.h`) → x86-64 canonical number.
fn sparc64_to_x86_64(number: u64) -> Option<u64> {
    Some(match number {
        1 => 60,    // exit
        3 => 0,     // read
        4 => 1,     // write
        5 => 2,     // open
        6 => 3,     // close
        17 => 12,   // brk
        19 => 8,    // lseek
        20 => 39,   // getpid
        24 => 102,  // getuid
        33 => 21,   // access
        37 => 62,   // kill
        47 => 104,  // getgid
        49 => 107,  // geteuid
        50 => 108,  // getegid
        54 => 16,   // ioctl
        62 => 5,    // fstat
        71 => 9,    // mmap
        73 => 11,   // munmap
        74 => 10,   // mprotect
        81 => 111,  // getpgrp
        101 => 15,  // rt_sigreturn
        102 => 13,  // rt_sigaction
        103 => 14,  // rt_sigprocmask
        116 => 96,  // gettimeofday
        121 => 20,  // writev
        142 => 202, // futex
        143 => 186, // gettid
        166 => 218, // set_tid_address
        187 => 200, // tkill
        188 => 231, // exit_group
        189 => 63,  // uname
        197 => 110, // getppid
        211 => 234, // tgkill
        214 => 99,  // sysinfo
        217 => 56,  // clone
        224 => 121, // getpgid
        245 => 24,  // sched_yield
        252 => 124, // getsid
        257 => 228, // clock_gettime
        284 => 257, // openat
        289 => 262, // fstatat64
        294 => 267, // readlinkat
        331 => 302, // prlimit64
        347 => 318, // getrandom
        _ => return None,
    })
}

/// asm-generic number → the x86-64 number for the same syscall.
///
/// Only the calls this emulator implements are listed: a translation for a
/// syscall with no handler would turn "unknown syscall 999" into "unknown
/// syscall 42", which is a worse report, not a better one.
fn generic_to_x86_64(number: u64) -> Option<u64> {
    Some(match number {
        25 => 72,   // fcntl
        29 => 16,   // ioctl
        56 => 257,  // openat
        57 => 3,    // close
        62 => 8,    // lseek
        63 => 0,    // read
        64 => 1,    // write
        66 => 20,   // writev
        72 => 270,  // pselect6
        73 => 271,  // ppoll
        78 => 267,  // readlinkat
        79 => 262,  // newfstatat
        80 => 5,    // fstat
        93 => 60,   // exit
        94 => 231,  // exit_group
        96 => 218,  // set_tid_address
        98 => 202,  // futex
        101 => 35,  // nanosleep
        115 => 230, // clock_nanosleep
        123 => 204, // sched_getaffinity
        113 => 228, // clock_gettime
        124 => 24,  // sched_yield
        129 => 62,  // kill
        130 => 200, // tkill
        131 => 234, // tgkill
        132 => 131, // sigaltstack
        134 => 13,  // rt_sigaction
        135 => 14,  // rt_sigprocmask
        139 => 15,  // rt_sigreturn
        155 => 121, // getpgid
        156 => 124, // getsid
        160 => 63,  // uname
        169 => 96,  // gettimeofday
        172 => 39,  // getpid
        173 => 110, // getppid
        174 => 102, // getuid
        175 => 107, // geteuid
        176 => 104, // getgid
        177 => 108, // getegid
        178 => 186, // gettid
        179 => 99,  // sysinfo
        214 => 12,  // brk
        215 => 11,  // munmap
        222 => 9,   // mmap
        226 => 10,  // mprotect
        233 => 28,  // madvise
        261 => 302, // prlimit64
        278 => 318, // getrandom
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn superh_takes_the_i386_numbers_only_where_the_tables_agree() {
        let sh = SyscallAbi::try_for_arch(&ArchInfo::superh4("SuperH4:LE:32:default")).unwrap();
        assert_eq!(sh.abi_name(), "linux_sh");
        assert_eq!(sh.number, "r3");
        assert_eq!(sh.args, ["r4", "r5", "r6", "r7", "r0", "r1"]);
        assert_eq!(sh.canonical_number(4), Some(1)); // write
        assert_eq!(sh.canonical_number(339), Some(302)); // prlimit64
        assert_eq!(sh.canonical_number(373), Some(318)); // getrandom
        for number in [90, 243, 244, 340, 355] {
            assert_eq!(sh.canonical_number(number), None, "{number}");
        }
        assert!(sh.is_mmap2(192));
    }

    #[test]
    fn each_architecture_gets_its_own_registers() {
        let x64 = SyscallAbi::try_for_arch(&ArchInfo::x86_64_sysv()).unwrap();
        assert_eq!(x64.number, "RAX");
        assert_eq!(x64.abi_name(), "linux_x86_64");
        let x86_32 = SyscallAbi::try_for_arch(&ArchInfo::x86_32()).unwrap();
        assert_eq!(x86_32.number, "EAX");
        assert_eq!(x86_32.abi_name(), "linux_i386");
        assert_eq!(x86_32.args, ["EBX", "ECX", "EDX", "ESI", "EDI", "EBP"]);
        assert_eq!(x86_32.result, "EAX");
        assert!(!x86_32.generic_numbers);
        let aarch64 = SyscallAbi::try_for_arch(&ArchInfo::aarch64()).unwrap();
        assert_eq!(aarch64.number, "x8");
        assert_eq!(aarch64.abi_name(), "linux_aarch64");
        let riscv = SyscallAbi::try_for_arch(&ArchInfo::riscv64()).unwrap();
        assert_eq!(riscv.number, "a7");
        assert_eq!(riscv.abi_name(), "linux_riscv");
        assert_eq!(riscv.args, ["a0", "a1", "a2", "a3", "a4", "a5"]);
        assert_eq!(riscv.result, "a0");
        assert!(riscv.generic_numbers);
        assert_eq!(riscv.canonical_number(64), Some(1)); // asm-generic write
        assert_eq!(riscv.canonical_number(93), Some(60)); // asm-generic exit
        let loong = SyscallAbi::try_for_arch(&ArchInfo::loongarch64()).unwrap();
        assert_eq!(loong.number, "a7");
        assert_eq!(loong.abi_name(), "linux_loongarch");
        assert!(loong.generic_numbers);
        let arm32 = SyscallAbi::try_for_arch(&ArchInfo::arm32()).unwrap();
        assert_eq!(arm32.number, "r7");
        assert_eq!(arm32.abi_name(), "linux_arm32");
        assert!(!arm32.generic_numbers);
    }

    #[test]
    fn unregistered_architectures_do_not_fall_back_to_x86() {
        assert!(SyscallAbi::try_for_arch(&ArchInfo::hexagon()).is_none());
        assert!(SyscallAbi::try_for_arch(&ArchInfo::alpha_vms()).is_none());
        assert!(SyscallAbi::try_for_arch(&ArchInfo::evm()).is_none());
    }

    #[test]
    fn tier2_unix_abis_use_verified_tables_and_error_conventions() {
        let s390x = SyscallAbi::try_for_arch(&ArchInfo::s390x()).unwrap();
        assert_eq!(s390x.abi_name(), "linux_s390x");
        assert_eq!(s390x.number, "r1");
        assert_eq!(s390x.result, "r2");
        assert_eq!(
            s390x.error_convention,
            SyscallErrorConvention::NegativeErrno
        );
        assert_eq!(s390x.canonical_number(4), Some(1)); // write
        assert_eq!(s390x.canonical_number(248), Some(231)); // exit_group
        assert_eq!(s390x.canonical_number(349), Some(318)); // getrandom

        let ppc32 = SyscallAbi::try_for_arch(&ArchInfo::ppc32()).unwrap();
        let ppc64 = SyscallAbi::try_for_arch(&ArchInfo::ppc64()).unwrap();
        assert_eq!(ppc32.error_convention, SyscallErrorConvention::PowerPcCr0So);
        assert_eq!(ppc64.error_convention, SyscallErrorConvention::PowerPcCr0So);
        assert_eq!(ppc32.number, "r0");
        assert_eq!(ppc32.result, "r3");
        assert_eq!(ppc32.canonical_number(172), Some(15)); // rt_sigreturn
        assert_eq!(ppc32.canonical_number(192), Some(9)); // mmap2 (32-bit only)
        assert_eq!(ppc64.canonical_number(192), None);
        assert_eq!(ppc64.canonical_number(234), Some(231)); // exit_group

        let mips_o32 = SyscallAbi::try_for_arch(&ArchInfo::mips32le()).unwrap();
        let mips_n64 = SyscallAbi::try_for_arch(&ArchInfo::mips64be()).unwrap();
        assert_eq!(mips_o32.error_convention, SyscallErrorConvention::A3Flag);
        assert_eq!(mips_n64.error_convention, SyscallErrorConvention::A3Flag);
        assert_eq!(mips_o32.canonical_number(4004), Some(1)); // write
        assert_eq!(mips_o32.canonical_number(4246), Some(231)); // exit_group
        assert_eq!(mips_n64.canonical_number(5001), Some(1)); // write
        assert_eq!(mips_n64.canonical_number(5205), Some(231)); // exit_group
        assert_eq!(mips_o32.canonical_number(4), None);

        let sparc32 = SyscallAbi::try_for_arch(&ArchInfo::sparc32()).unwrap();
        let sparc64 = SyscallAbi::try_for_arch(&ArchInfo::sparc64()).unwrap();
        assert_eq!(
            sparc32.error_convention,
            SyscallErrorConvention::SparcCarryFlag
        );
        assert_eq!(
            sparc64.error_convention,
            SyscallErrorConvention::SparcCarryFlag
        );
        assert_eq!(sparc32.number, "g1");
        assert_eq!(sparc32.result, "o0");
        assert_eq!(sparc32.canonical_number(17), Some(12)); // brk
        assert_eq!(sparc32.canonical_number(71), Some(9)); // mmap
        assert_eq!(sparc32.canonical_number(56), Some(9)); // mmap2 (32-bit only)
        assert_eq!(sparc64.canonical_number(56), None);
        assert_eq!(sparc64.canonical_number(188), Some(231)); // exit_group
    }

    #[test]
    fn x86_32_and_arm32_translate_their_own_syscall_tables() {
        let x86_32 = SyscallAbi::try_for_arch(&ArchInfo::x86_32()).unwrap();
        assert_eq!(x86_32.canonical_number(1), Some(60)); // exit
        assert_eq!(x86_32.canonical_number(3), Some(0)); // read
        assert_eq!(x86_32.canonical_number(4), Some(1)); // write
        assert_eq!(x86_32.canonical_number(5), Some(2)); // open
        assert_eq!(x86_32.canonical_number(6), Some(3)); // close
        assert_eq!(x86_32.canonical_number(45), Some(12)); // brk
        assert_eq!(x86_32.canonical_number(192), Some(9)); // mmap2
        assert_eq!(x86_32.canonical_number(252), Some(231)); // exit_group

        let arm32 = SyscallAbi::try_for_arch(&ArchInfo::arm32()).unwrap();
        assert_eq!(arm32.canonical_number(1), Some(60)); // exit
        assert_eq!(arm32.canonical_number(3), Some(0)); // read
        assert_eq!(arm32.canonical_number(4), Some(1)); // write
        assert_eq!(arm32.canonical_number(5), Some(2)); // open
        assert_eq!(arm32.canonical_number(6), Some(3)); // close
        assert_eq!(arm32.canonical_number(45), Some(12)); // brk
        assert_eq!(arm32.canonical_number(54), Some(16)); // ioctl
        assert_eq!(arm32.canonical_number(192), Some(9)); // mmap2
        assert_eq!(arm32.canonical_number(248), Some(231)); // exit_group
        assert_eq!(arm32.canonical_number(64), Some(110)); // getppid (not write=1)
        assert_eq!(arm32.canonical_number(132), Some(121)); // getpgid
        assert_eq!(arm32.canonical_number(147), Some(124)); // getsid
        assert_eq!(arm32.canonical_number(268), Some(234)); // tgkill
        assert_eq!(x86_32.canonical_number(64), Some(110)); // getppid
        assert_eq!(x86_32.canonical_number(270), Some(234)); // tgkill
        // ARM32 dup2 (63), setpgid (57), ftruncate (93) must not map to asm-generic read/close/exit
        assert_eq!(arm32.canonical_number(63), None);
        assert_eq!(arm32.canonical_number(57), None);
        assert_eq!(arm32.canonical_number(93), None);
    }

    #[test]
    fn the_generic_table_is_not_the_x86_64_one() {
        let abi = SyscallAbi::try_for_arch(&ArchInfo::aarch64()).unwrap();
        // `write` is 64 in the generic table and 1 on x86-64. Reading an
        // aarch64 image's 64 as x86-64's 64 would call `sched_setaffinity`.
        assert_eq!(abi.canonical_number(64), Some(1));
        assert_eq!(abi.canonical_number(93), Some(60)); // exit
        assert_eq!(abi.canonical_number(94), Some(231)); // exit_group
        assert_eq!(abi.canonical_number(131), Some(234)); // tgkill
        assert_eq!(abi.canonical_number(155), Some(121)); // getpgid
        assert_eq!(abi.canonical_number(156), Some(124)); // getsid
        assert_eq!(abi.canonical_number(173), Some(110)); // getppid
        assert_eq!(abi.canonical_number(220), Some(56)); // clone
        assert_eq!(abi.canonical_number(78), Some(267)); // readlinkat
        assert_eq!(abi.canonical_number(99), None); // set_robust_list stays ABI-specific
        assert_eq!(abi.canonical_number(293), None); // rseq stays ABI-specific
    }

    #[test]
    fn a_syscall_with_no_handler_stays_unknown() {
        let abi = SyscallAbi::try_for_arch(&ArchInfo::aarch64()).unwrap();
        // 999 is not a syscall. Inventing an x86-64 number for it would turn
        // an honest "unknown" into a call to something unrelated.
        assert_eq!(abi.canonical_number(999), None);
        // This is the AArch64 generic-table value. Do not reinterpret it in
        // the distinct 32-bit ARM EABI numbering.
        assert_eq!(
            SyscallAbi::try_for_arch(&ArchInfo::arm32())
                .unwrap()
                .canonical_number(220),
            None
        );
    }

    #[test]
    fn x86_64_numbers_pass_through_untouched() {
        let abi = SyscallAbi::try_for_arch(&ArchInfo::x86_64_sysv()).unwrap();
        for n in [0u64, 1, 60, 231, 999] {
            assert_eq!(abi.canonical_number(n), Some(n));
        }
    }

    #[test]
    fn alpha_mmap_translates_every_linux_flag() {
        let abi = SyscallAbi::try_for_arch(&ArchInfo::alpha_unix()).unwrap();
        // (Alpha `asm/mman.h`, generic numbering)
        for (alpha, generic) in [
            (0x1000, 0x100),        // MAP_GROWSDOWN
            (0x2000, 0x800),        // MAP_DENYWRITE
            (0x4000, 0x1000),       // MAP_EXECUTABLE
            (0x8000, 0x2000),       // MAP_LOCKED
            (0x1_0000, 0x4000),     // MAP_NORESERVE
            (0x2_0000, 0x8000),     // MAP_POPULATE
            (0x4_0000, 0x1_0000),   // MAP_NONBLOCK
            (0x8_0000, 0x2_0000),   // MAP_STACK
            (0x10_0000, 0x4_0000),  // MAP_HUGETLB
            (0x20_0000, 0x10_0000), // MAP_FIXED_NOREPLACE
        ] {
            // With MAP_PRIVATE | MAP_ANONYMOUS
            assert_eq!(
                abi.mmap_flags_to_generic(alpha | 0x12),
                Some(generic | 0x22),
                "Alpha mmap flag {alpha:#x}"
            );
        }
    }

    #[test]
    fn pa_risc_has_its_own_terminal_requests() {
        let abi = SyscallAbi::try_for_arch(&ArchInfo::parisc32()).unwrap();
        assert_eq!(abi.ioctl_to_generic(0x4024_5410), 0x5401); // TCGETS
        assert_eq!(abi.ioctl_to_generic(0x5413), 0x5413); // TIOCGWINSZ
    }

    #[test]
    fn alpha_has_its_own_numbers_errnos_and_flags() {
        let abi = SyscallAbi::try_for_arch(&ArchInfo::alpha_unix()).unwrap();
        assert_eq!(abi.error_convention, SyscallErrorConvention::A3Flag);
        assert_eq!(abi.canonical_number(4), Some(1)); // write
        assert_eq!(abi.canonical_number(405), Some(231)); // exit_group
        assert_eq!(abi.canonical_number(91), None); // osf fstat: not modelled
        assert_eq!(abi.errno_to_guest(11), Some(35)); // EAGAIN
        assert_eq!(abi.errno_to_guest(38), Some(78)); // ENOSYS
        assert_eq!(abi.errno_to_guest(9), Some(9)); // EBADF
        assert_eq!(abi.errno_to_guest(4000), None);
        for errno in (1..=133).filter(|errno| ![41, 58].contains(errno)) {
            let guest = abi.errno_to_guest(errno).unwrap();
            assert_eq!(abi.errno_from_guest(guest), errno);
        }
        // MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED
        assert_eq!(abi.mmap_flags_to_generic(0x112), Some(0x32));
        assert_eq!(abi.mmap_flags_to_generic(0x800), None);
        assert_eq!(abi.rlimit_to_generic(6), 7); // RLIMIT_NOFILE
        assert_eq!(abi.ioctl_to_generic(0x402c_7413), 0x5401); // TCGETS
    }
}
