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
}

/// The registers a syscall is made with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyscallAbi {
    /// Canonical ABI identifier (e.g. `"linux_x86_64"`, `"linux_loongarch"`).
    pub abi_name: &'static str,
    /// Which numbering table translates raw guest numbers to canonical handler keys.
    pub table: SyscallTable,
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
    number: "RAX",
    args: ["RDI", "RSI", "RDX", "R10", "R8", "R9"],
    result: "RAX",
    generic_numbers: false,
};

/// 32-bit x86 (i386) Linux `int 0x80` convention (`arch/x86/entry/entry_32.S`).
const X86_32: SyscallAbi = SyscallAbi {
    abi_name: "linux_i386",
    table: SyscallTable::X86_32,
    number: "EAX",
    args: ["EBX", "ECX", "EDX", "ESI", "EDI", "EBP"],
    result: "EAX",
    generic_numbers: false,
};

const AARCH64: SyscallAbi = SyscallAbi {
    abi_name: "linux_aarch64",
    table: SyscallTable::AsmGenericAarch64,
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
    number: "a7",
    args: ["a0", "a1", "a2", "a3", "a4", "a5"],
    result: "a0",
    generic_numbers: true,
};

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
        } else if arch.name.starts_with("x86:LE:64") {
            Some(X86_64)
        } else if arch.name.starts_with("x86:LE:32") {
            Some(X86_32)
        } else {
            None
        }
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
        }
    }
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

/// asm-generic number → the x86-64 number for the same syscall.
///
/// Only the calls this emulator implements are listed: a translation for a
/// syscall with no handler would turn "unknown syscall 999" into "unknown
/// syscall 42", which is a worse report, not a better one.
fn generic_to_x86_64(number: u64) -> Option<u64> {
    Some(match number {
        29 => 16,   // ioctl
        56 => 257,  // openat
        57 => 3,    // close
        62 => 8,    // lseek
        63 => 0,    // read
        64 => 1,    // write
        66 => 20,   // writev
        79 => 262,  // newfstatat
        80 => 5,    // fstat
        93 => 60,   // exit
        94 => 231,  // exit_group
        96 => 218,  // set_tid_address
        98 => 202,  // futex
        113 => 228, // clock_gettime
        124 => 24,  // sched_yield
        129 => 62,  // kill
        130 => 200, // tkill
        131 => 234, // tgkill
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
        261 => 302, // prlimit64
        278 => 318, // getrandom
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!(SyscallAbi::try_for_arch(&ArchInfo::mips32le()).is_none());
        assert!(SyscallAbi::try_for_arch(&ArchInfo::mips64be()).is_none());
        assert!(SyscallAbi::try_for_arch(&ArchInfo::ppc32()).is_none());
        assert!(SyscallAbi::try_for_arch(&ArchInfo::ppc64()).is_none());
        assert!(SyscallAbi::try_for_arch(&ArchInfo::sparc32()).is_none());
        assert!(SyscallAbi::try_for_arch(&ArchInfo::sparc64()).is_none());
        assert!(SyscallAbi::try_for_arch(&ArchInfo::s390x()).is_none());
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
}
