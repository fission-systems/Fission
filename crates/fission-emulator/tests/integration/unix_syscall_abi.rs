//! The big-endian Unix syscall ABIs (MIPS, SPARC, s390x, PowerPC): where the
//! arguments are, which numbers errors take, how the kernel is entered, and
//! what `mmap`'s flags and offset mean there.
//!
//! Each machine is a raw blob under the Linux environment, driven through the
//! same `dispatch_hle("syscall")` path a guest's trap instruction reaches.

use fission_emulator::MachineState;
use fission_emulator::arch::ArchInfo;
use fission_emulator::core::{Emulator, RunOutcome};
use fission_emulator::observe::ShadowMode;
use fission_emulator::os::linux::syscall_conv::SyscallAbi;
use fission_emulator::os::{HleResult, LinuxEnv, OsEnvironment};
use fission_emulator::pcode::page_map::prot;
use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder, SectionInfo};
use fission_sleigh::runtime::RuntimeSleighFrontend;

const CODE: u64 = 0x1000;
const DATA: u64 = 0x10000;

fn machine(language: &str, is_64bit: bool, code: &[u8]) -> Emulator {
    let binary = LoadedBinaryBuilder::new("raw.bin".into(), DataBuffer::Heap(code.to_vec()))
        .format("raw")
        .is_64bit(is_64bit)
        .image_base(CODE)
        .entry_point(CODE)
        .add_section(SectionInfo {
            name: ".text".into(),
            virtual_address: CODE,
            virtual_size: 0x1000,
            file_offset: 0,
            file_size: code.len() as u64,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .arch_spec(language)
        .build()
        .expect("build raw binary");
    let load_spec = binary.load_spec().expect("raw load_spec").clone();
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
        .expect("frontends")
        .into_iter()
        .next()
        .expect("a frontend");
    let arch = ArchInfo::from_language_id(language, Some(&binary)).expect("ArchInfo");
    let mut emu = Emulator::new(
        MachineState::new(),
        binary,
        sleigh,
        arch,
        Box::new(LinuxEnv::new()),
    )
    .expect("emulator")
    .with_max_inst(Some(64));
    let ram = emu.state.ram_space();
    emu.state
        .page_map
        .map_region(CODE & !0xfff, 0x1000, prot::RWX, true);
    emu.state
        .page_map
        .map_region(DATA, 0x1000, prot::READ | prot::WRITE | prot::VALID, true);
    emu.state.write_space(ram, CODE, code).unwrap();
    emu.pc = CODE;
    emu
}

fn reg(emu: &mut Emulator, name: &str) -> u64 {
    emu.read_register_u64(name)
        .unwrap_or_else(|e| panic!("{name}: {e:#}"))
}

fn set(emu: &mut Emulator, name: &str, value: u64) {
    emu.write_register_u64(name, value)
        .unwrap_or_else(|e| panic!("{name}: {e:#}"));
}

/// Enter the kernel the way the architecture's trap instruction does.
fn syscall(emu: &mut Emulator, number: u64, args: &[u64]) {
    let abi = SyscallAbi::try_for_arch(&emu.arch).expect("registered syscall ABI");
    set(emu, abi.number, number);
    for (register, value) in abi.args.iter().zip(args).take(abi.register_arg_count()) {
        set(emu, register, *value);
    }
    let outcome = LinuxEnv::new()
        .dispatch_hle(emu, "syscall")
        .expect("syscall dispatch");
    assert!(matches!(outcome, HleResult::Continue));
}

mod mips_o32 {
    use super::*;

    const LANGUAGE: &str = "MIPS:BE:32:default";
    const SYS_MMAP2: u64 = 4210;
    const SYS_GETPID: u64 = 4020;
    const SYS_READ: u64 = 4003;
    const MAP_PRIVATE: u64 = 0x02;
    const MIPS_MAP_ANONYMOUS: u64 = 0x800;
    const EBADF: u64 = 9;
    const ENOSYS_MIPS: u64 = 89;

    fn write_word(emu: &mut Emulator, addr: u64, value: u32) {
        let ram = emu.state.ram_space();
        emu.state
            .write_space(ram, addr, &value.to_be_bytes())
            .unwrap();
    }

    #[test]
    fn arguments_five_and_six_are_read_from_the_user_stack() {
        let mut emu = machine(LANGUAGE, false, &[0; 8]);
        let sp = DATA + 0x800;
        set(&mut emu, "sp", sp);
        write_word(&mut emu, sp + 16, 0xaaaa_0005);
        write_word(&mut emu, sp + 20, 0xbbbb_0006);
        // What the argument registers t0/t1 hold is irrelevant to O32.
        set(&mut emu, "t0", 0xdead_0001);
        set(&mut emu, "t1", 0xdead_0002);
        for (i, name) in ["a0", "a1", "a2", "a3"].into_iter().enumerate() {
            set(&mut emu, name, 0x100 + i as u64);
        }
        let args = emu.syscall_args();
        assert_eq!(
            args,
            [0x100, 0x101, 0x102, 0x103, 0xaaaa_0005, 0xbbbb_0006],
            "a0..a3 then sp+16 and sp+20"
        );
    }

    #[test]
    fn mmap2_takes_its_descriptor_and_page_offset_from_the_stack() {
        let mut emu = machine(LANGUAGE, false, &[0; 8]);
        let sp = DATA + 0x800;
        set(&mut emu, "sp", sp);
        // File descriptor 77 is not open: the call must fail with EBADF *because
        // it read fd = 77 from the stack*, not a scratch register's value.
        write_word(&mut emu, sp + 16, 77);
        write_word(&mut emu, sp + 20, 1);
        set(&mut emu, "t0", u64::MAX); // would be fd -1 (anonymous-looking) if read
        syscall(&mut emu, SYS_MMAP2, &[0, 0x1000, 0x3, MAP_PRIVATE]);
        assert_eq!(reg(&mut emu, "a3"), 1, "the call failed");
        assert_eq!(reg(&mut emu, "v0"), EBADF);
    }

    #[test]
    fn anonymous_mapping_uses_the_mips_flag_value() {
        let mut emu = machine(LANGUAGE, false, &[0; 8]);
        let sp = DATA + 0x800;
        set(&mut emu, "sp", sp);
        write_word(&mut emu, sp + 16, u32::MAX); // fd -1
        write_word(&mut emu, sp + 20, 0);
        // MIPS numbers MAP_ANONYMOUS 0x800; read as the generic table's flag
        // this is a file mapping of fd -1 and fails.
        syscall(
            &mut emu,
            SYS_MMAP2,
            &[0, 0x2000, 0x3, MAP_PRIVATE | MIPS_MAP_ANONYMOUS],
        );
        assert_eq!(reg(&mut emu, "a3"), 0, "anonymous mapping succeeds");
        let base = reg(&mut emu, "v0");
        assert!(base != 0 && base % 0x1000 == 0, "{base:#x}");
        // A flag only another architecture means is refused, not reinterpreted:
        // 0x20 is MIPS's MAP_RENAME-era bit, not MAP_ANONYMOUS.
        syscall(&mut emu, SYS_MMAP2, &[0, 0x2000, 0x3, MAP_PRIVATE | 0x20]);
        assert_eq!(reg(&mut emu, "a3"), 1);
    }

    #[test]
    fn errors_carry_the_mips_errno_numbers() {
        let mut emu = machine(LANGUAGE, false, &[0; 8]);
        // A syscall number nothing answers: Linux's ENOSYS is 89 on MIPS.
        syscall(&mut emu, 4999, &[]);
        assert_eq!(reg(&mut emu, "a3"), 1);
        assert_eq!(reg(&mut emu, "v0"), ENOSYS_MIPS);
        // EBADF is below 35 and the same everywhere; success clears the flag.
        syscall(&mut emu, SYS_READ, &[77, DATA, 4]);
        assert_eq!((reg(&mut emu, "a3"), reg(&mut emu, "v0")), (1, EBADF));
        syscall(&mut emu, SYS_GETPID, &[]);
        assert_eq!(reg(&mut emu, "a3"), 0);
    }

    #[test]
    fn an_errno_without_a_mips_number_is_an_error_not_a_wrong_number() {
        let mut emu = machine(LANGUAGE, false, &[0; 8]);
        // ENOTEMPTY (39) has a MIPS number, but this table does not list it.
        assert!(emu.set_syscall_return((-39i64) as u64).is_err());
        assert!(emu.set_syscall_return((-9i64) as u64).is_ok());
    }
}

mod sparc {
    use super::*;

    const SYS_GETPID: u64 = 20;
    const ENOSYS_SPARC: u64 = 90;

    #[test]
    fn errors_carry_the_sparc_errno_and_set_the_carry() {
        let mut emu = machine("sparc:BE:32:default", false, &[0; 8]);
        emu.set_syscall_return((-38i64) as u64).unwrap();
        assert_eq!(reg(&mut emu, "o0"), ENOSYS_SPARC);
        assert_eq!(reg(&mut emu, "i_cf"), 1);
        emu.set_syscall_return(1234).unwrap();
        assert_eq!((reg(&mut emu, "o0"), reg(&mut emu, "i_cf")), (1234, 0));
    }

    #[test]
    fn sparc64_sets_both_carry_flags_a_xcc_test_reads() {
        let mut emu = machine("sparc:BE:64:default", true, &[0; 8]);
        emu.set_syscall_return((-9i64) as u64).unwrap();
        assert_eq!((reg(&mut emu, "i_cf"), reg(&mut emu, "x_cf")), (1, 1));
        assert_eq!(reg(&mut emu, "o0"), 9);
        // A success right after a failure must clear both, not just `i_cf`.
        emu.set_syscall_return(7).unwrap();
        assert_eq!((reg(&mut emu, "i_cf"), reg(&mut emu, "x_cf")), (0, 0));
    }

    #[test]
    fn the_linux_trap_reaches_the_syscall_table_and_returns_to_the_next_instruction() {
        // ta 0x10; nop. g1 = getpid (20 on SPARC32).
        let code = [0x91, 0xd0, 0x20, 0x10, 0x01, 0x00, 0x00, 0x00];
        let mut emu = machine("sparc:BE:32:default", false, &code);
        set(&mut emu, "g1", SYS_GETPID);
        let outcome = emu.run_until_pc(CODE + 4).expect("trap runs");
        assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
        assert_ne!(reg(&mut emu, "o0"), 0, "getpid answered");
        assert_eq!(reg(&mut emu, "i_cf"), 0);
    }

    #[test]
    fn sparc64_enters_the_kernel_at_trap_0x6d_not_0x10() {
        // ta %xcc, 0x6d; nop. g1 = getpid (20 on SPARC64 too).
        let code = [0x91, 0xd0, 0x30, 0x6d, 0x01, 0x00, 0x00, 0x00];
        let mut emu = machine("sparc:BE:64:default", true, &code);
        set(&mut emu, "g1", SYS_GETPID);
        let outcome = emu.run_until_pc(CODE + 4).expect("trap runs");
        assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
        assert_ne!(reg(&mut emu, "o0"), 0, "getpid answered");
    }

    #[test]
    fn a_trap_that_is_not_the_syscall_trap_does_not_enter_the_syscall_table() {
        // ta 0x03 (flush windows) must not be mistaken for a syscall.
        let code = [0x91, 0xd0, 0x20, 0x03, 0x01, 0x00, 0x00, 0x00];
        let mut emu = machine("sparc:BE:32:default", false, &code);
        set(&mut emu, "g1", SYS_GETPID);
        set(&mut emu, "o0", 0x5555);
        let _ = emu.run_until_pc(CODE + 4);
        assert_eq!(
            reg(&mut emu, "o0"),
            0x5555,
            "o0 untouched by a non-syscall trap"
        );
    }
}

mod s390x {
    use super::*;

    /// `svc <n>` followed by `nopr` padding the block decoder can run into.
    fn s390x_code(n: u8) -> Vec<u8> {
        let mut code = vec![0x0a, n];
        code.extend([0x07, 0x07].repeat(8));
        code
    }

    #[test]
    fn svc_zero_is_the_syscall_entry_and_other_svc_numbers_are_not() {
        // svc 0; (stop)  with r1 = getpid (20).
        let mut emu = machine("s390x:BE:64:default", true, &s390x_code(0x00));
        set(&mut emu, "r1", 20);
        emu.step_instruction().expect("svc runs");
        assert_ne!(reg(&mut emu, "r2"), 0, "getpid answered in r2");

        // svc 1 carries its number as the immediate, which is not modelled:
        // it must not run the table with whatever r1 holds.
        let mut emu = machine("s390x:BE:64:default", true, &s390x_code(0x01));
        set(&mut emu, "r1", 20);
        set(&mut emu, "r2", 0x5555);
        let _ = emu.step_instruction();
        assert_eq!(reg(&mut emu, "r2"), 0x5555, "svc 1 is not a table syscall");
    }
}

mod powerpc {
    use super::*;

    const SYS_READ: u64 = 3;

    #[test]
    fn a_failed_read_taints_nothing() {
        let mut emu = machine("PowerPC:BE:32:default", false, &[0; 8]);
        emu.set_shadow_mode(ShadowMode::Taint);
        // fd 77 is not open: r3 = EBADF (9) with CR0.SO set. 9 > 0 must not
        // read as "nine bytes arrived" and mark the buffer as input.
        syscall(&mut emu, SYS_READ, &[77, DATA, 16]);
        assert_eq!(reg(&mut emu, "r3"), 9);
        let ram = emu.state.ram_space();
        let marked = (0..16).filter(|i| emu.state.get_shadow_memory(ram, DATA + i).is_some());
        assert_eq!(marked.count(), 0, "a failed read marked buffer bytes");
    }
}

mod mmap2_offsets {
    use super::*;

    #[test]
    fn mmap2_is_the_page_offset_call_in_each_abi_that_has_it() {
        let abi = |language: &str, is_64bit: bool| {
            let emu = machine(language, is_64bit, &[0; 8]);
            SyscallAbi::try_for_arch(&emu.arch).expect("ABI")
        };
        assert!(abi("MIPS:BE:32:default", false).is_mmap2(4210));
        assert!(!abi("MIPS:BE:32:default", false).is_mmap2(192));
        assert!(abi("sparc:BE:32:default", false).is_mmap2(56));
        assert!(!abi("sparc:BE:32:default", false).is_mmap2(192));
        assert!(abi("PowerPC:BE:32:default", false).is_mmap2(192));
        // 64-bit guests' `mmap` takes bytes.
        assert!(!abi("MIPS:BE:64:default", true).is_mmap2(4210));
        assert!(!abi("sparc:BE:64:default", true).is_mmap2(56));
    }
}
