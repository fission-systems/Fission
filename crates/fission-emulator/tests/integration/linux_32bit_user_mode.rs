//! 32-bit Linux user-mode HLE: signal layouts, threads/TLS and syscall ABI.
//!
//! These run the i386 and ARM32/Thumb dynamic fixtures with the same syscall
//! dispatch path a guest uses, and pin the pointer-width differences that the
//! x86-64-only code used to get wrong.

use std::path::PathBuf;

use fission_emulator::arch::ArchInfo;
use fission_emulator::core::Emulator;
use fission_emulator::os::env::{HleResult, OsEnvironment};
use fission_emulator::os::linux::LinuxEnv;
use fission_emulator::os::linux::dynlink::DynlinkMode;
use fission_emulator::os::linux::signal::sig::{SIGUSR1, SIGUSR2};
use fission_emulator::os::linux::signal::{SigAction, sig};
use fission_emulator::os::linux::syscall_conv::SyscallAbi;
use fission_emulator::pcode::page_map::prot;
use fission_emulator::pcode::state::MachineState;
use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::RuntimeSleighFrontend;

const STEP_BUDGET: u64 = 100_000;
const CLONE_VM: u64 = 0x0000_0100;
const CLONE_FS: u64 = 0x0000_0200;
const CLONE_FILES: u64 = 0x0000_0400;
const CLONE_SIGHAND: u64 = 0x0000_0800;
const CLONE_THREAD: u64 = 0x0001_0000;
const CLONE_SETTLS: u64 = 0x0008_0000;
const THREAD_FLAGS: u64 = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(name)
}

fn emulator_from(name: &str) -> (LinuxEnv, Emulator) {
    let path = fixture(name);
    let binary = LoadedBinary::from_file(&path).unwrap_or_else(|e| panic!("{name}: {e}"));
    let mut state = MachineState::new();
    let image = fission_emulator::os::linux::loader::load_elf(&mut state, &binary)
        .unwrap_or_else(|e| panic!("{name}: load ELF: {e:#}"));
    assert_eq!(image.dynlink.mode, DynlinkMode::HleGot, "{name}");
    let spec = binary.load_spec().unwrap().clone();
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&spec)
        .unwrap()
        .remove(0);
    let arch = ArchInfo::from_language_id(spec.pair.language_id.as_str(), Some(&binary)).unwrap();
    let env = LinuxEnv::new();
    let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(LinuxEnv::new()))
        .unwrap()
        .with_max_inst(Some(STEP_BUDGET));
    emu.apply_linux_image(image).unwrap();
    emu.state.enforce_page_faults = true;
    (env, emu)
}

fn dispatch(env: &LinuxEnv, emu: &mut Emulator, raw: u64, args: [u64; 6]) -> HleResult {
    let abi = SyscallAbi::try_for_arch(&emu.arch).expect("registered syscall ABI");
    emu.write_register_u64(abi.number, raw).unwrap();
    for (reg, value) in abi.args.iter().zip(args) {
        emu.write_register_u64(reg, value).unwrap();
    }
    env.dispatch_hle(emu, "syscall").expect("syscall dispatch")
}

fn result_u64(emu: &mut Emulator) -> u64 {
    let abi = SyscallAbi::try_for_arch(&emu.arch).expect("registered syscall ABI");
    emu.read_register_u64(abi.result).unwrap()
}

fn write_bytes(emu: &mut Emulator, addr: u64, bytes: &[u8]) {
    emu.state
        .write_space(emu.state.ram_space(), addr, bytes)
        .unwrap();
}

fn read_bytes(emu: &mut Emulator, addr: u64, len: usize) -> Vec<u8> {
    let enforce = std::mem::replace(&mut emu.state.enforce_page_faults, false);
    let bytes = emu
        .state
        .read_space(emu.state.ram_space(), addr, len)
        .unwrap();
    emu.state.enforce_page_faults = enforce;
    bytes
}

fn write_u32(emu: &mut Emulator, addr: u64, value: u32, big_endian: bool) {
    let bytes = if big_endian {
        value.to_be_bytes()
    } else {
        value.to_le_bytes()
    };
    write_bytes(emu, addr, &bytes);
}

fn read_u32(emu: &mut Emulator, addr: u64, big_endian: bool) -> u32 {
    let bytes = read_bytes(emu, addr, 4);
    if big_endian {
        u32::from_be_bytes(bytes.try_into().unwrap())
    } else {
        u32::from_le_bytes(bytes.try_into().unwrap())
    }
}

/// `rt_sigaction` on 32-bit guests uses the 20-byte kernel struct:
/// handler@0, flags@4, restorer@8, mask(8)@12 — not the 32-byte x86-64 layout.
#[test]
fn rt_sigaction_uses_the_32bit_struct_layout() {
    for name in ["x86_32_dyn_pie.elf", "arm32_dyn_arm.elf"] {
        let (env, mut emu) = emulator_from(name);
        let big_endian = emu.state.spaces_layout.big_endian;
        let act = emu.heap_alloc(20).unwrap();
        let oldact = emu.heap_alloc(24).unwrap();
        write_u32(&mut emu, act, 0x1234_5678, big_endian);
        write_u32(&mut emu, act + 4, 0x4000_0004, big_endian); // SA_RESTORER|SA_SIGINFO
        write_u32(&mut emu, act + 8, 0x2222_2222, big_endian);
        let mask = 1u64 << (SIGUSR2 - 1);
        let mask_bytes = if big_endian {
            mask.to_be_bytes()
        } else {
            mask.to_le_bytes()
        };
        write_bytes(&mut emu, act + 12, &mask_bytes);
        write_bytes(&mut emu, oldact, &[0xA5; 24]);

        assert!(matches!(
            dispatch(&env, &mut emu, 174, [SIGUSR1 as u64, act, oldact, 8, 0, 0]),
            HleResult::Continue
        ));
        assert_eq!(result_u64(&mut emu), 0, "{name}: rt_sigaction install");
        assert_eq!(
            emu.signals.action_entry(SIGUSR1),
            Some((SigAction::Handler(0x1234_5678), 0x4000_0004, mask)),
            "{name}: installed disposition"
        );
        let out = read_bytes(&mut emu, oldact, 24);
        let word = |at: usize| {
            let slice: [u8; 4] = out[at..at + 4].try_into().unwrap();
            if big_endian {
                u32::from_be_bytes(slice)
            } else {
                u32::from_le_bytes(slice)
            }
        };
        assert_eq!(word(0), 0, "{name}: old handler");
        assert_eq!(word(4), 0, "{name}: old flags");
        assert_eq!(word(8), 0, "{name}: old restorer");
        let zero_mask = 0u64.to_le_bytes();
        assert_eq!(&out[12..20], &zero_mask, "{name}: old mask");
        assert_eq!(
            &out[20..24],
            &[0xA5; 4],
            "{name}: oldact write must stop at the 20-byte struct, not clobber 32 bytes"
        );

        // Rejecting an unreadable act leaves the disposition untouched.
        assert!(matches!(
            dispatch(
                &env,
                &mut emu,
                174,
                [SIGUSR1 as u64, 0xDEAD_0000, oldact, 8, 0, 0],
            ),
            HleResult::Continue
        ));
        assert_eq!(
            result_u64(&mut emu) as i32,
            -14,
            "{name}: bad act pointer returns -EFAULT"
        );
        assert_eq!(
            emu.signals.action_entry(SIGUSR1),
            Some((SigAction::Handler(0x1234_5678), 0x4000_0004, mask))
        );
    }
}

/// A cdecl (i386) signal handler receives its signo argument on the stack
/// above the pushed return address, not in a register.
#[test]
fn x86_32_signal_handler_gets_its_argument_on_the_stack() {
    let (_env, mut emu) = emulator_from("x86_32_dyn_pie.elf");
    let stack = emu.heap_alloc(0x1000).unwrap();
    let sp = stack + 0x1000 - 0x40;
    emu.write_register_u64("ESP", sp).unwrap();
    emu.pc = 0x401234;
    assert!(
        emu.signals
            .set_action(sig::SIGUSR1, SigAction::Handler(0x401000), 0)
    );
    emu.raise_signal(sig::SIGUSR1);
    assert!(emu.process_pending_signals().unwrap());
    assert_eq!(emu.pc, 0x401000);
    let handler_sp = emu.read_register_u64("ESP").unwrap();
    assert_eq!(handler_sp & 0xF, 0xC, "16-byte aligned then return slot");
    assert_eq!(read_u32(&mut emu, handler_sp, false), 0x401234);
    assert_eq!(read_u32(&mut emu, handler_sp + 4, false), SIGUSR1 as u32);
}

/// i386 `set_thread_area` and `set_tid_address` through the 32-bit syscall ABI.
#[test]
fn x86_32_set_thread_area_and_clone_preserve_thread_state() {
    let (env, mut emu) = emulator_from("x86_32_dyn_pie.elf");
    let tls = emu.heap_alloc(0x100).unwrap();
    let desc = emu.heap_alloc(16).unwrap();
    write_u32(&mut emu, desc, u32::MAX, false);
    write_u32(&mut emu, desc + 4, tls as u32, false);
    write_u32(&mut emu, desc + 8, 0x000f_ffff, false);
    write_u32(&mut emu, desc + 12, 0x51, false);
    let tidptr = emu.heap_alloc(4).unwrap();
    assert!(matches!(
        dispatch(&env, &mut emu, 258, [tidptr, 0, 0, 0, 0, 0]),
        HleResult::Continue
    ));
    assert_eq!(result_u64(&mut emu), 1000);
    assert_eq!(emu.clear_child_tid, tidptr);

    assert!(matches!(
        dispatch(&env, &mut emu, 243, [desc, 0, 0, 0, 0, 0]),
        HleResult::Continue
    ));
    assert_eq!(result_u64(&mut emu), 0);
    assert_eq!(emu.gs_base, tls);
    assert_eq!(emu.read_register_u64("GS_OFFSET").unwrap(), tls);

    let stack = emu.heap_alloc(0x1000).unwrap();
    let parent_esp = emu.read_register_u64("ESP").unwrap();
    assert!(matches!(
        dispatch(
            &env,
            &mut emu,
            120,
            [THREAD_FLAGS | CLONE_SETTLS, stack + 0x1000, 0, desc, 0, 0]
        ),
        HleResult::Continue
    ));
    assert_eq!(result_u64(&mut emu), 1001, "clone returns child tid");
    assert_eq!(emu.gs_base, tls, "parent TLS remains while cloning");

    // sched_yield switches to the child with its own stack and GS base.
    assert!(matches!(
        dispatch(&env, &mut emu, 158, [0; 6]),
        HleResult::Schedule
    ));
    assert_eq!(emu.current_tid, 1001);
    assert_eq!(result_u64(&mut emu), 0, "child clone return value");
    assert_eq!(emu.gs_base, tls);
    assert_eq!(emu.read_register_u64("GS_OFFSET").unwrap(), tls);
    assert_eq!(emu.read_register_u64("ESP").unwrap(), stack + 0x1000);
    let child_tls = tls;
    let child_stack = stack;

    // Back to the parent: parent ESP and GS base are restored.
    assert!(matches!(
        dispatch(&env, &mut emu, 158, [0; 6]),
        HleResult::Schedule
    ));
    assert_eq!(emu.current_tid, 1000);
    assert_eq!(result_u64(&mut emu), 0);
    assert_eq!(emu.read_register_u64("ESP").unwrap(), parent_esp);
    assert_eq!(emu.gs_base, tls);
    assert_eq!(emu.read_register_u64("GS_OFFSET").unwrap(), tls);
    let _ = (child_tls, child_stack);
}

/// ARM32 `set_tls`, `clone(CLONE_SETTLS)`, `set_tid_address`, and the CP15
/// thread-pointer read (`mrc p15, 0, r0, c13, c0, 3`).
#[test]
fn arm32_set_tls_clone_and_cp15_thread_pointer_read() {
    let (env, mut emu) = emulator_from("arm32_dyn_arm.elf");
    let tls = 0x2000_4000u64;
    assert!(matches!(
        dispatch(&env, &mut emu, 0x0f0005, [tls, 0, 0, 0, 0, 0]),
        HleResult::Continue
    ));
    assert_eq!(result_u64(&mut emu), 0);
    assert_eq!(emu.fs_base, tls);

    // Execute the actual CP15 read instruction used by __aeabi_read_tp.
    let code = 0x2000_0000u64;
    emu.state
        .page_map
        .map_region(code & !0xfff, 0x1000, prot::RWX, true);
    let bytes = [
        0x70u8, 0x0f, 0x1d, 0xee, // mrc p15, 0, r0, c13, c0, 3
        0x1e, 0xff, 0x2f, 0xe1, // bx lr
    ];
    write_bytes(&mut emu, code, &bytes);
    let stop = 0x2100_0000u64;
    emu.write_register_u64("lr", stop).unwrap();
    emu.write_register_u64("r0", 0).unwrap();
    emu.pc = code;
    emu.state.enforce_page_faults = true;
    let outcome = emu.run_until_pc(stop).expect("ARM mrc thread pointer");
    assert!(
        matches!(outcome, fission_emulator::core::RunOutcome::Returned),
        "{outcome:?}"
    );
    assert_eq!(emu.read_register_u64("r0").unwrap(), tls);

    // ARM EABI set_tid_address(raw 256) and clone(raw 120) with CLONE_SETTLS.
    let tidptr = emu.heap_alloc(4).unwrap();
    assert!(matches!(
        dispatch(&env, &mut emu, 256, [tidptr, 0, 0, 0, 0, 0]),
        HleResult::Continue
    ));
    assert_eq!(result_u64(&mut emu), 1000);
    assert_eq!(emu.clear_child_tid, tidptr);

    let stack = emu.heap_alloc(0x1000).unwrap();
    let child_tls = 0x2000_8000u64;
    assert!(matches!(
        dispatch(
            &env,
            &mut emu,
            120,
            [
                THREAD_FLAGS | CLONE_SETTLS,
                stack + 0x1000,
                0,
                child_tls,
                0,
                0
            ]
        ),
        HleResult::Continue
    ));
    assert_eq!(result_u64(&mut emu), 1001);
    assert_eq!(emu.fs_base, tls, "parent TLS unchanged by clone");
    assert!(matches!(
        dispatch(&env, &mut emu, 158, [0; 6]),
        HleResult::Schedule
    ));
    assert_eq!(emu.current_tid, 1001);
    assert_eq!(result_u64(&mut emu), 0);
    assert_eq!(emu.fs_base, child_tls);
    assert_eq!(emu.read_register_u64("sp").unwrap(), stack + 0x1000);
    assert!(matches!(
        dispatch(&env, &mut emu, 158, [0; 6]),
        HleResult::Schedule
    ));
    assert_eq!(emu.current_tid, 1000);
    assert_eq!(emu.fs_base, tls);
    assert!(
        emu.state
            .write_space(emu.state.ram_space(), tidptr, &[0u8; 4])
            .is_ok()
    );
}

/// Guest-issued 32-bit syscalls through the real instructions (`int 0x80` on
/// x86-32, `svc #0` on ARM32), not just direct HLE dispatch.
#[test]
fn guest_syscalls_use_the_32bit_syscall_abi() {
    let code = 0x2000_0000u64;
    let stop = 0x2000_0100u64;

    // x86-32: int 0x80; ret, with set_tid_address(258) in EAX/EBX.
    let (env, mut emu) = emulator_from("x86_32_dyn_pie.elf");
    emu.state.page_map.map_region(code, 0x1000, prot::RWX, true);
    write_bytes(&mut emu, code, &[0xCD, 0x80, 0xC3]);
    let stack = emu.heap_alloc(0x100).unwrap();
    let tidptr = emu.heap_alloc(4).unwrap();
    let sp = stack + 0x80;
    write_u32(&mut emu, sp, stop as u32, false);
    emu.write_register_u64("ESP", sp).unwrap();
    emu.write_register_u64("EAX", 258).unwrap();
    emu.write_register_u64("EBX", tidptr).unwrap();
    emu.pc = code;
    let outcome = emu.run_until_pc(stop).expect("x86-32 int 0x80");
    assert!(
        matches!(outcome, fission_emulator::core::RunOutcome::Returned),
        "{outcome:?}"
    );
    assert_eq!(emu.read_register_u64("EAX").unwrap(), 1000);
    assert_eq!(emu.clear_child_tid, tidptr);
    let _ = env;

    // ARM32: svc #0 for set_tid_address(raw 256); bx lr.
    let (_env, mut emu) = emulator_from("arm32_dyn_arm.elf");
    emu.state.page_map.map_region(code, 0x1000, prot::RWX, true);
    write_bytes(
        &mut emu,
        code,
        &[0x00, 0x00, 0x00, 0xEF, 0x1E, 0xFF, 0x2F, 0xE1],
    );
    let tidptr = emu.heap_alloc(4).unwrap();
    emu.write_register_u64("r7", 256).unwrap();
    emu.write_register_u64("r0", tidptr).unwrap();
    emu.write_register_u64("lr", stop).unwrap();
    emu.pc = code;
    let outcome = emu.run_until_pc(stop).expect("ARM32 svc");
    assert!(
        matches!(outcome, fission_emulator::core::RunOutcome::Returned),
        "{outcome:?}"
    );
    assert_eq!(emu.read_register_u64("r0").unwrap(), 1000);
    assert_eq!(emu.clear_child_tid, tidptr);

    // ARM32 private set_tls (0x0f0005): svc #0 then mrc p15 read TPIDRURO.
    let (_env, mut emu) = emulator_from("arm32_dyn_arm.elf");
    emu.state.page_map.map_region(code, 0x1000, prot::RWX, true);
    write_bytes(
        &mut emu,
        code,
        &[
            0x00, 0x00, 0x00, 0xEF, // svc #0
            0x70, 0x0F, 0x1D, 0xEE, // mrc p15, 0, r0, c13, c0, 3
            0x1E, 0xFF, 0x2F, 0xE1, // bx lr
        ],
    );
    let tls = 0x2000_4000u64;
    emu.write_register_u64("r7", 0x0f0005).unwrap();
    emu.write_register_u64("r0", tls).unwrap();
    emu.write_register_u64("lr", stop).unwrap();
    emu.pc = code;
    let outcome = emu.run_until_pc(stop).expect("ARM32 set_tls svc");
    assert!(
        matches!(outcome, fission_emulator::core::RunOutcome::Returned),
        "{outcome:?}"
    );
    assert_eq!(emu.read_register_u64("r0").unwrap(), tls);
}
