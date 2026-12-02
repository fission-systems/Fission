//! Regression and contract tests for Linux `rt_sigaction` and `rt_sigprocmask`
//! guest pointer validation, signal number validation, and ordering (#1514).

use fission_emulator::MachineState;
use fission_emulator::arch::ArchInfo;
use fission_emulator::core::Emulator;
use fission_emulator::os::env::{HleResult, OsEnvironment};
use fission_emulator::os::linux::LinuxEnv;
use fission_emulator::os::linux::signal::sig::{SIGKILL, SIGSTOP, SIGUSR1, SIGUSR2};
use fission_emulator::os::linux::signal::{NSIG, SigAction};
use fission_emulator::pcode::page_map::prot;
use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::RuntimeSleighFrontend;
use std::path::PathBuf;

const SYS_RT_SIGACTION: u64 = 13;
const SYS_RT_SIGPROCMASK: u64 = 14;

const SIG_BLOCK: u64 = 0;
const SIG_UNBLOCK: u64 = 1;
const SIG_SETMASK: u64 = 2;

const EFAULT: i64 = 14;
const EINVAL: i64 = 22;

const SIGSET_SIZE: u64 = 8;

fn build_x64_emulator() -> (LinuxEnv, Emulator) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/linux_x64_hello_sys.elf");
    let binary = LoadedBinary::from_file(path).expect("load x86-64 ELF fixture");
    let mut state = MachineState::new();
    let image =
        fission_emulator::os::linux::loader::load_elf(&mut state, &binary).expect("load image");
    let load_spec = binary.load_spec().expect("fixture load spec").clone();
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
        .expect("candidate Sleigh frontends")
        .into_iter()
        .next()
        .expect("Sleigh frontend");
    let arch = ArchInfo::from_language_id(load_spec.pair.language_id.as_str(), Some(&binary))
        .expect("fixture architecture");
    let env = LinuxEnv::new();
    let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(LinuxEnv::new()))
        .expect("construct emulator");
    emu.apply_linux_image(image).expect("apply Linux image");
    emu.state.enforce_page_faults = true;
    (env, emu)
}

fn dispatch(env: &LinuxEnv, emu: &mut Emulator, number: u64, args: [u64; 6]) -> i64 {
    for (name, value) in ["RDI", "RSI", "RDX", "R10", "R8", "R9"]
        .into_iter()
        .zip(args)
    {
        emu.write_register_u64(name, value)
            .expect("write syscall argument");
    }
    emu.write_register_u64("RAX", number)
        .expect("write syscall number");
    let outcome = env
        .dispatch_hle(emu, "syscall")
        .expect("syscall should not abort emulator with host error");
    assert!(matches!(outcome, HleResult::Continue));
    emu.read_register_u64("RAX").expect("read RAX") as i64
}

fn read_bytes(emu: &mut Emulator, addr: u64, len: usize) -> Vec<u8> {
    let enforce = std::mem::replace(&mut emu.state.enforce_page_faults, false);
    let ram = emu.state.ram_space();
    let bytes = emu.state.read_space(ram, addr, len).expect("read RAM");
    emu.state.enforce_page_faults = enforce;
    bytes
}

fn write_sigaction(emu: &mut Emulator, addr: u64, handler: u64, flags: u64, mask: u64) {
    let mut buf = [0u8; 32];
    buf[0..8].copy_from_slice(&handler.to_le_bytes());
    buf[8..16].copy_from_slice(&flags.to_le_bytes());
    buf[24..32].copy_from_slice(&mask.to_le_bytes());
    let ram = emu.state.ram_space();
    emu.state
        .write_space(ram, addr, &buf)
        .expect("write sigaction struct");
}

fn read_sigaction(emu: &mut Emulator, addr: u64) -> (u64, u64, u64) {
    let bytes = read_bytes(emu, addr, 32);
    let handler = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
    let flags = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
    let mask = u64::from_le_bytes(bytes[24..32].try_into().unwrap());
    (handler, flags, mask)
}

fn alloc_u64(emu: &mut Emulator, value: u64) -> u64 {
    let addr = emu.heap_alloc(8).expect("alloc u64");
    let ram = emu.state.ram_space();
    emu.state
        .write_space(ram, addr, &value.to_le_bytes())
        .expect("write u64");
    addr
}

fn read_u64(emu: &mut Emulator, addr: u64) -> u64 {
    let bytes = read_bytes(emu, addr, 8);
    u64::from_le_bytes(bytes.try_into().unwrap())
}

#[test]
fn linux_oracle_unreadable_nonzero_pointers_and_invalid_signum_match_oracle() {
    let (env, mut emu) = build_x64_emulator();
    let usr1_bit = 1u64 << (SIGUSR1 as u32 - 1);
    emu.signals.set_blocked_mask(usr1_bit);
    assert!(
        emu.signals
            .set_action_with_mask(SIGUSR1, SigAction::Ignore, 0x10, 0x4)
    );

    let oldset_sentinel = alloc_u64(&mut emu, 0xAAAA_BBBB_CCCC_DDDD);
    let oldact_sentinel = emu.heap_alloc(32).expect("alloc oldact sentinel");
    write_sigaction(&mut emu, oldact_sentinel, 0x9999, 0x8888, 0x7777);

    // rt_sigprocmask(SIG_SETMASK, (void*)1, oldset, 8) -> -EFAULT, blocked mask & oldset preserved.
    assert_eq!(
        dispatch(
            &env,
            &mut emu,
            SYS_RT_SIGPROCMASK,
            [SIG_SETMASK, 1, oldset_sentinel, SIGSET_SIZE, 0, 0],
        ),
        -EFAULT
    );
    assert_eq!(emu.signals.blocked_mask(), usr1_bit);
    assert_eq!(read_u64(&mut emu, oldset_sentinel), 0xAAAA_BBBB_CCCC_DDDD);

    // rt_sigaction(SIGUSR1, (void*)1, oldact, 8) -> -EFAULT, disposition & oldact preserved.
    assert_eq!(
        dispatch(
            &env,
            &mut emu,
            SYS_RT_SIGACTION,
            [SIGUSR1 as u64, 1, oldact_sentinel, SIGSET_SIZE, 0, 0],
        ),
        -EFAULT
    );
    assert_eq!(
        emu.signals.action_entry(SIGUSR1),
        Some((SigAction::Ignore, 0x10, 0x4))
    );
    assert_eq!(
        read_sigaction(&mut emu, oldact_sentinel),
        (0x9999, 0x8888, 0x7777)
    );

    // Invalid signal numbers reject with -EINVAL even when act == NULL && oldact == NULL.
    for bad_sig in [0i64, -1i64, (NSIG as i64) + 1] {
        assert_eq!(
            dispatch(
                &env,
                &mut emu,
                SYS_RT_SIGACTION,
                [bad_sig as u64, 0, 0, SIGSET_SIZE, 0, 0],
            ),
            -EINVAL,
            "sig={bad_sig} with null pointers must fail with -EINVAL"
        );
        assert_eq!(
            dispatch(
                &env,
                &mut emu,
                SYS_RT_SIGACTION,
                [bad_sig as u64, 0, oldact_sentinel, SIGSET_SIZE, 0, 0],
            ),
            -EINVAL,
            "sig={bad_sig} query with oldact must fail with -EINVAL"
        );
    }
}

#[test]
fn copy_in_faults_on_prot_none_and_straddling_pages_preserve_signal_state() {
    let (env, mut emu) = build_x64_emulator();

    // Map three consecutive pages at a clean scratch VA: [READ | PROT_NONE | READ].
    let scratch_base: u64 = 0x5000_0000;
    emu.state
        .page_map
        .map_region(scratch_base, 0x1000, prot::READ, true);
    emu.state
        .page_map
        .map_region(scratch_base + 0x1000, 0x1000, prot::NONE, true);
    emu.state
        .write_ram_unprotected(scratch_base + 0xFFC, &[0xFF; 4])
        .expect("seed readable tail bytes");

    let initial_mask = (1u64 << (SIGUSR1 as u32 - 1)) | (1u64 << (SIGUSR2 as u32 - 1));
    emu.signals.set_blocked_mask(initial_mask);
    assert!(
        emu.signals
            .set_action_with_mask(SIGUSR1, SigAction::Handler(0x401234), 0x40, 0x80)
    );

    let oldset = alloc_u64(&mut emu, 0x1234_5678_9ABC_DEF0);
    let oldact = emu.heap_alloc(32).expect("alloc oldact");
    write_sigaction(&mut emu, oldact, 0x1111, 0x2222, 0x3333);

    let prot_none_ptr = scratch_base + 0x1000;
    let straddle_4b = scratch_base + 0xFFC; // 4 readable bytes then PROT_NONE

    for bad_set in [prot_none_ptr, straddle_4b] {
        assert_eq!(
            dispatch(
                &env,
                &mut emu,
                SYS_RT_SIGPROCMASK,
                [SIG_SETMASK, bad_set, oldset, SIGSET_SIZE, 0, 0],
            ),
            -EFAULT,
            "rt_sigprocmask set={bad_set:#x} must return -EFAULT"
        );
        assert_eq!(emu.signals.blocked_mask(), initial_mask);
        assert_eq!(read_u64(&mut emu, oldset), 0x1234_5678_9ABC_DEF0);
    }

    let straddle_16b = scratch_base + 0xFF0; // 16 readable bytes then PROT_NONE (needs 32)
    for bad_act in [prot_none_ptr, straddle_16b, straddle_4b] {
        assert_eq!(
            dispatch(
                &env,
                &mut emu,
                SYS_RT_SIGACTION,
                [SIGUSR1 as u64, bad_act, oldact, SIGSET_SIZE, 0, 0],
            ),
            -EFAULT,
            "rt_sigaction act={bad_act:#x} must return -EFAULT"
        );
        assert_eq!(
            emu.signals.action_entry(SIGUSR1),
            Some((SigAction::Handler(0x401234), 0x40, 0x80))
        );
        assert_eq!(read_sigaction(&mut emu, oldact), (0x1111, 0x2222, 0x3333));
    }
}

#[test]
fn copy_out_faults_return_guest_efault_without_host_abort_and_respect_linux_ordering() {
    let (env, mut emu) = build_x64_emulator();

    // Consecutive scratch pages: [RW | READ-only | PROT_NONE]
    let scratch_base: u64 = 0x5100_0000;
    emu.state
        .page_map
        .map_region(scratch_base, 0x1000, prot::RW, true);
    emu.state
        .page_map
        .map_region(scratch_base + 0x1000, 0x1000, prot::READ, true);
    emu.state
        .page_map
        .map_region(scratch_base + 0x2000, 0x1000, prot::NONE, true);

    let ro_page = scratch_base + 0x1000;
    let ro_sentinel = [0xA5u8; 32];
    emu.state
        .write_ram_unprotected(ro_page, &ro_sentinel)
        .expect("seed read-only sentinel");
    let prot_none_page = scratch_base + 0x2000;
    // 16 writable bytes at end of RW page crossing into READ-only page (straddles 32-byte rt_sigaction).
    let straddle_16b_rw_to_ro = scratch_base + 0xFF0;
    // 4 writable bytes at end of RW page crossing into READ-only page (straddles 8-byte rt_sigprocmask).
    let straddle_4b_rw_to_ro = scratch_base + 0xFFC;
    emu.state
        .write_ram_unprotected(straddle_16b_rw_to_ro, &[0x5Au8; 16])
        .expect("seed rw tail sentinel");

    // 1. Pure query with unwritable oldset / oldact must return guest -EFAULT cleanly.
    let usr1_bit = 1u64 << (SIGUSR1 as u32 - 1);
    emu.signals.set_blocked_mask(usr1_bit);
    assert!(
        emu.signals
            .set_action_with_mask(SIGUSR1, SigAction::Ignore, 0x5, 0x2)
    );

    for bad_out in [1u64, ro_page, prot_none_page, straddle_4b_rw_to_ro] {
        assert_eq!(
            dispatch(
                &env,
                &mut emu,
                SYS_RT_SIGPROCMASK,
                [SIG_SETMASK, 0, bad_out, SIGSET_SIZE, 0, 0],
            ),
            -EFAULT,
            "rt_sigprocmask query oldset={bad_out:#x} must return -EFAULT"
        );
    }
    for bad_out in [1u64, ro_page, prot_none_page, straddle_16b_rw_to_ro] {
        assert_eq!(
            dispatch(
                &env,
                &mut emu,
                SYS_RT_SIGACTION,
                [SIGUSR1 as u64, 0, bad_out, SIGSET_SIZE, 0, 0],
            ),
            -EFAULT,
            "rt_sigaction query oldact={bad_out:#x} must return -EFAULT"
        );
    }
    assert_eq!(read_bytes(&mut emu, ro_page, 32), ro_sentinel);
    assert_eq!(
        read_bytes(&mut emu, straddle_16b_rw_to_ro, 16),
        [0x5Au8; 16]
    );

    // 2. Valid set/act + unwritable oldset/oldact: commits input first, then copy_to_user -> -EFAULT.
    let new_mask_ptr = alloc_u64(&mut emu, 1u64 << (SIGUSR2 as u32 - 1));
    assert_eq!(
        dispatch(
            &env,
            &mut emu,
            SYS_RT_SIGPROCMASK,
            [
                SIG_SETMASK,
                new_mask_ptr,
                straddle_4b_rw_to_ro,
                SIGSET_SIZE,
                0,
                0
            ],
        ),
        -EFAULT
    );
    assert_eq!(emu.signals.blocked_mask(), 1u64 << (SIGUSR2 as u32 - 1));
    assert_eq!(read_bytes(&mut emu, ro_page, 32), ro_sentinel);
    assert_eq!(
        read_bytes(&mut emu, straddle_16b_rw_to_ro, 16),
        [0x5Au8; 16]
    );

    let new_act_ptr = emu.heap_alloc(32).expect("alloc new act");
    write_sigaction(&mut emu, new_act_ptr, 0x402000, 0x8, 0x1);
    assert_eq!(
        dispatch(
            &env,
            &mut emu,
            SYS_RT_SIGACTION,
            [
                SIGUSR1 as u64,
                new_act_ptr,
                straddle_16b_rw_to_ro,
                SIGSET_SIZE,
                0,
                0,
            ],
        ),
        -EFAULT
    );
    assert_eq!(
        emu.signals.action_entry(SIGUSR1),
        Some((SigAction::Handler(0x402000), 0x8, 0x1))
    );
    // Partial prefix of straddling buffer must not be clobbered on -EFAULT.
    assert_eq!(
        read_bytes(&mut emu, straddle_16b_rw_to_ro, 16),
        [0x5Au8; 16]
    );
}

#[test]
fn valid_mask_and_action_transitions_null_queries_and_parameter_checks() {
    let (env, mut emu) = build_x64_emulator();

    let usr1_bit = 1u64 << (SIGUSR1 as u32 - 1);
    let usr2_bit = 1u64 << (SIGUSR2 as u32 - 1);
    let kill_bit = 1u64 << (SIGKILL as u32 - 1);
    let stop_bit = 1u64 << (SIGSTOP as u32 - 1);

    let set_ptr = alloc_u64(&mut emu, usr1_bit | kill_bit | stop_bit);
    let oldset_ptr = alloc_u64(&mut emu, 0xDEAD_BEEF);

    // Invalid sigsetsize fails before dereferencing pointers or mutating state.
    assert_eq!(
        dispatch(
            &env,
            &mut emu,
            SYS_RT_SIGPROCMASK,
            [SIG_BLOCK, 1, 1, 4, 0, 0]
        ),
        -EINVAL
    );
    assert_eq!(
        dispatch(
            &env,
            &mut emu,
            SYS_RT_SIGACTION,
            [SIGUSR1 as u64, 1, 1, 16, 0, 0]
        ),
        -EINVAL
    );

    // SIG_BLOCK blocks SIGUSR1 while silently filtering SIGKILL/SIGSTOP.
    assert_eq!(
        dispatch(
            &env,
            &mut emu,
            SYS_RT_SIGPROCMASK,
            [SIG_BLOCK, set_ptr, oldset_ptr, SIGSET_SIZE, 0, 0],
        ),
        0
    );
    assert_eq!(read_u64(&mut emu, oldset_ptr), 0);
    assert_eq!(emu.signals.blocked_mask(), usr1_bit);

    // Pure query (set == 0) succeeds even with arbitrary `how` (matches Linux kernel/signal.c).
    assert_eq!(
        dispatch(
            &env,
            &mut emu,
            SYS_RT_SIGPROCMASK,
            [99, 0, oldset_ptr, SIGSET_SIZE, 0, 0],
        ),
        0
    );
    assert_eq!(read_u64(&mut emu, oldset_ptr), usr1_bit);

    // Invalid `how` with non-null `set` fails with -EINVAL without modifying mask or oldset.
    emu.state
        .write_space(
            emu.state.ram_space(),
            oldset_ptr,
            &0xCAFE_BABEu64.to_le_bytes(),
        )
        .unwrap();
    assert_eq!(
        dispatch(
            &env,
            &mut emu,
            SYS_RT_SIGPROCMASK,
            [99, set_ptr, oldset_ptr, SIGSET_SIZE, 0, 0],
        ),
        -EINVAL
    );
    assert_eq!(emu.signals.blocked_mask(), usr1_bit);
    assert_eq!(read_u64(&mut emu, oldset_ptr), 0xCAFE_BABE);

    // SIG_BLOCK adds SIGUSR2, then SIG_UNBLOCK removes SIGUSR1.
    emu.state
        .write_space(emu.state.ram_space(), set_ptr, &usr2_bit.to_le_bytes())
        .unwrap();
    assert_eq!(
        dispatch(
            &env,
            &mut emu,
            SYS_RT_SIGPROCMASK,
            [SIG_BLOCK, set_ptr, 0, SIGSET_SIZE, 0, 0],
        ),
        0
    );
    assert_eq!(emu.signals.blocked_mask(), usr1_bit | usr2_bit);

    emu.state
        .write_space(emu.state.ram_space(), set_ptr, &usr1_bit.to_le_bytes())
        .unwrap();
    assert_eq!(
        dispatch(
            &env,
            &mut emu,
            SYS_RT_SIGPROCMASK,
            [SIG_UNBLOCK, set_ptr, oldset_ptr, SIGSET_SIZE, 0, 0],
        ),
        0
    );
    assert_eq!(read_u64(&mut emu, oldset_ptr), usr1_bit | usr2_bit);
    assert_eq!(emu.signals.blocked_mask(), usr2_bit);

    // rt_sigaction install, null query, and replacement; SIGKILL/SIGSTOP query vs mutation.
    let act1 = emu.heap_alloc(32).expect("alloc act1");
    let act2 = emu.heap_alloc(32).expect("alloc act2");
    let oldact = emu.heap_alloc(32).expect("alloc oldact");

    write_sigaction(
        &mut emu,
        act1,
        0x405000,
        0x0400_0000,
        usr2_bit | kill_bit | stop_bit,
    );
    assert_eq!(
        dispatch(
            &env,
            &mut emu,
            SYS_RT_SIGACTION,
            [SIGUSR1 as u64, act1, oldact, SIGSET_SIZE, 0, 0],
        ),
        0
    );
    assert_eq!(read_sigaction(&mut emu, oldact), (0, 0, 0));
    assert_eq!(
        emu.signals.action_entry(SIGUSR1),
        Some((SigAction::Handler(0x405000), 0x0400_0000, usr2_bit))
    );

    // Null-act query returns previous handler/flags/mask without altering disposition.
    assert_eq!(
        dispatch(
            &env,
            &mut emu,
            SYS_RT_SIGACTION,
            [SIGUSR1 as u64, 0, oldact, SIGSET_SIZE, 0, 0],
        ),
        0
    );
    assert_eq!(
        read_sigaction(&mut emu, oldact),
        (0x405000, 0x0400_0000, usr2_bit)
    );

    // Replace with SIG_IGN and verify oldact gets prior handler.
    write_sigaction(&mut emu, act2, 1, 0, 0);
    assert_eq!(
        dispatch(
            &env,
            &mut emu,
            SYS_RT_SIGACTION,
            [SIGUSR1 as u64, act2, oldact, SIGSET_SIZE, 0, 0],
        ),
        0
    );
    assert_eq!(
        read_sigaction(&mut emu, oldact),
        (0x405000, 0x0400_0000, usr2_bit)
    );
    assert_eq!(
        emu.signals.action_entry(SIGUSR1),
        Some((SigAction::Ignore, 0, 0))
    );

    // Querying SIGKILL/SIGSTOP with act == 0 succeeds, while modifying them returns -EINVAL.
    for sig in [SIGKILL, SIGSTOP] {
        assert_eq!(
            dispatch(
                &env,
                &mut emu,
                SYS_RT_SIGACTION,
                [sig as u64, 0, oldact, SIGSET_SIZE, 0, 0],
            ),
            0
        );
        assert_eq!(read_sigaction(&mut emu, oldact), (0, 0, 0));

        write_sigaction(&mut emu, oldact, 0xBEEF, 0xF00D, 0xCAFE);
        assert_eq!(
            dispatch(
                &env,
                &mut emu,
                SYS_RT_SIGACTION,
                [sig as u64, act2, oldact, SIGSET_SIZE, 0, 0],
            ),
            -EINVAL
        );
        assert_eq!(read_sigaction(&mut emu, oldact), (0xBEEF, 0xF00D, 0xCAFE));
    }

    // Even with page-fault enforcement disabled, address-space wraparound returns -EFAULT.
    emu.state.enforce_page_faults = false;
    assert_eq!(
        dispatch(
            &env,
            &mut emu,
            SYS_RT_SIGPROCMASK,
            [SIG_SETMASK, u64::MAX - 4, 0, SIGSET_SIZE, 0, 0],
        ),
        -EFAULT
    );
    assert_eq!(
        dispatch(
            &env,
            &mut emu,
            SYS_RT_SIGACTION,
            [SIGUSR1 as u64, u64::MAX - 4, 0, SIGSET_SIZE, 0, 0],
        ),
        -EFAULT
    );
}
