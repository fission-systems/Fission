//! Regression and contract tests for explicit Linux guest process identity,
//! bounded single-process lifecycle transitions, and task-vs-process signal
//! delivery (#1261).

use fission_emulator::MachineState;
use fission_emulator::arch::ArchInfo;
use fission_emulator::core::Emulator;
use fission_emulator::os::env::{HleResult, OsEnvironment};
use fission_emulator::os::linux::signal::sig::{SIGUSR1, SIGUSR2};
use fission_emulator::os::linux::{
    GuestProcessIdentity, GuestProcessLifecycle, LinuxEnv, LinuxProcessCapabilities,
};
use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::RuntimeSleighFrontend;
use std::path::PathBuf;

const ESRCH: i64 = 3;
const EINTR: i64 = 4;
const EINVAL: i64 = 22;
const ENOSYS: i64 = 38;

const CLONE_VM: u64 = 0x0000_0100;
const CLONE_FS: u64 = 0x0000_0200;
const CLONE_FILES: u64 = 0x0000_0400;
const CLONE_SIGHAND: u64 = 0x0000_0800;
const CLONE_THREAD: u64 = 0x0001_0000;
const THREAD_FLAGS: u64 = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD;

fn build_x64_emulator(env: LinuxEnv) -> (LinuxEnv, Emulator) {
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
    let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(LinuxEnv::new()))
        .expect("construct emulator");
    emu.apply_linux_image(image).expect("apply Linux image");
    (env, emu)
}

fn dispatch(env: &LinuxEnv, emu: &mut Emulator, number: u64, args: [u64; 6]) -> HleResult {
    for (name, value) in ["RDI", "RSI", "RDX", "R10", "R8", "R9"]
        .into_iter()
        .zip(args)
    {
        emu.write_register_u64(name, value)
            .expect("write syscall argument");
    }
    emu.write_register_u64("RAX", number)
        .expect("write syscall number");
    env.dispatch_hle(emu, "syscall").expect("dispatch syscall")
}

fn ret_i64(emu: &mut Emulator) -> i64 {
    emu.read_register_u64("RAX").expect("read RAX") as i64
}

fn alloc_u64(emu: &mut Emulator, value: u64) -> u64 {
    let addr = emu.heap_alloc(8).expect("allocate u64");
    emu.state
        .write_space(emu.state.ram_space(), addr, &value.to_le_bytes())
        .expect("write u64");
    addr
}

#[test]
fn kill_rejects_nonexistent_pid_equal_to_inst_count_and_host_pid() {
    let (env, mut emu) = build_x64_emulator(LinuxEnv::new());

    for bogus_pid in [42u64, 7777u64] {
        emu.inst_count = bogus_pid;
        assert!(matches!(
            dispatch(&env, &mut emu, 62, [bogus_pid, 0, 0, 0, 0, 0]),
            HleResult::Continue
        ));
        assert_eq!(
            ret_i64(&mut emu),
            -ESRCH,
            "instruction count {bogus_pid} must never match guest PID"
        );

        assert!(matches!(
            dispatch(&env, &mut emu, 62, [bogus_pid, SIGUSR1 as u64, 0, 0, 0, 0]),
            HleResult::Continue
        ));
        assert_eq!(ret_i64(&mut emu), -ESRCH);
        assert_eq!(emu.signals.pending_mask(), 0);
    }

    // Host PID is inaccessible; kill against host PID fails with -ESRCH even when inst_count matches it.
    let custom_env = LinuxEnv::with_process_identity(GuestProcessIdentity {
        pid: 4242,
        ppid: 7,
        pgid: 4200,
        sid: 4100,
    });
    let host_pid = u64::from(std::process::id());
    emu.inst_count = host_pid;
    assert!(matches!(
        dispatch(&custom_env, &mut emu, 62, [host_pid, 0, 0, 0, 0, 0]),
        HleResult::Continue
    ));
    assert_eq!(ret_i64(&mut emu), -ESRCH);
}

#[test]
fn stable_guest_identities_and_capability_contract() {
    let custom = GuestProcessIdentity {
        pid: 4242,
        ppid: 7,
        pgid: 4200,
        sid: 4100,
    };
    let (env, mut emu) = build_x64_emulator(LinuxEnv::with_process_identity(custom));
    assert_eq!(env.process_identity(), custom);
    assert_eq!(env.process_lifecycle(), GuestProcessLifecycle::Running);
    assert_eq!(
        env.process_capabilities(),
        LinuxProcessCapabilities {
            single_process_threads: true,
            task_directed_signals: true,
            process_directed_self_signals: true,
            process_group_signals: false,
            broadcast_signals: false,
            fork_and_vfork: false,
            execve: false,
            clone3: false,
            host_pid_or_signal_access: false,
        }
    );

    // getpid (39), getppid (110), getpgrp (111), gettid (186)
    dispatch(&env, &mut emu, 39, [0; 6]);
    assert_eq!(ret_i64(&mut emu), 4242);
    dispatch(&env, &mut emu, 110, [0; 6]);
    assert_eq!(ret_i64(&mut emu), 7);
    dispatch(&env, &mut emu, 111, [0; 6]);
    assert_eq!(ret_i64(&mut emu), 4200);
    dispatch(&env, &mut emu, 186, [0; 6]);
    assert_eq!(ret_i64(&mut emu), 4242);

    // getpgid (121) & getsid (124)
    dispatch(&env, &mut emu, 121, [0, 0, 0, 0, 0, 0]);
    assert_eq!(ret_i64(&mut emu), 4200);
    dispatch(&env, &mut emu, 121, [4242, 0, 0, 0, 0, 0]);
    assert_eq!(ret_i64(&mut emu), 4200);
    dispatch(&env, &mut emu, 121, [9999, 0, 0, 0, 0, 0]);
    assert_eq!(ret_i64(&mut emu), -ESRCH);
    dispatch(&env, &mut emu, 121, [(-1i64) as u64, 0, 0, 0, 0, 0]);
    assert_eq!(ret_i64(&mut emu), -EINVAL);

    dispatch(&env, &mut emu, 124, [0, 0, 0, 0, 0, 0]);
    assert_eq!(ret_i64(&mut emu), 4100);
    dispatch(&env, &mut emu, 124, [4242, 0, 0, 0, 0, 0]);
    assert_eq!(ret_i64(&mut emu), 4100);
    dispatch(&env, &mut emu, 124, [9999, 0, 0, 0, 0, 0]);
    assert_eq!(ret_i64(&mut emu), -ESRCH);

    // Cloned worker thread allocates TID 4243 while sharing TGID/PID 4242.
    let stack = emu.heap_alloc(4096).expect("allocate stack");
    dispatch(&env, &mut emu, 56, [THREAD_FLAGS, stack + 4096, 0, 0, 0, 0]);
    assert_eq!(ret_i64(&mut emu), 4243);

    // fork (57), vfork (58), execve (59), clone3 (435) remain ENOSYS.
    for unsupported in [57u64, 58, 59, 435] {
        dispatch(&env, &mut emu, unsupported, [0; 6]);
        assert_eq!(ret_i64(&mut emu), -ENOSYS, "syscall {unsupported}");
    }
}

#[test]
fn kill_validates_signals_signal_zero_and_rejects_group_broadcast() {
    let custom = GuestProcessIdentity {
        pid: 2000,
        ppid: 1,
        pgid: 2000,
        sid: 2000,
    };
    let (env, mut emu) = build_x64_emulator(LinuxEnv::with_process_identity(custom));

    // Invalid signal numbers fail with -EINVAL before target checks.
    for bad_sig in [-1i64, 65, 1000] {
        dispatch(&env, &mut emu, 62, [2000, bad_sig as u64, 0, 0, 0, 0]);
        assert_eq!(ret_i64(&mut emu), -EINVAL);
    }

    // Signal 0 checks existence cleanly without queuing a signal.
    dispatch(&env, &mut emu, 62, [2000, 0, 0, 0, 0, 0]);
    assert_eq!(ret_i64(&mut emu), 0);
    assert_eq!(emu.signals.pending_mask(), 0);

    // Broadcast (-1) and process group (0, -pgid) are unmodeled -> -ENOSYS (never treated as self!).
    for unmodeled in [-1i64, 0, -2000] {
        dispatch(
            &env,
            &mut emu,
            62,
            [unmodeled as u64, SIGUSR1 as u64, 0, 0, 0, 0],
        );
        assert_eq!(
            ret_i64(&mut emu),
            -ENOSYS,
            "pid={unmodeled} must fail with -ENOSYS"
        );
        assert_eq!(emu.signals.pending_mask(), 0);
    }

    // Unknown negative PGID and i32::MIN fail safely with -ESRCH (no overflow).
    for unknown_neg in [-9999i64, i64::from(i32::MIN)] {
        dispatch(
            &env,
            &mut emu,
            62,
            [unknown_neg as u64, SIGUSR1 as u64, 0, 0, 0, 0],
        );
        assert_eq!(ret_i64(&mut emu), -ESRCH);
    }
}

#[test]
fn process_directed_kill_vs_task_directed_tkill_and_tgkill() {
    let (env, mut emu) = build_x64_emulator(LinuxEnv::new());
    let futex_word = alloc_u64(&mut emu, 0);
    let stack = emu.heap_alloc(4096).expect("allocate stack");

    // Clone worker TID 1001 while SIGUSR1 is unblocked.
    dispatch(&env, &mut emu, 56, [THREAD_FLAGS, stack + 4096, 0, 0, 0, 0]);
    let worker_tid = ret_i64(&mut emu) as u64;
    assert_eq!(worker_tid, 1001);

    // Main thread masks SIGUSR1 via rt_sigprocmask(SIG_BLOCK=0) and enters FUTEX_WAIT so worker runs, wait:
    // instead, yield -> worker masks nothing and sleeps on futex -> yields back to main (wait: worker enters futex wait).
    assert!(matches!(
        dispatch(&env, &mut emu, 24, [0; 6]),
        HleResult::Schedule
    ));
    assert_eq!(emu.current_tid, 1001);

    // Worker calls FUTEX_WAIT and suspends, switching back to TID 1000.
    assert!(matches!(
        dispatch(&env, &mut emu, 202, [futex_word, 0x80, 0, 0, 0, 0]),
        HleResult::Schedule
    ));
    assert_eq!(emu.current_tid, 1000);

    // Main thread blocks SIGUSR1 (bit = 1 << (SIGUSR1 - 1)).
    let usr1_mask = 1u64 << (SIGUSR1 - 1);
    let mask_ptr = alloc_u64(&mut emu, usr1_mask);
    dispatch(&env, &mut emu, 14, [0, mask_ptr, 0, 8, 0, 0]);
    assert_eq!(ret_i64(&mut emu), 0);

    // Worker TID 1001 is NOT a valid process ID in kill(1001, ...) -> -ESRCH.
    dispatch(&env, &mut emu, 62, [1001, SIGUSR1 as u64, 0, 0, 0, 0]);
    assert_eq!(ret_i64(&mut emu), -ESRCH);

    // Process-directed kill(1000, SIGUSR1): main thread blocks it, so it routes to unblocked worker TID 1001!
    dispatch(&env, &mut emu, 62, [1000, SIGUSR1 as u64, 0, 0, 0, 0]);
    assert_eq!(ret_i64(&mut emu), 0);
    assert_eq!(
        emu.signals.pending & usr1_mask,
        0,
        "masked main thread should not take SIGUSR1 while unblocked sibling exists"
    );

    assert_ne!(emu.signals.shared_pending & usr1_mask, 0);
    assert_eq!(emu.signals.peek_deliverable(), None);

    // Yielding wakes the interrupted worker TID 1001 with -EINTR and pending SIGUSR1.
    assert!(matches!(
        dispatch(&env, &mut emu, 24, [0; 6]),
        HleResult::Schedule
    ));
    assert_eq!(emu.current_tid, 1001);
    assert_eq!(ret_i64(&mut emu), -EINTR);
    assert_ne!(emu.signals.shared_pending & usr1_mask, 0);

    assert_eq!(emu.signals.peek_deliverable(), Some(SIGUSR1));
    // Worker blocks SIGUSR2 too; main thread also blocks SIGUSR2 via mask update on TID 1001 & 1000.
    let usr2_mask = 1u64 << (SIGUSR2 - 1);
    let usr2_ptr = alloc_u64(&mut emu, usr2_mask);
    dispatch(&env, &mut emu, 14, [0, usr2_ptr, 0, 8, 0, 0]);
    assert!(matches!(
        dispatch(&env, &mut emu, 24, [0; 6]),
        HleResult::Schedule
    ));
    assert_eq!(emu.current_tid, 1000);
    dispatch(&env, &mut emu, 14, [0, usr2_ptr, 0, 8, 0, 0]);

    // kill(1000, SIGUSR2) queues into process-pending signals while both tasks block it.
    dispatch(&env, &mut emu, 62, [1000, SIGUSR2 as u64, 0, 0, 0, 0]);
    assert_eq!(ret_i64(&mut emu), 0);
    assert_eq!(emu.signals.pending & usr2_mask, 0);

    assert_ne!(emu.signals.shared_pending & usr2_mask, 0);
    // Main thread unblocks SIGUSR2 (SIG_UNBLOCK = 1) -> delivered once from process queue!
    dispatch(&env, &mut emu, 14, [1, usr2_ptr, 0, 8, 0, 0]);
    assert_ne!(emu.signals.shared_pending & usr2_mask, 0);

    // tgkill(tgid, tid, sig) validation and routing.
    dispatch(&env, &mut emu, 234, [1000, 1001, SIGUSR2 as u64, 0, 0, 0]);
    assert_eq!(ret_i64(&mut emu), 0);
    dispatch(&env, &mut emu, 234, [9999, 1001, SIGUSR2 as u64, 0, 0, 0]);
    assert_eq!(ret_i64(&mut emu), -ESRCH);
    dispatch(&env, &mut emu, 234, [0, 1001, SIGUSR2 as u64, 0, 0, 0]);
    assert_eq!(ret_i64(&mut emu), -EINVAL);

    // tkill invalid signal and nonexistent TID.
    dispatch(&env, &mut emu, 200, [1001, 65, 0, 0, 0, 0]);
    assert_eq!(ret_i64(&mut emu), -EINVAL);
    dispatch(&env, &mut emu, 200, [9999, 0, 0, 0, 0, 0]);
    assert_eq!(ret_i64(&mut emu), -ESRCH);
}

#[test]
fn exit_group_terminates_all_tasks_and_records_masked_exit_status() {
    let (env, mut emu) = build_x64_emulator(LinuxEnv::new());
    let stack = emu.heap_alloc(4096).expect("allocate stack");
    dispatch(&env, &mut emu, 56, [THREAD_FLAGS, stack + 4096, 0, 0, 0, 0]);
    assert_eq!(ret_i64(&mut emu), 1001);

    let outcome = dispatch(&env, &mut emu, 231, [0x12A, 0, 0, 0, 0, 0]);
    assert!(matches!(outcome, HleResult::Halt(0x2A)));
    assert_eq!(
        env.process_lifecycle(),
        GuestProcessLifecycle::Exited { status: 0x2A }
    );

    // Direct standalone `SysKill` fallback also rejects inst_count and unmodeled group/broadcast.
    use fission_emulator::os::procedure::SimProcedure;
    let (_fallback_env, mut fallback_emu) = build_x64_emulator(LinuxEnv::new());
    fallback_emu.inst_count = 777;
    fallback_emu.write_register_u64("RDI", 777).unwrap();
    fallback_emu
        .write_register_u64("RSI", SIGUSR1 as u64)
        .unwrap();
    fission_emulator::os::linux::syscall::SysKill
        .run(&mut fallback_emu)
        .unwrap();
    assert_eq!(ret_i64(&mut fallback_emu), -ESRCH);

    for unmodeled in [-1i64, 0, -1000] {
        fallback_emu
            .write_register_u64("RDI", unmodeled as u64)
            .unwrap();
        fallback_emu
            .write_register_u64("RSI", SIGUSR1 as u64)
            .unwrap();
        fission_emulator::os::linux::syscall::SysKill
            .run(&mut fallback_emu)
            .unwrap();
        assert_eq!(ret_i64(&mut fallback_emu), -ENOSYS);
    }
}

#[test]
fn handler_self_signal_blocked_during_handler_is_delivered_after_rt_sigreturn() {
    use fission_emulator::os::linux::SigAction;

    let (env, mut emu) = build_x64_emulator(LinuxEnv::new());
    let usr1_mask = 1u64 << (SIGUSR1 - 1);
    emu.signals
        .set_action(SIGUSR1, SigAction::Handler(0x1000), 0);

    // Deliver SIGUSR1 to its handler; SIGUSR1 is blocked for the handler's duration.
    emu.raise_signal(SIGUSR1);
    emu.process_pending_signals().expect("deliver to handler");
    assert_ne!(emu.signals.blocked_mask() & usr1_mask, 0);
    assert_eq!(emu.signals.pending & usr1_mask, 0);

    // The handler sends itself the (blocked) signal: process-pending, not yet delivered.
    dispatch(&env, &mut emu, 62, [1000, SIGUSR1 as u64, 0, 0, 0, 0]);
    assert_eq!(ret_i64(&mut emu), 0);
    assert_eq!(emu.signals.pending & usr1_mask, 0);

    // rt_sigreturn restores the mask, unblocking SIGUSR1: it must now be pending.
    dispatch(&env, &mut emu, 15, [0; 6]);
    assert_eq!(emu.signals.blocked_mask() & usr1_mask, 0);
    assert_ne!(
        emu.signals.shared_pending & usr1_mask,
        0,
        "queued self-signal must be delivered once rt_sigreturn unblocks it"
    );
}

#[test]
fn process_and_thread_signal_order_is_preserved_through_syscalls() {
    use fission_emulator::os::linux::{DeliverResult, SigAction};
    let (env, mut emu) = build_x64_emulator(LinuxEnv::new());
    const SIGTERM: i32 = 15;
    for signo in [SIGUSR1, SIGTERM] {
        emu.signals.set_action(signo, SigAction::Ignore, 0);
    }
    dispatch(&env, &mut emu, 62, [1000, SIGUSR1 as u64, 0, 0, 0, 0]);
    dispatch(&env, &mut emu, 234, [1000, 1000, SIGTERM as u64, 0, 0, 0]);
    assert_eq!(
        emu.signals.take_delivery(0),
        DeliverResult::Ignored { signo: SIGTERM }
    );
    assert_eq!(
        emu.signals.take_delivery(0),
        DeliverResult::Ignored { signo: SIGUSR1 }
    );
    assert_eq!(emu.signals.pending_mask(), 0);
}
