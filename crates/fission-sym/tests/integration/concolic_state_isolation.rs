//! Regression suite for #1513: concolic sibling state isolation.
//!
//! Ensures `SimState` / `ConcolicPathState` captures and restores both
//! `MachineState` (RAM, registers, shadows) and guest-visible OS/process state
//! outside `MachineState`, flushes cached blocks across memory-version switches,
//! preserves `stdin_buffer = None` when restoring after `Some`, preserves global
//! analysis telemetry/budgets, and fails closed on unsupported multi-task or
//! lazy-PLT states.

use std::path::PathBuf;
use std::sync::Arc;

use fission_emulator::MachineState;
use fission_emulator::arch::ArchInfo;
use fission_emulator::core::{Emulator, GuestFault};
use fission_emulator::os::linux::dynlink::PltLazyTable;
use fission_emulator::os::linux::task::GuestProcessLifecycle;
use fission_emulator::os::vfs::SimVFS;
use fission_emulator::os::{LinuxEnv, OsEnvironment};
use fission_emulator::pcode::page_map::{AccessKind, prot};
use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::RuntimeSleighFrontend;
use fission_sym::{CONCOLIC_PATH_STATE_VERSION, ConcolicPathState, SimState, SimulationManager};

fn build_x64_linux_emu_with_env(
    fixture: &str,
    stdin: Option<&[u8]>,
    concolic_stop: bool,
) -> (Emulator, Arc<LinuxEnv>) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../fission-emulator/fixtures")
        .join(fixture);
    assert!(path.is_file(), "missing test fixture {}", path.display());
    let binary = LoadedBinary::from_file(&path).expect("load ELF fixture");
    let mut state = MachineState::new();
    let info =
        fission_emulator::os::linux::loader::load_elf(&mut state, &binary).expect("load_elf");
    let load_spec = binary.load_spec().expect("load_spec").clone();
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
        .expect("candidate frontends")
        .into_iter()
        .next()
        .expect("sleigh frontend");
    let lang_id = load_spec.pair.language_id.as_str();
    let arch = ArchInfo::from_language_id(lang_id, Some(&binary)).expect("ArchInfo");
    let linux_env = Arc::new(LinuxEnv::new());

    // Thin Arc wrapper so test assertions can inspect `LinuxEnv` private scheduler state directly.
    struct SharedLinuxEnv(Arc<LinuxEnv>);
    impl OsEnvironment for SharedLinuxEnv {
        fn patch_imports(
            &self,
            state: &mut MachineState,
            binary: &LoadedBinary,
        ) -> anyhow::Result<()> {
            self.0.patch_imports(state, binary)
        }
        fn resolve_stub(&self, binary: &LoadedBinary, magic_addr: u64) -> Option<String> {
            self.0.resolve_stub(binary, magic_addr)
        }
        fn magic_range(&self) -> (u64, u64) {
            self.0.magic_range()
        }
        fn dispatch_hle(
            &self,
            emu: &mut Emulator,
            func_name: &str,
        ) -> anyhow::Result<fission_emulator::os::HleResult> {
            self.0.dispatch_hle(emu, func_name)
        }
        fn delivers_fault_signals(&self) -> bool {
            self.0.delivers_fault_signals()
        }
        fn dispatch_userop(
            &self,
            emu: &mut Emulator,
            userop_name: &str,
            input_vals: &[u64],
            output_size: u32,
        ) -> anyhow::Result<fission_emulator::os::HleResult> {
            self.0
                .dispatch_userop(emu, userop_name, input_vals, output_size)
        }
        fn capture_concolic_state(
            &self,
        ) -> anyhow::Result<Option<Arc<dyn std::any::Any + Send + Sync>>> {
            self.0.capture_concolic_state()
        }
        fn restore_concolic_state(
            &self,
            snapshot: Option<&(dyn std::any::Any + Send + Sync)>,
        ) -> anyhow::Result<()> {
            self.0.restore_concolic_state(snapshot)
        }
    }

    let mut emu = Emulator::new(
        state,
        binary,
        sleigh,
        arch,
        Box::new(SharedLinuxEnv(Arc::clone(&linux_env))),
    )
    .expect("Emulator::new")
    .with_max_inst(Some(256))
    .with_concolic_stop(concolic_stop);
    emu.apply_linux_image(info).expect("apply_linux_image");
    if let Some(bytes) = stdin {
        emu.seed_stdin(bytes);
    }
    (emu, linux_env)
}

#[test]
fn sibling_restore_isolates_os_fields_and_terminal_metadata() {
    let (mut emu, linux_env) =
        build_x64_linux_emu_with_env("x64_concolic_branch_sys.elf", None, true);

    // Populate baseline guest-visible fields before forking two siblings.
    emu.heap_cursor = 0x5000_1000;
    emu.fs_base = 0x7000_0100;
    emu.gs_base = 0x7000_0200;
    emu.clear_child_tid = 0x6000_0040;
    emu.current_tid = 1000;
    emu.win_last_error = 5;
    emu.tick_count = 42;
    emu.tsc_reads = 7;
    emu.callother_result = 0x1111;
    emu.signals.blocked = 1 << 9;
    emu.image_info.as_mut().expect("image_info").brk = 0x5000_2000;

    let sibling_a = SimState::capture_from_emulator(&emu).expect("capture sibling A");
    let sibling_b = SimState::capture_from_emulator(&emu).expect("capture sibling B");

    // Step/mutate sibling A across heap, brk, TLS, clocks, signals, and terminal exit metadata.
    sibling_a.restore_into(&mut emu).expect("restore sibling A");
    emu.heap_cursor = 0x5000_9999;
    emu.fs_base = 0xDEAD_BEEF;
    emu.gs_base = 0xCAFE_BABE;
    emu.clear_child_tid = 0x9999_0000;
    emu.current_tid = 2002;
    emu.win_last_error = 87;
    emu.tick_count = 9999;
    emu.tsc_reads = 555;
    emu.callother_result = 0x9999;
    // Pending but blocked: a deliverable pending signal is delivered before
    // the run's first instruction (the run below would terminate on it); this
    // test is about restore isolation, so the leftover must not be one.
    emu.signals.blocked = 1 << 11;
    emu.signals.pending = 1 << 11;
    emu.signals.shared_pending = 1 << 11;
    emu.image_info.as_mut().expect("image_info").brk = 0x5001_0000;
    emu.exit_code = Some(77);
    emu.exit_signal = Some(11);
    emu.last_fault = Some(GuestFault {
        pc: 0x400080,
        addr: 0x0,
        access: AccessKind::Write,
        mapped: false,
    });
    emu.halt_requested = true;
    // Execute a real `exit_group(77)` syscall sequence in sibling A so
    // LinuxTaskScheduler records `Exited { status: 77 }`.
    let code_page = 0x6000_0000u64;
    let ram_space = emu.state.ram_space();
    emu.state
        .page_map
        .map_region(code_page, 0x1000, prot::RWX, true);
    // llvm-mc: movl $231, %eax; movl $77, %edi; syscall
    let exit_group_code: [u8; 12] = [
        0xb8, 0xe7, 0x00, 0x00, 0x00, 0xbf, 0x4d, 0x00, 0x00, 0x00, 0x0f, 0x05,
    ];
    emu.state
        .write_space(ram_space, code_page, &exit_group_code)
        .expect("write exit_group code");
    emu.pc = code_page;
    emu.block_cache.flush_all();
    emu.run().expect("run exit_group(77)");
    assert_eq!(emu.metrics.instructions, 3);
    assert_eq!(
        linux_env.process_lifecycle(),
        GuestProcessLifecycle::Exited { status: 77 }
    );
    emu.metrics.instructions = 1234;

    // Switch to sibling B: every guest-visible field and OS scheduler lifecycle must match baseline.
    sibling_b.restore_into(&mut emu).expect("restore sibling B");
    assert_eq!(emu.heap_cursor, 0x5000_1000);
    assert_eq!(emu.fs_base, 0x7000_0100);
    assert_eq!(emu.gs_base, 0x7000_0200);
    assert_eq!(emu.clear_child_tid, 0x6000_0040);
    assert_eq!(emu.current_tid, 1000);
    assert_eq!(emu.win_last_error, 5);
    assert_eq!(emu.tick_count, 42);
    assert_eq!(emu.tsc_reads, 7);
    assert_eq!(emu.callother_result, 0x1111);
    assert_eq!(emu.signals.blocked, 1 << 9);
    assert_eq!(emu.signals.pending_mask(), 0);
    assert_eq!(emu.image_info.as_ref().unwrap().brk, 0x5000_2000);
    assert_eq!(emu.exit_code, None);
    assert_eq!(emu.exit_signal, None);
    assert_eq!(emu.last_fault, None);
    assert!(!emu.halt_requested);
    assert_eq!(
        linux_env.process_lifecycle(),
        GuestProcessLifecycle::Running
    );
    // Global exploration telemetry and analysis budgets must remain intact across restores.
    assert_eq!(emu.metrics.instructions, 1234);
    assert_eq!(emu.max_inst, Some(256));
}

#[test]
fn stdin_none_is_restored_after_some_buffer() {
    let (mut emu, _) =
        build_x64_linux_emu_with_env("x64_concolic_branch_sys.elf", Some(b"FIRST"), true);
    let state_with_stdin = SimState::capture_from_emulator(&emu).expect("capture Some(stdin)");
    assert_eq!(
        state_with_stdin.stdin_buffer.as_deref(),
        Some(b"FIRST".as_slice())
    );

    emu.stdin_buffer = None;
    let state_without_stdin = SimState::capture_from_emulator(&emu).expect("capture None stdin");
    assert!(state_without_stdin.stdin_buffer.is_none());

    // Restore Some first, then None: emu.stdin_buffer must become None, not stay "FIRST".
    state_with_stdin
        .restore_into(&mut emu)
        .expect("restore Some");
    assert_eq!(emu.stdin_buffer.as_deref(), Some(b"FIRST".as_slice()));

    state_without_stdin
        .restore_into(&mut emu)
        .expect("restore None");
    assert!(
        emu.stdin_buffer.is_none(),
        "restoring a state with stdin_buffer=None must clear prior Some(stdin)"
    );

    // Also verify manual `SimState::new(...)` (no `path_state`) honors `stdin_buffer = None`.
    state_with_stdin
        .restore_into(&mut emu)
        .expect("re-seed Some");
    let mut manual_none = SimState::new(emu.inst_count, emu.pc, emu.state.clone());
    manual_none.vfs = Some(SimVFS::new());
    manual_none.stdin_buffer = None;
    manual_none
        .restore_into(&mut emu)
        .expect("restore manual None");
    assert!(
        emu.stdin_buffer.is_none(),
        "manual SimState with stdin_buffer=None must clear prior Some(stdin)"
    );
}

#[test]
fn sibling_order_invariance_and_clean_replay_parity() {
    // 1. Clean baseline replay on input 'A' and input 'B' from independent emulators.
    let mut clean_a =
        build_x64_linux_emu_with_env("x64_concolic_branch_sys.elf", Some(b"A"), false).0;
    clean_a.tick_count = 100;
    clean_a.tsc_reads = 3;
    clean_a.heap_cursor = 0x5555_0000;
    clean_a.run().expect("clean A run");

    let mut clean_b =
        build_x64_linux_emu_with_env("x64_concolic_branch_sys.elf", Some(b"B"), false).0;
    clean_b.tick_count = 100;
    clean_b.tsc_reads = 3;
    clean_b.heap_cursor = 0x5555_0000;
    clean_b.run().expect("clean B run");

    assert_ne!(clean_a.exit_code, clean_b.exit_code);

    // 2. Step from a shared pre-branch state under forward vs reverse sibling scheduling order,
    // including OS-side divergence (heap_cursor, win_last_error, tick_count, brk) in sibling 1.
    let run_pair = |reverse: bool| -> (u32, u32, u64, u32, u64) {
        let (mut emu, _) =
            build_x64_linux_emu_with_env("x64_concolic_branch_sys.elf", Some(b"A"), true);
        emu.tick_count = 100;
        emu.tsc_reads = 3;
        emu.heap_cursor = 0x5555_0000;
        emu.win_last_error = 17;

        let mut mgr = SimulationManager::try_new(emu).expect("SimulationManager::try_new");
        // Step 1 hits the tainted branch and forks two sibling states in `active`.
        mgr.step().expect("step 1 fork");
        let active = mgr.stashes.get_mut("active").expect("active stash");
        assert_eq!(active.len(), 2, "expected concrete and alt sibling states");

        // Run a controlled mutation inside active[0] without touching active[1]:
        // mutate OS fields during active[0] if stepping in normal or reversed order.
        if reverse {
            active.reverse();
        }
        // Step sibling 0 first by running it alone in `active`.
        let second = mgr.stashes.get_mut("active").unwrap().pop().unwrap();
        mgr.step().expect("step first sibling");
        // Dirty emulator OS fields right after first sibling (simulating side effects before next switch).
        mgr.emu.heap_cursor = 0xBEEF_0000;
        mgr.emu.win_last_error = 999;
        mgr.emu.tick_count = 7777;

        let exit_first = mgr
            .stashes
            .get("deadended")
            .and_then(|d| d.last())
            .and_then(|s| s.path_state.as_ref())
            .and_then(|ps| ps.exit_code)
            .expect("first sibling exit_code");

        // Now restore and run the second sibling.
        mgr.stashes.get_mut("active").unwrap().push(second);
        mgr.step().expect("step second sibling");
        let second_state = mgr
            .stashes
            .get("deadended")
            .and_then(|d| d.last())
            .expect("second sibling deadended");
        let ps2 = second_state.path_state.as_ref().expect("second path_state");
        (
            exit_first,
            ps2.exit_code.expect("second exit_code"),
            ps2.heap_cursor,
            ps2.win_last_error,
            ps2.tick_count,
        )
    };

    let (fwd_e0, fwd_e1, fwd_heap, fwd_err, fwd_ticks) = run_pair(false);
    let (rev_e0, rev_e1, rev_heap, rev_err, rev_ticks) = run_pair(true);

    // Order-invariant exits matching independent clean replays (`0` and `1`).
    let mut fwd_sorted = [fwd_e0, fwd_e1];
    let mut rev_sorted = [rev_e0, rev_e1];
    let mut clean_sorted = [clean_a.exit_code.unwrap(), clean_b.exit_code.unwrap()];
    fwd_sorted.sort_unstable();
    rev_sorted.sort_unstable();
    clean_sorted.sort_unstable();
    assert_eq!(fwd_sorted, clean_sorted);
    assert_eq!(rev_sorted, clean_sorted);

    // Neither scheduling order leaked sibling A's dirty OS mutations into sibling B.
    assert_eq!((fwd_heap, fwd_err, fwd_ticks), (0x5555_0000, 17, 100));
    assert_eq!((rev_heap, rev_err, rev_ticks), (0x5555_0000, 17, 100));
}

#[test]
fn block_cache_flushed_across_memory_version_switch() {
    let (mut emu, _) = build_x64_linux_emu_with_env("x64_concolic_branch_sys.elf", None, false);
    let code_page = 0x6000_0000u64;
    let ram_space = emu.state.ram_space();
    emu.state
        .page_map
        .map_region(code_page, 0x1000, prot::RWX, true);

    // Verified with `llvm-mc --triple=x86_64 --show-encoding`:
    //   A: movl $0x11, %esi; movl $60, %eax; movl $1, %edi; syscall
    //   B: movl $0x22, %esi; movl $60, %eax; movl $2, %edi; syscall
    let code_a: [u8; 17] = [
        0xbe, 0x11, 0x00, 0x00, 0x00, 0xb8, 0x3c, 0x00, 0x00, 0x00, 0xbf, 0x01, 0x00, 0x00, 0x00,
        0x0f, 0x05,
    ];
    let code_b: [u8; 17] = [
        0xbe, 0x22, 0x00, 0x00, 0x00, 0xb8, 0x3c, 0x00, 0x00, 0x00, 0xbf, 0x02, 0x00, 0x00, 0x00,
        0x0f, 0x05,
    ];

    emu.pc = code_page;
    emu.state
        .write_space(ram_space, code_page, &code_a)
        .expect("write code A");
    let sibling_a = SimState::capture_from_emulator(&emu).expect("capture A");

    emu.state
        .write_space(ram_space, code_page, &code_b)
        .expect("write code B");
    let sibling_b = SimState::capture_from_emulator(&emu).expect("capture B");

    // Run sibling A twice to populate the block cache at `code_page`.
    sibling_a.restore_into(&mut emu).expect("restore A");
    emu.run().expect("run A");
    assert_eq!(emu.read_register_u64("RSI").unwrap(), 0x11);
    assert_eq!(emu.exit_code, Some(1));
    let epoch_before = emu.block_cache.epoch();

    // Switching to sibling B must flush cached TBs / bump epoch and execute `code_b`, not stale `code_a`.
    sibling_b.restore_into(&mut emu).expect("restore B");
    assert!(
        emu.block_cache.epoch() > epoch_before,
        "restoring a sibling state must bump the block cache epoch"
    );
    emu.run().expect("run B");
    assert_eq!(emu.read_register_u64("RSI").unwrap(), 0x22);
    assert_eq!(emu.exit_code, Some(2));
}

#[test]
fn unsupported_os_states_and_version_mismatch_fail_closed() {
    let (mut emu, linux_env) =
        build_x64_linux_emu_with_env("x64_concolic_branch_sys.elf", None, true);

    // 1. Version mismatch in ConcolicPathState fails explicitly before mutating `emu`.
    let mut bad_state = ConcolicPathState::capture(&emu).expect("baseline capture");
    bad_state.version = CONCOLIC_PATH_STATE_VERSION + 99;
    emu.heap_cursor = 0x1234_5678;
    let err = bad_state
        .restore(&mut emu)
        .expect_err("version mismatch must fail");
    assert!(
        err.to_string().contains("version"),
        "unexpected error: {err}"
    );
    assert_eq!(
        emu.heap_cursor, 0x1234_5678,
        "failed restore must not partially mutate emulator state"
    );

    // 2. Active Linux lazy-PLT table is explicitly rejected.
    let (lazy_emu, lazy_env) =
        build_x64_linux_emu_with_env("x64_concolic_branch_sys.elf", None, true);
    lazy_env.set_plt_lazy(PltLazyTable::default());
    let lazy_err = SimulationManager::try_new(lazy_emu)
        .err()
        .expect("lazy PLT must be rejected");
    assert!(
        lazy_err.to_string().contains("lazy PLT"),
        "unexpected error: {lazy_err}"
    );

    // 3. Multi-task Linux process state (`clone` creating a second guest task) fails closed.
    let (mut mt_emu, _) = build_x64_linux_emu_with_env("x64_concolic_branch_sys.elf", None, false);
    mt_emu.max_inst = Some(4);
    let stack = 0x6100_0000u64;
    let code_page = 0x6200_0000u64;
    let ram_space = mt_emu.state.ram_space();
    mt_emu
        .state
        .page_map
        .map_region(stack - 0x1000, 0x2000, prot::RW, true);
    mt_emu
        .state
        .page_map
        .map_region(code_page, 0x1000, prot::RWX, true);
    // llvm-mc: movl $56, %eax; movl $0x10f00, %edi; movl $0x61000000, %esi; syscall
    let clone_code: [u8; 17] = [
        0xb8, 0x38, 0x00, 0x00, 0x00, 0xbf, 0x00, 0x0f, 0x01, 0x00, 0xbe, 0x00, 0x00, 0x00, 0x61,
        0x0f, 0x05,
    ];
    mt_emu
        .state
        .write_space(ram_space, code_page, &clone_code)
        .expect("write clone code");
    mt_emu.pc = code_page;
    mt_emu.run().expect("run clone syscall");
    let _ = linux_env;
    let mt_err = SimulationManager::try_new(mt_emu)
        .err()
        .expect("multi-task Linux state must be rejected");
    assert!(
        mt_err.to_string().contains("multi-task"),
        "unexpected error: {mt_err}"
    );
}
