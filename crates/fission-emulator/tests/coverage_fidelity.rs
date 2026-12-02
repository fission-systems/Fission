use std::collections::BTreeSet;
use std::path::PathBuf;
use std::time::Instant;

use fission_emulator::os::LinuxEnv;
use fission_emulator::pcode::page_map::prot;
use fission_emulator::pcode::state::MachineState;
use fission_emulator::{
    ArchInfo, BehaviorLog, Coverage, CoverageMode, Emulator, RunOutcome, SandboxMetricsReport,
};
use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::RuntimeSleighFrontend;

const CODE_PAGE: u64 = 0x0060_0000;
const RET_SENTINEL: u64 = 0x0060_f000;
const STACK_RET_ADDR_SLOT: u64 = 0x0061_0000;

fn build_x64_emu(force_interpreter: bool) -> Emulator {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/x64_static_printf_malloc.elf");
    let binary = LoadedBinary::from_file(&path).expect("load x64 fixture");
    let mut state = MachineState::new();
    let info =
        fission_emulator::os::linux::loader::load_elf(&mut state, &binary).expect("load_elf");
    let load_spec = binary.load_spec().expect("load spec").clone();
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
        .expect("sleigh frontend candidates")
        .into_iter()
        .next()
        .expect("at least one sleigh frontend");
    let arch = ArchInfo::from_language_id(load_spec.pair.language_id.as_str(), Some(&binary))
        .expect("arch info");
    let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(LinuxEnv::new()))
        .expect("create emulator")
        .with_max_inst(Some(20_000));
    emu.apply_linux_image(info).expect("apply linux image");
    emu.force_interpreter = force_interpreter;
    emu.state
        .page_map
        .map_region(CODE_PAGE, 0x20000, prot::RWX, true);
    emu
}

fn write_code(emu: &mut Emulator, addr: u64, bytes: &[u8]) {
    let ram = emu.state.ram_space();
    emu.state
        .write_space(ram, addr, bytes)
        .expect("write guest code");
    emu.invalidate_translations(addr, bytes.len().max(1));
}

fn setup_ret_stack(emu: &mut Emulator, start_pc: u64) {
    let ram = emu.state.ram_space();
    emu.state
        .write_space(ram, STACK_RET_ADDR_SLOT, &RET_SENTINEL.to_le_bytes())
        .expect("write stack return sentinel");
    let sp = emu.arch.sp_reg;
    emu.write_register_u64(sp, STACK_RET_ADDR_SLOT)
        .expect("set RSP");
    emu.pc = start_pc;
}

fn read_reg(emu: &mut Emulator, name: &str) -> u64 {
    emu.read_register_u64(name).expect("read register")
}

#[test]
fn exact_mode_distinguishes_attempted_faulted_and_retired_across_early_block_fault() {
    // 6-instruction straight-line TB:
    //   +0:  mov eax, 0x11          (5 bytes) -> retires
    //   +5:  xor ebx, ebx           (2 bytes) -> retires
    //   +7:  mov ebx, [rbx]         (2 bytes) -> faults on unmapped address 0x0 (unretired!)
    //   +9:  mov ecx, 0x22          (5 bytes) -> NEVER attempted or retired
    //   +14: mov edx, 0x33          (5 bytes) -> NEVER attempted or retired
    //   +19: ret                    (1 byte)  -> NEVER attempted or retired
    let block_bytes: &[u8] = &[
        0xb8, 0x11, 0x00, 0x00, 0x00, // mov eax, 0x11
        0x31, 0xdb, // xor ebx, ebx
        0x8b, 0x1b, // mov ebx, [rbx]
        0xb9, 0x22, 0x00, 0x00, 0x00, // mov ecx, 0x22
        0xba, 0x33, 0x00, 0x00, 0x00, // mov edx, 0x33
        0xc3, // ret
    ];

    // Independent single-step oracle: record each instruction PC that completed cleanly.
    let mut step_oracle_retired = Vec::new();
    {
        let mut step_emu = build_x64_emu(true);
        let base = CODE_PAGE;
        write_code(&mut step_emu, base, block_bytes);
        setup_ret_stack(&mut step_emu, base);
        loop {
            let cur = step_emu.pc;
            match step_emu.step_instruction() {
                Ok(_) if step_emu.exit_signal.is_some() || step_emu.last_fault.is_some() => break,
                Ok(RunOutcome::Returned | RunOutcome::Halted | RunOutcome::ProcessExited) => break,
                Ok(_) => {
                    step_oracle_retired.push(cur);
                    if step_emu.pc == RET_SENTINEL || step_oracle_retired.len() > 16 {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    }
    assert_eq!(step_oracle_retired, vec![CODE_PAGE, CODE_PAGE + 5]);

    for force_interp in [false, true] {
        let mode_label = if force_interp { "interpreter" } else { "jit" };
        let base = CODE_PAGE;

        // 1. Default fast BlockEntry mode honestly reports block-level upper bound.
        let mut emu_coarse = build_x64_emu(force_interp);
        write_code(&mut emu_coarse, base, block_bytes);
        setup_ret_stack(&mut emu_coarse, base);
        emu_coarse.add_observer(Box::new(Coverage::new()));
        assert!(!emu_coarse.observe_mask().insn);
        let outcome = emu_coarse.run();
        assert!(
            outcome.is_err() || emu_coarse.exit_signal == Some(11),
            "{mode_label}: null deref must deliver SIGSEGV/fault (got outcome={outcome:?}, signal={:?})",
            emu_coarse.exit_signal
        );
        assert_eq!(
            emu_coarse.last_fault.as_ref().map(|f| f.pc),
            Some(base + 7),
            "{mode_label}: fault PC must point at mov ebx, [rbx]"
        );
        assert_eq!(read_reg(&mut emu_coarse, "RAX"), 0x11);
        assert_eq!(read_reg(&mut emu_coarse, "RCX"), 0);

        let observers = emu_coarse.take_observers();
        let coarse = observers[0]
            .as_any()
            .downcast_ref::<Coverage>()
            .expect("coarse Coverage");
        assert_eq!(coarse.mode(), CoverageMode::BlockEntry);
        assert!(!coarse.retirement_data_available());
        assert!(coarse.attempted_instructions().is_none());
        assert!(coarse.retired_instructions().is_none());
        assert!(coarse.faulted_instructions().is_none());
        assert!(coarse.retired_bytes().is_none());
        assert_eq!(
            coarse.entered_block_instruction_pcs(),
            vec![base, base + 5, base + 7, base + 9, base + 14, base + 19]
        );
        assert!(coarse.scope_note().contains("upper bound"));
        assert!(coarse.scope_note().contains("unreachable"));

        // 2. Opt-in ExactInstruction mode matches the single-step retirement oracle.
        let mut emu_exact = build_x64_emu(force_interp);
        write_code(&mut emu_exact, base, block_bytes);
        setup_ret_stack(&mut emu_exact, base);
        emu_exact.add_observer(Box::new(Coverage::exact()));
        assert!(emu_exact.observe_mask().block);
        assert!(emu_exact.observe_mask().insn);
        let outcome = emu_exact.run();
        assert!(
            outcome.is_err() || emu_exact.exit_signal == Some(11),
            "{mode_label}: null deref must deliver SIGSEGV/fault"
        );

        let observers = emu_exact.take_observers();
        let exact = observers[0]
            .as_any()
            .downcast_ref::<Coverage>()
            .expect("exact Coverage");
        assert_eq!(exact.mode(), CoverageMode::ExactInstruction);
        assert!(exact.retirement_data_available());

        let translated: Vec<u64> = exact
            .translated_instructions()
            .into_iter()
            .map(|k| k.pc)
            .collect();
        let attempted: Vec<u64> = exact
            .attempted_instructions()
            .expect("attempted")
            .into_iter()
            .map(|k| k.pc)
            .collect();
        let retired: Vec<u64> = exact
            .retired_instructions()
            .expect("retired")
            .into_iter()
            .map(|k| k.pc)
            .collect();
        let faulted: Vec<u64> = exact
            .faulted_instructions()
            .expect("faulted")
            .into_iter()
            .map(|k| k.pc)
            .collect();

        assert_eq!(
            translated,
            vec![base, base + 5, base + 7, base + 9, base + 14, base + 19],
            "{mode_label}: translated list must retain entire TB"
        );
        assert_eq!(
            attempted,
            vec![base, base + 5, base + 7],
            "{mode_label}: attempted stops at faulting insn"
        );
        assert_eq!(
            retired, step_oracle_retired,
            "{mode_label}: retired insns must match single-step oracle"
        );
        assert_eq!(
            faulted,
            vec![base + 7],
            "{mode_label}: faulting insn must be attributed cleanly"
        );
        assert_eq!(exact.executed_instructions(), step_oracle_retired);
        assert_eq!(exact.retired_bytes(), Some(7)); // 5 + 2 bytes
    }
}

#[test]
fn exact_mode_does_not_mark_post_exit_instructions_retired() {
    // +0:  mov eax, 231   (5B) -> syscall exit_group
    // +5:  mov edi, 42    (5B)
    // +10: syscall        (2B) -> exits guest cleanly (sets RCX to +12)
    // +12: mov edx, 99    (5B) -> NEVER executed
    // +17: ret            (1B) -> NEVER executed
    let block_bytes: &[u8] = &[
        0xb8, 0xe7, 0x00, 0x00, 0x00, // mov eax, 231
        0xbf, 0x2a, 0x00, 0x00, 0x00, // mov edi, 42
        0x0f, 0x05, // syscall
        0xba, 0x63, 0x00, 0x00, 0x00, // mov edx, 99
        0xc3, // ret
    ];

    for force_interp in [false, true] {
        let mut emu = build_x64_emu(force_interp);
        let base = CODE_PAGE + 0x1000;
        write_code(&mut emu, base, block_bytes);
        setup_ret_stack(&mut emu, base);
        emu.add_observer(Box::new(Coverage::exact()));
        let outcome = emu.resume().expect("clean syscall exit");
        assert!(
            matches!(outcome, RunOutcome::Halted | RunOutcome::ProcessExited),
            "expected clean exit outcome, got {outcome:?}"
        );
        assert_eq!(emu.exit_code, Some(42));
        assert_ne!(read_reg(&mut emu, "RDX"), 99);

        let observers = emu.take_observers();
        let cov = observers[0]
            .as_any()
            .downcast_ref::<Coverage>()
            .expect("Coverage");
        let translated: Vec<u64> = cov
            .translated_instructions()
            .into_iter()
            .map(|k| k.pc)
            .collect();
        let retired: Vec<u64> = cov
            .retired_instructions()
            .expect("retired")
            .into_iter()
            .map(|k| k.pc)
            .collect();
        assert_eq!(
            translated,
            vec![base, base + 5, base + 10, base + 12, base + 17]
        );
        assert_eq!(retired, vec![base, base + 5, base + 10]);
        assert!(cov.faulted_instructions().expect("faulted").is_empty());
    }
}

#[test]
fn retranslation_and_reused_address_across_epochs_preserve_distinct_code_revisions() {
    let base = CODE_PAGE + 0x2000;
    // Revision 1: mov eax, 11; ret (2 insns: 5B, 1B)
    let rev1_bytes: &[u8] = &[0xb8, 0x0b, 0x00, 0x00, 0x00, 0xc3];
    // Revision 3: nop; mov eax, 22; ret (3 insns: 1B, 5B, 1B)
    let rev3_bytes: &[u8] = &[0x90, 0xb8, 0x16, 0x00, 0x00, 0x00, 0xc3];

    for force_interp in [false, true] {
        let mut emu = build_x64_emu(force_interp);
        emu.add_observer(Box::new(Coverage::exact()));

        // Run Revision 1
        write_code(&mut emu, base, rev1_bytes);
        setup_ret_stack(&mut emu, base);
        let r1 = emu.run_until_pc(RET_SENTINEL).expect("run rev1");
        assert!(matches!(r1, RunOutcome::Returned), "got {r1:?}");
        assert_eq!(read_reg(&mut emu, "RAX"), 11);

        // Reuse the SAME VA and IDENTICAL bytes across a new mapping epoch
        emu.invalidate_translations(base, 0x1000);
        setup_ret_stack(&mut emu, base);
        let r2 = emu.run_until_pc(RET_SENTINEL).expect("run rev2");
        assert!(matches!(r2, RunOutcome::Returned), "got {r2:?}");

        // Patch bytes (SMC / retranslation) at the same VA to 3 instructions
        write_code(&mut emu, base, rev3_bytes);
        setup_ret_stack(&mut emu, base);
        let r3 = emu.run_until_pc(RET_SENTINEL).expect("run rev3");
        assert!(matches!(r3, RunOutcome::Returned), "got {r3:?}");
        assert_eq!(read_reg(&mut emu, "RAX"), 22);

        let observers = emu.take_observers();
        let cov = observers[0]
            .as_any()
            .downcast_ref::<Coverage>()
            .expect("Coverage");

        let revs = cov.entered_code_revisions();
        assert_eq!(
            revs.len(),
            3,
            "all 3 code revisions at the same VA must remain distinct"
        );
        let epochs: BTreeSet<u64> = revs.iter().map(|r| r.mapping_epoch).collect();
        let trans_revs: BTreeSet<u64> = revs.iter().map(|r| r.translation_revision).collect();
        assert_eq!(
            epochs.len(),
            3,
            "each invalidation must advance mapping_epoch"
        );
        assert_eq!(trans_revs.len(), 3);

        // Check revision 1 and revision 2 share code_hash but revision 3 has a different code_hash
        assert_eq!(revs[0].code_hash, revs[1].code_hash);
        assert_ne!(revs[1].code_hash, revs[2].code_hash);

        // Verify revision 1's 2-insn shape was NOT overwritten by revision 3's 3-insn shape
        assert_eq!(
            cov.block_revisions[&revs[0]].insns,
            vec![(base, 5), (base + 5, 1)]
        );
        assert_eq!(
            cov.block_revisions[&revs[2]].insns,
            vec![(base, 1), (base + 1, 5), (base + 6, 1)]
        );
    }
}

#[test]
fn truncated_coverage_and_report_serialization_expose_qualification_metadata() {
    let mut emu = build_x64_emu(false);
    let base = CODE_PAGE + 0x3000;
    let code: &[u8] = &[
        0xb8, 0xe7, 0x00, 0x00, 0x00, // mov eax, 231
        0xbf, 0x00, 0x00, 0x00, 0x00, // mov edi, 0
        0x0f, 0x05, // syscall
    ];
    write_code(&mut emu, base, code);
    setup_ret_stack(&mut emu, base);
    emu.add_observer(Box::new(Coverage::exact().with_limit(2)));
    let _ = emu.resume().expect("clean run");

    let observers = emu.take_observers();
    let cov = observers[0]
        .as_any()
        .downcast_ref::<Coverage>()
        .expect("Coverage");
    assert!(cov.truncated);
    assert!(cov.dropped_records > 0);

    let report =
        SandboxMetricsReport::from_run("synthetic", "raw", true, emu.pc, emu.metrics.clone(), None)
            .with_behavior(&BehaviorLog::new(), Some(cov));
    let json = serde_json::to_value(&report).expect("serialize report");
    let cov_json = &json["behavior"]["coverage"];
    assert_eq!(cov_json["mode"], "exact_instruction");
    assert_eq!(cov_json["retirement_data_available"], true);
    assert_eq!(cov_json["absence_does_not_prove_unreachability"], true);
    assert_eq!(cov_json["truncated"], true);
    assert!(cov_json["dropped_records"].as_u64().unwrap_or(0) > 0);
    assert!(
        cov_json["scope_note"]
            .as_str()
            .is_some_and(|s| s.contains("Exact instruction retirement mode"))
    );
}

#[test]
fn measure_fast_block_mode_vs_exact_instruction_overhead() {
    // Tight loop:
    //   +0: mov ecx, 2000        (5B)
    //   +5: dec ecx              (2B: ff c9)
    //   +7: jnz -4               (2B: 75 fc -> +5)
    //   +9: mov eax, 231         (5B)
    //   +14: xor edi, edi        (2B)
    //   +16: syscall             (2B)
    let loop_code: &[u8] = &[
        0xb9, 0xd0, 0x07, 0x00, 0x00, // mov ecx, 2000
        0xff, 0xc9, // dec ecx
        0x75, 0xfc, // jnz -4
        0xb8, 0xe7, 0x00, 0x00, 0x00, // mov eax, 231
        0x31, 0xff, // xor edi, edi
        0x0f, 0x05, // syscall
    ];

    let run_mode = |mode: Option<Coverage>| {
        let mut emu = build_x64_emu(false).with_max_inst(Some(100_000));
        let base = CODE_PAGE + 0x4000;
        write_code(&mut emu, base, loop_code);
        setup_ret_stack(&mut emu, base);
        if let Some(cov) = mode {
            emu.add_observer(Box::new(cov));
        }
        let start = Instant::now();
        let outcome = emu.resume().expect("loop exit");
        let elapsed = start.elapsed();
        assert!(
            matches!(outcome, RunOutcome::Halted | RunOutcome::ProcessExited),
            "expected clean exit outcome, got {outcome:?}"
        );
        assert_eq!(emu.exit_code, Some(0));
        (emu.inst_count, elapsed)
    };

    let (unobs_inst, unobs_time) = run_mode(None);
    let (block_inst, block_time) = run_mode(Some(Coverage::new()));
    let (exact_inst, exact_time) = run_mode(Some(Coverage::exact()));

    assert_eq!(unobs_inst, block_inst);
    assert_eq!(block_inst, exact_inst);
    eprintln!(
        "coverage overhead (2000-iter x86-64 JIT loop, inst_count={exact_inst}): unobserved={unobs_time:?} block_entry={block_time:?} exact_insn={exact_time:?}"
    );
}
