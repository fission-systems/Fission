//! An opcode the emulator does not implement has to say so.
//!
//! The evaluator treats an unknown p-code opcode as a no-op and emits a
//! `tracing::warn`, which in a normal run goes nowhere. `EmulatorMetrics` has
//! carried `unimplemented_opcodes`, a `note_unimplemented`, a `top_unimplemented`
//! report and an `srd` diff for it from the beginning -- and nothing ever wrote
//! to it. A run that silently drops semantics is a wrong answer, and the whole
//! point of a coverage number is that a zero in it means something.
//!
//! So this pins the wiring rather than the coverage: it runs an opcode nothing
//! implements and checks the counter moves. Without it, "no opcode
//! was lowered to nothing" is indistinguishable from "nobody is counting".

use std::path::PathBuf;

use fission_emulator::block::GuestInsn;
use fission_emulator::os::BareMetalEnv;
use fission_emulator::{ArchInfo, Emulator, MachineState};
use fission_loader::loader::LoadedBinary;
use fission_pcode_ir::ir::{PcodeOp, PcodeOpcode, Varnode};
use fission_sleigh::runtime::RuntimeSleighFrontend;

/// `CPoolRef` is a JVM p-code op. No x86 or ARM SLEIGH spec emits one, which
/// is exactly what makes it a safe probe: it can only appear here.
fn cpool_ref() -> PcodeOp {
    PcodeOp {
        seq_num: 0,
        opcode: PcodeOpcode::CPoolRef,
        address: 0x1000,
        output: Some(Varnode {
            space_id: 2,
            offset: 0,
            size: 8,
            is_constant: false,
            constant_val: 0,
        }),
        inputs: vec![Varnode::constant(1, 8), Varnode::constant(2, 8)],
        asm_mnemonic: None,
    }
}

#[test]
fn the_interpreter_counts_an_opcode_it_runs_as_nothing() {
    // Only here to resolve an x86-64 frontend; no code of it runs.
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/x64_static_printf_malloc.elf");
    let binary = LoadedBinary::from_file(&path).expect("committed fixture loads");
    let load_spec = binary.load_spec().expect("load spec").clone();
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
        .expect("frontend")
        .into_iter()
        .next()
        .expect("an x86-64 frontend");
    let arch = ArchInfo::from_language_id(load_spec.pair.language_id.as_str(), Some(&binary))
        .expect("arch");
    let mut emu = Emulator::new(
        MachineState::new(),
        binary,
        sleigh,
        arch,
        Box::new(BareMetalEnv::new()),
    )
    .expect("emulator");
    assert!(
        emu.metrics.unimplemented_opcodes.is_empty(),
        "a fresh emulator has met nothing yet"
    );

    let insns = vec![GuestInsn {
        pc: 0x1000,
        len: 4,
        ops: vec![cpool_ref()],
    }];
    emu.interpret_translation_block(&insns)
        .expect("the block still runs -- the op is a no-op, not a failure");

    assert_eq!(
        emu.metrics.unimplemented_opcodes.get("CPoolRef"),
        Some(&1),
        "the op was dropped without being counted: {:?}",
        emu.metrics.unimplemented_opcodes
    );
}
