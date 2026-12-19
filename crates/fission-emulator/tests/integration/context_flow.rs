//! Flowing SLEIGH context across translation-block boundaries, single steps,
//! breakpoints and cached-block entries.

use fission_emulator::MachineState;
use fission_emulator::arch::ArchInfo;
use fission_emulator::core::{Emulator, RunOutcome};
use fission_emulator::os::LinuxEnv;
use fission_emulator::pcode::page_map::prot;
use fission_sleigh::runtime::RuntimeSleighFrontend;

fn raw_emulator(code: &[u8], language: &str, entry: u64, pages: u64) -> Emulator {
    let binary = fission_loader::loader::LoadedBinaryBuilder::new(
        "raw.bin".into(),
        fission_loader::loader::DataBuffer::Heap(code.to_vec()),
    )
    .format("raw")
    .is_64bit(false)
    .image_base(entry)
    .entry_point(entry)
    .add_section(fission_loader::loader::SectionInfo {
        name: ".text".into(),
        virtual_address: entry,
        virtual_size: pages * 0x1000,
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
        .expect("raw frontends")
        .into_iter()
        .next()
        .expect("raw frontend");
    let arch = ArchInfo::from_language_id(language, Some(&binary)).expect("raw ArchInfo");
    let mut emu = Emulator::new(
        MachineState::new(),
        binary,
        sleigh,
        arch,
        Box::new(LinuxEnv::new()),
    )
    .expect("raw emulator")
    .with_max_inst(Some(256));
    let ram = emu.state.ram_space();
    emu.state
        .page_map
        .map_region(entry & !0xfff, pages * 0x1000, prot::RWX, true);
    emu.state.write_space(ram, entry, code).unwrap();
    emu.pc = entry;
    emu
}

/// 65816 `SEP #$30` sets flowing `ctx_MF`/`ctx_XF`; the following `LDA #$34`
/// is a 2-byte immediate under the flowed context and a 3-byte immediate
/// under the default 16-bit context.
const W65816_SEP_LDA_NOP: [u8; 5] = [0xe2, 0x30, 0xa9, 0x34, 0xea];

#[test]
fn flowing_context_matches_between_full_and_single_step_execution() {
    let mut full = raw_emulator(&W65816_SEP_LDA_NOP, "65816:LE:16:default", 0x1000, 1);
    full.run_until_pc(0x1005).expect("full run");
    assert_eq!(full.pc, 0x1005);

    let mut stepped = raw_emulator(&W65816_SEP_LDA_NOP, "65816:LE:16:default", 0x1000, 1);
    while stepped.pc != 0x1005 {
        stepped.step_instruction().expect("single step");
    }
    assert_eq!(stepped.pc, full.pc);
    assert_eq!(stepped.read_register_u64("C").unwrap(), 0x34);
    assert_eq!(
        stepped.read_register_u64("C").unwrap(),
        full.read_register_u64("C").unwrap()
    );
}

#[test]
fn flowing_context_survives_a_page_boundary() {
    // SEP at 0x1ffe ends at 0x2000, so TB collection must stop at the page
    // boundary after it. The next TB still decodes the 8-bit LDA at 0x2000.
    let code = [0xe2, 0x30, 0xa9, 0x34, 0xea, 0xea];
    let mut emu = raw_emulator(&code, "65816:LE:16:default", 0x1ffe, 2);
    emu.run_until_pc(0x2004).expect("page-boundary run");
    assert_eq!(emu.pc, 0x2004);
    assert_eq!(emu.read_register_u64("C").unwrap(), 0x34);
}

#[test]
fn flowing_context_survives_a_breakpoint_boundary() {
    let mut emu = raw_emulator(&W65816_SEP_LDA_NOP, "65816:LE:16:default", 0x1000, 1);
    emu.set_breakpoint(0x1002);
    let outcome = emu.run_until_pc(0x1004).expect("run to breakpoint");
    assert_eq!(outcome, RunOutcome::HitBreakpoint(0x1002));
    assert_eq!(emu.pc, 0x1002);
    assert_eq!(
        emu.instruction_at_pc().expect("inspect LDA").length,
        2,
        "flow after SEP must cross the breakpoint boundary"
    );
}

#[test]
fn cached_block_is_redecoded_when_entry_flow_context_differs() {
    let mut emu = raw_emulator(&W65816_SEP_LDA_NOP, "65816:LE:16:default", 0x1000, 1);
    // Cache the LDA at 0x1002 under the default 16-bit context (3 bytes).
    emu.pc = 0x1002;
    emu.run_instruction().expect("cache 16-bit LDA");
    assert_eq!(emu.pc, 0x1005);

    // Enter from SEP, whose flowed context makes the LDA 2 bytes. The cached
    // block's entry context no longer matches and must not be reused.
    emu.pc = 0x1000;
    emu.write_register_u64("C", 0).unwrap();
    emu.step_instruction().expect("SEP");
    assert_eq!(emu.pc, 0x1002);
    emu.run_instruction().expect("8-bit LDA");
    assert_eq!(emu.read_register_u64("C").unwrap(), 0x34);
}
