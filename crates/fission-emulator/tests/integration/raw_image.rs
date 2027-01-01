//! An emulator over raw bytes at a chosen address, for a language named explicitly.

use fission_emulator::MachineState;
use fission_emulator::arch::ArchInfo;
use fission_emulator::core::Emulator;
use fission_emulator::os::LinuxEnv;
use fission_emulator::pcode::page_map::prot;
use fission_sleigh::runtime::RuntimeSleighFrontend;

pub(crate) fn raw_emulator(code: &[u8], language: &str, entry: u64) -> Emulator {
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
        virtual_size: 0x200,
        file_offset: 0,
        file_size: code.len() as u64,
        is_executable: true,
        is_readable: true,
        is_writable: false,
    })
    .arch_spec(language)
    .build()
    .expect("build raw binary");
    let load_spec = binary.load_spec().expect("raw load spec").clone();
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
        .expect("frontends")
        .into_iter()
        .next()
        .expect("frontend");
    let arch = ArchInfo::from_language_id(language, Some(&binary)).expect("ArchInfo");
    let mut emu = Emulator::new(
        MachineState::new(),
        binary,
        sleigh,
        arch,
        Box::new(LinuxEnv::new()),
    )
    .expect("Emulator::new")
    .with_max_inst(Some(10_000));
    let ram = emu.state.ram_space();
    emu.state
        .page_map
        .map_region(entry & !0xfff, 0x1000, prot::RWX, true);
    emu.state.write_space(ram, entry, code).unwrap();
    emu.pc = entry;
    emu
}
