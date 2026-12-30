//! Hexagon execute-packet words CROSSBUILD earlier words of the same packet.
//! The emulator's block decoder must give each word a memory window that
//! includes those earlier bytes, or a packet fails to decode after its first
//! word.

use fission_emulator::MachineState;
use fission_emulator::arch::ArchInfo;
use fission_emulator::core::Emulator;
use fission_emulator::os::BareMetalEnv;
use fission_emulator::pcode::page_map::prot;
use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder};
use fission_sleigh::runtime::RuntimeSleighFrontend;

const CODE: u64 = 0x1000;

/// A four-word Hexagon packet whose later words crossbuild the packet start:
/// `add R1,R0,#-1; cmp.gt P0,R0,#-1; mpyu R3R2,R0,R1; lsr R3R2,R3R2,#1`.
const PACKET: &[u8] = &[
    0xe1, 0x7f, 0xe0, 0xbf, // add R1, R0, #-1
    0xe0, 0xff, 0x60, 0x75, // cmp.gt P0, R0, #-1
    0x02, 0xc1, 0x40, 0xe5, // mpyu R3R2, R0, R1
    0x22, 0xc1, 0x02, 0x80, // lsr R3R2, R3R2, #1
    0x00, 0x40, 0x00, 0x7f, // nop
    0x00, 0xc0, 0x00, 0x7f, // nop
];

#[test]
fn a_hexagon_packet_crossbuilds_earlier_words_while_decoding_a_block() {
    let binary = LoadedBinaryBuilder::new("raw.bin".into(), DataBuffer::Heap(PACKET.to_vec()))
        .format("raw")
        .is_64bit(false)
        .image_base(CODE)
        .entry_point(CODE)
        .add_section(fission_loader::loader::SectionInfo {
            name: ".text".into(),
            virtual_address: CODE,
            virtual_size: 0x1000,
            file_offset: 0,
            file_size: PACKET.len() as u64,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .arch_spec("Hexagon:LE:32:default")
        .build()
        .expect("build raw Hexagon binary");
    let load_spec = binary.load_spec().expect("raw load_spec").clone();
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
        .expect("frontends")
        .into_iter()
        .next()
        .expect("a frontend");
    let arch =
        ArchInfo::from_language_id("Hexagon:LE:32:default", Some(&binary)).expect("ArchInfo");
    let mut emu = Emulator::new(
        MachineState::new(),
        binary,
        sleigh,
        arch,
        Box::new(BareMetalEnv::new()),
    )
    .expect("emulator")
    .with_max_inst(Some(8));
    let ram = emu.state.ram_space();
    emu.state
        .page_map
        .map_region(CODE & !0xfff, 0x1000, prot::RWX, true);
    emu.state.write_space(ram, CODE, PACKET).expect("code");
    emu.pc = CODE;

    let shape = emu
        .instruction_at_pc()
        .expect("Hexagon packet block decodes across its earlier words");
    assert_eq!(shape.address, CODE);
    assert_eq!(shape.length, 4);
}

/// A packet may start on one page and end on the next. The words before the
/// boundary are part of the decode window when that page is executable.
#[test]
fn a_hexagon_packet_crossing_a_page_boundary_decodes() {
    // `llvm-mc -triple=hexagon`: one four-word packet, two words on each page,
    // { r3:2 = mpyu(r0,r1); r5:4 = lsr(r3:2,#1); r1 = add(r0,#-1);
    //   p0 = cmp.gt(r0,#-1) }, then { r0 = r1; jumpr r31 }.
    const START: u64 = 0x1ff8;
    const DONE: u64 = 0x1000;
    let code = [
        0x02, 0x41, 0x40, 0xe5, 0x24, 0x41, 0x02, 0x80, 0xe1, 0x7f, 0xe0, 0xbf, 0xe0, 0xff, 0x60,
        0x75, 0xc0, 0x3f, 0x10, 0x50,
    ];
    let binary = LoadedBinaryBuilder::new("raw.bin".into(), DataBuffer::Heap(code.to_vec()))
        .format("raw")
        .is_64bit(false)
        .image_base(START)
        .entry_point(START)
        .arch_spec("Hexagon:LE:32:default")
        .build()
        .expect("build raw Hexagon binary");
    let load_spec = binary.load_spec().expect("raw load_spec").clone();
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
        .expect("frontends")
        .into_iter()
        .next()
        .expect("a frontend");
    let arch =
        ArchInfo::from_language_id("Hexagon:LE:32:default", Some(&binary)).expect("ArchInfo");
    let mut emu = Emulator::new(
        MachineState::new(),
        binary,
        sleigh,
        arch,
        Box::new(BareMetalEnv::new()),
    )
    .expect("emulator")
    .with_max_inst(Some(8));
    let ram = emu.state.ram_space();
    emu.state
        .page_map
        .map_region(0x1000, 0x2000, prot::RWX, true);
    emu.state.write_space(ram, START, &code).expect("code");
    emu.pc = START;
    emu.write_register_u64("R0", 7).expect("R0");
    emu.write_register_u64("R1", 0).expect("R1");
    emu.write_register_u64("LR", DONE).expect("LR");
    // The block stops at the page boundary; the next one starts at the
    // packet's third word.
    emu.run_until_pc(DONE)
        .expect("a packet word decodes across the page boundary");
    assert_eq!(
        emu.read_register_u64("R0").expect("R0"),
        6,
        "r0 = r1 = 7 - 1"
    );
}
