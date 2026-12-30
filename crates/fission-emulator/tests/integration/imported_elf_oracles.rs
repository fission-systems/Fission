//! Oracle-pinned execution tests for imported SLEIGH ELF architectures.
//!
//! Each byte sequence and expected register output below was validated
//! independently against external execution oracles (QEMU user/system modes,
//! Unicorn, and Capstone) before promoting the corresponding entry out of
//! `registered_compile_only`. Promotion is per entry
//! (`crates/fission-sleigh/specs/executable-imported-entries.txt`): an oracle
//! here runs one language, and only that language's entry is executable.

use fission_emulator::MachineState;
use fission_emulator::arch::ArchInfo;
use fission_emulator::core::{Emulator, RunOutcome};
use fission_emulator::os::LinuxEnv;
use fission_emulator::pcode::page_map::prot;
use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::{PackedContextOverride, RuntimeSleighFrontend};

const BASE_ADDR: u64 = 0x0040_0000;
const DATA_ADDR: u64 = 0x0050_0000;
const STOP_ADDR: u64 = 0x0040_f000;

fn push_u16(buf: &mut Vec<u8>, v: u16, be: bool) {
    buf.extend_from_slice(&if be { v.to_be_bytes() } else { v.to_le_bytes() });
}

fn push_u32(buf: &mut Vec<u8>, v: u32, be: bool) {
    buf.extend_from_slice(&if be { v.to_be_bytes() } else { v.to_le_bytes() });
}

fn push_u64(buf: &mut Vec<u8>, v: u64, be: bool) {
    buf.extend_from_slice(&if be { v.to_be_bytes() } else { v.to_le_bytes() });
}

/// Build a valid single-segment ET_EXEC ELF32 image with `code` mapped RWX at
/// `BASE_ADDR + 0x54`.
fn make_elf32(e_machine: u16, be: bool, e_flags: u32, code: &[u8]) -> (Vec<u8>, u64) {
    make_elf32_at(e_machine, be, e_flags, BASE_ADDR, code)
}

fn make_elf32_at(
    e_machine: u16,
    be: bool,
    e_flags: u32,
    base_addr: u64,
    code: &[u8],
) -> (Vec<u8>, u64) {
    const HDR_LEN: usize = 52 + 32;
    let entry = base_addr + HDR_LEN as u64;
    let file_size = (HDR_LEN + code.len()) as u32;
    let mem_size = file_size + 0x4000;

    let mut out = Vec::with_capacity(file_size as usize);
    out.extend_from_slice(&[
        0x7f,
        b'E',
        b'L',
        b'F',
        1,
        if be { 2 } else { 1 },
        1,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
    ]);
    push_u16(&mut out, 2, be); // ET_EXEC
    push_u16(&mut out, e_machine, be);
    push_u32(&mut out, 1, be); // EV_CURRENT
    push_u32(&mut out, entry as u32, be);
    push_u32(&mut out, 52, be); // e_phoff
    push_u32(&mut out, 0, be); // e_shoff
    push_u32(&mut out, e_flags, be);
    push_u16(&mut out, 52, be); // e_ehsize
    push_u16(&mut out, 32, be); // e_phentsize
    push_u16(&mut out, 1, be); // e_phnum
    push_u16(&mut out, 0, be);
    push_u16(&mut out, 0, be);
    push_u16(&mut out, 0, be);

    // PT_LOAD (RWX)
    push_u32(&mut out, 1, be); // p_type = PT_LOAD
    push_u32(&mut out, 0, be); // p_offset
    push_u32(&mut out, base_addr as u32, be); // p_vaddr
    push_u32(&mut out, base_addr as u32, be); // p_paddr
    push_u32(&mut out, file_size, be); // p_filesz
    push_u32(&mut out, mem_size, be); // p_memsz
    push_u32(&mut out, 7, be); // p_flags = PF_R | PF_W | PF_X
    push_u32(&mut out, 0x1000, be); // p_align
    out.extend_from_slice(code);
    (out, entry)
}

/// Build a valid single-segment ET_EXEC ELF64 image with `code` mapped RWX at
/// `BASE_ADDR + 0x78`.
fn make_elf64(e_machine: u16, be: bool, e_flags: u32, code: &[u8]) -> (Vec<u8>, u64) {
    const HDR_LEN: usize = 64 + 56;
    let entry = BASE_ADDR + HDR_LEN as u64;
    let file_size = (HDR_LEN + code.len()) as u64;
    let mem_size = file_size + 0x4000;

    let mut out = Vec::with_capacity(file_size as usize);
    out.extend_from_slice(&[
        0x7f,
        b'E',
        b'L',
        b'F',
        2,
        if be { 2 } else { 1 },
        1,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
    ]);
    push_u16(&mut out, 2, be); // ET_EXEC
    push_u16(&mut out, e_machine, be);
    push_u32(&mut out, 1, be); // EV_CURRENT
    push_u64(&mut out, entry, be);
    push_u64(&mut out, 64, be); // e_phoff
    push_u64(&mut out, 0, be); // e_shoff
    push_u32(&mut out, e_flags, be);
    push_u16(&mut out, 64, be); // e_ehsize
    push_u16(&mut out, 56, be); // e_phentsize
    push_u16(&mut out, 1, be); // e_phnum
    push_u16(&mut out, 0, be);
    push_u16(&mut out, 0, be);
    push_u16(&mut out, 0, be);

    // PT_LOAD (RWX)
    push_u32(&mut out, 1, be); // p_type = PT_LOAD
    push_u32(&mut out, 7, be); // p_flags = PF_R | PF_W | PF_X
    push_u64(&mut out, 0, be); // p_offset
    push_u64(&mut out, BASE_ADDR, be); // p_vaddr
    push_u64(&mut out, BASE_ADDR, be); // p_paddr
    push_u64(&mut out, file_size, be); // p_filesz
    push_u64(&mut out, mem_size, be); // p_memsz
    push_u64(&mut out, 0x1000, be); // p_align
    out.extend_from_slice(code);
    (out, entry)
}

fn build_emulator_with_spec(
    binary: LoadedBinary,
    expected_lang_id: &str,
    max_inst: u64,
) -> (Emulator, u64) {
    let load_spec = binary
        .load_spec()
        .expect("ELF must auto-select load spec")
        .clone();
    assert_eq!(load_spec.pair.language_id.as_str(), expected_lang_id);

    let mut state = MachineState::new();
    let info =
        fission_emulator::os::linux::loader::load_elf(&mut state, &binary).expect("load_elf");
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
        .expect("candidate frontends")
        .into_iter()
        .next()
        .expect("sleigh frontend");
    let arch = ArchInfo::from_language_id(load_spec.pair.language_id.as_str(), Some(&binary))
        .expect("ArchInfo");
    let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(LinuxEnv::new()))
        .expect("Emulator::new")
        .with_max_inst(Some(max_inst));
    emu.apply_linux_image(info).expect("apply_linux_image");
    emu.state
        .page_map
        .map_region(DATA_ADDR, 0x1_0000, prot::RW, true);
    emu.state
        .page_map
        .map_region(STOP_ADDR & !0xfff, 0x1000, prot::RX, true);
    let entry = emu.pc;
    (emu, entry)
}

/// A core Wasm module through `WasmLoader`, its sections mapped and the PC at
/// its entry (the loader's own format, so not `load_elf`).
fn build_wasm_emulator(wasm_bytes: Vec<u8>, expected_lang_id: &str, max_inst: u64) -> Emulator {
    let binary = LoadedBinary::from_bytes(wasm_bytes, "arith.wasm".into()).expect("load wasm");
    let load_spec = binary
        .load_spec()
        .expect("Wasm must auto-select load spec")
        .clone();
    assert_eq!(load_spec.pair.language_id.as_str(), expected_lang_id);

    let state = MachineState::new();
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
        .expect("wasm candidate frontend")
        .into_iter()
        .next()
        .expect("wasm sleigh frontend");
    let arch = ArchInfo::from_language_id(load_spec.pair.language_id.as_str(), Some(&binary))
        .expect("Wasm ArchInfo");
    let sections = binary.inner().sections.clone();
    let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(LinuxEnv::new()))
        .expect("Wasm Emulator::new")
        .with_max_inst(Some(max_inst));
    let ram = emu.state.ram_space();
    for sec in &sections {
        let len = (sec.virtual_size.max(sec.file_size).max(1) + 0xfff) & !0xfff;
        let p = if sec.is_executable {
            prot::RWX
        } else {
            prot::RW
        };
        emu.state
            .page_map
            .map_region(sec.virtual_address & !0xfff, len, p, true);
        let start = sec.file_offset as usize;
        let end = start.saturating_add(sec.file_size as usize);
        if let Some(slice) = emu.binary.data.as_slice().get(start..end) {
            emu.state
                .write_space(ram, sec.virtual_address, slice)
                .expect("write wasm section");
        }
    }
    emu.pc = emu.binary.entry_point;
    emu
}

fn build_emulator(elf_bytes: Vec<u8>, expected_lang_id: &str, max_inst: u64) -> (Emulator, u64) {
    let binary = LoadedBinary::from_bytes(elf_bytes, "oracle.elf".into()).expect("load ELF bytes");
    build_emulator_with_spec(binary, expected_lang_id, max_inst)
}

#[test]
fn s390x_big_endian_arith_and_mem_sext_match_qemu_and_unicorn() {
    // Compiled from s390x_suite.c: fn_arith_shift_rot(a=0x1234, b=-7) -> 0x25a12
    let arith_code = [
        0xb9, 0x08, 0x00, 0x23, 0xb9, 0x00, 0x00, 0x02, 0xeb, 0x12, 0x00, 0x25, 0x00, 0x0d, 0xec,
        0x12, 0x00, 0x22, 0x1d, 0x57, 0xeb, 0x21, 0x00, 0x20, 0x00, 0x0a, 0xb9, 0x08, 0x00, 0x20,
        0x07, 0xfe,
    ];
    let (elf, _) = make_elf64(22, true, 0, &arith_code);
    let (mut emu, _) = build_emulator(elf, "s390x:BE:64:default", 256);
    emu.write_register_u64("r2", 0x1234).unwrap();
    emu.write_register_u64("r3", (-7i64) as u64).unwrap();
    emu.write_register_u64("r14", STOP_ADDR).unwrap();
    let outcome = emu.run_until_pc(STOP_ADDR).expect("s390x arith run");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("r2").unwrap(), 0x25a12);

    // fn_mem_sext(val=0x818203ff, buf=DATA_ADDR) -> *(s8*)(buf+3) + *(s16*)(buf+2) = -1 + 0x03ff = 0x3fe
    let mem_code = [
        0x50, 0x20, 0x30, 0x00, 0xe3, 0x10, 0x30, 0x03, 0x00, 0x77, 0xe3, 0x20, 0x30, 0x02, 0x00,
        0x15, 0x41, 0x21, 0x20, 0x00, 0x07, 0xfe,
    ];
    let (elf, _) = make_elf64(22, true, 0, &mem_code);
    let (mut emu, _) = build_emulator(elf, "s390x:BE:64:default", 256);
    emu.write_register_u64("r2", 0x8182_03ff).unwrap();
    emu.write_register_u64("r3", DATA_ADDR).unwrap();
    emu.write_register_u64("r14", STOP_ADDR).unwrap();
    let outcome = emu.run_until_pc(STOP_ADDR).expect("s390x mem run");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("r2").unwrap(), 0x3fe);
}

#[test]
fn alpha_unix_arith_cmov_loop_and_mem_match_qemu() {
    // 148-byte sequence up to `nop` before `callsys`, verified via qemu-alpha
    let code: [u8; 148] = [
        0x34, 0x12, 0x1f, 0x22, 0xf9, 0xff, 0x3f, 0x22, 0x01, 0x04, 0x11, 0x42, 0x22, 0x05, 0x30,
        0x42, 0xff, 0xff, 0x7f, 0x20, 0x83, 0x36, 0x64, 0x48, 0x04, 0x30, 0x60, 0x40, 0x05, 0x74,
        0x00, 0x4e, 0x26, 0x97, 0x00, 0x4a, 0x87, 0x76, 0x20, 0x4a, 0x88, 0x77, 0x20, 0x4a, 0x12,
        0x01, 0x26, 0x44, 0x13, 0x08, 0x25, 0x44, 0x00, 0x00, 0x9f, 0x22, 0x0a, 0x00, 0xbf, 0x22,
        0xb6, 0x09, 0x30, 0x42, 0xb7, 0x03, 0x30, 0x42, 0xd7, 0x74, 0xcc, 0x46, 0x14, 0x04, 0x95,
        0x42, 0x35, 0x35, 0xa0, 0x42, 0xfd, 0xff, 0xbf, 0xfe, 0x80, 0xff, 0x1e, 0x23, 0x82, 0x81,
        0x3f, 0x27, 0xff, 0x03, 0x39, 0x23, 0x40, 0x00, 0x38, 0xb7, 0x40, 0x00, 0x58, 0xa7, 0x40,
        0x00, 0x78, 0xa3, 0x44, 0x00, 0x98, 0xa3, 0x00, 0x00, 0x38, 0xb4, 0x08, 0x00, 0x58, 0xb4,
        0x10, 0x00, 0x98, 0xb4, 0x18, 0x00, 0xf8, 0xb4, 0x20, 0x00, 0x18, 0xb5, 0x28, 0x00, 0x58,
        0xb6, 0x30, 0x00, 0x98, 0xb6, 0x38, 0x00, 0xf8, 0xb6, 0x48, 0x00, 0x78, 0xb7,
    ];
    // Alpha `callsys` trailer or `nop`s past code so block lookahead at `stop_pc` doesn't hit zeros
    let mut padded = code.to_vec();
    padded.extend_from_slice(&[0x1f, 0x04, 0xff, 0x47, 0x1f, 0x04, 0xff, 0x47]);
    let (elf, entry) = make_elf64(36902, false, 0, &padded);
    let (mut emu, _) = build_emulator(elf, "21264:LE:64:unix", 512);
    emu.write_register_u64("SP", DATA_ADDR + 0x8000).unwrap();
    let stop_pc = entry + code.len() as u64;
    let outcome = emu.run_until_pc(stop_pc).expect("Alpha run");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("t0").unwrap(), 0x122d);
    assert_eq!(emu.read_register_u64("t1").unwrap(), 0xffff_ffff_ffff_edc5);
    assert_eq!(emu.read_register_u64("t3").unwrap(), 0xffff_ffff_8000_0000);
    assert_eq!(emu.read_register_u64("t6").unwrap(), 0x1fff_ffff_ffff_ffff);
    assert_eq!(emu.read_register_u64("t7").unwrap(), 0xffff_ffff_ffff_ffff);
    assert_eq!(emu.read_register_u64("a2").unwrap(), 0x102d);
    assert_eq!(emu.read_register_u64("a4").unwrap(), 0x37);
    assert_eq!(emu.read_register_u64("t9").unwrap(), 0x63);
    assert_eq!(emu.read_register_u64("ra").unwrap(), 0xffff_ffff_8182_03ff);
}

#[test]
fn microblaze_be32_and_nios2_le32_match_qemu() {
    // MicroBlaze BE32: addi r3,r0,0x1234; addi r4,r0,-7; add r5,r3,r4; rtsd r15,8; or r0,r0,r0
    let mb_code = [
        0x30, 0x60, 0x12, 0x34, 0x30, 0x80, 0xff, 0xf9, 0x00, 0xa3, 0x20, 0x00, 0xb6, 0x0f, 0x00,
        0x08, 0x80, 0x00, 0x00, 0x00,
    ];
    let (elf, _) = make_elf32(189, true, 0, &mb_code);
    let (mut emu, _) = build_emulator(elf, "MicroBlaze:BE:32:default", 128);
    // A call frame as `brlid r15` leaves it: `rtsd r15, 8` must come back to
    // the return address the frame was set up with.
    emu.set_call_frame(&[], STOP_ADDR).unwrap();
    let outcome = emu.run_until_pc(STOP_ADDR).expect("MicroBlaze run");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("r5").unwrap(), 0x122d);
    // A stand-in for a callee (HLE stub) returns where `rtsd r15, 8` would:
    // past the `brlid` at r15 and its delay slot.
    emu.write_register_u64("r15", 0x0040_0100).unwrap();
    emu.simulate_return_for("").unwrap();
    assert_eq!(emu.pc, 0x0040_0108);

    // Nios II LE32: r6 = sum(1..10) = 0x37, cmplt r8=1, cmpltu r9=0
    let mut n2_code = vec![
        0x04, 0x00, 0x80, 0x01, 0x84, 0x02, 0x00, 0x01, 0xc4, 0xfe, 0xff, 0x01, 0x3a, 0x80, 0x10,
        0x39, 0x3a, 0x80, 0x13, 0x39, 0x3a, 0x88, 0x0d, 0x31, 0xc4, 0xff, 0x3f, 0x21, 0x1e, 0xfd,
        0x3f, 0x20,
    ];
    let n2_len = n2_code.len() as u64;
    // Append Nios II `nop` (add r0, r0, r0 = 0x0001883a LE) so block lookahead doesn't hit zero
    n2_code.extend_from_slice(&[0x3a, 0x88, 0x01, 0x00, 0x3a, 0x88, 0x01, 0x00]);
    let (elf, entry) = make_elf32(113, false, 0, &n2_code);
    let (mut emu, _) = build_emulator(elf, "nios2:LE:32:R1", 256);
    let stop_pc = entry + n2_len;
    let outcome = emu.run_until_pc(stop_pc).expect("NiosII run");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("r6").unwrap(), 0x37);
    assert_eq!(emu.read_register_u64("r4").unwrap(), 0);
    assert_eq!(emu.read_register_u64("r8").unwrap(), 1);
    assert_eq!(emu.read_register_u64("r9").unwrap(), 0);
}

/// MicroBlaze BE32 loads and stores, and the import slots the Linux
/// environment patches, are big-endian in guest memory.
///
/// Encodings (MicroBlaze reference guide, type B: opcode, rD, rA, imm16):
/// `swi r5, r6, 0` = 0xF8A60000, `lbui r3, r6, 0` = 0xE0660000,
/// `lhui r4, r6, 2` = 0xE4860002, `rtsd r15, 8` = 0xB60F0008, and the delay
/// slot `or r0, r0, r0` = 0x80000000. Storing 0x11223344 big-endian puts 0x11
/// at the word's address, so the byte load reads 0x11 and the halfword load
/// at +2 reads 0x3344; little-endian memory would give 0x44 and 0x2211.
#[test]
fn microblaze_be32_memory_and_import_slots_are_big_endian() {
    let code: [u8; 20] = [
        0xf8, 0xa6, 0x00, 0x00, 0xe0, 0x66, 0x00, 0x00, 0xe4, 0x86, 0x00, 0x02, 0xb6, 0x0f, 0x00,
        0x08, 0x80, 0x00, 0x00, 0x00,
    ];
    let (elf, _) = make_elf32(189, true, 0, &code);
    let (mut emu, _) = build_emulator(elf, "MicroBlaze:BE:32:default", 64);
    emu.write_register_u64("r5", 0x1122_3344).unwrap();
    emu.write_register_u64("r6", DATA_ADDR).unwrap();
    emu.set_call_frame(&[], STOP_ADDR).unwrap();
    let outcome = emu.run_until_pc(STOP_ADDR).expect("MicroBlaze run");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    let ram = emu.state.ram_space();
    assert_eq!(
        emu.state.read_space(ram, DATA_ADDR, 4).unwrap(),
        [0x11, 0x22, 0x33, 0x44]
    );
    assert_eq!(emu.read_register_u64("r3").unwrap(), 0x11);
    assert_eq!(emu.read_register_u64("r4").unwrap(), 0x3344);

    // The Linux environment patches an import slot while the emulator is
    // built: the trampoline address it writes is a guest word.
    let got_slot = BASE_ADDR + 0x800;
    let binary = fission_loader::loader::LoadedBinaryBuilder::new(
        "microblaze-imports.elf".into(),
        fission_loader::loader::DataBuffer::Heap(vec![0; 0x1000]),
    )
    .format("ELF")
    .is_64bit(false)
    .image_base(BASE_ADDR)
    .entry_point(BASE_ADDR)
    .add_iat_symbol(got_slot, "puts".into())
    .arch_spec("MicroBlaze:BE:32:default")
    .build()
    .expect("build MicroBlaze binary");
    let load_spec = binary.load_spec().expect("load spec").clone();
    let mut state = MachineState::new();
    state.page_map.map_region(BASE_ADDR, 0x1000, prot::RW, true);
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
        .expect("candidate frontends")
        .into_iter()
        .next()
        .expect("sleigh frontend");
    let arch = ArchInfo::from_language_id(load_spec.pair.language_id.as_str(), Some(&binary))
        .expect("ArchInfo");
    let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(LinuxEnv::new()))
        .expect("Emulator::new");
    let slot = emu
        .state
        .read_space(emu.state.ram_space(), got_slot, 4)
        .unwrap();
    assert_eq!(
        slot,
        (fission_emulator::os::linux::MAGIC_BASE_32 as u32).to_be_bytes(),
        "import slot holds its trampoline big-endian"
    );
}

#[test]
fn sh3_delay_slot_and_rx_stack_return_and_allegrex_match_oracles() {
    // SH3 LE32 (EM_SH=42, e_flags=3): mov #0,R0; mov #10,R1; mov #0,R4; loop: add R1,R0; dt R1; bf/s loop; add #1,R4; rts; nop
    let sh3_code = [
        0x00, 0xe0, 0x0a, 0xe1, 0x00, 0xe4, 0x1c, 0x30, 0x10, 0x41, 0xfc, 0x8f, 0x01, 0x74, 0x0b,
        0x00, 0x09, 0x00,
    ];
    let (elf, _) = make_elf32(42, false, 3, &sh3_code);
    let (mut emu, _) = build_emulator(elf, "sh3:LE:32:default", 256);
    emu.write_register_u64("PR", STOP_ADDR).unwrap();
    let outcome = emu.run_until_pc(STOP_ADDR).expect("SH3 run");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("R0").unwrap(), 0x37);
    assert_eq!(emu.read_register_u64("R1").unwrap(), 0);
    assert_eq!(emu.read_register_u64("R4").unwrap(), 0x0a);

    // RX LE32 (EM_RX=173): sum 1..10 = 0x37 then `rts` popping STOP_ADDR from [R0]
    let rx_code = [
        0x66, 0x01, 0x66, 0xa2, 0x4b, 0x21, 0x60, 0x12, 0x61, 0x02, 0x21, 0xfa, 0x02,
    ];
    let (elf, _) = make_elf32(173, false, 0, &rx_code);
    let (mut emu, _) = build_emulator(elf, "RX:LE:32:RXv3", 256);
    let sp = DATA_ADDR + 0x4000;
    let ram = emu.state.ram_space();
    emu.state
        .write_space(ram, sp, &(STOP_ADDR as u32).to_le_bytes())
        .unwrap();
    emu.write_register_u64("R0", sp).unwrap();
    let outcome = emu.run_until_pc(STOP_ADDR).expect("RX run");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("R1").unwrap(), 0x37);
    assert_eq!(emu.read_register_u64("R2").unwrap(), 0);

    // Allegrex LE32 (PSP `--language` selection: fn_arith_shift(a0=0x1234, a1=-7) -> v0=0xd861 via jr ra + xor delay slot)
    let allegrex_code = [
        0x21, 0x08, 0xa4, 0x00, 0x40, 0x10, 0x01, 0x00, 0x21, 0x10, 0x41, 0x00, 0x82, 0x18, 0x05,
        0x00, 0x23, 0x10, 0x43, 0x00, 0x80, 0x10, 0x02, 0x00, 0xc2, 0x08, 0x01, 0x00, 0x08, 0x00,
        0xe0, 0x03, 0x26, 0x10, 0x41, 0x00,
    ];
    let binary = fission_loader::loader::LoadedBinaryBuilder::new(
        "allegrex.elf".into(),
        fission_loader::loader::DataBuffer::Heap(allegrex_code.to_vec()),
    )
    .format("ELF")
    .is_64bit(false)
    .image_base(BASE_ADDR)
    .entry_point(BASE_ADDR)
    .add_section(fission_loader::loader::SectionInfo {
        name: ".text".into(),
        virtual_address: BASE_ADDR,
        virtual_size: 0x1000,
        file_offset: 0,
        file_size: allegrex_code.len() as u64,
        is_executable: true,
        is_readable: true,
        is_writable: false,
    })
    .arch_spec("Allegrex:LE:32:default")
    .build()
    .expect("build allegrex binary");
    let (mut emu, _) = build_emulator_with_spec(binary, "Allegrex:LE:32:default", 256);
    emu.write_register_u64("a0", 0x1234).unwrap();
    emu.write_register_u64("a1", (-7i32) as u32 as u64).unwrap();
    emu.write_register_u64("ra", STOP_ADDR).unwrap();
    let outcome = emu.run_until_pc(STOP_ADDR).expect("Allegrex run");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("v0").unwrap(), 0xd861);

    // EmotionEngine R5900 LE32 (auto-selected via EF_MIPS_MACH=0x92 -> e_flags=0x2092_4001)
    let (r5900_elf, _) = make_elf32(8, false, 0x2092_4001, &allegrex_code);
    let (mut emu, _) = build_emulator(r5900_elf, "r5900:LE:32:default", 256);
    emu.write_register_u64("a0", 0x1234).unwrap();
    emu.write_register_u64("a1", (-7i32) as u32 as u64).unwrap();
    emu.write_register_u64("ra", STOP_ADDR).unwrap();
    let outcome = emu.run_until_pc(STOP_ADDR).expect("R5900 run");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("v0").unwrap() & 0xffff_ffff, 0xd861);
}

#[test]
fn rx_v1_and_sh_variants_match_qemu() {
    // 1. Renesas RXv1 (verified against qemu-system-rx -cpu rx62n): sum 1..10 = 0x37, rts
    let rx_code = [
        0x66, 0x01, 0x66, 0xa2, 0x4b, 0x21, 0x60, 0x12, 0x61, 0x02, 0x21, 0xfa, 0x02,
    ];
    let rx_v1_bin = fission_loader::loader::LoadedBinaryBuilder::new(
        "rx_v1.elf".into(),
        fission_loader::loader::DataBuffer::Heap(rx_code.to_vec()),
    )
    .format("ELF")
    .is_64bit(false)
    .image_base(BASE_ADDR)
    .entry_point(BASE_ADDR)
    .add_section(fission_loader::loader::SectionInfo {
        name: ".text".into(),
        virtual_address: BASE_ADDR,
        virtual_size: 0x1000,
        file_offset: 0,
        file_size: rx_code.len() as u64,
        is_executable: true,
        is_readable: true,
        is_writable: false,
    })
    .arch_spec("RX:LE:32:RXv1")
    .build()
    .expect("build rx_v1 binary");
    let (mut emu, _) = build_emulator_with_spec(rx_v1_bin, "RX:LE:32:RXv1", 256);
    emu.state
        .page_map
        .map_region(BASE_ADDR, 0x1000, prot::RWX, true);
    let ram = emu.state.ram_space();
    emu.state.write_space(ram, BASE_ADDR, &rx_code).unwrap();
    let sp = DATA_ADDR + 0x4000;
    emu.state
        .write_space(ram, sp, &(STOP_ADDR as u32).to_le_bytes())
        .unwrap();
    emu.write_register_u64("R0", sp).unwrap();
    let outcome = emu.run_until_pc(STOP_ADDR).expect("RXv1 run");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("R1").unwrap(), 0x37);
    assert_eq!(emu.read_register_u64("R2").unwrap(), 0);

    // 2. SH-3 BE32 (EM_SH=42, e_flags=3): verified against qemu-system-sh4eb
    let sh3_be_code: [u8; 18] = [
        0xe0, 0x00, 0xe1, 0x0a, 0xe4, 0x00, 0x30, 0x1c, 0x41, 0x10, 0x8f, 0xfc, 0x74, 0x01, 0x00,
        0x0b, 0x00, 0x09,
    ];
    let (elf, _) = make_elf32(42, true, 3, &sh3_be_code);
    let (mut emu, _) = build_emulator(elf, "sh3:BE:32:default", 256);
    emu.write_register_u64("PR", STOP_ADDR).unwrap();
    let outcome = emu.run_until_pc(STOP_ADDR).expect("SH3 BE run");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("R0").unwrap(), 0x37);
    assert_eq!(emu.read_register_u64("R1").unwrap(), 0);
    assert_eq!(emu.read_register_u64("R4").unwrap(), 0x0a);

    // 3. SH FPU sequence: mov #10,r0; mov #3,r1; lds r0,fpul; float fpul,fr0;
    //    lds r1,fpul; float fpul,fr1; fmul fr1,fr0; fadd fr1,fr0; ftrc fr0,fpul; sts fpul,r2; rts; nop
    //    Verified against qemu-system-sh4eb and qemu-system-sh4 -> R2 = 33
    let sh_fpu_be: [u8; 24] = [
        0xe0, 0x0a, 0xe1, 0x03, 0x40, 0x5a, 0xf0, 0x2d, 0x41, 0x5a, 0xf1, 0x2d, 0xf0, 0x12, 0xf0,
        0x10, 0xf0, 0x3d, 0x02, 0x5a, 0x00, 0x0b, 0x00, 0x09,
    ];
    let sh_fpu_le: [u8; 24] = [
        0x0a, 0xe0, 0x03, 0xe1, 0x5a, 0x40, 0x2d, 0xf0, 0x5a, 0x41, 0x2d, 0xf1, 0x12, 0xf0, 0x10,
        0xf0, 0x3d, 0xf0, 0x5a, 0x02, 0x0b, 0x00, 0x09, 0x00,
    ];

    let (elf, _) = make_elf32(42, true, 8, &sh_fpu_be);
    let (mut emu, _) = build_emulator(elf, "sh3e:BE:32:default", 128);
    emu.write_register_u64("PR", STOP_ADDR).unwrap();
    let outcome = emu.run_until_pc(STOP_ADDR).expect("SH3E BE run");
    assert!(
        matches!(outcome, RunOutcome::Returned),
        "sh3e:BE: {outcome:?}"
    );
    assert_eq!(emu.read_register_u64("R2").unwrap(), 33, "sh3e:BE");

    let (elf, _) = make_elf32(42, false, 8, &sh_fpu_le);
    let (mut emu, _) = build_emulator(elf, "sh3e:LE:32:default", 128);
    emu.write_register_u64("PR", STOP_ADDR).unwrap();
    let outcome = emu.run_until_pc(STOP_ADDR).expect("SH3E LE run");
    assert!(
        matches!(outcome, RunOutcome::Returned),
        "sh3e:LE: {outcome:?}"
    );
    assert_eq!(emu.read_register_u64("R2").unwrap(), 33, "sh3e:LE");

    let (elf, _) = make_elf32(42, true, 0xb, &sh_fpu_be);
    let (mut emu, _) = build_emulator(elf, "sh2e:BE:32:default", 128);
    emu.write_register_u64("PR", STOP_ADDR).unwrap();
    let outcome = emu.run_until_pc(STOP_ADDR).expect("SH2E BE run");
    assert!(
        matches!(outcome, RunOutcome::Returned),
        "sh2e:BE: {outcome:?}"
    );
    assert_eq!(emu.read_register_u64("R2").unwrap(), 33, "sh2e:BE");
}

#[test]
fn vax_lanai_xcore_sbpf_elfs_and_wasm_core_v1_match_oracles() {
    // 1) VAX LE32 (EM_VAX=75): sum 1..10 = 0x37 (`clrl r0; movl $10, r1; loop: addl2 r1, r0; sobgtr r1, loop`)
    let vax_code = [
        0xd4, 0x50, 0xd0, 0x0a, 0x51, 0xc0, 0x51, 0x50, 0xf5, 0x51, 0xfa,
    ];
    let (vax_elf, vax_entry) = make_elf32(75, false, 0, &vax_code);
    let (mut emu, _) = build_emulator(vax_elf, "VAX:LE:32:default", 256);
    let outcome = emu
        .run_until_pc(vax_entry + vax_code.len() as u64)
        .expect("VAX run");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("R0").unwrap(), 0x37);
    assert_eq!(emu.read_register_u64("R1").unwrap(), 0);

    // 2) Lanai BE32 (EM_LANAI=244): mov 10,%r6; add %r6,32,%rv; sub %rv,5,%r9; xor %r9,3,%rr1; st %rr1,[%r20]; ld [%r20],%rr2; add %rca,0,%pc; nop
    let lanai_code = [
        0x03, 0x00, 0x00, 0x0a, 0x04, 0x18, 0x00, 0x20, 0x24, 0xa0, 0x00, 0x05, 0x65, 0x24, 0x00,
        0x03, 0x95, 0x50, 0x00, 0x00, 0x85, 0xd0, 0x00, 0x00, 0x01, 0x3c, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x01,
    ];
    let (lanai_elf, _) = make_elf32(244, true, 0, &lanai_code);
    let (mut emu, _) = build_emulator(lanai_elf, "lanai:BE:32:default", 128);
    emu.write_register_u64("r20", DATA_ADDR).unwrap();
    emu.write_register_u64("rca", STOP_ADDR).unwrap();
    let outcome = emu.run_until_pc(STOP_ADDR).expect("Lanai run");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("r6").unwrap(), 10);
    assert_eq!(emu.read_register_u64("rv").unwrap(), 42);
    assert_eq!(emu.read_register_u64("r9").unwrap(), 37);
    assert_eq!(emu.read_register_u64("rr1").unwrap(), 38);
    assert_eq!(emu.read_register_u64("rr2").unwrap(), 38);

    // 3) xCORE LE32 (EM_XCORE=203 -> XS3): r0=7, r1=9 -> ldc r2,5; add r0,r0,r1; sub r0,r0,r2; shl r0,r0,2; stw/ldw; retsp 0
    let xcore_code = [
        0x85, 0x68, 0x01, 0x10, 0x02, 0x18, 0x02, 0xa0, 0x0c, 0x00, 0x4c, 0x08, 0xc0, 0x77,
    ];
    let (xcore_elf, _) = make_elf32(203, false, 0, &xcore_code);
    let (mut emu, _) = build_emulator(xcore_elf, "xCORE:LE:32:XS3", 128);
    emu.write_register_u64("r0", 7).unwrap();
    emu.write_register_u64("r1", 9).unwrap();
    emu.write_register_u64("r3", DATA_ADDR).unwrap();
    emu.write_register_u64("lr", STOP_ADDR).unwrap();
    let outcome = emu.run_until_pc(STOP_ADDR).expect("xCORE run");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("r0").unwrap(), 44);
    assert_eq!(emu.read_register_u64("r2").unwrap(), 5);
    assert_eq!(emu.read_register_u64("r4").unwrap(), 44);

    // 4) sBPF v2 LE64 (EM_SBPF=263, e_flags=2): mov64 r1,5; sub64 r1,100 -> 95; mov/hor64/stxdw/ldxdw; sdiv64 -42/7 -> -6; exit
    let sbpf_v2_code: [u8; 72] = [
        0xb7, 0x01, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, // mov64 r1, 5
        0x17, 0x01, 0x00, 0x00, 0x64, 0x00, 0x00, 0x00, // sub64 r1, 100 (= 95 in v2)
        0xb7, 0x02, 0x00, 0x00, 0x34, 0x12, 0x00, 0x00, // mov64 r2, 0x1234
        0xf7, 0x02, 0x00, 0x00, 0x20, 0x10, 0x00, 0x00, // hor64 r2, 0x1020
        0x9f, 0x2a, 0xf8, 0xff, 0x00, 0x00, 0x00, 0x00, // stxdw [r10-8], r2
        0x9c, 0xa3, 0xf8, 0xff, 0x00, 0x00, 0x00, 0x00, // ldxdw r3, [r10-8]
        0xb7, 0x00, 0x00, 0x00, 0xd6, 0xff, 0xff, 0xff, // mov64 r0, -42
        0xd6, 0x00, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00, // sdiv64 r0, 7 (= -6)
        0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // exit
    ];
    let (sbpf_elf, _) = make_elf64(263, false, 2, &sbpf_v2_code);
    let (mut emu, _) = build_emulator(sbpf_elf, "sBPF:LE:64:v2", 128);
    emu.write_register_u64("r10", DATA_ADDR + 0x4000).unwrap();
    emu.write_register_u64("RA", STOP_ADDR).unwrap();
    let outcome = emu.run_until_pc(STOP_ADDR).expect("sBPF v2 run");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("r0").unwrap(), (-6i64) as u64);
    assert_eq!(emu.read_register_u64("r1").unwrap(), 95);
    assert_eq!(emu.read_register_u64("r3").unwrap(), 0x1020_0000_1234);

    // 5) WebAssembly core v1 loaded via WasmLoader: f(a, b) = (a + b) - (a ^ b)
    let wasm_bytes: Vec<u8> = vec![
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // magic + v1
        0x01, 0x07, 0x01, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f, // type: (i32, i32) -> i32
        0x03, 0x02, 0x01, 0x00, // func 0 -> type 0
        0x07, 0x05, 0x01, 0x01, b'f', 0x00, 0x00, // export "f" -> func 0
        0x0a, 0x0f, 0x01, 0x0d, 0x00, // code: 1 body, 13 bytes, 0 locals
        0x20, 0x00, 0x20, 0x01, 0x6a, // local.get 0, local.get 1, i32.add
        0x20, 0x00, 0x20, 0x01, 0x73, // local.get 0, local.get 1, i32.xor
        0x6b, 0x0b, // i32.sub, end
    ];
    let mut emu = build_wasm_emulator(wasm_bytes, "Wasm:LE:32:default", 64);
    emu.pc = emu
        .binary
        .inner()
        .functions
        .iter()
        .find(|f| f.name == "f")
        .expect("exported function f")
        .address;
    // f(25, 11) = (25 + 11) - (25 ^ 11) = 36 - 18 = 18
    // Wasm argument/result slots (`a0=0x100000`, `a1=0x100010`, `ri0=0x1000`) are 16-byte slots whose i32 value sits in the low 4 bytes.
    let reg_sp = emu.state.register_space();
    emu.state
        .write_space(reg_sp, 0x10_0000, &25u32.to_le_bytes())
        .unwrap();
    emu.state
        .write_space(reg_sp, 0x10_0010, &11u32.to_le_bytes())
        .unwrap();
    let outcome = emu.run_until_pc(0).expect("Wasm run");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    let ri0_bytes = emu.state.read_space(reg_sp, 0x1000, 4).unwrap();
    assert_eq!(u32::from_le_bytes(ri0_bytes.try_into().unwrap()), 18);
}

/// A PE image's emulator: the loader must select `expected_lang_id`. The
/// caller maps the pages it runs from.
fn build_pe_emulator(pe_bytes: Vec<u8>, expected_lang_id: &str, max_inst: u64) -> Emulator {
    let binary = LoadedBinary::from_bytes(pe_bytes, "oracle.efi".into()).expect("load PE");
    let load_spec = binary.load_spec().expect("PE load_spec").clone();
    assert_eq!(load_spec.pair.language_id.as_str(), expected_lang_id);
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
        .expect("PE frontends")
        .into_iter()
        .next()
        .expect("PE frontend");
    let arch = ArchInfo::from_language_id(expected_lang_id, Some(&binary)).expect("PE ArchInfo");
    Emulator::new(
        MachineState::new(),
        binary,
        sleigh,
        arch,
        Box::new(LinuxEnv::new()),
    )
    .expect("PE emulator")
    .with_max_inst(Some(max_inst))
}

/// An RL78 ELF's emulator. RL78's SP (0xFFFF8) and bank-0 registers
/// (0xFFEF8..0xFFEFF) live in RAM, so the top 64 KiB of its 20-bit space is
/// mapped before the image is applied.
fn build_rl78_emulator(elf_bytes: Vec<u8>, expected_lang_id: &str, max_inst: u64) -> Emulator {
    let binary = LoadedBinary::from_bytes(elf_bytes, "rl78.elf".into()).expect("load RL78 ELF");
    let load_spec = binary.load_spec().expect("RL78 load_spec").clone();
    assert_eq!(load_spec.pair.language_id.as_str(), expected_lang_id);
    let mut state = MachineState::new();
    let info =
        fission_emulator::os::linux::loader::load_elf(&mut state, &binary).expect("load_elf RL78");
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
        .expect("RL78 frontends")
        .into_iter()
        .next()
        .expect("RL78 frontend");
    let arch = ArchInfo::from_language_id(expected_lang_id, Some(&binary)).expect("RL78 ArchInfo");
    let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(LinuxEnv::new()))
        .expect("RL78 emulator")
        .with_max_inst(Some(max_inst));
    emu.state
        .page_map
        .map_region(0x000f_0000, 0x1_0000, prot::RW, true);
    emu.apply_linux_image(info).expect("apply_linux_image RL78");
    emu
}

fn make_pe64_ebc(code: &[u8]) -> (Vec<u8>, u64) {
    let mut out = vec![0u8; 0x400];
    // DOS header
    out[0..2].copy_from_slice(b"MZ");
    out[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes()); // e_lfanew = 0x40
    // NT signature + COFF header (20 bytes @ 0x44)
    out[0x40..0x44].copy_from_slice(b"PE\0\0");
    out[0x44..0x46].copy_from_slice(&0x0EBCu16.to_le_bytes()); // IMAGE_FILE_MACHINE_EBC
    out[0x46..0x48].copy_from_slice(&1u16.to_le_bytes()); // NumberOfSections = 1
    out[0x54..0x56].copy_from_slice(&0xF0u16.to_le_bytes()); // SizeOfOptionalHeader = 240
    out[0x56..0x58].copy_from_slice(&0x0022u16.to_le_bytes()); // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE
    // Optional header PE32+ (@ 0x58, 240 bytes)
    out[0x58..0x5a].copy_from_slice(&0x020Bu16.to_le_bytes()); // Magic = PE32+
    out[0x68..0x6c].copy_from_slice(&0x1000u32.to_le_bytes()); // AddressOfEntryPoint
    out[0x70..0x78].copy_from_slice(&BASE_ADDR.to_le_bytes()); // ImageBase
    out[0x78..0x7c].copy_from_slice(&0x1000u32.to_le_bytes()); // SectionAlignment
    out[0x7c..0x80].copy_from_slice(&0x200u32.to_le_bytes()); // FileAlignment
    out[0x90..0x94].copy_from_slice(&0x2000u32.to_le_bytes()); // SizeOfImage
    out[0x94..0x98].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfHeaders
    out[0x9c..0x9e].copy_from_slice(&10u16.to_le_bytes()); // Subsystem = EFI_APPLICATION
    out[0xc4..0xc8].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes
    // Section header .text (@ 0x148)
    out[0x148..0x150].copy_from_slice(b".text\0\0\0");
    out[0x150..0x154].copy_from_slice(&(code.len() as u32).to_le_bytes()); // VirtualSize
    out[0x154..0x158].copy_from_slice(&0x1000u32.to_le_bytes()); // VirtualAddress
    out[0x158..0x15c].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfRawData
    out[0x15c..0x160].copy_from_slice(&0x200u32.to_le_bytes()); // PointerToRawData
    out[0x16c..0x170].copy_from_slice(&0x6000_0020u32.to_le_bytes()); // CODE | EXECUTE | READ
    out[0x200..0x200 + code.len()].copy_from_slice(code);
    (out, BASE_ADDR + 0x1000)
}

fn make_pe32_machine(machine: u16, code: &[u8]) -> (Vec<u8>, u64) {
    let mut out = vec![0u8; 0x400];
    // DOS header
    out[0..2].copy_from_slice(b"MZ");
    out[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes()); // e_lfanew = 0x40
    // NT signature + COFF header (20 bytes @ 0x44)
    out[0x40..0x44].copy_from_slice(b"PE\0\0");
    out[0x44..0x46].copy_from_slice(&machine.to_le_bytes());
    out[0x46..0x48].copy_from_slice(&1u16.to_le_bytes()); // NumberOfSections = 1
    out[0x54..0x56].copy_from_slice(&0xE0u16.to_le_bytes()); // SizeOfOptionalHeader = 224
    out[0x56..0x58].copy_from_slice(&0x0102u16.to_le_bytes()); // EXECUTABLE_IMAGE | 32BIT_MACHINE
    // Optional header PE32 (@ 0x58, 224 bytes)
    out[0x58..0x5a].copy_from_slice(&0x010Bu16.to_le_bytes()); // Magic = PE32
    out[0x68..0x6c].copy_from_slice(&0x1000u32.to_le_bytes()); // AddressOfEntryPoint
    out[0x74..0x78].copy_from_slice(&(BASE_ADDR as u32).to_le_bytes()); // ImageBase
    out[0x78..0x7c].copy_from_slice(&0x1000u32.to_le_bytes()); // SectionAlignment
    out[0x7c..0x80].copy_from_slice(&0x200u32.to_le_bytes()); // FileAlignment
    out[0x90..0x94].copy_from_slice(&0x2000u32.to_le_bytes()); // SizeOfImage
    out[0x94..0x98].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfHeaders
    out[0x9c..0x9e].copy_from_slice(&10u16.to_le_bytes()); // Subsystem
    out[0xb4..0xb8].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes
    // Section header .text (@ 0x138 = 0x58 + 224)
    out[0x138..0x140].copy_from_slice(b".text\0\0\0");
    out[0x140..0x144].copy_from_slice(&(code.len() as u32).to_le_bytes()); // VirtualSize
    out[0x144..0x148].copy_from_slice(&0x1000u32.to_le_bytes()); // VirtualAddress
    out[0x148..0x14c].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfRawData
    out[0x14c..0x150].copy_from_slice(&0x200u32.to_le_bytes()); // PointerToRawData
    out[0x15c..0x160].copy_from_slice(&0x6000_0020u32.to_le_bytes()); // CODE | EXECUTE | READ
    out[0x200..0x200 + code.len()].copy_from_slice(code);
    (out, BASE_ADDR + 0x1000)
}

fn make_pe32_ebc(code: &[u8]) -> (Vec<u8>, u64) {
    make_pe32_machine(0x0EBC, code)
}

fn build_raw_emulator(code: &[u8], expected_lang_id: &str, max_inst: u64) -> Emulator {
    build_raw_emulator_at(code, expected_lang_id, 0x1000, max_inst)
}

/// Raw bytes have no container opinion; their language is always supplied
/// explicitly, matching the CLI's `--language` navigation path.
fn build_raw_emulator_at(
    code: &[u8],
    expected_lang_id: &str,
    entry: u64,
    max_inst: u64,
) -> Emulator {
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
        virtual_size: 0x1000,
        file_offset: 0,
        file_size: code.len() as u64,
        is_executable: true,
        is_readable: true,
        is_writable: false,
    })
    .arch_spec(expected_lang_id)
    .build()
    .expect("build raw binary");
    let load_spec = binary.load_spec().expect("raw load_spec").clone();
    assert_eq!(load_spec.pair.language_id.as_str(), expected_lang_id);
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
        .expect("raw frontends")
        .into_iter()
        .next()
        .expect("raw frontend");
    let arch = ArchInfo::from_language_id(expected_lang_id, Some(&binary)).expect("raw ArchInfo");
    let mut emu = Emulator::new(
        MachineState::new(),
        binary,
        sleigh,
        arch,
        Box::new(LinuxEnv::new()),
    )
    .expect("raw emulator")
    .with_max_inst(Some(max_inst));
    let ram = emu.state.ram_space();
    emu.state
        .page_map
        .map_region(entry & !0xfff, 0x1000, prot::RWX, true);
    emu.state.write_space(ram, entry, code).unwrap();
    emu.pc = entry;
    emu
}

/// Build a LoadedBinary with the language id forced by the caller.
///
/// This exercises explicit language selection (`--language` / language-id
/// override), NOT loader auto-selection through `.opinion`/`.ldefs`. Use it
/// only for executable entries that have no automatic selection path
/// (compiler-spec variants, explicit-only architecture revisions, or raw
/// bytecode blobs). Entries with an opinion should be built as real ELF/PE
/// bytes with `make_elf32`/`make_elf64`/`make_pe*` so the loader is tested too.
fn make_forced_language_binary(
    name: &str,
    is_64bit: bool,
    code: &[u8],
    lang_id: &str,
) -> LoadedBinary {
    fission_loader::loader::LoadedBinaryBuilder::new(
        name.into(),
        fission_loader::loader::DataBuffer::Heap(code.to_vec()),
    )
    .format("ELF")
    .is_64bit(is_64bit)
    .image_base(BASE_ADDR)
    .entry_point(BASE_ADDR)
    .add_section(fission_loader::loader::SectionInfo {
        name: ".text".into(),
        virtual_address: BASE_ADDR,
        virtual_size: 0x1000,
        file_offset: 0,
        file_size: code.len() as u64,
        is_executable: true,
        is_readable: true,
        is_writable: false,
    })
    .arch_spec(lang_id)
    .build()
    .expect("build spec ELF binary")
}

#[test]
fn wave3_pe_ebc_and_elf_architectures_match_oracles() {
    // 1. PE32+ EFI Byte Code (Machine = 0x0EBC)
    // MOVIqw R1,10; MOVIqw R2,32; MOVIqw R3,5; MOVIqw R5,3; MOVIqw R6,2;
    // ADD64 R1,R2 (42); SUB64 R1,R3 (37); XOR64 R1,R5 (38); SHL64 R1,R6 (152=0x98);
    // MOVqw [R4],R1; MOVqw R7,[R4]; RET
    let ebc_code: [u8; 34] = [
        0x77, 0x31, 0x0a, 0x00, 0x77, 0x32, 0x20, 0x00, 0x77, 0x33, 0x05, 0x00, 0x77, 0x35, 0x03,
        0x00, 0x77, 0x36, 0x02, 0x00, 0x4c, 0x21, 0x4d, 0x31, 0x56, 0x51, 0x57, 0x61, 0x20, 0x1c,
        0x20, 0xc7, 0x04, 0x00,
    ];
    let (pe_bytes, entry) = make_pe64_ebc(&ebc_code);
    let mut emu = build_pe_emulator(pe_bytes, "EBC:LE:64:default", 64);
    let ram = emu.state.ram_space();
    emu.state
        .page_map
        .map_region(BASE_ADDR + 0x1000, 0x1000, prot::RWX, true);
    emu.state
        .page_map
        .map_region(DATA_ADDR, 0x1_0000, prot::RW, true);
    emu.state
        .page_map
        .map_region(STOP_ADDR & !0xfff, 0x1000, prot::RX, true);
    emu.state.write_space(ram, entry, &ebc_code).unwrap();
    emu.state
        .write_space(ram, DATA_ADDR + 0x8000, &STOP_ADDR.to_le_bytes())
        .unwrap();
    emu.pc = entry;
    emu.write_register_u64("R0", DATA_ADDR + 0x8000).unwrap();
    emu.write_register_u64("R4", DATA_ADDR).unwrap();
    let outcome = emu.run_until_pc(STOP_ADDR).expect("EBC run");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("R7").unwrap(), 152);
    assert_eq!(
        u64::from_le_bytes(
            emu.state
                .read_space(ram, DATA_ADDR, 8)
                .unwrap()
                .try_into()
                .unwrap()
        ),
        152
    );

    // 2. AMDGPU ELF64 (EM_AMDGPU=224, EF_AMDGPU_MACH 0x33 -> AMDGPU:LE:64:GFX10)
    let amdgpu_code: [u8; 48] = [
        0x8a, 0x03, 0x80, 0xbe, 0xa0, 0x03, 0x81, 0xbe, 0x00, 0x01, 0x02, 0x80, 0x02, 0x85, 0x82,
        0x80, 0x02, 0x83, 0x02, 0x89, 0x02, 0x82, 0x03, 0x8f, 0x80, 0x03, 0x84, 0xbe, 0x85, 0x03,
        0x85, 0xbe, 0x04, 0x05, 0x04, 0x80, 0x05, 0x81, 0x85, 0x80, 0x05, 0x80, 0x02, 0xbf, 0xfc,
        0xff, 0x85, 0xbf,
    ];
    let (elf, entry) = make_elf64(224, false, 0x33, &amdgpu_code);
    let (mut emu, _) = build_emulator(elf, "AMDGPU:LE:64:GFX10", 64);
    let outcome = emu
        .run_until_pc(entry + amdgpu_code.len() as u64)
        .expect("AMDGPU run");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("s3").unwrap(), 152);
    assert_eq!(emu.read_register_u64("s4").unwrap(), 15);
    assert_eq!(emu.read_register_u64("s5").unwrap(), 0);

    // 3. Synopsys ARC was here (ARCv2 LE, ARCompact BE). ARC stays
    // compile-only: its Unlace snapshot records no provenance (no licence of
    // its own, no NOTICE section, no README statement), so it is not
    // selected and its ELF does not load. PR #1954 has the removed case.

    // 4. CSKY: ABIv2 LE (e_flags=0x2000_0000) & ABIv1 BE (e_flags=0x1000_0000)
    let csky_v2: Vec<u8> = [
        0x300Au16, 0x3120, 0x6004, 0x3205, 0x600A, 0x3203, 0x6C09, 0x4002, 0xB300, 0x9380, 0x3500,
        0x3605, 0x6158, 0x3201, 0x618A, 0x3E40, 0x0BFC,
    ]
    .into_iter()
    .flat_map(|h| h.to_le_bytes())
    .collect();
    let (elf, entry) = make_elf32(252, false, 0x2000_0000, &csky_v2);
    let (mut emu, _) = build_emulator(elf, "CSKY:LE:32:v2", 128);
    emu.write_register_u64("r3", DATA_ADDR).unwrap();
    let outcome = emu
        .run_until_pc(entry + csky_v2.len() as u64)
        .expect("CSKY v2 run");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("r4").unwrap(), 152);
    assert_eq!(emu.read_register_u64("r5").unwrap(), 15);

    let csky_v1_be: Vec<u8> = [
        0x60A0u16, 0x6201, 0x1C10, 0x2440, 0x6032, 0x1720, 0x3C20, 0x9003, 0x8403, 0x6005, 0x6056,
        0x6007, 0x1C65, 0x2406, 0x0F76, 0xE7FC,
    ]
    .into_iter()
    .flat_map(|h| h.to_be_bytes())
    .collect();
    let (elf, entry) = make_elf32(252, true, 0x1000_0000, &csky_v1_be);
    let (mut emu, _) = build_emulator(elf, "CSKY:BE:32:v1", 128);
    emu.write_register_u64("r3", DATA_ADDR).unwrap();
    let outcome = emu
        .run_until_pc(entry + csky_v1_be.len() as u64)
        .expect("CSKY v1 BE run");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("r4").unwrap(), 152);
    assert_eq!(emu.read_register_u64("r5").unwrap(), 15);

    // 5. Blackfin LE32 (EM_BLACKFIN = 106)
    let bfin_code: Vec<u8> = [
        0x6050u16, 0x6101, 0x5008, 0x602A, 0x5210, 0x601B, 0x5818, 0x4F10, 0x9310, 0x9111, 0x6005,
        0x602E, 0x600F, 0x516E, 0x53BE, 0x0C06, 0x13FD,
    ]
    .into_iter()
    .flat_map(|h| h.to_le_bytes())
    .collect();
    let (elf, entry) = make_elf32(106, false, 0, &bfin_code);
    let (mut emu, _) = build_emulator(elf, "Blackfin:LE:32:default", 128);
    emu.write_register_u64("P2", DATA_ADDR).unwrap();
    let outcome = emu
        .run_until_pc(entry + bfin_code.len() as u64)
        .expect("Blackfin run");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("R1").unwrap(), 152);
    assert_eq!(emu.read_register_u64("R5").unwrap(), 15);

    // 6. RL78 LE16 (EM_RL78 = 197): 20-bit address space, SP (0xFFFF8) & bank0 GPRs (0xFFEF8..0xFFEFF) live in RAM
    let rl78_loop: [u8; 11] = [
        0x30, 0x00, 0x00, 0x53, 0x00, 0x52, 0x05, 0x03, 0x92, 0xDF, 0xFB,
    ];
    let (elf, entry) = make_elf32_at(197, false, 0, 0x1000, &rl78_loop);
    let mut emu = build_rl78_emulator(elf, "RL78:LE:16:default", 64);
    let ram = emu.state.ram_space();
    let outcome = emu
        .run_until_pc(entry + rl78_loop.len() as u64)
        .expect("RL78 run");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(
        u16::from_le_bytes(
            emu.state
                .read_space(ram, 0xFFEF8, 2)
                .unwrap()
                .try_into()
                .unwrap()
        ),
        15
    );

    // 7. TI PRU LE32 (EM_TI_PRU = 144)
    let pru_code: Vec<u8> = [
        0x2400_0AE0u32,
        0x2400_20E1,
        0x00E1_E0E0,
        0x2400_05E2,
        0x04E2_E0E0,
        0x2400_03E2,
        0x14E2_E0E0,
        0x0902_E0E0,
        0x2400_00E5,
        0x2400_05E6,
        0x00E6_E5E5,
        0x0501_E6E6,
        0x6F00_E6FE,
    ]
    .into_iter()
    .flat_map(|w| w.to_le_bytes())
    .collect();
    let (elf, entry) = make_elf32(144, false, 0, &pru_code);
    let (mut emu, _) = build_emulator(elf, "PRU:LE:32:v4", 128);
    let outcome = emu
        .run_until_pc(entry + pru_code.len() as u64)
        .expect("PRU run");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("r0").unwrap(), 152);
    assert_eq!(emu.read_register_u64("r5").unwrap(), 15);

    // 8. Renesas M32R BE32 (EM_M32R = 88)
    let m32r_code: [u8; 36] = [
        0x60, 0x0a, 0x61, 0x20, 0x00, 0xa1, 0x62, 0x05, 0x00, 0x22, 0x62, 0x03, 0x00, 0xd2, 0x50,
        0x42, 0x20, 0x43, 0x24, 0xc3, 0x65, 0x00, 0x66, 0x05, 0x62, 0x01, 0x70, 0x00, 0x05, 0xa6,
        0x06, 0x22, 0xb0, 0x96, 0xff, 0xff,
    ];
    let (elf, entry) = make_elf32(88, true, 0, &m32r_code);
    let (mut emu, _) = build_emulator(elf, "M32R:BE:32:default", 128);
    emu.write_register_u64("r3", DATA_ADDR).unwrap();
    let outcome = emu
        .run_until_pc(entry + m32r_code.len() as u64)
        .expect("M32R run");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("r4").unwrap(), 152);
    assert_eq!(emu.read_register_u64("r5").unwrap(), 15);

    // 9. Cell SPU BE32 (EM_SPU = 23 -> SPU:BE:32:default)
    let spu_code: Vec<u8> = [
        0x4080_0503u32,
        0x4080_1004,
        0x1801_0183,
        0x4080_0284,
        0x0800_C203,
        0x4080_0184,
        0x4821_0183,
        0x4080_0104,
        0x0B61_0183,
        0x2400_0283,
        0x3400_0286,
        0x4080_0007,
        0x4080_0288,
        0x4080_0089,
        0x1802_0387,
        0x0802_0488,
        0x217F_FF08,
        0x3500_0000, // bi $lr
    ]
    .into_iter()
    .flat_map(|w| w.to_be_bytes())
    .collect();
    let (elf, _entry) = make_elf32_at(23, true, 0, 0x1000, &spu_code);
    let (mut emu, _) = build_emulator(elf, "SPU:BE:32:default", 128);
    // Cell SPU Local Store addresses mask to 256 KiB (`ea & 0x3fffc`).
    emu.state
        .page_map
        .map_region(0x0002_0000, 0x1000, prot::RW, true);
    emu.state
        .page_map
        .map_region(0x0000_f000, 0x1000, prot::RX, true);
    emu.write_register_u64("r5_w0", 0x0002_0000).unwrap();
    emu.write_register_u64("lr_w0", 0x0000_f000).unwrap();
    let outcome = emu.run_until_pc(0x0000_f000).expect("CellSPU run");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("r6_w0").unwrap(), 152);
    assert_eq!(emu.read_register_u64("r7_w0").unwrap(), 15);
}

#[test]
fn wave4_promoted_variants_and_mmix_match_oracles() {
    // 1. Renesas RXv2 (EM_RX=173, e_flags=0x100 -> RX:LE:32:RXv2): verified against qemu-system-rx -cpu rx62n
    let rx_code = [
        0x66, 0x01, 0x66, 0xa2, 0x4b, 0x21, 0x60, 0x12, 0x61, 0x02, 0x21, 0xfa, 0x02,
    ];
    let (elf, _) = make_elf32(173, false, 0x100, &rx_code);
    let (mut emu, _) = build_emulator(elf, "RX:LE:32:RXv2", 256);
    let sp = DATA_ADDR + 0x4000;
    let ram = emu.state.ram_space();
    emu.state
        .write_space(ram, sp, &(STOP_ADDR as u32).to_le_bytes())
        .unwrap();
    emu.write_register_u64("R0", sp).unwrap();
    let outcome = emu.run_until_pc(STOP_ADDR).expect("RXv2 run");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("R1").unwrap(), 0x37);
    assert_eq!(emu.read_register_u64("R2").unwrap(), 0);

    // 2. SH4ALDSP BE32 & LE32 (EM_SH=42, e_flags=6): verified against qemu-system-sh4eb / qemu-system-sh4
    let sh_be_code: [u8; 18] = [
        0xe0, 0x00, 0xe1, 0x0a, 0xe4, 0x00, 0x30, 0x1c, 0x41, 0x10, 0x8f, 0xfc, 0x74, 0x01, 0x00,
        0x0b, 0x00, 0x09,
    ];
    let (elf, _) = make_elf32(42, true, 6, &sh_be_code);
    let (mut emu, _) = build_emulator(elf, "SH4ALDSP:BE:32:default", 256);
    emu.write_register_u64("PR", STOP_ADDR).unwrap();
    let outcome = emu.run_until_pc(STOP_ADDR).expect("SH4ALDSP BE run");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("R0").unwrap(), 0x37);
    assert_eq!(emu.read_register_u64("R1").unwrap(), 0);
    assert_eq!(emu.read_register_u64("R4").unwrap(), 0x0a);

    let sh_le_code: [u8; 18] = [
        0x00, 0xe0, 0x0a, 0xe1, 0x00, 0xe4, 0x1c, 0x30, 0x10, 0x41, 0xfc, 0x8f, 0x01, 0x74, 0x0b,
        0x00, 0x09, 0x00,
    ];
    let (elf, _) = make_elf32(42, false, 6, &sh_le_code);
    let (mut emu, _) = build_emulator(elf, "SH4ALDSP:LE:32:default", 256);
    emu.write_register_u64("PR", STOP_ADDR).unwrap();
    let outcome = emu.run_until_pc(STOP_ADDR).expect("SH4ALDSP LE run");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("R0").unwrap(), 0x37);
    assert_eq!(emu.read_register_u64("R1").unwrap(), 0);
    assert_eq!(emu.read_register_u64("R4").unwrap(), 0x0a);

    // 3. sBPF v1 LE64 (EM_SBPF=263, e_flags=0): verified via llvm-mc -triple=bpfel
    // mov64 r1,5; sub64 r1,100 -> -95; lddw r2,0x102000001234; stxdw [r10-8],r2; ldxdw r3,[r10-8]; mov64 r0,-42; exit
    let sbpf_v1_code: [u8; 64] = [
        0xb7, 0x01, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, // mov64 r1, 5
        0x17, 0x01, 0x00, 0x00, 0x64, 0x00, 0x00, 0x00, // sub64 r1, 100 (= -95 in v1)
        0x18, 0x02, 0x00, 0x00, 0x34, 0x12, 0x00, 0x00, // lddw lo
        0x00, 0x00, 0x00, 0x00, 0x20, 0x10, 0x00, 0x00, // lddw hi -> 0x102000001234
        0x7b, 0x2a, 0xf8, 0xff, 0x00, 0x00, 0x00, 0x00, // stxdw [r10-8], r2
        0x79, 0xa3, 0xf8, 0xff, 0x00, 0x00, 0x00, 0x00, // ldxdw r3, [r10-8]
        0xb7, 0x00, 0x00, 0x00, 0xd6, 0xff, 0xff, 0xff, // mov64 r0, -42
        0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // exit
    ];
    let (sbpf_elf, _) = make_elf64(263, false, 0, &sbpf_v1_code);
    let (mut emu, _) = build_emulator(sbpf_elf, "sBPF:LE:64:v1", 128);
    emu.write_register_u64("r10", DATA_ADDR + 0x4000).unwrap();
    emu.write_register_u64("RA", STOP_ADDR).unwrap();
    let outcome = emu.run_until_pc(STOP_ADDR).expect("sBPF v1 run");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("r0").unwrap(), (-42i64) as u64);
    assert_eq!(emu.read_register_u64("r1").unwrap(), (-95i64) as u64);
    assert_eq!(emu.read_register_u64("r3").unwrap(), 0x1020_0000_1234);

    // 4. PE32 EFI Byte Code (Machine = 0x0EBC -> EBC:LE:32:default)
    let ebc_code: [u8; 34] = [
        0x77, 0x31, 0x0a, 0x00, 0x77, 0x32, 0x20, 0x00, 0x77, 0x33, 0x05, 0x00, 0x77, 0x35, 0x03,
        0x00, 0x77, 0x36, 0x02, 0x00, 0x4c, 0x21, 0x4d, 0x31, 0x56, 0x51, 0x57, 0x61, 0x20, 0x1c,
        0x20, 0xc7, 0x04, 0x00,
    ];
    let (pe32_bytes, entry) = make_pe32_ebc(&ebc_code);
    let mut emu = build_pe_emulator(pe32_bytes, "EBC:LE:32:default", 64);
    let ram = emu.state.ram_space();
    emu.state
        .page_map
        .map_region(BASE_ADDR + 0x1000, 0x1000, prot::RWX, true);
    emu.state
        .page_map
        .map_region(DATA_ADDR, 0x1_0000, prot::RW, true);
    emu.state
        .page_map
        .map_region(STOP_ADDR & !0xfff, 0x1000, prot::RX, true);
    emu.state.write_space(ram, entry, &ebc_code).unwrap();
    emu.state
        .write_space(ram, DATA_ADDR + 0x8000, &STOP_ADDR.to_le_bytes())
        .unwrap();
    emu.pc = entry;
    emu.write_register_u64("R0", DATA_ADDR + 0x8000).unwrap();
    emu.write_register_u64("R4", DATA_ADDR).unwrap();
    let outcome = emu.run_until_pc(STOP_ADDR).expect("EBC32 run");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("R7").unwrap(), 152);
    assert_eq!(
        u64::from_le_bytes(
            emu.state
                .read_space(ram, DATA_ADDR, 8)
                .unwrap()
                .try_into()
                .unwrap()
        ),
        152
    );

    // 5. RL78 S2 LE16 (EM_RL78=197, e_flags=4)
    let rl78_loop: [u8; 11] = [
        0x30, 0x00, 0x00, 0x53, 0x00, 0x52, 0x05, 0x03, 0x92, 0xDF, 0xFB,
    ];
    let (elf, entry) = make_elf32_at(197, false, 4, 0x1000, &rl78_loop);
    let mut emu = build_rl78_emulator(elf, "RL78:LE:16:S2", 64);
    let ram = emu.state.ram_space();
    let outcome = emu
        .run_until_pc(entry + rl78_loop.len() as u64)
        .expect("RL78 S2 run");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(
        u16::from_le_bytes(
            emu.state
                .read_space(ram, 0xFFEF8, 2)
                .unwrap()
                .try_into()
                .unwrap()
        ),
        15
    );

    // 6. MicroBlaze LE32 (EM_MICROBLAZE=189, little endian): arithmetic + LE memory verification
    let mb_le_code: Vec<u8> = [
        0x3060_1234u32,
        0x3080_fff9,
        0x00a3_2000,
        0xb60f_0008,
        0x8000_0000,
    ]
    .into_iter()
    .flat_map(|w| w.to_le_bytes())
    .collect();
    let (elf, _) = make_elf32(189, false, 0, &mb_le_code);
    let (mut emu, _) = build_emulator(elf, "MicroBlaze:LE:32:default", 128);
    emu.set_call_frame(&[], STOP_ADDR).unwrap();
    let outcome = emu.run_until_pc(STOP_ADDR).expect("MicroBlaze LE32 arith");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("r5").unwrap(), 0x122d);

    let mb_le_mem: Vec<u8> = [
        0xf8a6_0000u32,
        0xe066_0000,
        0xe486_0002,
        0xb60f_0008,
        0x8000_0000,
    ]
    .into_iter()
    .flat_map(|w| w.to_le_bytes())
    .collect();
    let (elf, _) = make_elf32(189, false, 0, &mb_le_mem);
    let (mut emu, _) = build_emulator(elf, "MicroBlaze:LE:32:default", 64);
    emu.write_register_u64("r5", 0x1122_3344).unwrap();
    emu.write_register_u64("r6", DATA_ADDR).unwrap();
    emu.set_call_frame(&[], STOP_ADDR).unwrap();
    let outcome = emu.run_until_pc(STOP_ADDR).expect("MicroBlaze LE32 mem");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    let ram = emu.state.ram_space();
    assert_eq!(
        emu.state.read_space(ram, DATA_ADDR, 4).unwrap(),
        [0x44, 0x33, 0x22, 0x11]
    );
    assert_eq!(emu.read_register_u64("r3").unwrap(), 0x44);
    assert_eq!(emu.read_register_u64("r4").unwrap(), 0x1122);

    // 7. Nios II BE32 (EM_ALTERA_NIOS2=113, big endian): sum 1..10 = 0x37, cmplt r8=1, cmpltu r9=0
    let n2_be_words: [u32; 10] = [
        0x0180_0004,
        0x0100_0284,
        0x01ff_fec4,
        0x3910_803a,
        0x3913_803a,
        0x310d_883a,
        0x213f_ffc4,
        0x203f_fd1e,
        0x0001_883a,
        0x0001_883a,
    ];
    let n2_be_code: Vec<u8> = n2_be_words
        .into_iter()
        .flat_map(|w| w.to_be_bytes())
        .collect();
    let (elf, entry) = make_elf32(113, true, 0, &n2_be_code);
    let (mut emu, _) = build_emulator(elf, "nios2:BE:32:R1", 256);
    let stop_pc = entry + 32;
    let outcome = emu.run_until_pc(stop_pc).expect("NiosII BE32 run");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("r6").unwrap(), 0x37);
    assert_eq!(emu.read_register_u64("r4").unwrap(), 0);
    assert_eq!(emu.read_register_u64("r8").unwrap(), 1);
    assert_eq!(emu.read_register_u64("r9").unwrap(), 0);

    // 8. Knuth MMIX BE64 (EM_MMIX=80): SETL/ADD/SUB/XOR/SL/STOU/LDOU + PBNZ loop + POP 0,0
    let mmix_code: [u8; 56] = [
        0xe3, 0x20, 0x00, 0x0a, // SETL $32, 10
        0xe3, 0x21, 0x00, 0x20, // SETL $33, 32
        0x20, 0x20, 0x20, 0x21, // ADD  $32, $32, $33 (42)
        0x25, 0x20, 0x20, 0x05, // SUB  $32, $32, 5  (37)
        0xc7, 0x20, 0x20, 0x03, // XOR  $32, $32, 3  (38)
        0x39, 0x20, 0x20, 0x02, // SL   $32, $32, 2  (152)
        0xaf, 0x20, 0x22, 0x00, // STOU $32, $34, 0
        0x8f, 0x25, 0x22, 0x00, // LDOU $37, $34, 0  (152)
        0xe3, 0x23, 0x00, 0x00, // SETL $35, 0
        0xe3, 0x24, 0x00, 0x05, // SETL $36, 5
        0x20, 0x23, 0x23, 0x24, // loop: ADD $35, $35, $36
        0x25, 0x24, 0x24, 0x01, // SUB  $36, $36, 1
        0x5b, 0x24, 0xff, 0xfe, // PBNZ $36, loop
        0xf8, 0x00, 0x00, 0x00, // POP  0, 0
    ];
    let (elf, _) = make_elf64(80, true, 0, &mmix_code);
    let (mut emu, _) = build_emulator(elf, "MMIX:BE:64:default", 128);
    emu.write_register_u64("r34", DATA_ADDR).unwrap();
    emu.write_register_u64("rJ", STOP_ADDR).unwrap();
    let outcome = emu.run_until_pc(STOP_ADDR).expect("MMIX run");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    let ram = emu.state.ram_space();
    assert_eq!(emu.read_register_u64("r32").unwrap(), 152);
    assert_eq!(emu.read_register_u64("r37").unwrap(), 152);
    assert_eq!(emu.read_register_u64("r35").unwrap(), 15);
    assert_eq!(emu.read_register_u64("r36").unwrap(), 0);
    assert_eq!(
        u64::from_be_bytes(
            emu.state
                .read_space(ram, DATA_ADDR, 8)
                .unwrap()
                .try_into()
                .unwrap()
        ),
        152
    );
}

fn assert_amdgpu_oracle(mut emu: Emulator, stop_pc: u64, label: &str) {
    let outcome = emu.run_until_pc(stop_pc).expect(label);
    assert!(
        matches!(outcome, RunOutcome::Returned),
        "{label}: {outcome:?}"
    );
    assert_eq!(emu.read_register_u64("s3").unwrap(), 152, "{label}");
    assert_eq!(emu.read_register_u64("s4").unwrap(), 15, "{label}");
    assert_eq!(emu.read_register_u64("s5").unwrap(), 0, "{label}");
}

fn assert_csky_oracle(mut emu: Emulator, stop_pc: u64, label: &str) {
    emu.write_register_u64("r3", DATA_ADDR).unwrap();
    let outcome = emu.run_until_pc(stop_pc).expect(label);
    assert!(
        matches!(outcome, RunOutcome::Returned),
        "{label}: {outcome:?}"
    );
    assert_eq!(emu.read_register_u64("r4").unwrap(), 152, "{label}");
    assert_eq!(emu.read_register_u64("r5").unwrap(), 15, "{label}");
}

#[test]
fn wave4_amdgpu_and_csky_variants_match_llvm_and_specs() {
    // 1. AMDGPU ELF64 variants: encodings verified via `llvm-mc -triple=amdgcn-amd-amdhsa -filetype=obj | llvm-objdump -d`
    let gfx9_code: [u8; 48] = [
        0x8a, 0x00, 0x80, 0xbe, 0xa0, 0x00, 0x81, 0xbe, 0x00, 0x01, 0x02, 0x80, 0x02, 0x85, 0x82,
        0x80, 0x02, 0x83, 0x03, 0x88, 0x03, 0x82, 0x03, 0x8e, 0x80, 0x00, 0x84, 0xbe, 0x85, 0x00,
        0x85, 0xbe, 0x04, 0x05, 0x04, 0x80, 0x05, 0x81, 0x85, 0x80, 0x05, 0x80, 0x07, 0xbf, 0xfc,
        0xff, 0x85, 0xbf,
    ];
    let gfx10_code: [u8; 48] = [
        0x8a, 0x03, 0x80, 0xbe, 0xa0, 0x03, 0x81, 0xbe, 0x00, 0x01, 0x02, 0x80, 0x02, 0x85, 0x82,
        0x80, 0x02, 0x83, 0x02, 0x89, 0x02, 0x82, 0x03, 0x8f, 0x80, 0x03, 0x84, 0xbe, 0x85, 0x03,
        0x85, 0xbe, 0x04, 0x05, 0x04, 0x80, 0x05, 0x81, 0x85, 0x80, 0x05, 0x80, 0x02, 0xbf, 0xfc,
        0xff, 0x85, 0xbf,
    ];
    let gfx11_code: [u8; 48] = [
        0x8a, 0x00, 0x80, 0xbe, 0xa0, 0x00, 0x81, 0xbe, 0x00, 0x01, 0x02, 0x80, 0x02, 0x85, 0x82,
        0x80, 0x02, 0x83, 0x03, 0x8d, 0x03, 0x82, 0x03, 0x84, 0x80, 0x00, 0x84, 0xbe, 0x85, 0x00,
        0x85, 0xbe, 0x04, 0x05, 0x04, 0x80, 0x05, 0x81, 0x85, 0x80, 0x05, 0x80, 0x07, 0xbf, 0xfc,
        0xff, 0xa2, 0xbf,
    ];

    let (elf, entry) = make_elf64(224, false, 0x2c, &gfx9_code);
    let (emu, _) = build_emulator(elf, "AMDGPU:LE:64:GFX9", 64);
    assert_amdgpu_oracle(emu, entry + gfx9_code.len() as u64, "AMDGPU GFX9");

    let (elf, entry) = make_elf64(224, false, 0x3f, &gfx9_code);
    let (emu, _) = build_emulator(elf, "AMDGPU:LE:64:GFX90A", 64);
    assert_amdgpu_oracle(emu, entry + gfx9_code.len() as u64, "AMDGPU GFX90A");

    let (elf, entry) = make_elf64(224, false, 0x4c, &gfx9_code);
    let (emu, _) = build_emulator(elf, "AMDGPU:LE:64:GFX942", 64);
    assert_amdgpu_oracle(emu, entry + gfx9_code.len() as u64, "AMDGPU GFX942");

    let (elf, entry) = make_elf64(224, false, 0x41, &gfx11_code);
    let (emu, _) = build_emulator(elf, "AMDGPU:LE:64:GFX11", 64);
    assert_amdgpu_oracle(emu, entry + gfx11_code.len() as u64, "AMDGPU GFX11");

    let (elf, entry) = make_elf64(224, false, 0x48, &gfx11_code);
    let (emu, _) = build_emulator(elf, "AMDGPU:LE:64:GFX12", 64);
    assert_amdgpu_oracle(emu, entry + gfx11_code.len() as u64, "AMDGPU GFX12");

    let gfx10_w64_bin =
        make_forced_language_binary("gfx10_w64.elf", true, &gfx10_code, "AMDGPU:LE:64:GFX10-W64");
    let (emu, entry) = build_emulator_with_spec(gfx10_w64_bin, "AMDGPU:LE:64:GFX10-W64", 64);
    assert_amdgpu_oracle(emu, entry + gfx10_code.len() as u64, "AMDGPU GFX10-W64");

    let gfx11_w64_bin =
        make_forced_language_binary("gfx11_w64.elf", true, &gfx11_code, "AMDGPU:LE:64:GFX11-W64");
    let (emu, entry) = build_emulator_with_spec(gfx11_w64_bin, "AMDGPU:LE:64:GFX11-W64", 64);
    assert_amdgpu_oracle(emu, entry + gfx11_code.len() as u64, "AMDGPU GFX11-W64");

    let gfx12_w64_bin =
        make_forced_language_binary("gfx12_w64.elf", true, &gfx11_code, "AMDGPU:LE:64:GFX12-W64");
    let (emu, entry) = build_emulator_with_spec(gfx12_w64_bin, "AMDGPU:LE:64:GFX12-W64", 64);
    assert_amdgpu_oracle(emu, entry + gfx11_code.len() as u64, "AMDGPU GFX12-W64");

    // 2. CSKY variants: ABIv2 BE, CK860 LE, CK810v LE, and ABIv1 LE
    let csky_v2_halfwords: [u16; 17] = [
        0x300A, 0x3120, 0x6004, 0x3205, 0x600A, 0x3203, 0x6C09, 0x4002, 0xB300, 0x9380, 0x3500,
        0x3605, 0x6158, 0x3201, 0x618A, 0x3E40, 0x0BFC,
    ];
    let csky_v2_le: Vec<u8> = csky_v2_halfwords
        .into_iter()
        .flat_map(|h| h.to_le_bytes())
        .collect();
    let csky_v2_be: Vec<u8> = csky_v2_halfwords
        .into_iter()
        .flat_map(|h| h.to_be_bytes())
        .collect();

    let (elf, entry) = make_elf32(252, true, 0x2000_0000, &csky_v2_be);
    let (emu, _) = build_emulator(elf, "CSKY:BE:32:v2", 128);
    assert_csky_oracle(emu, entry + csky_v2_be.len() as u64, "CSKY v2 BE");

    let (elf, entry) = make_elf32(252, false, 0x2000_000b, &csky_v2_le);
    let (emu, _) = build_emulator(elf, "CSKY:LE:32:ck860", 128);
    assert_csky_oracle(emu, entry + csky_v2_le.len() as u64, "CSKY ck860 LE");

    let (elf, entry) = make_elf32(252, false, 0x2000_4008, &csky_v2_le);
    let (emu, _) = build_emulator(elf, "CSKY:LE:32:ck810v", 128);
    assert_csky_oracle(emu, entry + csky_v2_le.len() as u64, "CSKY ck810v LE");

    let csky_v1_le: Vec<u8> = [
        0x60A0u16, 0x6201, 0x1C10, 0x2440, 0x6032, 0x1720, 0x3C20, 0x9003, 0x8403, 0x6005, 0x6056,
        0x6007, 0x1C65, 0x2406, 0x0F76, 0xE7FC,
    ]
    .into_iter()
    .flat_map(|h| h.to_le_bytes())
    .collect();
    let (elf, entry) = make_elf32(252, false, 0x1000_0000, &csky_v1_le);
    let (mut emu, _) = build_emulator(elf, "CSKY:LE:32:v1", 128);
    emu.write_register_u64("r3", DATA_ADDR).unwrap();
    let outcome = emu
        .run_until_pc(entry + csky_v1_le.len() as u64)
        .expect("CSKY v1 LE");
    assert!(
        matches!(outcome, RunOutcome::Returned),
        "CSKY v1 LE: {outcome:?}"
    );
    assert_eq!(emu.read_register_u64("r4").unwrap(), 152);
    assert_eq!(emu.read_register_u64("r5").unwrap(), 15);
}

fn assert_alpha_unix_oracle(mut emu: Emulator, stop_pc: u64, label: &str) {
    emu.write_register_u64("SP", DATA_ADDR + 0x8000).unwrap();
    let outcome = emu.run_until_pc(stop_pc).expect(label);
    assert!(
        matches!(outcome, RunOutcome::Returned),
        "{label}: {outcome:?}"
    );
    assert_eq!(emu.read_register_u64("t0").unwrap(), 0x122d, "{label}");
    assert_eq!(
        emu.read_register_u64("t1").unwrap(),
        0xffff_ffff_ffff_edc5,
        "{label}"
    );
    assert_eq!(
        emu.read_register_u64("t3").unwrap(),
        0xffff_ffff_8000_0000,
        "{label}"
    );
    assert_eq!(
        emu.read_register_u64("t6").unwrap(),
        0x1fff_ffff_ffff_ffff,
        "{label}"
    );
    assert_eq!(
        emu.read_register_u64("t7").unwrap(),
        0xffff_ffff_ffff_ffff,
        "{label}"
    );
    assert_eq!(emu.read_register_u64("a2").unwrap(), 0x102d, "{label}");
    assert_eq!(emu.read_register_u64("a4").unwrap(), 0x37, "{label}");
    assert_eq!(emu.read_register_u64("t9").unwrap(), 0x63, "{label}");
    assert_eq!(
        emu.read_register_u64("ra").unwrap(),
        0xffff_ffff_8182_03ff,
        "{label}"
    );
}

#[test]
fn wave4_alpha_pru_and_xcore_siblings_match_oracles() {
    // 1. Alpha UNIX siblings (21064/21164/21364/21464) on the qemu-alpha sequence
    let alpha_code: [u8; 148] = [
        0x34, 0x12, 0x1f, 0x22, 0xf9, 0xff, 0x3f, 0x22, 0x01, 0x04, 0x11, 0x42, 0x22, 0x05, 0x30,
        0x42, 0xff, 0xff, 0x7f, 0x20, 0x83, 0x36, 0x64, 0x48, 0x04, 0x30, 0x60, 0x40, 0x05, 0x74,
        0x00, 0x4e, 0x26, 0x97, 0x00, 0x4a, 0x87, 0x76, 0x20, 0x4a, 0x88, 0x77, 0x20, 0x4a, 0x12,
        0x01, 0x26, 0x44, 0x13, 0x08, 0x25, 0x44, 0x00, 0x00, 0x9f, 0x22, 0x0a, 0x00, 0xbf, 0x22,
        0xb6, 0x09, 0x30, 0x42, 0xb7, 0x03, 0x30, 0x42, 0xd7, 0x74, 0xcc, 0x46, 0x14, 0x04, 0x95,
        0x42, 0x35, 0x35, 0xa0, 0x42, 0xfd, 0xff, 0xbf, 0xfe, 0x80, 0xff, 0x1e, 0x23, 0x82, 0x81,
        0x3f, 0x27, 0xff, 0x03, 0x39, 0x23, 0x40, 0x00, 0x38, 0xb7, 0x40, 0x00, 0x58, 0xa7, 0x40,
        0x00, 0x78, 0xa3, 0x44, 0x00, 0x98, 0xa3, 0x00, 0x00, 0x38, 0xb4, 0x08, 0x00, 0x58, 0xb4,
        0x10, 0x00, 0x98, 0xb4, 0x18, 0x00, 0xf8, 0xb4, 0x20, 0x00, 0x18, 0xb5, 0x28, 0x00, 0x58,
        0xb6, 0x30, 0x00, 0x98, 0xb6, 0x38, 0x00, 0xf8, 0xb6, 0x48, 0x00, 0x78, 0xb7,
    ];
    let mut padded = alpha_code.to_vec();
    padded.extend_from_slice(&[0x1f, 0x04, 0xff, 0x47, 0x1f, 0x04, 0xff, 0x47]);

    let bin = make_forced_language_binary("alpha21064.elf", true, &padded, "21064:LE:64:unix");
    let (emu, entry) = build_emulator_with_spec(bin, "21064:LE:64:unix", 512);
    assert_alpha_unix_oracle(emu, entry + alpha_code.len() as u64, "Alpha 21064");

    let bin = make_forced_language_binary("alpha21164.elf", true, &padded, "21164:LE:64:unix");
    let (emu, entry) = build_emulator_with_spec(bin, "21164:LE:64:unix", 512);
    assert_alpha_unix_oracle(emu, entry + alpha_code.len() as u64, "Alpha 21164");

    let bin = make_forced_language_binary("alpha21364.elf", true, &padded, "21364:LE:64:unix");
    let (emu, entry) = build_emulator_with_spec(bin, "21364:LE:64:unix", 512);
    assert_alpha_unix_oracle(emu, entry + alpha_code.len() as u64, "Alpha 21364");

    let bin = make_forced_language_binary("alpha21464.elf", true, &padded, "21464:LE:64:unix");
    let (emu, entry) = build_emulator_with_spec(bin, "21464:LE:64:unix", 512);
    assert_alpha_unix_oracle(emu, entry + alpha_code.len() as u64, "Alpha 21464");

    // 2. TI PRU core revisions V0..V3 on base-ISA instruction sequence
    let pru_code: Vec<u8> = [
        0x2400_0AE0u32,
        0x2400_20E1,
        0x00E1_E0E0,
        0x2400_05E2,
        0x04E2_E0E0,
        0x2400_03E2,
        0x14E2_E0E0,
        0x0902_E0E0,
        0x2400_00E5,
        0x2400_05E6,
        0x00E6_E5E5,
        0x0501_E6E6,
        0x6F00_E6FE,
    ]
    .into_iter()
    .flat_map(|w| w.to_le_bytes())
    .collect();
    let pru_v0 = make_forced_language_binary("pru_v0.elf", false, &pru_code, "PRU:LE:32:v0");
    let pru_v1 = make_forced_language_binary("pru_v1.elf", false, &pru_code, "PRU:LE:32:v1");
    let pru_v2 = make_forced_language_binary("pru_v2.elf", false, &pru_code, "PRU:LE:32:v2");
    let pru_v3 = make_forced_language_binary("pru_v3.elf", false, &pru_code, "PRU:LE:32:v3");
    for (name, (mut emu, entry)) in [
        (
            "PRU v0",
            build_emulator_with_spec(pru_v0, "PRU:LE:32:v0", 128),
        ),
        (
            "PRU v1",
            build_emulator_with_spec(pru_v1, "PRU:LE:32:v1", 128),
        ),
        (
            "PRU v2",
            build_emulator_with_spec(pru_v2, "PRU:LE:32:v2", 128),
        ),
        (
            "PRU v3",
            build_emulator_with_spec(pru_v3, "PRU:LE:32:v3", 128),
        ),
    ] {
        let outcome = emu.run_until_pc(entry + pru_code.len() as u64).expect(name);
        assert!(
            matches!(outcome, RunOutcome::Returned),
            "{name}: {outcome:?}"
        );
        assert_eq!(emu.read_register_u64("r0").unwrap(), 152, "{name}");
        assert_eq!(emu.read_register_u64("r5").unwrap(), 15, "{name}");
    }

    // 3. XMOS xCORE XS1 & XS2 (disassembled via llvm-mc -triple=xcore)
    let xcore_code = [
        0x85, 0x68, 0x01, 0x10, 0x02, 0x18, 0x02, 0xa0, 0x0c, 0x00, 0x4c, 0x08, 0xc0, 0x77,
    ];
    let xs1_bin =
        make_forced_language_binary("xcore_xs1.elf", false, &xcore_code, "xCORE:LE:32:XS1");
    let xs2_bin =
        make_forced_language_binary("xcore_xs2.elf", false, &xcore_code, "xCORE:LE:32:XS2");
    for (name, (mut emu, _)) in [
        (
            "xCORE XS1",
            build_emulator_with_spec(xs1_bin, "xCORE:LE:32:XS1", 128),
        ),
        (
            "xCORE XS2",
            build_emulator_with_spec(xs2_bin, "xCORE:LE:32:XS2", 128),
        ),
    ] {
        emu.write_register_u64("r0", 7).unwrap();
        emu.write_register_u64("r1", 9).unwrap();
        emu.write_register_u64("r3", DATA_ADDR).unwrap();
        emu.write_register_u64("lr", STOP_ADDR).unwrap();
        let outcome = emu.run_until_pc(STOP_ADDR).expect(name);
        assert!(
            matches!(outcome, RunOutcome::Returned),
            "{name}: {outcome:?}"
        );
        assert_eq!(emu.read_register_u64("r0").unwrap(), 44, "{name}");
        assert_eq!(emu.read_register_u64("r2").unwrap(), 5, "{name}");
        assert_eq!(emu.read_register_u64("r4").unwrap(), 44, "{name}");
    }
}

fn assert_alpha_nt_oracle(mut emu: Emulator, stop_pc: u64, label: &str) {
    emu.write_register_u64("sp", DATA_ADDR + 0x8000).unwrap();
    let outcome = emu.run_until_pc(stop_pc).expect(label);
    assert!(
        matches!(outcome, RunOutcome::Returned),
        "{label}: {outcome:?}"
    );
    assert_eq!(emu.read_register_u64("t0").unwrap(), 0x122d, "{label}");
    assert_eq!(
        emu.read_register_u64("t1").unwrap(),
        0xffff_ffff_ffff_edc5,
        "{label}"
    );
    assert_eq!(
        emu.read_register_u64("t3").unwrap(),
        0xffff_ffff_8000_0000,
        "{label}"
    );
    assert_eq!(
        emu.read_register_u64("t6").unwrap(),
        0x1fff_ffff_ffff_ffff,
        "{label}"
    );
    assert_eq!(
        emu.read_register_u64("t7").unwrap(),
        0xffff_ffff_ffff_ffff,
        "{label}"
    );
    assert_eq!(emu.read_register_u64("a2").unwrap(), 0x102d, "{label}");
    assert_eq!(emu.read_register_u64("a4").unwrap(), 0x37, "{label}");
    assert_eq!(emu.read_register_u64("t9").unwrap(), 0x63, "{label}");
    assert_eq!(
        emu.read_register_u64("ra").unwrap(),
        0xffff_ffff_8182_03ff,
        "{label}"
    );
}

fn assert_alpha_vms_oracle(mut emu: Emulator, stop_pc: u64, label: &str) {
    emu.write_register_u64("SP", DATA_ADDR + 0x8000).unwrap();
    let outcome = emu.run_until_pc(stop_pc).expect(label);
    assert!(
        matches!(outcome, RunOutcome::Returned),
        "{label}: {outcome:?}"
    );
    assert_eq!(emu.read_register_u64("R1").unwrap(), 0x122d, "{label}");
    assert_eq!(
        emu.read_register_u64("R2").unwrap(),
        0xffff_ffff_ffff_edc5,
        "{label}"
    );
    assert_eq!(
        emu.read_register_u64("R4").unwrap(),
        0xffff_ffff_8000_0000,
        "{label}"
    );
    assert_eq!(
        emu.read_register_u64("R7").unwrap(),
        0x1fff_ffff_ffff_ffff,
        "{label}"
    );
    assert_eq!(
        emu.read_register_u64("R8").unwrap(),
        0xffff_ffff_ffff_ffff,
        "{label}"
    );
    assert_eq!(emu.read_register_u64("R18").unwrap(), 0x102d, "{label}");
    assert_eq!(emu.read_register_u64("R20").unwrap(), 0x37, "{label}");
    assert_eq!(emu.read_register_u64("R23").unwrap(), 0x63, "{label}");
    assert_eq!(
        emu.read_register_u64("RA").unwrap(),
        0xffff_ffff_8182_03ff,
        "{label}"
    );
}

#[test]
fn wave5_alpha_nt_vms_and_microblaze64_match_oracles() {
    // 1. Alpha Windows NT (PE 0x0184 + siblings) & OpenVMS on qemu-alpha verified user sequence
    let alpha_code: [u8; 148] = [
        0x34, 0x12, 0x1f, 0x22, 0xf9, 0xff, 0x3f, 0x22, 0x01, 0x04, 0x11, 0x42, 0x22, 0x05, 0x30,
        0x42, 0xff, 0xff, 0x7f, 0x20, 0x83, 0x36, 0x64, 0x48, 0x04, 0x30, 0x60, 0x40, 0x05, 0x74,
        0x00, 0x4e, 0x26, 0x97, 0x00, 0x4a, 0x87, 0x76, 0x20, 0x4a, 0x88, 0x77, 0x20, 0x4a, 0x12,
        0x01, 0x26, 0x44, 0x13, 0x08, 0x25, 0x44, 0x00, 0x00, 0x9f, 0x22, 0x0a, 0x00, 0xbf, 0x22,
        0xb6, 0x09, 0x30, 0x42, 0xb7, 0x03, 0x30, 0x42, 0xd7, 0x74, 0xcc, 0x46, 0x14, 0x04, 0x95,
        0x42, 0x35, 0x35, 0xa0, 0x42, 0xfd, 0xff, 0xbf, 0xfe, 0x80, 0xff, 0x1e, 0x23, 0x82, 0x81,
        0x3f, 0x27, 0xff, 0x03, 0x39, 0x23, 0x40, 0x00, 0x38, 0xb7, 0x40, 0x00, 0x58, 0xa7, 0x40,
        0x00, 0x78, 0xa3, 0x44, 0x00, 0x98, 0xa3, 0x00, 0x00, 0x38, 0xb4, 0x08, 0x00, 0x58, 0xb4,
        0x10, 0x00, 0x98, 0xb4, 0x18, 0x00, 0xf8, 0xb4, 0x20, 0x00, 0x18, 0xb5, 0x28, 0x00, 0x58,
        0xb6, 0x30, 0x00, 0x98, 0xb6, 0x38, 0x00, 0xf8, 0xb6, 0x48, 0x00, 0x78, 0xb7,
    ];
    let mut padded = alpha_code.to_vec();
    padded.extend_from_slice(&[0x1f, 0x04, 0xff, 0x47, 0x1f, 0x04, 0xff, 0x47]);

    let (pe_alpha, entry) = make_pe32_machine(0x0184, &padded);
    let mut emu = build_pe_emulator(pe_alpha, "21264:LE:64:nt", 512);
    let ram = emu.state.ram_space();
    emu.state
        .page_map
        .map_region(entry, 0x1000, prot::RWX, true);
    emu.state
        .page_map
        .map_region(DATA_ADDR, 0x1_0000, prot::RW, true);
    emu.state.write_space(ram, entry, &padded).unwrap();
    emu.pc = entry;
    assert_alpha_nt_oracle(emu, entry + alpha_code.len() as u64, "Alpha 21264 NT");

    let a21064nt = make_forced_language_binary("a21064nt.elf", true, &padded, "21064:LE:64:nt");
    let a21164nt = make_forced_language_binary("a21164nt.elf", true, &padded, "21164:LE:64:nt");
    let a21364nt = make_forced_language_binary("a21364nt.elf", true, &padded, "21364:LE:64:nt");
    let a21464nt = make_forced_language_binary("a21464nt.elf", true, &padded, "21464:LE:64:nt");
    for (label, (emu, entry)) in [
        (
            "Alpha 21064 NT",
            build_emulator_with_spec(a21064nt, "21064:LE:64:nt", 512),
        ),
        (
            "Alpha 21164 NT",
            build_emulator_with_spec(a21164nt, "21164:LE:64:nt", 512),
        ),
        (
            "Alpha 21364 NT",
            build_emulator_with_spec(a21364nt, "21364:LE:64:nt", 512),
        ),
        (
            "Alpha 21464 NT",
            build_emulator_with_spec(a21464nt, "21464:LE:64:nt", 512),
        ),
    ] {
        assert_alpha_nt_oracle(emu, entry + alpha_code.len() as u64, label);
    }

    let a21064vms = make_forced_language_binary("a21064vms.elf", true, &padded, "21064:LE:64:vms");
    let a21164vms = make_forced_language_binary("a21164vms.elf", true, &padded, "21164:LE:64:vms");
    let a21264vms = make_forced_language_binary("a21264vms.elf", true, &padded, "21264:LE:64:vms");
    let a21364vms = make_forced_language_binary("a21364vms.elf", true, &padded, "21364:LE:64:vms");
    let a21464vms = make_forced_language_binary("a21464vms.elf", true, &padded, "21464:LE:64:vms");
    for (label, (emu, entry)) in [
        (
            "Alpha 21064 VMS",
            build_emulator_with_spec(a21064vms, "21064:LE:64:vms", 512),
        ),
        (
            "Alpha 21164 VMS",
            build_emulator_with_spec(a21164vms, "21164:LE:64:vms", 512),
        ),
        (
            "Alpha 21264 VMS",
            build_emulator_with_spec(a21264vms, "21264:LE:64:vms", 512),
        ),
        (
            "Alpha 21364 VMS",
            build_emulator_with_spec(a21364vms, "21364:LE:64:vms", 512),
        ),
        (
            "Alpha 21464 VMS",
            build_emulator_with_spec(a21464vms, "21464:LE:64:vms", 512),
        ),
    ] {
        assert_alpha_vms_oracle(emu, entry + alpha_code.len() as u64, label);
    }

    // 2. MicroBlaze 64-bit BE64 & LE64 (EM_MICROBLAZE=189, ELFCLASS64)
    // addi r3,r0,0x1234; addi r4,r0,-7; add r5,r3,r4; addl r8,r3,r6; sli r8,r9,0; lli r10,r9,0; rtsd r15,8; nop
    let mb64_words: [u32; 8] = [
        0x3060_1234,
        0x3080_fff9,
        0x00a3_2000,
        0x0103_3100,
        0xfd09_0000,
        0xed49_0000,
        0xb60f_0008,
        0x8000_0000,
    ];
    let mb64_be: Vec<u8> = mb64_words
        .into_iter()
        .flat_map(|w| w.to_be_bytes())
        .collect();
    let (elf, _) = make_elf64(189, true, 0, &mb64_be);
    let (mut emu, _) = build_emulator(elf, "MicroBlaze:BE:64:default", 128);
    emu.write_register_u64("r6", 0x1122_3344_0000_0000).unwrap();
    emu.write_register_u64("r9", DATA_ADDR).unwrap();
    emu.set_call_frame(&[], STOP_ADDR).unwrap();
    let outcome = emu.run_until_pc(STOP_ADDR).expect("MicroBlaze BE64");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("r5").unwrap(), 0x122d);
    assert_eq!(emu.read_register_u64("r8").unwrap(), 0x1122_3344_0000_1234);
    assert_eq!(emu.read_register_u64("r10").unwrap(), 0x1122_3344_0000_1234);
    assert_eq!(
        emu.state
            .read_space(emu.state.ram_space(), DATA_ADDR, 8)
            .unwrap(),
        0x1122_3344_0000_1234u64.to_be_bytes()
    );

    let mb64_le: Vec<u8> = mb64_words
        .into_iter()
        .flat_map(|w| w.to_le_bytes())
        .collect();
    let (elf, _) = make_elf64(189, false, 0, &mb64_le);
    let (mut emu, _) = build_emulator(elf, "MicroBlaze:LE:64:default", 128);
    emu.write_register_u64("r6", 0x1122_3344_0000_0000).unwrap();
    emu.write_register_u64("r9", DATA_ADDR).unwrap();
    emu.set_call_frame(&[], STOP_ADDR).unwrap();
    let outcome = emu.run_until_pc(STOP_ADDR).expect("MicroBlaze LE64");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("r5").unwrap(), 0x122d);
    assert_eq!(emu.read_register_u64("r8").unwrap(), 0x1122_3344_0000_1234);
    assert_eq!(emu.read_register_u64("r10").unwrap(), 0x1122_3344_0000_1234);
    assert_eq!(
        emu.state
            .read_space(emu.state.ram_space(), DATA_ADDR, 8)
            .unwrap(),
        0x1122_3344_0000_1234u64.to_le_bytes()
    );
}

#[test]
fn wave5_lm32_evm_65816_and_m6800_match_oracles() {
    // 1. LatticeMico32 BE32 & LE32 (EM_LATTICEMICO32 = 138)
    let lm32_words: [u32; 13] = [
        0x3401_000a, // mvi r1, 10
        0x3421_0020, // addi r1, r1, 32 (42)
        0x3421_fffb, // addi r1, r1, -5 (37)
        0x1821_0003, // xori r1, r1, 3  (38)
        0x3c21_0002, // sli r1, r1, 2   (152)
        0x5841_0000, // sw (r2+0), r1
        0x2843_0000, // lw r3, (r2+0)
        0x3404_0000, // mvi r4, 0
        0x3405_0005, // mvi r5, 5
        0xb485_2000, // loop: add r4, r4, r5
        0x34a5_ffff, // addi r5, r5, -1
        0x5ca0_fffe, // bne r5, r0, loop
        0xc3a0_0000, // ret
    ];
    let lm32_be: Vec<u8> = lm32_words
        .into_iter()
        .flat_map(|w| w.to_be_bytes())
        .collect();
    let (elf, _) = make_elf32(138, true, 0, &lm32_be);
    let (mut emu, _) = build_emulator(elf, "lm32:BE:32:default", 128);
    emu.write_register_u64("r2", DATA_ADDR).unwrap();
    emu.write_register_u64("ra", STOP_ADDR).unwrap();
    let outcome = emu.run_until_pc(STOP_ADDR).expect("LM32 BE");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("r1").unwrap(), 152);
    assert_eq!(emu.read_register_u64("r3").unwrap(), 152);
    assert_eq!(emu.read_register_u64("r4").unwrap(), 15);
    assert_eq!(emu.read_register_u64("r5").unwrap(), 0);
    assert_eq!(
        emu.state
            .read_space(emu.state.ram_space(), DATA_ADDR, 4)
            .unwrap(),
        [0x00, 0x00, 0x00, 0x98]
    );

    let lm32_le: Vec<u8> = lm32_words
        .into_iter()
        .flat_map(|w| w.to_le_bytes())
        .collect();
    let (elf, _) = make_elf32(138, false, 0, &lm32_le);
    let (mut emu, _) = build_emulator(elf, "lm32:LE:32:default", 128);
    emu.write_register_u64("r2", DATA_ADDR).unwrap();
    emu.write_register_u64("ra", STOP_ADDR).unwrap();
    let outcome = emu.run_until_pc(STOP_ADDR).expect("LM32 LE");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("r1").unwrap(), 152);
    assert_eq!(emu.read_register_u64("r3").unwrap(), 152);
    assert_eq!(emu.read_register_u64("r4").unwrap(), 15);
    assert_eq!(emu.read_register_u64("r5").unwrap(), 0);
    assert_eq!(
        emu.state
            .read_space(emu.state.ram_space(), DATA_ADDR, 4)
            .unwrap(),
        [0x98, 0x00, 0x00, 0x00]
    );

    // 2. EVM Cancun (CS_ARCH_EVM): PUSH1 10, PUSH1 32, ADD, PUSH1 5, SWAP1, SUB, PUSH1 3, XOR, PUSH1 2, SHL -> 152; MSTORE/MLOAD; STOP
    let evm_code: [u8; 22] = [
        0x60, 0x0a, 0x60, 0x20, 0x01, 0x60, 0x05, 0x90, 0x03, 0x60, 0x03, 0x18, 0x60, 0x02, 0x1b,
        0x60, 0x00, 0x52, 0x60, 0x00, 0x51, 0x00,
    ];
    let mut emu = build_raw_emulator(&evm_code, "EVM:BE:32:Cancun", 64);
    emu.write_register_u64("SP", 0x1000).unwrap();
    let outcome = emu.run_until_pc(0).expect("EVM Cancun");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    let sp = emu.read_register_u64("SP").unwrap();
    let stack_id = emu.state.spaces_layout.by_name["evmstack"];
    let mem_id = emu.state.spaces_layout.by_name["mem"];
    let top = emu.state.read_space(stack_id, sp, 32).unwrap();
    let stored = emu.state.read_space(mem_id, 0, 32).unwrap();
    assert_eq!(top[31], 152);
    assert_eq!(stored[31], 152);

    // 3. WDC 65816 (CS_ARCH_MOS65XX_65816_LONG_M): LDA #$000A; CLC; ADC #$0020; SEC; SBC #$0005; EOR #$0003; ASL A; ASL A; RTS
    let w65816_code: [u8; 17] = [
        0xa9, 0x0a, 0x00, 0x18, 0x69, 0x20, 0x00, 0x38, 0xe9, 0x05, 0x00, 0x49, 0x03, 0x00, 0x0a,
        0x0a, 0x60,
    ];
    let mut emu = build_raw_emulator(&w65816_code, "65816:LE:16:default", 64);
    let ram = emu.state.ram_space();
    emu.state
        .page_map
        .map_region(0x0000, 0x1000, prot::RW, true);
    emu.state
        .page_map
        .map_region(0xf000, 0x1000, prot::RX, true);
    emu.state
        .write_space(ram, 0x01fe, &(0xF000u16 - 1).to_le_bytes())
        .unwrap();
    emu.write_register_u64("SP", 0x01fd).unwrap();
    let outcome = emu.run_until_pc(0xF000).expect("65816");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("C").unwrap(), 152);

    // 4. Motorola 6800 family (CS_ARCH_M680X): LDAA #10; ADDA #32; SUBA #5; EORA #3; ASLA; ASLA; RTS
    let m6800_code: [u8; 11] = [
        0x86, 0x0a, 0x8b, 0x20, 0x80, 0x05, 0x88, 0x03, 0x48, 0x48, 0x39,
    ];
    for (name, mut emu) in [
        (
            "MC6800",
            build_raw_emulator(&m6800_code, "MC6800:BE:16:default", 64),
        ),
        (
            "MC6801",
            build_raw_emulator(&m6800_code, "MC6801:BE:16:default", 64),
        ),
        (
            "HD6301",
            build_raw_emulator(&m6800_code, "HD6301:BE:16:default", 64),
        ),
        (
            "MC68HC11",
            build_raw_emulator(&m6800_code, "MC68HC11:BE:16:default", 64),
        ),
    ] {
        let ram = emu.state.ram_space();
        emu.state
            .page_map
            .map_region(0x2000, 0x1000, prot::RW, true);
        emu.state
            .page_map
            .map_region(0xf000, 0x1000, prot::RX, true);
        emu.state
            .write_space(ram, 0x2100, &0xF000u16.to_be_bytes())
            .unwrap();
        emu.write_register_u64("S", 0x20ff).unwrap();
        let outcome = emu.run_until_pc(0xF000).expect(name);
        assert!(
            matches!(outcome, RunOutcome::Returned),
            "{name}: {outcome:?}"
        );
        assert_eq!(emu.read_register_u64("A").unwrap(), 152, "{name}");
    }
}

#[test]
fn wave6_mn103_tc32_vc4_and_i860_match_oracles() {
    // 1. Panasonic MN10300 (EM_MN10300=89): default (e_flags=0), am33 (0x0082_0000), mn10300 (0x0081_0000)
    // mov 10,D0; add 32,D0; mov 5,D1; sub D1,D0; mov 3,D2; xor D2,D0; asl2 D0 -> 152; rets
    let mn_code: [u8; 15] = [
        0x80, 0x0a, 0x28, 0x20, 0x85, 0x05, 0xf1, 0x04, 0x8a, 0x03, 0xf2, 0x28, 0x54, 0xf0, 0xfc,
    ];
    let (m0, _) = make_elf32(89, false, 0, &mn_code);
    let (m1, _) = make_elf32(89, false, 0x0082_0000, &mn_code);
    let (m2, _) = make_elf32(89, false, 0x0081_0000, &mn_code);
    for (name, (mut emu, _)) in [
        ("default", build_emulator(m0, "mn10300:LE:32:default", 64)),
        ("am33", build_emulator(m1, "mn10300:LE:32:am33", 64)),
        ("mn10300", build_emulator(m2, "mn10300:LE:32:mn10300", 64)),
    ] {
        let ram = emu.state.ram_space();
        emu.state
            .page_map
            .map_region(DATA_ADDR, 0x1_0000, prot::RW, true);
        emu.state
            .page_map
            .map_region(STOP_ADDR & !0xfff, 0x1000, prot::RX, true);
        emu.state
            .write_space(ram, DATA_ADDR + 0x4000, &(STOP_ADDR as u32).to_le_bytes())
            .unwrap();
        emu.write_register_u64("SP", DATA_ADDR + 0x4000).unwrap();
        let outcome = emu.run_until_pc(STOP_ADDR).expect(name);
        assert!(
            matches!(outcome, RunOutcome::Returned),
            "{name}: {outcome:?}"
        );
        assert_eq!(emu.read_register_u64("D0").unwrap(), 152, "{name}");
        assert_eq!(emu.read_register_u64("D1").unwrap(), 5, "{name}");
        assert_eq!(emu.read_register_u64("D2").unwrap(), 3, "{name}");
    }

    // 2. Telink TC32 (e_machine=0x8800, LE32)
    // tmovs r0,#10; tadds r0,#32; tsubs r0,#5; tmovs r1,#3; txors r0,r1; tmovs r2,#2; tshftls r0,r2 -> 152; tjex lr
    let tc_words: [u16; 8] = [
        0xa00a, 0xb020, 0xb805, 0xa103, 0x0048, 0xa202, 0x0090, 0x0770,
    ];
    let tc_code: Vec<u8> = tc_words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let (elf, _) = make_elf32(0x8800, false, 0, &tc_code);
    let (mut emu, _) = build_emulator(elf, "TC32:LE:32:default", 64);
    emu.write_register_u64("lr", STOP_ADDR).unwrap();
    let outcome = emu.run_until_pc(STOP_ADDR).expect("TC32");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("r0").unwrap(), 152);
    assert_eq!(emu.read_register_u64("r1").unwrap(), 3);
    assert_eq!(emu.read_register_u64("r2").unwrap(), 2);

    // 3. Broadcom VideoCore IV (EM_VIDEOCORE3=137, LE32)
    // mov r0,#10; add r0,#32; sub r0,#5; eor r0,#3; shl r0,#2 -> 152; rts
    let vc_words: [u16; 10] = [0xb000, 10, 0xb040, 32, 0xb0c0, 5, 0xb0a0, 3, 0x7c20, 0x005a];
    let vc_code: Vec<u8> = vc_words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let (elf, _) = make_elf32(137, false, 0, &vc_code);
    let (mut emu, _) = build_emulator(elf, "vc4:LE:32:default", 64);
    emu.write_register_u64("lr", STOP_ADDR).unwrap();
    let outcome = emu.run_until_pc(STOP_ADDR).expect("vc4");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("r0").unwrap(), 152);

    // 4. Intel i860 XP (EM_860=7, LE32) & XR
    // addu 10,r0,r16; addu 32,r16,r16; addu 5,r0,r17; subu r16,r17,r16; xor 3,r16,r16; bri r1; [slot] shl 2,r16,r16
    let i860_words: [u32; 7] = [
        0x8410_000a,
        0x8610_0020,
        0x8411_0005,
        0x8a30_8000,
        0xf610_0003,
        0x4000_0800,
        0xa610_0002,
    ];
    let i860_code: Vec<u8> = i860_words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let (xp_elf, _) = make_elf32(7, false, 0, &i860_code);
    let xr_bin = make_forced_language_binary("i860_xr.elf", false, &i860_code, "i860:LE:32:XR");
    let xp = build_emulator(xp_elf, "i860:LE:32:XP", 64);
    let xr = build_emulator_with_spec(xr_bin, "i860:LE:32:XR", 64);
    for (name, (mut emu, _)) in [("XP", xp), ("XR", xr)] {
        emu.write_register_u64("r1", STOP_ADDR).unwrap();
        let outcome = emu.run_until_pc(STOP_ADDR).expect(name);
        assert!(
            matches!(outcome, RunOutcome::Returned),
            "{name}: {outcome:?}"
        );
        assert_eq!(emu.read_register_u64("r16").unwrap(), 152, "{name}");
        assert_eq!(emu.read_register_u64("r17").unwrap(), 5, "{name}");
    }
}

#[test]
fn wave6_rabbit_and_pdk_match_oracles() {
    // 1. Rabbit 2000 / 3000 / 4000 / 6000
    // LD A,10; ADD A,32 (42); SUB 5 (37); XOR 3 (38, clears C); RLA (76); RLA (152); RET
    let rb_code: [u8; 11] = [0x3e, 10, 0xc6, 32, 0xd6, 5, 0xee, 3, 0x17, 0x17, 0xc9];
    for (name, mut emu) in [
        (
            "Rabbit2000",
            build_raw_emulator(&rb_code, "Rabbit2000:LE:16:default", 64),
        ),
        (
            "Rabbit3000",
            build_raw_emulator(&rb_code, "Rabbit3000:LE:16:default", 64),
        ),
        (
            "Rabbit4000",
            build_raw_emulator(&rb_code, "Rabbit4000:LE:16:default", 64),
        ),
        (
            "Rabbit6000",
            build_raw_emulator(&rb_code, "Rabbit6000:LE:16:default", 64),
        ),
    ] {
        let ram = emu.state.ram_space();
        emu.state
            .page_map
            .map_region(0x2000, 0x1000, prot::RW, true);
        emu.state
            .page_map
            .map_region(0xf000, 0x1000, prot::RX, true);
        emu.state
            .write_space(ram, 0x2100, &0xF000u16.to_le_bytes())
            .unwrap();
        emu.write_register_u64("SP", 0x2100).unwrap();
        let outcome = emu.run_until_pc(0xF000).expect(name);
        assert!(
            matches!(outcome, RunOutcome::Returned),
            "{name}: {outcome:?}"
        );
        assert_eq!(emu.read_register_u64("A").unwrap(), 152, "{name}");
    }

    // 2. Padauk PDK13 / PDK14 (PMS132, PMS152) / PDK15 (PMS134) / PDK16 (PMC884)
    // Word-addressed ROM (wordsize=2): placed at byte 0x20 (word 0x10), ending with GOTO 0x20 -> byte 0x40.
    // Sequence: MOV A,#10; ADD A,#32; SUB A,#5; XOR A,#3; SL A; SL A; GOTO 0x20
    let pdk_words = |mov: u16, add: u16, sub: u16, xor: u16, sl: u16, goto: u16| -> Vec<u8> {
        [mov | 10, add | 32, sub | 5, xor | 3, sl, sl, goto | 0x20]
            .iter()
            .flat_map(|w| w.to_le_bytes())
            .collect()
    };
    let c13 = pdk_words(0x1700, 0x1000, 0x1100, 0x1600, 0x001b, 0x1800);
    let c14 = pdk_words(0x2f00, 0x2800, 0x2900, 0x2e00, 0x006b, 0x3000);
    let c15 = pdk_words(0x5700, 0x5000, 0x5100, 0x5600, 0x006b, 0x6000);
    let c16 = pdk_words(0x1f00, 0x1800, 0x1900, 0x1e00, 0x001b, 0xc000);
    for (name, mut emu) in [
        (
            "pdk13",
            build_raw_emulator_at(&c13, "pdk13:LE:16:default", 0x20, 64),
        ),
        (
            "pms132",
            build_raw_emulator_at(&c14, "pms132:LE:16:default", 0x20, 64),
        ),
        (
            "pms152",
            build_raw_emulator_at(&c14, "pms152:LE:16:default", 0x20, 64),
        ),
        (
            "pms134",
            build_raw_emulator_at(&c15, "pms134:LE:16:default", 0x20, 64),
        ),
        (
            "pmc884",
            build_raw_emulator_at(&c16, "pmc884:LE:16:default", 0x20, 64),
        ),
    ] {
        let outcome = emu.run_until_pc(0x40).expect(name);
        assert!(
            matches!(outcome, RunOutcome::Returned),
            "{name}: {outcome:?}"
        );
        assert_eq!(emu.read_register_u64("A").unwrap(), 152, "{name}");
    }
}

#[test]
fn wave6_cpython_and_lua_bytecode_match_oracles() {
    // 1. CPython 3.12 bytecode (verified with python3.12 dis):
    // def f(a, b): x = a; a = b; b = x; return a
    // RESUME 0; LOAD_FAST 0; STORE_FAST 2; LOAD_FAST 1; STORE_FAST 0; LOAD_FAST 2; STORE_FAST 1; LOAD_FAST 0; RETURN_VALUE
    let py_code: [u8; 18] = [
        0x97, 0x00, 0x7c, 0x00, 0x7d, 0x02, 0x7c, 0x01, 0x7d, 0x00, 0x7c, 0x02, 0x7d, 0x01, 0x7c,
        0x00, 0x53, 0x00,
    ];
    let mut emu = build_raw_emulator(&py_code, "CPython:LE:32:3.12", 64);
    emu.write_register_u64("SP", 0x4000).unwrap();
    emu.write_register_u64("fast0", 37).unwrap();
    emu.write_register_u64("fast1", 152).unwrap();
    let outcome = emu.run_until_pc(0).expect("CPython 3.12");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("RV").unwrap(), 152);
    assert_eq!(emu.read_register_u64("fast0").unwrap(), 152);
    assert_eq!(emu.read_register_u64("fast1").unwrap(), 37);
    assert_eq!(emu.read_register_u64("fast2").unwrap(), 37);

    // 2. Lua 5.1 / 5.2 / 5.3 bytecode (OP(0..5) A(6..13) C(14..22) B(23..31)):
    // LOADBOOL r2,1,1 (sets r2=1, skips next); LOADBOOL r2,0,0 (skipped);
    // MOVE r3,r0; JMP +1 (sBx=1); MOVE r3,r1 (skipped); RETURN r3,2
    let lua_abc = |op: u32, a: u32, b: u32, c: u32| -> u32 {
        (op & 0x3f) | ((a & 0xff) << 6) | ((c & 0x1ff) << 14) | ((b & 0x1ff) << 23)
    };
    let lua_asbx = |op: u32, a: u32, sbx: i32| -> u32 {
        let bx = (131_071 + sbx) as u32;
        (op & 0x3f) | ((a & 0xff) << 6) | ((bx & 0x3ffff) << 14)
    };
    let lua5x_prog = |loadbool: u32, jmp: u32, ret: u32| -> Vec<u8> {
        [
            lua_abc(loadbool, 2, 1, 1),
            lua_abc(loadbool, 2, 0, 0),
            lua_abc(0, 3, 0, 0),
            lua_asbx(jmp, 0, 1),
            lua_abc(0, 3, 1, 0),
            lua_abc(ret, 3, 2, 0),
        ]
        .iter()
        .flat_map(|w| w.to_le_bytes())
        .collect()
    };
    let l51 = lua5x_prog(2, 22, 30);
    let l52 = lua5x_prog(3, 23, 31);
    let l53 = lua5x_prog(3, 30, 38);
    for (name, mut emu) in [
        ("Lua 5.1", build_raw_emulator(&l51, "Lua:LE:32:5.1", 64)),
        ("Lua 5.2", build_raw_emulator(&l52, "Lua:LE:32:5.2", 64)),
        ("Lua 5.3", build_raw_emulator(&l53, "Lua:LE:32:5.3", 64)),
    ] {
        emu.write_register_u64("r0", 152).unwrap();
        emu.write_register_u64("r1", 99).unwrap();
        emu.write_register_u64("LR", STOP_ADDR).unwrap();
        let outcome = emu.run_until_pc(STOP_ADDR).expect(name);
        assert!(
            matches!(outcome, RunOutcome::Returned),
            "{name}: {outcome:?}"
        );
        assert_eq!(emu.read_register_u64("RV").unwrap(), 152, "{name}");
        assert_eq!(emu.read_register_u64("r2").unwrap(), 1, "{name}");
    }

    // 3. Lua 5.4 bytecode (OP(0..6) A(7..14) k(15) B(16..23) C(24..31), sBx=Bx-65535, sJ=sJ-16777215):
    // LOADI r0,159; LOADI r1,7; BXOR r0,r0,r1 (152); LOADI r2,0xff; BAND r0,r0,r2; JMP +1; LOADI r0,999; RETURN1 r0
    let l54_abc = |op: u32, a: u32, k: u32, b: u32, c: u32| -> u32 {
        (op & 0x7f) | ((a & 0xff) << 7) | ((k & 1) << 15) | ((b & 0xff) << 16) | ((c & 0xff) << 24)
    };
    let l54_asbx = |op: u32, a: u32, sbx: i32| -> u32 {
        let bx = (65_535 + sbx) as u32;
        (op & 0x7f) | ((a & 0xff) << 7) | ((bx & 0x1ffff) << 15)
    };
    let l54_sj = |op: u32, sj: i32| -> u32 {
        let enc = (16_777_215 + sj) as u32;
        (op & 0x7f) | ((enc & 0x1ffffff) << 7)
    };
    let lua54_words: [u32; 8] = [
        l54_asbx(1, 0, 159),
        l54_asbx(1, 1, 7),
        l54_abc(43, 0, 0, 0, 1),
        l54_asbx(1, 2, 0xff),
        l54_abc(41, 0, 0, 0, 2),
        l54_sj(56, 1),
        l54_asbx(1, 0, 999),
        l54_abc(72, 0, 0, 0, 0),
    ];
    let lua54_code: Vec<u8> = lua54_words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let mut emu = build_raw_emulator(&lua54_code, "Lua:LE:32:5.4", 64);
    emu.write_register_u64("LR", STOP_ADDR).unwrap();
    let outcome = emu.run_until_pc(STOP_ADDR).expect("Lua 5.4");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("RV").unwrap(), 152);
}

/// Every promoted entry resolves a compiler spec under the checked-in spec
/// tree; an entry promoted without a cspec would fail at render/ABI setup even
/// though its emulation oracle passes.
#[test]
fn every_promoted_imported_language_resolves_its_compiler_spec() {
    let root = fission_cspec::apply::sleigh_languages_root();
    let mut checked = 0usize;
    for &(id, processor, _entry) in fission_sleigh_specs::imported_languages() {
        if !fission_sleigh_specs::is_promoted_imported_language(id) {
            continue;
        }
        let found = ["default", "gcc", "d64"].iter().any(|compiler| {
            fission_cspec::loader::cspec_path_for_pair(&root, id, compiler)
                .is_some_and(|path| path.exists())
        });
        assert!(
            found,
            "{processor}: promoted language {id} has no compiler spec under {root:?}"
        );
        checked += 1;
    }
    assert!(checked > 0, "no promoted imported languages checked");
}

#[test]
fn wave7_v30mz_and_n64rsp_match_unicorn_oracles() {
    // Both sequences were executed in Unicorn (x86-16 and MIPS32) by
    // `scripts/sleigh/verify_imported_oracles.py`; the expected values are its
    // outputs. Unicorn's MIPS big-endian mode has a memory-endianness quirk, so
    // the RSP DMEM store is checked here as raw big-endian bytes.

    // 1. NEC V30MZ (WonderSwan): 8086/80186 real-mode core.
    // mov ax,10; add ax,32; sub ax,5; xor ax,3; shl ax,1; shl ax,1
    // (152); mov [0x0300],ax; mov ax,[0x0300]; mov cx,7; add cx,5 (12)
    let v30mz_code: [u8; 31] = [
        0xB8, 0x0A, 0x00, // mov ax, 10
        0x05, 0x20, 0x00, // add ax, 32
        0x2D, 0x05, 0x00, // sub ax, 5
        0x35, 0x03, 0x00, // xor ax, 3
        0xD1, 0xE0, // shl ax, 1
        0xD1, 0xE0, // shl ax, 1
        0xA3, 0x00, 0x03, // mov [0x0300], ax
        0xA1, 0x00, 0x03, // mov ax, [0x0300]
        0xB9, 0x07, 0x00, // mov cx, 7
        0x81, 0xC1, 0x05, 0x00, // add cx, 5
        0xEB, 0x00, // jmp next (block boundary at the stop PC)
    ];
    let entry = 0x1000u64;
    let mut emu = build_raw_emulator_at(&v30mz_code, "V30MZ:LE:16:default", entry, 128);
    emu.state
        .page_map
        .map_region(0x0000, 0x1000, prot::RW, true);
    let outcome = emu
        .run_until_pc(entry + v30mz_code.len() as u64)
        .expect("V30MZ run");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("AX").unwrap(), 152);
    assert_eq!(emu.read_register_u64("CX").unwrap(), 12);
    assert_eq!(
        emu.state
            .read_space(emu.state.ram_space(), 0x0300, 2)
            .unwrap(),
        [0x98, 0x00]
    );

    // 2. Nintendo 64 RSP scalar (MIPS I subset, big-endian):
    // addiu r1,0,10; addiu r2,0,32; addu r3,r1,r2; addiu r4,0,5;
    // subu r5,r3,r4; xori r6,r5,3; sll r7,r6,2; sw r7,0x100(0);
    // lw r9,0x100(0); addiu r10,0,5; loop: addiu r10,r10,-1;
    // bne r10,0,loop; addiu r11,r11,1
    let rsp_words: [u32; 15] = [
        0x2401_000A,
        0x2402_0020,
        0x0022_1821,
        0x2404_0005,
        0x0064_2823,
        0x38A6_0003,
        0x0006_3880,
        0xAC07_0100,
        0x8C09_0100,
        0x240A_0005,
        0x254A_FFFF,
        0x1540_FFFE,
        0x256B_0001,
        0x1000_0001,
        0x0000_0000,
    ];
    let rsp_code: Vec<u8> = rsp_words
        .into_iter()
        .flat_map(|w| w.to_be_bytes())
        .collect();
    let entry = 0x1000u64;
    let mut emu = build_raw_emulator_at(&rsp_code, "RSP:BE:32:default", entry, 256);
    emu.state
        .page_map
        .map_region(0x0000, 0x1000, prot::RW, true);
    let outcome = emu
        .run_until_pc(entry + rsp_code.len() as u64)
        .expect("RSP run");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    let rsp_mem = emu
        .state
        .read_space(emu.state.ram_space(), 0x0100, 4)
        .unwrap();
    assert_eq!(rsp_mem, [0x00, 0x00, 0x00, 0x98], "RSP DMEM bytes");
    for (reg, want) in [
        ("r1", 10),
        ("r2", 32),
        ("r3", 42),
        ("r4", 5),
        ("r5", 37),
        ("r6", 38),
        ("r7", 152),
        ("r9", 152),
        ("r10", 0),
        ("r11", 5),
    ] {
        assert_eq!(emu.read_register_u64(reg).unwrap(), want, "{reg}");
    }
}

#[test]
fn wave7_chip8_vip_and_schip_match_oracles() {
    // Both programs follow the CHIP-8 / SUPER-CHIP 1.1 instruction semantics.
    // 1. Variant split: SHL vx, vy reads vy on COSMAC VIP (vx = vy << 1) but
    //    vx on SUPER-CHIP 1.1.
    let shift_code: [u8; 8] = [
        0x6A, 0x4C, // LD VA, 76
        0x6B, 0x98, // LD VB, 152
        0x8A, 0xBE, // SHL VA, VB (VIP: VA = 152 << 1; SCHIP: VA = 76 << 1)
        0x18, 0x00, // JP 0x800 (stop PC)
    ];
    let entry = 0x200u64;
    let mut vip = build_raw_emulator_at(&shift_code, "CHIP8:BE:16:VIP", entry, 64);
    let outcome = vip.run_until_pc(0x800).expect("CHIP8 VIP shift");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(vip.read_register_u64("VA").unwrap(), 0x30);
    assert_eq!(vip.read_register_u64("VF").unwrap(), 1);

    let mut schip = build_raw_emulator_at(&shift_code, "CHIP8:BE:16:SCHIP", entry, 64);
    let outcome = schip.run_until_pc(0x800).expect("CHIP8 SCHIP shift");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(schip.read_register_u64("VA").unwrap(), 152);
    assert_eq!(schip.read_register_u64("VF").unwrap(), 0);

    // 2. Arithmetic, skip, BCD and register store/load for both variants.
    // LD VA,19; LD VB,19; ADD VA,VB x7 (=152, VF=0); SE VA,0x98 (skips
    // LD VA,0); LD I,0x300; LD B,VA (BCD digits 1,5,2 at 0x300); LD I,0x340;
    // LD V0,0x34; LD V1,7; LD [I],V1; LD V0,0; LD V1,0; LD I,0x340;
    // LD V1,[I] (loads V0,V1; VIP advances I by xi+1=2, SCHIP leaves I).
    let mut chip_code: Vec<u8> = vec![0x6A, 0x13, 0x6B, 0x13];
    for _ in 0..7 {
        chip_code.extend_from_slice(&[0x8A, 0xB4]); // ADD VA, VB
    }
    chip_code.extend_from_slice(&[
        0x3A, 0x98, // SE VA, 0x98 -> skip next
        0x6A, 0x00, // LD VA, 0 (skipped)
        0xA3, 0x00, // LD I, 0x300
        0xFA, 0x33, // LD B, VA -> BCD at [I]
        0xA3, 0x40, // LD I, 0x340
        0x60, 0x34, // LD V0, 0x34
        0x61, 0x07, // LD V1, 7
        0xF1, 0x55, // LD [I], V1 (stores V0,V1)
        0x60, 0x00, // LD V0, 0
        0x61, 0x00, // LD V1, 0
        0xA3, 0x40, // LD I, 0x340
        0xF1, 0x65, // LD V1, [I]
        0x18, 0x00, // JP 0x800 (stop PC)
    ]);
    for (name, lang) in [
        ("CHIP8 VIP", "CHIP8:BE:16:VIP"),
        ("CHIP8 SCHIP", "CHIP8:BE:16:SCHIP"),
    ] {
        let mut emu = build_raw_emulator_at(&chip_code, lang, 0x200, 256);
        let outcome = emu.run_until_pc(0x800).expect(name);
        assert!(
            matches!(outcome, RunOutcome::Returned),
            "{name}: {outcome:?}"
        );
        assert_eq!(emu.read_register_u64("VA").unwrap(), 152, "{name}");
        assert_eq!(emu.read_register_u64("VF").unwrap(), 0, "{name}");
        assert_eq!(emu.read_register_u64("V0").unwrap(), 0x34, "{name}");
        assert_eq!(emu.read_register_u64("V1").unwrap(), 7, "{name}");
        let ram = emu.state.ram_space();
        assert_eq!(
            emu.state.read_space(ram, 0x0300, 3).unwrap(),
            [1, 5, 2],
            "{name} BCD"
        );
        assert_eq!(
            emu.state.read_space(ram, 0x0340, 2).unwrap(),
            [0x34, 0x07],
            "{name} register store"
        );
        let want_i = if name.ends_with("VIP") { 0x342 } else { 0x340 };
        assert_eq!(emu.read_register_u64("I").unwrap(), want_i, "{name} I");
    }
}

#[test]
fn wave7_sm83_v810_cdp1802_8008_4004_match_oracles() {
    // 1. Sharp SM83: LD A,10; ADD A,32; SUB 5; XOR 3; ADD A,A; ADD A,A -> 152
    let sm83_code: [u8; 12] = [
        0x3E, 0x0A, 0xC6, 0x20, 0xD6, 0x05, 0xEE, 0x03, 0x87, 0x87, 0x18, 0x00,
    ];
    let entry = 0x1000u64;
    let mut emu = build_raw_emulator_at(&sm83_code, "SM83:LE:16:default", entry, 128);
    let outcome = emu
        .run_until_pc(entry + sm83_code.len() as u64)
        .expect("SM83");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("A").unwrap(), 152);

    // 2. NEC V810: mov 10,r6; add 9,r6 (=19); shl 1,r6 x3 (=152);
    //    mov 10,r7; add 5,r7 (=15)
    let v810_words: [u16; 8] = [
        0x40CA, 0x44C9, 0x50C1, 0x50C1, 0x50C1, 0x40EA, 0x44E5, 0x8A02,
    ];
    let v810_code: Vec<u8> = v810_words
        .into_iter()
        .flat_map(|w| w.to_le_bytes())
        .collect();
    let entry = 0x1000u64;
    let mut emu = build_raw_emulator_at(&v810_code, "V810:LE:32:default", entry, 128);
    let outcome = emu
        .run_until_pc(entry + v810_code.len() as u64)
        .expect("V810");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("r6").unwrap(), 152);
    assert_eq!(emu.read_register_u64("r7").unwrap(), 15);

    // 3. RCA CDP1802: LDI 10; ADI 32; SMI 5; XRI 3; SHL; SHL -> D = 152
    let cdp_code: [u8; 12] = [
        0xF8, 0x0A, 0xFC, 0x20, 0xFF, 0x05, 0xFB, 0x03, 0xFE, 0xFE, 0x30, 0x40,
    ];
    let entry = 0x1000u64;
    let mut emu = build_raw_emulator_at(&cdp_code, "CDP1802:BE:16:default", entry, 128);
    let outcome = emu.run_until_pc(0x1040).expect("CDP1802");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("D").unwrap(), 152);

    let mut emu = build_raw_emulator_at(&cdp_code, "CDP1802:BE:16:SCRT", entry, 128);
    let outcome = emu.run_until_pc(0x1040).expect("CDP1802 SCRT");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("D").unwrap(), 152);

    // 4. Intel 8008: MVI A,10; ADI 32; SUI 5; ANI 0x7F; ORI 0x80; XRI 0xF0;
    //    ADI 0x43 -> 152
    let i8008_code: [u8; 17] = [
        0x06, 0x0A, 0x04, 0x20, 0x14, 0x05, 0x24, 0x7F, 0x34, 0x80, 0x2C, 0xF0, 0x04, 0x43, 0x44,
        0x40, 0x01, // JMP 0x0140
    ];
    let entry = 0x100u64;
    let mut emu = build_raw_emulator_at(&i8008_code, "8008:LE:16:default", entry, 128);
    let outcome = emu.run_until_pc(0x0140).expect("8008");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("A").unwrap(), 152);
    assert_eq!(emu.read_register_u64("S_flag").unwrap(), 1);
    assert_eq!(emu.read_register_u64("Z_flag").unwrap(), 0);

    // 5. Intel 4004: FIM P0,#0x39 (R0=3,R1=9); LDM 0; ADD R0 (3); ADD R1 (12);
    //    XCH R0 (A=3,R0=12); INC R0 (13); LD R0 (A=13)
    let i4004_code: [u8; 10] = [
        0x20, 0x39, 0xD0, 0x80, 0x81, 0xB0, 0x60, 0xA0, 0x41, 0x40, // JUN 0x0140
    ];
    let entry = 0x100u64;
    let mut emu = build_raw_emulator_at(&i4004_code, "4004:LE:16:default", entry, 128);
    let outcome = emu.run_until_pc(0x0140).expect("4004");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("A").unwrap(), 13);
    assert_eq!(emu.read_register_u64("R0").unwrap(), 13);
    assert_eq!(emu.read_register_u64("R1").unwrap(), 9);
}

#[test]
fn wave8_uxn_ez80_z8_spc700_s1c88_match_oracles() {
    // 1. Uxn stack VM: LIT 10, LIT 32, ADD (=42); LIT 5, SUB (=37);
    //    LIT 3, EOR (=38); LIT 4, MUL (=152); LIT2 0x0040, STA.
    let uxn_code: [u8; 21] = [
        0x80, 0x0A, // LIT 10
        0x80, 0x20, // LIT 32
        0x18, // ADD
        0x80, 0x05, // LIT 5
        0x19, // SUB
        0x80, 0x03, // LIT 3
        0x1E, // EOR
        0x80, 0x04, // LIT 4
        0x1A, // MUL
        0xA0, 0x00, 0x40, // LIT2 0x0040
        0x15, // STA
        0x40, 0x00, 0xEB, // JMI 0x0200
    ];
    let entry = 0x100u64;
    let mut emu = build_raw_emulator_at(&uxn_code, "Uxn:BE:16:default", entry, 128);
    let outcome = emu.run_until_pc(0x0200).expect("Uxn");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(
        emu.state
            .read_space(emu.state.ram_space(), 0x40, 1)
            .unwrap(),
        [152]
    );
    assert_eq!(emu.read_register_u64("WP").unwrap(), 0);

    // 2. Zilog eZ80, ADL and Z80 modes: LD A,10; ADD A,32; SUB 5; XOR 3;
    //    ADD A,A; ADD A,A (=152); JR next.
    let ez80_code: [u8; 12] = [
        0x3E, 0x0A, // LD A, 10
        0xC6, 0x20, // ADD A, 32
        0xD6, 0x05, // SUB 5
        0xEE, 0x03, // XOR 3
        0x87, // ADD A, A
        0x87, // ADD A, A
        0x18, 0x00, // JR next
    ];
    let entry = 0x100u64;
    let mut emu = build_raw_emulator_at(&ez80_code, "eZ80:LE:24:ADL", entry, 128);
    let outcome = emu
        .run_until_pc(entry + ez80_code.len() as u64)
        .expect("eZ80 ADL");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("A").unwrap(), 152);
    let mut emu = build_raw_emulator_at(&ez80_code, "eZ80:LE:24:Z80", entry, 128);
    let outcome = emu
        .run_until_pc(entry + ez80_code.len() as u64)
        .expect("eZ80 Z80");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("A").unwrap(), 152);

    // 3. Z8 (internal and external stack): LD R4,#10; ADD R4,#32; SUB R4,#5;
    //    XOR R4,#3; ADD R4,#0x72 (=152); JP 0x0200.
    let z8_code: [u8; 18] = [
        0xE6, 0x04, 0x0A, // LD R4, #10
        0x06, 0x04, 0x20, // ADD R4, #32
        0x26, 0x04, 0x05, // SUB R4, #5
        0xB6, 0x04, 0x03, // XOR R4, #3
        0x06, 0x04, 0x72, // ADD R4, #0x72
        0x8D, 0x02, 0x00, // JP 0x0200
    ];
    let entry = 0x100u64;
    let mut emu = build_raw_emulator_at(&z8_code, "Z8:BE:16:default", entry, 128);
    let outcome = emu.run_until_pc(0x0200).expect("Z8 default");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    let rf = emu.state.spaces_layout.by_name["rf"];
    assert_eq!(emu.state.read_space(rf, 0x04, 1).unwrap(), [152]);
    let mut emu = build_raw_emulator_at(&z8_code, "Z8:BE:16:extstack", entry, 128);
    let outcome = emu.run_until_pc(0x0200).expect("Z8 extstack");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    let rf = emu.state.spaces_layout.by_name["rf"];
    assert_eq!(emu.state.read_space(rf, 0x04, 1).unwrap(), [152]);

    // 4. SPC700 native and 65816 mnemonic variants: MOV A,#10; MOV X,#32;
    //    MOV Y,#5; MOV A,#19; ASL A x3 (=152); BRA next.
    let spc700_code: [u8; 13] = [
        0xE8, 0x0A, // MOV A, #10
        0xCD, 0x20, // MOV X, #32
        0x8D, 0x05, // MOV Y, #5
        0xE8, 0x13, // MOV A, #19
        0x1C, // ASL A
        0x1C, // ASL A
        0x1C, // ASL A
        0x2F, 0x00, // BRA next
    ];
    let entry = 0x200u64;
    let mut emu = build_raw_emulator_at(&spc700_code, "spc700:LE:16:default", entry, 128);
    let outcome = emu
        .run_until_pc(entry + spc700_code.len() as u64)
        .expect("spc700");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("A").unwrap(), 152);
    assert_eq!(emu.read_register_u64("X").unwrap(), 32);
    assert_eq!(emu.read_register_u64("Y").unwrap(), 5);
    let mut emu = build_raw_emulator_at(&spc700_code, "spc700:LE:16:65816", entry, 128);
    let outcome = emu
        .run_until_pc(entry + spc700_code.len() as u64)
        .expect("spc700 65816");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("A").unwrap(), 152);
    assert_eq!(emu.read_register_u64("X").unwrap(), 32);
    assert_eq!(emu.read_register_u64("Y").unwrap(), 5);

    // 5. Seiko Epson S1C88: LD A,#10; ADD A,#32; SUB A,#5; XOR A,#3;
    //    ADD A,A; ADD A,A (=152); JRL next.
    let s1c88_code: [u8; 13] = [
        0xB0, 0x0A, // LD A, #10
        0x02, 0x20, // ADD A, #32
        0x12, 0x05, // SUB A, #5
        0x3A, 0x03, // XOR A, #3
        0x00, // ADD A, A
        0x00, // ADD A, A
        0xF3, 0x01, 0x00, // JRL next
    ];
    let entry = 0x100u64;
    let mut emu = build_raw_emulator_at(&s1c88_code, "S1C88:LE:16:default", entry, 128);
    let outcome = emu
        .run_until_pc(entry + s1c88_code.len() as u64)
        .expect("S1C88");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("A").unwrap(), 152);

    // 6. Signetics 2650: LODI R0,#10; ADDI R0,#32; SUBI R0,#5; EORI R0,#3
    //    (=38); RRL R0 x2 (=152); BCTR un,relD +0 (next).
    let s2650_code: [u8; 12] = [
        0x04, 0x0A, // LODI R0, #10
        0x84, 0x20, // ADDI R0, #32
        0xA4, 0x05, // SUBI R0, #5
        0x24, 0x03, // EORI R0, #3
        0xD0, // RRL R0
        0xD0, // RRL R0
        0x1B, 0x00, // BCTR un, relD +0
    ];
    let entry = 0x100u64;
    let mut emu = build_raw_emulator_at(&s2650_code, "2650:BE:16:default", entry, 128);
    let outcome = emu
        .run_until_pc(entry + s2650_code.len() as u64)
        .expect("2650");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("R0").unwrap(), 152);
}

#[test]
fn wave8_tms9900_match_oracle() {
    // TMS9900: LI R0,#10; AI R0,#32 (=42); AI R0,#110 (=152); B @0x0200.
    // Each instruction is 16-bit big-endian; LI/AI take one extension word.
    let words: [u16; 8] = [
        0x0200, 0x000A, // LI R0, 10
        0x0220, 0x0020, // AI R0, 32
        0x0220, 0x006E, // AI R0, 110
        0x0460, 0x0200, // B @0x0200
    ];
    let code: Vec<u8> = words.into_iter().flat_map(|w| w.to_be_bytes()).collect();
    let entry = 0x100u64;
    let mut emu = build_raw_emulator_at(&code, "TMS9900:BE:16:default", entry, 128);
    let outcome = emu.run_until_pc(0x0200).expect("TMS9900");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("R0").unwrap(), 152);
}

#[test]
fn wave8_moxie_match_oracles() {
    // Moxie: LDI r0,10; LDI r1,32; ADD r0,r1 (=42); LDI r2,5; SUB r0,r2
    // (=37); LDI r3,3; XOR r0,r3 (=38); LDI r4,2; ASHL r0,r4 (=152);
    // JMPA 0x0200.
    let build_code = |big_endian: bool| -> Vec<u8> {
        let mut code = Vec::new();
        let push16 = |code: &mut Vec<u8>, v: u16| {
            code.extend_from_slice(&if big_endian {
                v.to_be_bytes()
            } else {
                v.to_le_bytes()
            });
        };
        let push32 = |code: &mut Vec<u8>, v: u32| {
            code.extend_from_slice(&if big_endian {
                v.to_be_bytes()
            } else {
                v.to_le_bytes()
            });
        };
        // Register fields index the attach table [fp sp r0 r1 r2 r3 ...],
        // so r0..r4 are encoded as 2..6.
        let ldi = |code: &mut Vec<u8>, reg: u16, imm: u32| {
            push16(code, 0x0100 | (reg << 4));
            push32(code, imm);
        };
        ldi(&mut code, 2, 10); // r0
        ldi(&mut code, 3, 32); // r1
        push16(&mut code, 0x0523); // ADD r0, r1
        ldi(&mut code, 4, 5); // r2
        push16(&mut code, 0x2924); // SUB r0, r2
        ldi(&mut code, 5, 3); // r3
        push16(&mut code, 0x2E25); // XOR r0, r3
        ldi(&mut code, 6, 2); // r4
        push16(&mut code, 0x2826); // ASHL r0, r4
        push16(&mut code, 0x1A00); // JMPA target
        push32(&mut code, 0x0200);
        code
    };
    let check_regs = |emu: &mut Emulator, language_id: &str| {
        for (reg, want) in [("r0", 152), ("r1", 32), ("r2", 5), ("r3", 3), ("r4", 2)] {
            assert_eq!(
                emu.read_register_u64(reg).unwrap(),
                want,
                "{language_id} {reg}"
            );
        }
    };
    let entry = 0x100u64;
    let be_code = build_code(true);
    let mut emu = build_raw_emulator_at(&be_code, "moxie:BE:32:default", entry, 128);
    let outcome = emu.run_until_pc(0x0200).expect("moxie:BE:32:default");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    check_regs(&mut emu, "moxie:BE:32:default");
    let le_code = build_code(false);
    let mut emu = build_raw_emulator_at(&le_code, "moxie:LE:32:default", entry, 128);
    let outcome = emu.run_until_pc(0x0200).expect("moxie:LE:32:default");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    check_regs(&mut emu, "moxie:LE:32:default");
}

#[test]
fn wave9_sam8_and_scmp_match_oracles() {
    // 1. Samsung SAM8 / SAM88RCRI: LD rf[4],#10; ADD rf[4],#32; SUB rf[4],#5;
    //    XOR rf[4],#3; ADD rf[4],#0x72 (=152); JP 0x0200.
    let sam8_code: [u8; 18] = [
        0xE6, 0x04, 0x0A, // LD rf[4], #10
        0x06, 0x04, 0x20, // ADD rf[4], #32
        0x26, 0x04, 0x05, // SUB rf[4], #5
        0xB6, 0x04, 0x03, // XOR rf[4], #3
        0x06, 0x04, 0x72, // ADD rf[4], #0x72
        0x8D, 0x02, 0x00, // JP 0x0200
    ];
    let entry = 0x100u64;
    let mut emu = build_raw_emulator_at(&sam8_code, "SAM8:BE:16:default", entry, 128);
    let outcome = emu.run_until_pc(0x0200).expect("SAM8");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    let rf = emu.state.spaces_layout.by_name["rf"];
    assert_eq!(emu.state.read_space(rf, 0x04, 1).unwrap(), [152]);
    let mut emu = build_raw_emulator_at(&sam8_code, "SAM88RCRI:BE:16:default", entry, 128);
    let outcome = emu.run_until_pc(0x0200).expect("SAM88RCRI");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    let rf = emu.state.spaces_layout.by_name["rf"];
    assert_eq!(emu.state.read_space(rf, 0x04, 1).unwrap(), [152]);

    // 2. National Semiconductor SC/MP: LDI #19; ADI #19; ADI #38; ADI #76
    //    (=152); JMP relD +0 (next).
    let scmp_code: [u8; 10] = [
        0xC4, 0x13, // LDI #19
        0xF4, 0x13, // ADI #19 -> 38
        0xF4, 0x26, // ADI #38 -> 76
        0xF4, 0x4C, // ADI #76 -> 152
        0x90, 0x00, // JMP +0
    ];
    let entry = 0x100u64;
    let mut emu = build_raw_emulator_at(&scmp_code, "SCMP:LE:16:default", entry, 128);
    let outcome = emu
        .run_until_pc(entry + scmp_code.len() as u64)
        .expect("SCMP");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("AC").unwrap(), 152);
}

#[test]
fn wave10_picoblaze_vmu_z8000_and_78k0_match_oracles() {
    // 1. Xilinx PicoBlaze: LOAD s0,#10; ADD s0,#32; SUB s0,#5; XOR s0,#3;
    //    ADD s0,#0x72 (=152); JUMP to the next instruction.
    // The 18-bit instruction word is stored big-endian; instruction addresses
    // are 3-byte units, so entry 0x300 is word 0x100 and the next word is 0x106.
    let kcpsm3_code: [u8; 18] = [
        0x00, 0x00, 0x0A, // LOAD s0, #10
        0x01, 0x80, 0x20, // ADD s0, #32
        0x01, 0xC0, 0x05, // SUB s0, #5
        0x00, 0xE0, 0x03, // XOR s0, #3
        0x01, 0x80, 0x72, // ADD s0, #0x72
        0x03, 0x41, 0x06, // JUMP 0x106
    ];
    let entry = 0x300u64;
    let stop = 0x312u64;
    let mut emu = build_raw_emulator_at(&kcpsm3_code, "KCPSM3:BE:24:default", entry, 128);
    let outcome = emu.run_until_pc(stop).expect("KCPSM3");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("s0").unwrap(), 152);

    let kcpsm6_code: [u8; 18] = [
        0x00, 0x10, 0x0A, // LOAD s0, #10
        0x01, 0x10, 0x20, // ADD s0, #32
        0x01, 0x90, 0x05, // SUB s0, #5
        0x00, 0x70, 0x03, // XOR s0, #3
        0x01, 0x10, 0x72, // ADD s0, #0x72
        0x02, 0x21, 0x06, // JUMP 0x106
    ];
    let mut emu = build_raw_emulator_at(&kcpsm6_code, "KCPSM6:BE:24:default", entry, 128);
    let outcome = emu.run_until_pc(stop).expect("KCPSM6");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("s0").unwrap(), 152);

    // 2. Sanyo LC8670 VMU (default and dynamic bank variants):
    //    MOV #10, 0x100 (ACC); ADD #32; SUB #5; XOR #3; ADD #0x72 (=152);
    //    BR to the next instruction.
    let vmu_code: [u8; 13] = [
        0x23, 0x00, 0x0A, // MOV #10, 0x100 (ACC)
        0x81, 0x20, // ADD #32
        0xA1, 0x05, // SUB #5
        0xF1, 0x03, // XOR #3
        0x81, 0x72, // ADD #0x72
        0x01, 0x00, // BR next
    ];
    let entry = 0x100u64;
    let stop = entry + vmu_code.len() as u64;
    let mut emu = build_raw_emulator_at(&vmu_code, "LC8670:LE:8:VMU", entry, 128);
    let outcome = emu.run_until_pc(stop).expect("VMU");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    let ram = emu.state.spaces_layout.by_name["ram"];
    assert_eq!(emu.state.read_space(ram, 0x100, 1).unwrap(), [152]);
    let mut emu = build_raw_emulator_at(&vmu_code, "LC8670:LE:8:VMU-dynamic", entry, 128);
    let outcome = emu.run_until_pc(stop).expect("VMU-dynamic");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    let ram = emu.state.spaces_layout.by_name["ram"];
    assert_eq!(emu.state.read_space(ram, 0x100, 1).unwrap(), [152]);

    // 3. Zilog Z8001/Z8002: ADD R0,#10; ADD R0,#32; ADD R0,#110 (=152);
    //    JR to the next word.
    let z8000_code: [u8; 14] = [
        0x01, 0x00, 0x00, 0x0A, // ADD R0, #10
        0x01, 0x00, 0x00, 0x20, // ADD R0, #32
        0x01, 0x00, 0x00, 0x6E, // ADD R0, #110
        0xE8, 0x00, // JR next
    ];
    let entry = 0x100u64;
    let stop = entry + z8000_code.len() as u64;
    let mut emu = build_raw_emulator_at(&z8000_code, "Z8001:BE:32:segmented", entry, 128);
    let outcome = emu.run_until_pc(stop).expect("Z8001");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("R0").unwrap(), 152);
    let mut emu = build_raw_emulator_at(&z8000_code, "Z8002:BE:16:default", entry, 128);
    let outcome = emu.run_until_pc(stop).expect("Z8002");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("R0").unwrap(), 152);

    // 4. NEC 78K/0: MOV A,#10; ADD A,#32; SUB A,#5; XOR A,#3;
    //    ADD A,#0x72 (=152); BR to the next byte.
    let k78_code: [u8; 12] = [
        0xA1, 0x0A, // MOV A, #10
        0x0D, 0x20, // ADD A, #32
        0x1D, 0x05, // SUB A, #5
        0x7D, 0x03, // XOR A, #3
        0x0D, 0x72, // ADD A, #0x72
        0xFA, 0x00, // BR next
    ];
    let entry = 0x100u64;
    let stop = entry + k78_code.len() as u64;
    let mut emu = build_raw_emulator_at(&k78_code, "78K0:LE:16:default", entry, 128);
    let outcome = emu.run_until_pc(stop).expect("78K0");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("A").unwrap(), 152);

    let k78s_code: [u8; 13] = [
        0x0A, 0xF3, 0x0A, // MOV A, #10
        0x83, 0x20, // ADD A, #32
        0x93, 0x05, // SUB A, #5
        0x43, 0x03, // XOR A, #3
        0x83, 0x72, // ADD A, #0x72
        0x30, 0x00, // BR next
    ];
    let stop = entry + k78s_code.len() as u64;
    let mut emu = build_raw_emulator_at(&k78s_code, "78K0S:LE:16:default", entry, 128);
    let outcome = emu.run_until_pc(stop).expect("78K0S");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("A").unwrap(), 152);
}

#[test]
fn wave11_huc6280_st7_melps740_stm8_match_oracles() {
    // 1. Hudson HuC6280: LDA #10; CLC; ADC #32 (=42); SEC; SBC #5 (=37);
    //    EOR #3 (=38); ASL A; ASL A (=152); BRA next.
    let huc6280_code: [u8; 14] = [
        0xA9, 0x0A, // LDA #10
        0x18, // CLC
        0x69, 0x20, // ADC #32
        0x38, // SEC
        0xE9, 0x05, // SBC #5
        0x49, 0x03, // EOR #3
        0x0A, // ASL A
        0x0A, // ASL A
        0x80, 0x00, // BRA next
    ];
    let entry = 0x100u64;
    let stop = entry + huc6280_code.len() as u64;
    let mut emu = build_raw_emulator_at(&huc6280_code, "HuC6280:LE:16:default", entry, 128);
    let outcome = emu.run_until_pc(stop).expect("HuC6280");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("A").unwrap(), 152);

    // 2. STMicroelectronics ST7 / ST72: LD A,#10; ADD A,#32; SUB A,#5;
    //    XOR A,#3; ADD A,#0x72 (=152); JRA next.
    let st7_code: [u8; 12] = [
        0xA6, 0x0A, // LD A, #10
        0xAB, 0x20, // ADD A, #32
        0xA0, 0x05, // SUB A, #5
        0xA8, 0x03, // XOR A, #3
        0xAB, 0x72, // ADD A, #0x72
        0x20, 0x00, // JRA next
    ];
    let stop = entry + st7_code.len() as u64;
    let mut emu = build_raw_emulator_at(&st7_code, "ST7:BE:16:default", entry, 128);
    let outcome = emu.run_until_pc(stop).expect("ST7");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("A").unwrap(), 152);
    let mut emu = build_raw_emulator_at(&st7_code, "ST72:BE:16:default", entry, 128);
    let outcome = emu.run_until_pc(stop).expect("ST72");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("A").unwrap(), 152);

    // 3. Mitsubishi MELPS 740: LDA #10; CLC; ADC #32; SEC; SBC #5;
    //    EOR #3; ASL A x2 (=152); BRA next.
    let melps740_code: [u8; 14] = [
        0xA9, 0x0A, // LDA #10
        0x18, // CLC
        0x69, 0x20, // ADC #32
        0x38, // SEC
        0xE9, 0x05, // SBC #5
        0x49, 0x03, // EOR #3
        0x0A, // ASL A
        0x0A, // ASL A
        0x80, 0x00, // BRA next
    ];
    let stop = entry + melps740_code.len() as u64;
    let mut emu = build_raw_emulator_at(&melps740_code, "MELPS740:LE:16:default", entry, 128);
    let outcome = emu.run_until_pc(stop).expect("MELPS740 default");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("A").unwrap(), 152);
    let mut emu = build_raw_emulator_at(&melps740_code, "MELPS740:LE:16:wit", entry, 128);
    let outcome = emu.run_until_pc(stop).expect("MELPS740 wit");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("A").unwrap(), 152);
    let mut emu = build_raw_emulator_at(&melps740_code, "MELPS740:LE:16:muldiv", entry, 128);
    let outcome = emu.run_until_pc(stop).expect("MELPS740 muldiv");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("A").unwrap(), 152);

    // 4. STMicroelectronics STM8 (large and medium memory models):
    //    LD A,#10; ADD A,#32; SUB A,#5; XOR A,#3; ADD A,#0x72 (=152); JRA next.
    let stm8_code: [u8; 12] = [
        0xA6, 0x0A, // LD A, #10
        0xAB, 0x20, // ADD A, #32
        0xA0, 0x05, // SUB A, #5
        0xA8, 0x03, // XOR A, #3
        0xAB, 0x72, // ADD A, #0x72
        0x20, 0x00, // JRA next
    ];
    let stop = entry + stm8_code.len() as u64;
    let mut emu = build_raw_emulator_at(&stm8_code, "STM8:BE:24:default", entry, 128);
    let outcome = emu.run_until_pc(stop).expect("STM8 large");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("A").unwrap(), 152);
    let mut emu = build_raw_emulator_at(&stm8_code, "STM8:BE:16:default", entry, 128);
    let outcome = emu.run_until_pc(stop).expect("STM8 medium");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("A").unwrap(), 152);
}

#[test]
fn wave12_konami_z380_s1c6200_xavix_and_tlcs90_match_oracles() {
    // 1. Konami CPU: LDA #10; ADDA #32 (=42); SUBA #5 (=37); EORA #3 (=38);
    //    ADDA #0x72 (=152); BRA next.
    let konami_code: [u8; 12] = [
        0x10, 0x0A, // LDA #10
        0x14, 0x20, // ADDA #32
        0x1C, 0x05, // SUBA #5
        0x2C, 0x03, // EORA #3
        0x14, 0x72, // ADDA #0x72
        0x60, 0x00, // BRA next
    ];
    let entry = 0x100u64;
    let stop = entry + konami_code.len() as u64;
    let mut emu = build_raw_emulator_at(&konami_code, "KONAMI:BE:16:default", entry, 128);
    let outcome = emu.run_until_pc(stop).expect("KONAMI");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("A").unwrap(), 152);

    // 2. Zilog Z380: LD A,#10; ADD A,#32; SUB #5; XOR #3; ADD A,A x2
    //    (=152); JR next.
    let z380_code: [u8; 12] = [
        0x3E, 0x0A, // LD A, #10
        0xC6, 0x20, // ADD A, #32
        0xD6, 0x05, // SUB #5
        0xEE, 0x03, // XOR #3
        0x87, // ADD A, A
        0x87, // ADD A, A
        0x18, 0x00, // JR next
    ];
    let stop = entry + z380_code.len() as u64;
    let mut emu = build_raw_emulator_at(&z380_code, "Z380:LE:32:default", entry, 128);
    let outcome = emu.run_until_pc(stop).expect("Z380");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("A").unwrap(), 152);

    // 3. Seiko Epson S1C6200: LD A,#9; LD B,#3; ADD A,B (=12); SUB A,B (=9);
    //    XOR A,B (=10); JP next. Program memory is word-addressed (wordsize=2):
    //    entry 0x100 is word 0x80 and the 6 instructions end at word 0x86.
    let s1c6200_code: [u8; 12] = [
        0x0E, 0x09, // LD A, #9
        0x0E, 0x13, // LD B, #3
        0x0A, 0x81, // ADD A, B
        0x0A, 0xA1, // SUB A, B
        0x0A, 0xE1, // XOR A, B
        0x00, 0x86, // JP word 0x86 (byte 0x10C)
    ];
    let stop = entry + s1c6200_code.len() as u64;
    let mut emu = build_raw_emulator_at(&s1c6200_code, "S1C6200:BE:16:default", entry, 128);
    let outcome = emu.run_until_pc(stop).expect("S1C6200");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("A").unwrap(), 10);
    assert_eq!(emu.read_register_u64("B").unwrap(), 3);

    // 4. XaviX: LDA #10; CLC; ADC #32; SEC; SBC #5; EOR #3; ASL x2 (=152);
    //    JMP 0x0200.
    let xavix_code: [u8; 15] = [
        0xA9, 0x0A, // LDA #10
        0x18, // CLC
        0x69, 0x20, // ADC #32
        0x38, // SEC
        0xE9, 0x05, // SBC #5
        0x49, 0x03, // EOR #3
        0x0A, // ASL
        0x0A, // ASL
        0x4C, 0x00, 0x02, // JMP 0x0200
    ];
    let mut emu = build_raw_emulator_at(&xavix_code, "XaviX:LE:24:default", entry, 128);
    let outcome = emu.run_until_pc(0x0200).expect("XaviX");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("A").unwrap(), 152);

    // 5. Toshiba TLCS-90: LD A,#10; ADD A,#32; SUB A,#5; XOR A,#3;
    //    ADD A,#0x72 (=152); JR next.
    let tlcs90_code: [u8; 12] = [
        0x36, 0x0A, // LD A, #10
        0x68, 0x20, // ADD A, #32
        0x6A, 0x05, // SUB A, #5
        0x6D, 0x03, // XOR A, #3
        0x68, 0x72, // ADD A, #0x72
        0xC8, 0x00, // JR next
    ];
    let stop = entry + tlcs90_code.len() as u64;
    let mut emu = build_raw_emulator_at(&tlcs90_code, "TLCS90:LE:16:default", entry, 128);
    let outcome = emu.run_until_pc(stop).expect("TLCS90");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("A").unwrap(), 152);
}

#[test]
fn wave13_f2mc16_m7700_m7900_and_st9_match_oracles() {
    // 1. Fujitsu F2MC-16LX: MOV A,#10; ADD A,#32; SUB A,#5; XOR A,#3;
    //    ADD A,#0x72 (=152); BRA next.
    let f2mc_code: [u8; 12] = [
        0x42, 0x0A, // MOV A, #10
        0x30, 0x20, // ADD A, #32
        0x31, 0x05, // SUB A, #5
        0x36, 0x03, // XOR A, #3
        0x30, 0x72, // ADD A, #0x72
        0x60, 0x00, // BRA next
    ];
    let entry = 0x100u64;
    let stop = entry + f2mc_code.len() as u64;
    let mut emu = build_raw_emulator_at(&f2mc_code, "F2MC:LE:24:default", entry, 128);
    let outcome = emu.run_until_pc(stop).expect("F2MC");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("AL").unwrap(), 152);

    // 2. Mitsubishi 7700: LDA #10; CLC; ADC #32; SEC; SBC #5; EOR #3;
    //    ASL A x2 (=152); BRA next. Data length defaults to 16 bits, so each
    //    immediate is little-endian and two bytes wide.
    let m7700_code: [u8; 18] = [
        0xA9, 0x0A, 0x00, // LDA #10
        0x18, // CLC
        0x69, 0x20, 0x00, // ADC #32
        0x38, // SEC
        0xE9, 0x05, 0x00, // SBC #5
        0x49, 0x03, 0x00, // EOR #3
        0x0A, // ASL A
        0x0A, // ASL A
        0x80, 0x00, // BRA next
    ];
    let stop = entry + m7700_code.len() as u64;
    let mut emu = build_raw_emulator_at(&m7700_code, "M7700:LE:24:default", entry, 128);
    let outcome = emu.run_until_pc(stop).expect("M7700");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("A").unwrap(), 152);

    // 3. Mitsubishi 7900 (default DPR0 and DPR4 variants): LDA #10;
    //    ADD #32; SUB #5; EOR #3; ASL A x2 (=152); BRA next.
    let m7900_code: [u8; 16] = [
        0x16, 0x0A, 0x00, // LDA A, #10
        0x26, 0x20, 0x00, // ADD A, #32
        0x36, 0x05, 0x00, // SUB A, #5
        0x76, 0x03, 0x00, // EOR A, #3
        0x03, // ASL A
        0x03, // ASL A
        0x20, 0x00, // BRA next
    ];
    let stop = entry + m7900_code.len() as u64;
    let mut emu = build_raw_emulator_at(&m7900_code, "M7900:LE:24:default", entry, 128);
    let outcome = emu.run_until_pc(stop).expect("M7900 default");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("A").unwrap(), 152);
    let mut emu = build_raw_emulator_at(&m7900_code, "M7900:LE:24:DPR4", entry, 128);
    let outcome = emu.run_until_pc(stop).expect("M7900 DPR4");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("A").unwrap(), 152);

    // 4. STMicroelectronics ST9 / ST9+: LD r0,#10; ADD r0,#32; SUB r0,#5;
    //    XOR r0,#3; ADD r0,#0x72 (=152); JR next. The working register r0
    //    resolves through the default zero register pointer to the register
    //    file at rf:0.
    let st9_code: [u8; 17] = [
        0xF5, 0xD0, 0x0A, // LD r0, #10
        0x45, 0xD0, 0x20, // ADD r0, #32
        0x55, 0xD0, 0x05, // SUB r0, #5
        0x65, 0xD0, 0x03, // XOR r0, #3
        0x45, 0xD0, 0x72, // ADD r0, #0x72
        0x8B, 0x00, // JR next
    ];
    let stop = entry + st9_code.len() as u64;
    let mut emu = build_raw_emulator_at(&st9_code, "ST9:BE:16:default", entry, 128);
    let outcome = emu.run_until_pc(stop).expect("ST9");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    let rf = emu.state.spaces_layout.by_name["rf"];
    assert_eq!(emu.state.read_space(rf, 0, 1).unwrap(), [152]);
    let mut emu = build_raw_emulator_at(&st9_code, "ST9:BE:24:ST9+", entry, 128);
    let outcome = emu.run_until_pc(stop).expect("ST9+");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    let rf = emu.state.spaces_layout.by_name["rf"];
    assert_eq!(emu.state.read_space(rf, 0, 1).unwrap(), [152]);
}

#[test]
fn wave14_f8_tlcs900h_upd78_and_upd7810_match_oracles() {
    // 1. Fairchild F8 / Mostek MK3870: LI #10; AI #32 (=42); XI #3 (=41);
    //    AI #0x6F (=152); BR next (+1 relative to the post-opcode address).
    let f8_code: [u8; 10] = [
        0x20, 0x0A, // LI #10
        0x24, 0x20, // AI #32
        0x23, 0x03, // XI #3
        0x24, 0x6F, // AI #0x6F
        0x90, 0x01, // BR next
    ];
    let entry = 0x100u64;
    let stop = entry + f8_code.len() as u64;
    let mut emu = build_raw_emulator_at(&f8_code, "F8:BE:16:default", entry, 128);
    let outcome = emu.run_until_pc(stop).expect("F8:BE:16:default");
    assert!(
        matches!(outcome, RunOutcome::Returned),
        "F8:BE:16:default: {outcome:?}"
    );
    assert_eq!(emu.read_register_u64("A").unwrap(), 152, "F8:BE:16:default");
    let mut emu = build_raw_emulator_at(&f8_code, "F8:BE:16:F3850", entry, 128);
    let outcome = emu.run_until_pc(stop).expect("F8:BE:16:F3850");
    assert!(
        matches!(outcome, RunOutcome::Returned),
        "F8:BE:16:F3850: {outcome:?}"
    );
    assert_eq!(emu.read_register_u64("A").unwrap(), 152, "F8:BE:16:F3850");
    let mut emu = build_raw_emulator_at(&f8_code, "F8:BE:16:MK3870", entry, 128);
    let outcome = emu.run_until_pc(stop).expect("F8:BE:16:MK3870");
    assert!(
        matches!(outcome, RunOutcome::Returned),
        "F8:BE:16:MK3870: {outcome:?}"
    );
    assert_eq!(emu.read_register_u64("A").unwrap(), 152, "F8:BE:16:MK3870");
    let mut emu = build_raw_emulator_at(&f8_code, "F8:BE:16:F3870", entry, 128);
    let outcome = emu.run_until_pc(stop).expect("F8:BE:16:F3870");
    assert!(
        matches!(outcome, RunOutcome::Returned),
        "F8:BE:16:F3870: {outcome:?}"
    );
    assert_eq!(emu.read_register_u64("A").unwrap(), 152, "F8:BE:16:F3870");
    let mut emu = build_raw_emulator_at(&f8_code, "F8:BE:16:MK3873", entry, 128);
    let outcome = emu.run_until_pc(stop).expect("F8:BE:16:MK3873");
    assert!(
        matches!(outcome, RunOutcome::Returned),
        "F8:BE:16:MK3873: {outcome:?}"
    );
    assert_eq!(emu.read_register_u64("A").unwrap(), 152, "F8:BE:16:MK3873");

    // 2. Toshiba TLCS-900/H: LD A,#10; ADD A,#32; SUB A,#5; XOR A,#3;
    //    ADD A,#0x72 (=152); JR under condition T to the next byte.
    let tlcs900h_code: [u8; 16] = [
        0x21, 0x0A, // LD A, #10
        0xC9, 0xC8, 0x20, // ADD A, #32
        0xC9, 0xCA, 0x05, // SUB A, #5
        0xC9, 0xCD, 0x03, // XOR A, #3
        0xC9, 0xC8, 0x72, // ADD A, #0x72
        0x68, 0x00, // JR T, next
    ];
    let stop = entry + tlcs900h_code.len() as u64;
    let mut emu = build_raw_emulator_at(&tlcs900h_code, "TLCS900H:LE:32:default", entry, 128);
    let outcome = emu.run_until_pc(stop).expect("TLCS900H");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("A").unwrap(), 152);

    // 3. NEC uCOM-87AD (uPD78C1x): MVI A,#10; ADI A,#32; SUI A,#5;
    //    XRI A,#3; ADI A,#0x72 (=152); JMP 0x0200.
    let upd78_code: [u8; 13] = [
        0x69, 0x0A, // MVI A, #10
        0x46, 0x20, // ADI A, #32
        0x66, 0x05, // SUI A, #5
        0x16, 0x03, // XRI A, #3
        0x46, 0x72, // ADI A, #0x72
        0x54, 0x00, 0x02, // JMP 0x0200
    ];
    let mut emu = build_raw_emulator_at(&upd78_code, "upd78:LE:16:default", entry, 128);
    let outcome = emu.run_until_pc(0x0200).expect("upd78");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("A").unwrap(), 152);

    // 4. NEC uPD7810: MVI A,#10; MVI B,#32; ADD A,B; MVI C,#5; SUB A,C;
    //    MVI D,#3; XRA A,D; MVI E,#0x72; ADD A,E (=152); JMP 0x0200.
    let upd7810_code: [u8; 21] = [
        0x69, 0x0A, // MVI A, #10
        0x6A, 0x20, // MVI B, #32
        0x60, 0xC2, // ADD A, B
        0x6B, 0x05, // MVI C, #5
        0x60, 0xE3, // SUB A, C
        0x6C, 0x03, // MVI D, #3
        0x60, 0x94, // XRA A, D
        0x6D, 0x72, // MVI E, #0x72
        0x60, 0xC5, // ADD A, E
        0x54, 0x00, 0x02, // JMP 0x0200
    ];
    let mut emu = build_raw_emulator_at(&upd7810_code, "uPD7810:LE:16:default", entry, 128);
    let outcome = emu.run_until_pc(0x0200).expect("uPD7810");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("A").unwrap(), 152);
}

#[test]
fn wave15_tms320c1x_tlcs870_and_propeller_match_oracles() {
    // 1. TI TMS320C1x (big- and little-endian word order):
    //    LACK #10; ADD data[0] (32); ADD data[2] (110) = 152; B next.
    //    Program space is word-addressed (wordsize=2), so entry byte 0x200 is
    //    word 0x100, the five instruction words end at word 0x105 (byte 0x20A),
    //    and the branch target word is 0x0105.
    let words: [u16; 5] = [0x7E0A, 0x0000, 0x0002, 0xF900, 0x0105];
    let entry = 0x200u64;
    let stop = entry + 10;

    let mut be_code = Vec::new();
    for w in words {
        be_code.extend_from_slice(&w.to_be_bytes());
    }
    let mut emu = build_raw_emulator_at(&be_code, "TMS320C1x:BE:16:default", entry, 128);
    let data = emu.state.spaces_layout.by_name["data"];
    for (offset, value) in [(0u64, 32u16), (2, 110)] {
        emu.state
            .write_space(data, offset, &value.to_be_bytes())
            .expect("write TMS320 data");
    }
    let outcome = emu.run_until_pc(stop).expect("TMS320C1x BE");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("ACC").unwrap(), 152);

    let mut le_code = Vec::new();
    for w in words {
        le_code.extend_from_slice(&w.to_le_bytes());
    }
    let mut emu = build_raw_emulator_at(&le_code, "TMS320C1x:LE:16:default", entry, 128);
    let data = emu.state.spaces_layout.by_name["data"];
    for (offset, value) in [(0u64, 32u16), (2, 110)] {
        emu.state
            .write_space(data, offset, &value.to_le_bytes())
            .expect("write TMS320 data");
    }
    let outcome = emu.run_until_pc(stop).expect("TMS320C1x LE");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("ACC").unwrap(), 152);

    // 2. Toshiba TLCS-870 / TLCS-870C: LD A,#10; ADD A,#32; SUB A,#5;
    //    XOR A,#3; ADD A,#0x72 (=152); JP 0x0200.
    let tlcs870_code: [u8; 13] = [
        0x30, 0x0A, // LD A, #10
        0x71, 0x20, // ADD A, #32
        0x73, 0x05, // SUB A, #5
        0x75, 0x03, // XOR A, #3
        0x71, 0x72, // ADD A, #0x72
        0xFE, 0x00, 0x02, // JP 0x0200
    ];
    let entry = 0x100u64;
    let mut emu = build_raw_emulator_at(&tlcs870_code, "TLCS870:LE:16:default", entry, 128);
    let outcome = emu.run_until_pc(0x0200).expect("TLCS870");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("A").unwrap(), 152);
    // TLCS-870/C uses different encodings for register-immediate loads and
    // accumulator immediates (LD A,#n8 is 0x18|r, ADD/SUB/XOR are 0x61/0x63/0x65).
    let tlcs870c_code: [u8; 13] = [
        0x18, 0x0A, // LD A, #10
        0x61, 0x20, // ADD A, #32
        0x63, 0x05, // SUB A, #5
        0x65, 0x03, // XOR A, #3
        0x61, 0x72, // ADD A, #0x72
        0xFE, 0x00, 0x02, // JP 0x0200
    ];
    let mut emu = build_raw_emulator_at(&tlcs870c_code, "TLCS870C:LE:16:default", entry, 128);
    let outcome = emu.run_until_pc(0x0200).expect("TLCS870C");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("A").unwrap(), 152);

    // 3. Parallax Propeller 1: MOV r0,#10; ADD r0,#32; SUB r0,#5; XOR r0,#3;
    //    ADD r0,#0x72 (=152); JMP next. Each instruction carries the always
    //    condition (con=15), immediate source (im=1), and result write (wr=1).
    let prop_instr = |op6: u32, wr: u32, s: u32| -> u32 {
        (op6 << 26) | (wr << 23) | (1 << 22) | (15 << 18) | s
    };
    let prop_words = [
        prop_instr(0x28, 1, 10),   // mov r0, #10
        prop_instr(0x20, 1, 32),   // add r0, #32
        prop_instr(0x21, 1, 5),    // sub r0, #5
        prop_instr(0x1B, 1, 3),    // xor r0, #3
        prop_instr(0x20, 1, 0x72), // add r0, #0x72
        prop_instr(0x17, 0, 0x46), // jmp #byte 0x118
    ];
    let entry = 0x100u64;
    let stop = 0x118u64;
    let mut code = Vec::new();
    for w in prop_words {
        code.extend_from_slice(&w.to_le_bytes());
    }
    let mut emu = build_raw_emulator_at(&code, "propeller:LE:16:default", entry, 128);
    let outcome = emu.run_until_pc(stop).expect("Propeller");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    let cog = emu.state.spaces_layout.by_name["cog"];
    assert_eq!(
        emu.state.read_space(cog, 0, 4).unwrap(),
        152u32.to_le_bytes()
    );
}

#[test]
fn wave16_h8500_xa_superfx_and_s12z_match_oracles() {
    // 1. Hitachi H8/500 (minimum and maximum mode): MOV.B #10,R0L;
    //    ADD.B #32,R0L; SUB.B #5,R0L; XOR.B #3,R0L; ADD.B #0x72,R0L;
    //    JMP @0x0200. The immediate ALU form is EA byte 0x04, imm8, then
    //    the g5/gRB operation byte (op << 3 | R0L).
    let h8500_code: [u8; 17] = [
        0x50, 0x0A, // MOV.B #10,R0L
        0x04, 0x20, 0x20, // ADD.B #32,R0L
        0x04, 0x05, 0x30, // SUB.B #5,R0L
        0x04, 0x03, 0x60, // XOR.B #3,R0L
        0x04, 0x72, 0x20, // ADD.B #0x72,R0L
        0x10, 0x02, 0x00, // JMP @0x0200
    ];
    let entry = 0x100u64;
    let mut emu = build_raw_emulator_at(&h8500_code, "H8500:BE:16:minimum", entry, 128);
    let outcome = emu.run_until_pc(0x0200).expect("H8500 minimum");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("R0L").unwrap(), 152);
    let mut emu = build_raw_emulator_at(&h8500_code, "H8500:BE:24:maximum", entry, 128);
    let outcome = emu.run_until_pc(0x0200).expect("H8500 maximum");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("R0L").unwrap(), 152);

    // 2. Philips XA (native and page0): MOV.b R0L,#10; ADD.b R0L,#32;
    //    SUB.b R0L,#5; XOR.b R0L,#3; ADD.b R0L,#0x72; JMP rel16.
    //    The accumulator-immediate form is opcode 0x91, (rdb<<4)|subop,
    //    then xa8; JMP rel16 at 0x10F has inst_next 0x112, so r16=0x77
    //    reaches 0x112 + 0x77*2 = 0x0200.
    let xa_code: [u8; 18] = [
        0x91, 0x08, 0x0A, // MOV.b R0L,#10
        0x91, 0x00, 0x20, // ADD.b R0L,#32
        0x91, 0x02, 0x05, // SUB.b R0L,#5
        0x91, 0x07, 0x03, // XOR.b R0L,#3
        0x91, 0x00, 0x72, // ADD.b R0L,#0x72
        0xD5, 0x00, 0x77, // JMP rel16 -> 0x0200
    ];
    let mut emu = build_raw_emulator_at(&xa_code, "XA:LE:24:default", entry, 128);
    let outcome = emu.run_until_pc(0x0200).expect("XA default");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("R0L").unwrap(), 152);
    // In page0 mode the jump displacement is unchanged for a 0x0200 target.
    let mut emu = build_raw_emulator_at(&xa_code, "XA:LE:24:page0", entry, 128);
    let outcome = emu.run_until_pc(0x0200).expect("XA page0");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("R0L").unwrap(), 152);

    // 3. Nintendo SuperFX: IBT R0..#R5; ADD/SUB register forms with the
    //    default R0 source/destination selectors; BRA to 0x0120 with a NOP
    //    delay slot (BRA at 0x0111 has inst_next 0x0113, +0x0D = 0x0120).
    let superfx_code: [u8; 20] = [
        0xA0, 0x0A, // IBT R0,#10
        0xA1, 0x20, // IBT R1,#32
        0xA2, 0x6E, // IBT R2,#110
        0x51, // ADD R1
        0x52, // ADD R2
        0xA3, 0x05, // IBT R3,#5
        0x63, // SUB R3
        0xA4, 0x03, // IBT R4,#3
        0x64, // SUB R4
        0xA5, 0x08, // IBT R5,#8
        0x55, // ADD R5
        0x05, 0x0D, // BRA +0x0D -> 0x0120
        0x01, // delay-slot NOP
    ];
    let mut emu = build_raw_emulator_at(&superfx_code, "SuperFX:LE:24:default", entry, 128);
    let outcome = emu.run_until_pc(0x0120).expect("SuperFX");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("R0").unwrap(), 152);

    // 4. NXP S12Z: LD D2,#10; ADD D2,#32; SUB D2,#5; OR D2,#3;
    //    ADD D2,#0x71; JMP 0x000200.
    let s12z_code: [u8; 19] = [
        0x90, 0x00, 0x0A, // LD D2,#10
        0x50, 0x00, 0x20, // ADD D2,#32
        0x70, 0x00, 0x05, // SUB D2,#5
        0x78, 0x00, 0x03, // OR D2,#3
        0x50, 0x00, 0x71, // ADD D2,#0x71
        0xBA, 0x00, 0x02, 0x00, // JMP 0x000200
    ];
    let mut emu = build_raw_emulator_at(&s12z_code, "S12Z:BE:24:default", entry, 128);
    let outcome = emu.run_until_pc(0x0200).expect("S12Z");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("D2").unwrap(), 152);
}

#[test]
fn wave17_cortus_epiphany_ft32_and_fr_match_oracles() {
    let entry = 0x100u64;

    // 1. Cortus APS3: MOV r2,#10; ADD r2,#32; SUB r2,#5; XOR r2,#3;
    //    ADD r2,#0x72; BRA relS. The 16-bit opcode word precedes each
    //    16-bit immediate; BRA at 0x0114 has reloc = inst_start + 2*simm8.
    let cortus_code: [u8; 22] = [
        0x0C, 0x20, 0x0A, 0x00, // mov r2,#10
        0x2C, 0x20, 0x20, 0x00, // add r2,#32
        0x3C, 0x20, 0x05, 0x00, // sub r2,#5
        0x7C, 0x20, 0x03, 0x00, // xor r2,#3
        0x2C, 0x20, 0x72, 0x00, // add r2,#0x72
        0xF2, 0x16, // bra +0x2C -> 0x0140
    ];
    let mut emu = build_raw_emulator_at(&cortus_code, "Cortus:LE:32:APS3", entry, 128);
    let outcome = emu.run_until_pc(0x0140).expect("Cortus");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("r2").unwrap(), 152);

    // 2. Adapteva Epiphany: 16-bit MOV/ADD/SUB/EOR register/immediate forms
    //    on r0/r1, then b.s REL8 (target = inst_start + simm8*2).
    let epiphany_code: [u8; 20] = [
        0x43, 0x01, // mov r0,#10
        0x03, 0x24, // mov r1,#32
        0x9A, 0x00, // add r0,r0,r1
        0xA3, 0x20, // mov r1,#5
        0xBA, 0x00, // sub r0,r0,r1
        0x63, 0x20, // mov r1,#3
        0x8A, 0x00, // eor r0,r0,r1
        0x43, 0x2E, // mov r1,#114
        0x9A, 0x00, // add r0,r0,r1
        0xE0, 0x17, // b.s +0x17 -> 0x0140
    ];
    let mut emu = build_raw_emulator_at(&epiphany_code, "epiphany:LE:32:default", entry, 128);
    let outcome = emu.run_until_pc(0x0140).expect("Epiphany");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("r0").unwrap(), 152);

    // 3. FTDI FT32: LDI/ADD/SUB/XOR long immediate forms with rimm10,
    //    then JMP (pa<<2 target). JMP word 0x00300050 reaches 0x0140.
    let ft32_code: [u8; 24] = [
        0x0A, 0x00, 0x00, 0x60, // ldk.l r0,#10
        0x00, 0x42, 0x00, 0x44, // add.l r0,r0,#32
        0x52, 0x40, 0x00, 0x44, // sub.l r0,r0,#5
        0x36, 0x40, 0x00, 0x44, // xor.l r0,r0,#3
        0x20, 0x47, 0x00, 0x44, // add.l r0,r0,#0x72
        0x50, 0x00, 0x30, 0x00, // jmp 0x0140
    ];
    let mut emu = build_raw_emulator_at(&ft32_code, "ft32:LE:32:default", entry, 128);
    let outcome = emu.run_until_pc(0x0140).expect("FT32");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("r0").unwrap(), 152);

    // 4. Fujitsu FR: big-endian 16-bit LDI:8 and register ADD/SUB/EOR,
    //    then BRA rel9 (target = inst_start + 2 + s8*2).
    let fr_code: [u8; 20] = [
        0xC0, 0xA0, // ldi:8 #10,r0
        0xC2, 0x01, // ldi:8 #32,r1
        0xA6, 0x10, // add r1,r0
        0xC0, 0x51, // ldi:8 #5,r1
        0xAC, 0x10, // sub r1,r0
        0xC0, 0x31, // ldi:8 #3,r1
        0x9A, 0x10, // eor r1,r0
        0xC7, 0x21, // ldi:8 #114,r1
        0xA6, 0x10, // add r1,r0
        0xE0, 0x16, // bra +0x16 -> 0x0140
    ];
    let mut emu = build_raw_emulator_at(&fr_code, "FR:BE:32:default", entry, 128);
    let outcome = emu.run_until_pc(0x0140).expect("FR");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("r0").unwrap(), 152);
}

#[test]
fn wave18_a29k_nova_and_topsm_match_oracles() {
    // 1. AMD Am29000 (big- and little-endian): CONST gr96/#10, CONST gr97/#32,
    //    ADD gr96,gr96,gr97, CONST gr97/#5, SUB, CONST gr97/#3, XOR,
    //    CONST gr97/#114, ADD, JMP absolute 0x0140 with a NOP delay slot.
    let a29k_words: [u32; 11] = [
        0x0300600A, // const gr96,#10
        0x03006120, // const gr97,#32
        0x14606061, // add gr96,gr96,gr97
        0x03006105, // const gr97,#5
        0x24606061, // sub gr96,gr96,gr97
        0x03006103, // const gr97,#3
        0x94606061, // xor gr96,gr96,gr97
        0x03006172, // const gr97,#114
        0x14606061, // add gr96,gr96,gr97
        0xA1000050, // jmp 0x0140
        0x70400101, // nop (delay slot)
    ];
    let entry = 0x100u64;
    let mut be_code = Vec::new();
    for w in a29k_words {
        be_code.extend_from_slice(&w.to_be_bytes());
    }
    let mut emu = build_raw_emulator_at(&be_code, "a29k:BE:32:default", entry, 128);
    let outcome = emu.run_until_pc(0x0140).expect("a29k BE");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("gr96").unwrap(), 152);
    let mut le_code = Vec::new();
    for w in a29k_words {
        le_code.extend_from_slice(&w.to_le_bytes());
    }
    let mut emu = build_raw_emulator_at(&le_code, "a29k:LE:32:default", entry, 128);
    let outcome = emu.run_until_pc(0x0140).expect("a29k LE");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("gr96").unwrap(), 152);

    // 2. Data General Nova (word-addressed, big-endian): ADD AC1,AC0;
    //    SUB AC2,AC0; ADD AC3,AC0; JMP +0x1D to word 0x0120. Initial ACs:
    //    10, 32, 5, 115 -> 42 -> 37 -> 152.
    let nova_code: [u8; 8] = [
        0xA6, 0x00, // add AC1,AC0
        0xC5, 0x00, // sub AC2,AC0
        0xE6, 0x00, // add AC3,AC0
        0x01, 0x1D, // jmp 0x0120 (inst_start + 0x1D)
    ];
    let entry = 0x200u64;
    let mut emu = build_raw_emulator_at(&nova_code, "Nova:BE:16:default", entry, 128);
    emu.write_register_u64("AC0", 10).unwrap();
    emu.write_register_u64("AC1", 32).unwrap();
    emu.write_register_u64("AC2", 5).unwrap();
    emu.write_register_u64("AC3", 115).unwrap();
    let outcome = emu.run_until_pc(0x0240).expect("Nova");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("AC0").unwrap(), 152);

    // 3. Skeleton Processor (TopSM, word-addressed, little-endian):
    //    LLI/ADD/SUB/XOR/ADD on r0/r1 then JMP imm10 to word 0x0120.
    let topsm_words: [u16; 10] = [
        0xC0A0, // lli #10,r0
        0xC201, // lli #32,r1
        0x1410, // add r1,r0
        0xC051, // lli #5,r1
        0x1810, // sub r1,r0
        0xC031, // lli #3,r1
        0x0810, // xor r1,r0
        0xC721, // lli #114,r1
        0x1410, // add r1,r0
        0x6120, // jmp word 0x0120
    ];
    let mut code = Vec::new();
    for w in topsm_words {
        code.extend_from_slice(&w.to_le_bytes());
    }
    let mut emu = build_raw_emulator_at(&code, "topsm:LE:16:default", entry, 128);
    let outcome = emu.run_until_pc(0x0240).expect("TopSM");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("r0").unwrap(), 152);
}

#[test]
fn wave19_mep_iq2000_m88000_and_st20_match_oracles() {
    // 1. Toshiba MeP (big- and little-endian): MOV r1,#10; MOV r2,#32;
    //    ADD3 r1,r1,r2; MOV r2,#5; SUB r1,r2; MOV r2,#3; XOR r1,r2;
    //    MOV r2,#114; ADD3 r1,r1,r2; BRA rel12 to 0x0140.
    let mep_words: [u16; 10] = [
        0x510A, // mov r1,#10
        0x5220, // mov r2,#32
        0x9121, // add3 r1,r1,r2
        0x5205, // mov r2,#5
        0x0124, // sub r1,r2
        0x5203, // mov r2,#3
        0x1122, // xor r1,r2
        0x5272, // mov r2,#114
        0x9121, // add3 r1,r1,r2
        0xB02E, // bra +0x2E -> 0x0140
    ];
    let entry = 0x100u64;
    let mut be_code = Vec::new();
    for w in mep_words {
        be_code.extend_from_slice(&w.to_be_bytes());
    }
    let mut emu = build_raw_emulator_at(&be_code, "MeP:BE:32:default", entry, 128);
    let outcome = emu.run_until_pc(0x0140).expect("MeP BE");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("r1").unwrap(), 152);
    let mut le_code = Vec::new();
    for w in mep_words {
        le_code.extend_from_slice(&w.to_le_bytes());
    }
    let mut emu = build_raw_emulator_at(&le_code, "MeP:LE:32:default", entry, 128);
    let outcome = emu.run_until_pc(0x0140).expect("MeP LE");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("r1").unwrap(), 152);

    // 2. Vitesse IQ2000: LI r2/#10; LI r3/#32; ADD; LI r3/#5; SUB;
    //    LI r3/#3; XOR; LI r3/#114; ADD; J 0x0140 with a delay-slot NOP.
    let iq2000_code: [u32; 11] = [
        0x2402000A, // li r2,#10
        0x24030020, // li r3,#32
        0x00431020, // add r2,r2,r3
        0x24030005, // li r3,#5
        0x00431022, // sub r2,r2,r3
        0x24030003, // li r3,#3
        0x00431026, // xor r2,r2,r3
        0x24030072, // li r3,#114
        0x00431020, // add r2,r2,r3
        0x08000050, // j 0x0140
        0x00000000, // nop (delay slot)
    ];
    let mut code = Vec::new();
    for w in iq2000_code {
        code.extend_from_slice(&w.to_be_bytes());
    }
    let mut emu = build_raw_emulator_at(&code, "iq2000:BE:32:default", entry, 128);
    let outcome = emu.run_until_pc(0x0140).expect("IQ2000");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("r2").unwrap(), 152);

    // 3. Motorola MC88100: ADD r2,r0/#10; ADD r2,r2/#32; SUB r2,r2/#5;
    //    XOR r2,r2/#3; ADD r2,r2/#114; BR +11 words to 0x0140.
    let m88k_code: [u32; 6] = [
        0x7040000A, // add r2,r0,#10
        0x70420020, // add r2,r2,#32
        0x74420005, // sub r2,r2,#5
        0x50420003, // xor r2,r2,#3
        0x70420072, // add r2,r2,#114
        0xC000000B, // br +0xB words -> 0x0140
    ];
    let mut code = Vec::new();
    for w in m88k_code {
        code.extend_from_slice(&w.to_be_bytes());
    }
    let mut emu = build_raw_emulator_at(&code, "88000:BE:32:default", entry, 128);
    let outcome = emu.run_until_pc(0x0140).expect("M88000");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("r2").unwrap(), 152);

    // 4. STMicroelectronics ST20: LDC 9; LDC 8; PFIX 5 + OPR 3 (mul) = 72;
    //    LDC 2; PFIX 5 + OPR 3 (mul) = 144; LDC 8; OPR 5 (add) = 152;
    //    J +6 to 0x0110.
    let st20_code: [u8; 10] = [
        0x49, // ldc 9
        0x48, // ldc 8
        0x25, 0xF3, // mul
        0x42, // ldc 2
        0x25, 0xF3, // mul
        0x48, // ldc 8
        0xF5, // add
        0x06, // j +6 -> 0x0110
    ];
    let mut emu = build_raw_emulator_at(&st20_code, "ST20:LE:32:default", entry, 128);
    let outcome = emu.run_until_pc(0x0110).expect("ST20");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("Areg").unwrap(), 152);
}

#[test]
fn wave20_visium_pdp11_and_upd7725_match_oracles() {
    // 1. Visium (big-endian, fixed 32-bit instructions):
    //    MOVIQ r1/#10; MOVIQ r2/#32; ADD.L r1,r1,r2; MOVIQ r2/#5;
    //    SUB.L r1,r1,r2; MOVIQ r2/#3; XOR.L r1,r1,r2; MOVIQ r2/#114;
    //    ADD.L r1,r1,r2; BRR tr 0x0140 with a delay-slot NOP.
    let visium_words: [u32; 11] = [
        0x04C1000A, // moviq r1,#10
        0x04C20020, // moviq r2,#32
        0x06010424, // add.l r1,r1,r2
        0x04C20005, // moviq r2,#5
        0x06410424, // sub.l r1,r1,r2
        0x04C20003, // moviq r2,#3
        0x07010424, // xor.l r1,r1,r2
        0x04C20072, // moviq r2,#114
        0x06010424, // add.l r1,r1,r2
        0x78000007, // brr tr,+7 words -> 0x0140
        0x00000000, // nop (delay slot)
    ];
    let entry = 0x100u64;
    let mut code = Vec::new();
    for w in visium_words {
        code.extend_from_slice(&w.to_be_bytes());
    }
    let mut emu = build_raw_emulator_at(&code, "visium:BE:32:default", entry, 128);
    let outcome = emu.run_until_pc(0x0140).expect("Visium");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("r1").unwrap(), 152);

    // 2. DEC PDP-11 (little-endian, 16-bit words): ADD R1,R0; SUB R2,R0;
    //    XOR R3,R0; ADD R4,R0; BR to 0x0120. Initial registers hold 10, 32,
    //    5, 3, 114 -> 42 -> 37 -> 38 -> 152.
    let pdp11_code: [u8; 10] = [
        0x40, 0x60, // add R1,R0
        0x80, 0xE0, // sub R2,R0
        0xC0, 0x78, // xor R3,R0
        0x00, 0x61, // add R4,R0
        0x0B, 0x01, // br +0x16 -> 0x0120
    ];
    let mut emu = build_raw_emulator_at(&pdp11_code, "PDP-11:LE:16:default", entry, 128);
    emu.write_register_u64("R0", 10).unwrap();
    emu.write_register_u64("R1", 32).unwrap();
    emu.write_register_u64("R2", 5).unwrap();
    emu.write_register_u64("R3", 3).unwrap();
    emu.write_register_u64("R4", 114).unwrap();
    let outcome = emu.run_until_pc(0x0120).expect("PDP-11");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("R0").unwrap(), 152);

    // 3. NEC uPD7725 / uPD96050 (24-bit instructions as three little-endian
    //    bytes): LD #152,A (itype=3, id=152, dst=A) then LJMP word 0x60,
    //    which is byte address 0x60 * 3 = 0x0120.
    let upd_code: [u8; 6] = [
        0x01, 0x26, 0xC0, // ld #152,a
        0x80, 0x01, 0xA0, // ljmp word 0x0060
    ];
    let mut emu = build_raw_emulator_at(&upd_code, "uPD7725:LE:16:default", entry, 128);
    let outcome = emu.run_until_pc(0x0120).expect("uPD7725");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("A").unwrap(), 152);
    let mut emu = build_raw_emulator_at(&upd_code, "uPD96050:LE:16:default", entry, 128);
    let outcome = emu.run_until_pc(0x0120).expect("uPD96050");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("A").unwrap(), 152);
}

#[test]
fn wave21_clipper_romp_mn102_and_kr1878_match_oracles() {
    let entry = 0x100u64;

    // 1. Fairchild/Intergraph CLIPPER: ADDW R1,R0; SUBW R3,R0; XORW R4,R0;
    //    ADDW R5,R0; B (R2) to 0x0120. Initial registers: 10, 32, 5, 3, 114
    //    and R2 = 0x0120 as the indirect branch target.
    let clipper_code: [u8; 10] = [
        0x10, 0x80, // addw r1,r0
        0x30, 0xA0, // subw r3,r0
        0x40, 0xA8, // xorw r4,r0
        0x50, 0x80, // addw r5,r0
        0x20, 0x48, // b (r2)
    ];
    let mut emu = build_raw_emulator_at(&clipper_code, "clipper:LE:32:default", entry, 128);
    emu.write_register_u64("r0", 10).unwrap();
    emu.write_register_u64("r1", 32).unwrap();
    emu.write_register_u64("r2", 0x0120).unwrap();
    emu.write_register_u64("r3", 5).unwrap();
    emu.write_register_u64("r4", 3).unwrap();
    emu.write_register_u64("r5", 114).unwrap();
    let outcome = emu.run_until_pc(0x0120).expect("CLIPPER");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("r0").unwrap(), 152);

    // 2. IBM ROMP: CAS R2,R2,R3; SIS R2,#5; CAS R2,R2,R4; J to 0x0120.
    //    Initial registers: R2=10, R3=32, R4=115 -> 42 -> 37 -> 152.
    let romp_code: [u8; 8] = [
        0x62, 0x23, // cas r2,r2,r3
        0x92, 0x25, // sis r2,#5
        0x62, 0x24, // cas r2,r2,r4
        0x00, 0x0D, // j +13 halfwords -> 0x0120
    ];
    let mut emu = build_raw_emulator_at(&romp_code, "ROMP:BE:32:default", entry, 128);
    emu.write_register_u64("r2", 10).unwrap();
    emu.write_register_u64("r3", 32).unwrap();
    emu.write_register_u64("r4", 115).unwrap();
    let outcome = emu.run_until_pc(0x0120).expect("ROMP");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("r2").unwrap(), 152);

    // 3. Matsushita MN102: MOV #10,D0; ADD #32,D0; MOV #5,D1; SUB D1,D0;
    //    MOV #3,D1; XOR D1,D0; MOV #114,D1; ADD D1,D0; BRA to 0x0120.
    let mn102_code: [u8; 16] = [
        0x80, 0x0A, // mov #10,d0
        0xD4, 0x20, // add #32,d0
        0x85, 0x05, // mov #5,d1
        0xA4, // sub d1,d0
        0x85, 0x03, // mov #3,d1
        0xF3, 0x24, // xor d1,d0
        0x85, 0x72, // mov #114,d1
        0x94, // add d1,d0
        0xEA, 0x10, // bra +0x10 -> 0x0120
    ];
    let mut emu = build_raw_emulator_at(&mn102_code, "MN102:BE:24:default", entry, 128);
    let outcome = emu.run_until_pc(0x0120).expect("MN102");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("D0").unwrap(), 152);

    // 4. Angstrem KR1878 (word-addressed code, little-endian words):
    //    LDR SR0,#0x40; MOVL %a0,#10; ADDL %a0,#31 x4 (=134);
    //    ADDL %a0,#18 (=152); JMP word 0x0120 (byte 0x0240).
    let kr1878_words: [u16; 8] = [
        0x2200, // ldr SR0,#0x40
        0x4140, // movl %a0,#10
        0x33E0, // addl %a0,#31
        0x33E0, // addl %a0,#31
        0x33E0, // addl %a0,#31
        0x33E0, // addl %a0,#31
        0x3240, // addl %a0,#18
        0x8120, // jmp word 0x0120
    ];
    let mut code = Vec::new();
    for w in kr1878_words {
        code.extend_from_slice(&w.to_le_bytes());
    }
    let entry = 0x200u64;
    let mut emu = build_raw_emulator_at(&code, "KR1878:LE:16:default", entry, 128);
    let outcome = emu.run_until_pc(0x0240).expect("KR1878");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    let ram = emu.state.spaces_layout.by_name["ram"];
    assert_eq!(emu.state.read_space(ram, 0x40, 1).unwrap(), vec![152]);
}

/// Every executable entry of an imported processor can run: the emulator has
/// an `ArchInfo` for its language, and an oracle in this file runs that
/// language. An entry promoted beside a tested sibling (an Alpha NT or VMS
/// entry, a 64-bit MicroBlaze) would fail both.
#[test]
fn every_promoted_imported_language_is_emulated_and_run_by_an_oracle() {
    const ORACLES: &str = include_str!("imported_elf_oracles.rs");
    let promoted: Vec<&str> = fission_sleigh_specs::imported_languages()
        .iter()
        .filter(|&&(id, _, _)| fission_sleigh_specs::is_promoted_imported_language(id))
        .map(|&(id, _, _)| id)
        .collect();
    assert!(!promoted.is_empty(), "no promoted imported language");
    for id in promoted {
        if let Err(e) = ArchInfo::from_language_id(id, None) {
            panic!("{id} is executable but has no ArchInfo: {e}");
        }
        // An oracle builds its emulator as `build_*emulator*(<image>, "<id>",
        // <budget>)`, which asserts the language the loader selected, and
        // the same test then runs it (`run_until_pc`). The id alone in an
        // assertion, or an emulator built and never run, does not count.
        assert!(
            oracle_tests(ORACLES)
                .iter()
                .any(|body| builds_and_runs(body, id)),
            "{id} is executable but no oracle in imported_elf_oracles.rs builds and runs it"
        );
    }
}

/// The bodies of this file's `#[test]` functions.
fn oracle_tests(source: &str) -> Vec<&str> {
    source.split("#[test]\n").skip(1).collect()
}

/// Whether a test body builds an emulator for `id` and runs it afterwards.
fn builds_and_runs(body: &str, id: &str) -> bool {
    let arg = format!(", \"{id}\", ");
    body.match_indices(&arg).any(|(at, _)| {
        let line_start = body[..at].rfind('\n').map_or(0, |n| n + 1);
        let call = &body[line_start..at];
        call.contains("build_")
            && call.contains("emulator")
            && body[at..].contains(".run_until_pc(")
    })
}

#[test]
fn the_oracle_coverage_check_needs_a_build_and_a_run() {
    let id = "X:LE:32:default";
    let ran = "    let (mut emu, _) = build_emulator(elf, \"X:LE:32:default\", 64);\n    emu.run_until_pc(STOP_ADDR).unwrap();\n";
    assert!(builds_and_runs(ran, id));
    let never_run = "    let (emu, _) = build_emulator(elf, \"X:LE:32:default\", 64);\n";
    assert!(!builds_and_runs(never_run, id));
    let bare_assertion = "    assert_eq!(language_id.as_str(), \"X:LE:32:default\", 64);\n    emu.run_until_pc(0).unwrap();\n";
    assert!(!builds_and_runs(bare_assertion, id));
}

#[test]
fn wave22_jieli_match_oracle() {
    // JieLi q32s: r0 = 10; r0 += 32; r0 += 110; goto next (+0).
    let code: [u8; 8] = [0xA0, 0x70, 0x00, 0x82, 0xE0, 0x86, 0x00, 0x18];
    let mut emu = build_raw_emulator_at(&code, "q32s:LE:32:default", 0x100, 64);
    let outcome = emu.run_until_pc(0x108).expect("JieLi q32s");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("r0").unwrap(), 152);
}

#[test]
fn wave22_mc68hc16_match_oracle() {
    // MC68HC16: LDAA #10; ADDA #32; ADDA #110; JMP $000200.
    let code: [u8; 10] = [0x75, 0x0A, 0x71, 0x20, 0x71, 0x6E, 0x7A, 0x00, 0x02, 0x00];
    let mut emu = build_raw_emulator_at(&code, "68HC16:BE:24:cpu16", 0x100, 64);
    let outcome = emu.run_until_pc(0x200).expect("MC68HC16 cpu16");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("A").unwrap(), 152);
    let mut emu = build_raw_emulator_at(&code, "68HC16:BE:24:default", 0x100, 64);
    let outcome = emu.run_until_pc(0x200).expect("MC68HC16 default");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("A").unwrap(), 152);
    let mut emu = build_raw_emulator_at(&code, "68HC16:BE:24:JTEC", 0x100, 64);
    let outcome = emu.run_until_pc(0x200).expect("MC68HC16 JTEC");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("A").unwrap(), 152);
}

#[test]
fn wave22_pic16f153xx_match_oracle() {
    // PIC16F153xx: MOVLW 10; ADDLW 32; ADDLW 110; BRA +0.
    let code: [u8; 8] = [0x0A, 0x30, 0x20, 0x3E, 0x6E, 0x3E, 0x00, 0x32];
    let mut emu = build_raw_emulator_at(&code, "PIC-16:LE:16:PIC-16F153xx", 0x20, 64);
    let outcome = emu.run_until_pc(0x28).expect("PIC16F153xx");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("W").unwrap(), 152);
}

#[test]
fn wave22_radeonf32_match_oracle() {
    // RadeonF32: mov r2,#10; add r2,r2,#32; add r2,r2,#110; b +0x80 words.
    let code: [u8; 16] = [
        0x04, 0x08, 0x00, 0x0A, 0x04, 0x88, 0x00, 0x20, 0x04, 0x88, 0x00, 0x6E, 0x80, 0x00, 0x00,
        0x80,
    ];
    let mut emu = build_raw_emulator_at(&code, "F32:BE:64:default", 0x100, 64);
    let outcome = emu.run_until_pc(0x200).expect("RadeonF32");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("r2").unwrap(), 152);
}

#[test]
fn wave22_s1c_match_oracle() {
    // S1C17: add r0,#10; add r0,#32; add r0,#110; jpa 0x20.
    let code: [u8; 8] = [0x0A, 0x80, 0x20, 0x80, 0x6E, 0x80, 0x20, 0x03];
    let mut emu = build_raw_emulator_at(&code, "S1C17:LE:24:default", 0x10, 64);
    let outcome = emu.run_until_pc(0x20).expect("S1C17");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("r0").unwrap(), 152);
}

#[test]
fn wave22_sh5_match_oracle() {
    // SH5: movi #42,r2; addi r2,#110,r2; blink tr0,r63 (tr0 = 0x200).
    let code: [u8; 12] = [
        0xCC, 0x00, 0xA8, 0x20, 0xD0, 0x21, 0xB8, 0x20, 0x44, 0x01, 0xFF, 0xF0,
    ];
    let mut emu = build_raw_emulator_at(&code, "SH5:BE:64:SHmedia", 0x100, 64);
    emu.write_register_u64("tr0", 0x200).unwrap();
    let outcome = emu.run_until_pc(0x200).expect("SH5");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("r2").unwrap(), 152);
}

#[test]
fn wave22_javacard_match_oracle() {
    // JavaCard: sinc L0,+52; return (returns constant address 0).
    let code: [u8; 4] = [0x59, 0x00, 0x34, 0x7a];
    let mut emu = build_raw_emulator_at(&code, "JavaCard:BE:16:3.1", 0x100, 64);
    emu.write_register_u64("L0", 100).unwrap();
    let outcome = emu.run_until_pc(0).expect("JavaCard");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("L0").unwrap(), 152);
}

#[test]
fn wave22_multos_match_oracle() {
    // MULTOS: PUSHW 0x0098; BRA +0. Stack pointer starts at 0x200.
    let code: [u8; 5] = [0x22, 0x00, 0x98, 0x0f, 0x00];
    let mut emu = build_raw_emulator_at(&code, "MULTOS:BE:16:MEL", 0x100, 64);
    emu.write_register_u64("DT", 0x200).unwrap();
    let outcome = emu.run_until_pc(0x105).expect("MULTOS");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("DT").unwrap(), 0x202);
    let ram = emu.state.ram_space();
    assert_eq!(emu.state.read_space(ram, 0x200, 2).unwrap(), [0x00, 0x98]);
}

#[test]
fn wave22_pxf_match_oracle() {
    // PXF: single 64-bit packet with an unconditional backward branch to
    // packet word 0x1F (byte 0xF8).
    let code: [u8; 8] = [0x00, 0x00, 0x00, 0x00, 0xC0, 0x3F, 0xFC, 0x00];
    let mut emu = build_raw_emulator_at(&code, "PXF:BE:16:NSE-100", 0x100, 64);
    let outcome = emu.run_until_pc(0xF8).expect("PXF");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.pc, 0xF8);
}

#[test]
fn wave22_r32c_match_oracle() {
    // R32C: ADD.L:Q #3,R2R0; JMP.B +1 to 0x804.
    let code: [u8; 4] = [0xf2, 0x60, 0x73, 0x01];
    let mut emu = build_raw_emulator_at(&code, "R32C:LE:32:default", 0x800, 64);
    emu.write_register_u64("R2R0", 149).unwrap();
    let outcome = emu.run_until_pc(0x804).expect("R32C");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("R2R0").unwrap(), 152);
}

#[test]
fn wave22_esrl_match_oracle() {
    // ESR-L: MV A,#0x68; ADD A,#0x30; JP 0x0107.
    let code: [u8; 7] = [0x08, 0x68, 0x40, 0x30, 0x02, 0x07, 0x01];
    let mut emu = build_raw_emulator_at(&code, "ESR-L:LE:20:default", 0x100, 64);
    let outcome = emu.run_until_pc(0x107).expect("ESR-L");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("A").unwrap(), 152);
}

#[test]
fn wave22_c7x_match_oracle() {
    // C7x: ADDW B0,B1,B2; RET (RP = 0x108).
    let code: [u8; 8] = [0x8e, 0x03, 0x10, 0x08, 0x1e, 0x0c, 0x00, 0x00];
    let mut emu = build_raw_emulator_at(&code, "C7x:LE:64:C7100", 0x100, 64);
    emu.write_register_u64("B0", 10).unwrap();
    emu.write_register_u64("B1", 32).unwrap();
    emu.write_register_u64("RP", 0x108).unwrap();
    let outcome = emu.run_until_pc(0x108).expect("C7x");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("B2").unwrap(), 42);
}

#[test]
fn wave22_ns32000_match_oracle() {
    // NS32016: ADDQD #5,R0; BR +0x1e to 0x120.
    let code: [u8; 4] = [0x8f, 0x02, 0xea, 0x1e];
    let mut emu = build_raw_emulator_at(&code, "NS32016:LE:32:default", 0x100, 64);
    emu.write_register_u64("R0", 10).unwrap();
    let outcome = emu.run_until_pc(0x120).expect("NS32016");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("R0").unwrap(), 15);
}

#[test]
fn wave22_teaklite_match_oracle() {
    // TeakLite oakdsp: mov #5,a0; add #3,a0; brr +12 words to word 0x110.
    let code: [u8; 8] = [0x18, 0x5e, 0x05, 0x00, 0x03, 0xc6, 0xc0, 0x50];
    let mut emu = build_raw_emulator_at(&code, "oakdsp:LE:16:default", 0x200, 64);
    let outcome = emu.run_until_pc(0x220).expect("oakdsp default");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("a0").unwrap(), 8);
    let mut emu = build_raw_emulator_at(&code, "oakdsp:LE:16:modulo", 0x200, 64);
    let outcome = emu.run_until_pc(0x220).expect("oakdsp modulo");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("a0").unwrap(), 8);
}

#[test]
fn wave22_we32100_match_oracle() {
    // WE32100: ADDW2 %r0,%r1; BRB +0x1d to 0x120.
    let code: [u8; 5] = [0x9c, 0x40, 0x41, 0x7b, 0x1d];
    let mut emu = build_raw_emulator_at(&code, "WE32100:BE:32:default", 0x100, 64);
    emu.write_register_u64("r0", 10).unwrap();
    emu.write_register_u64("r1", 32).unwrap();
    let outcome = emu.run_until_pc(0x120).expect("WE32100");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("r1").unwrap(), 42);
}

#[test]
fn wave22_v60_match_oracle() {
    // V60: add.w #5,R0; br +0x1d to 0x120.
    let code: [u8; 5] = [0x84, 0x20, 0xe5, 0x6a, 0x1d];
    let mut emu = build_raw_emulator_at(&code, "V60:LE:32:default", 0x100, 64);
    emu.write_register_u64("R0", 10).unwrap();
    let outcome = emu.run_until_pc(0x120).expect("V60");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("R0").unwrap(), 15);
}

#[test]
fn wave22_si4440_match_oracle() {
    // Si4440 (8051): MOV A,#10; ADD A,#32; ADD A,#110; SJMP +0.
    let code: [u8; 8] = [0x74, 0x0A, 0x24, 0x20, 0x24, 0x6E, 0x80, 0x00];
    let mut emu = build_raw_emulator_at(&code, "8051:BE:24:si4440", 0x200, 64);
    let outcome = emu.run_until_pc(0x208).expect("Si4440");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("ACC").unwrap(), 152);
}

#[test]
fn wave22_tilepro_match_oracle() {
    // TILEPro bundles: {movei r0,10; movei r1,32}; {add r2,r0,r1; movei r3,110};
    // {add r4,r2,r3; j +1}.
    let code: [u8; 24] = [
        0xc0, 0xaf, 0x80, 0xc0, 0xe0, 0x07, 0x59, 0x30, 0x02, 0x10, 0x0c, 0x80, 0xe1, 0x77, 0x5b,
        0x30, 0x84, 0x30, 0x0c, 0x00, 0x00, 0x08, 0x00, 0x50,
    ];
    let mut emu = build_raw_emulator_at(&code, "TILEPRO:LE:32:default", 0x1000, 64);
    let outcome = emu.run_until_pc(0x1018).expect("TILEPro");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("r2").unwrap(), 42);
    assert_eq!(emu.read_register_u64("r3").unwrap(), 110);
    assert_eq!(emu.read_register_u64("r4").unwrap(), 152);
}

#[test]
fn wave22_tms34010_match_oracle() {
    // TMS34010: MOVI #10,A0; MOVI #32,A1; ADD A0,A1; MOVI #110,A2;
    // ADD A2,A1; JRUC +1 to 0x214.
    let code: [u8; 18] = [
        0xc0, 0x09, 0x0a, 0x00, 0xc1, 0x09, 0x20, 0x00, 0x01, 0x40, 0xc2, 0x09, 0x6e, 0x00, 0x41,
        0x40, 0x01, 0xc0,
    ];
    let mut emu = build_raw_emulator_at(&code, "tms34010:LE:32:default", 0x200, 64);
    let outcome = emu.run_until_pc(0x214).expect("TMS34010");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("A1").unwrap(), 152);
}

#[test]
fn wave22_tms320c54x_match_oracle() {
    // TMS320C54x: LD #10,A; LD #142,B; ADD B,0,A; B target word 0x105.
    let code: [u8; 10] = [0xe8, 0x0a, 0xe9, 0x8e, 0xf6, 0x00, 0xf0, 0x73, 0x01, 0x05];
    let mut emu = build_raw_emulator_at(&code, "TMS320C54x:BE:16:default", 0x200, 64);
    let outcome = emu.run_until_pc(0x20a).expect("TMS320C54x");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("A").unwrap(), 152);
    assert_eq!(emu.read_register_u64("B").unwrap(), 142);
}

#[test]
fn wave22_v8ignition_match_oracle() {
    // V8Ignition: LdaSmi [42]; Return.
    let code: [u8; 3] = [0x0d, 0x2a, 0xb3];
    let mut emu = build_raw_emulator_at(&code, "V8Ignition:LE:32:13.6", 0x100, 64);
    let outcome = emu.run_until_pc(0).expect("V8Ignition");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("ACC").unwrap(), 42);
    assert_eq!(emu.read_register_u64("RV").unwrap(), 42);
}

#[test]
fn wave22_unsp_match_oracle() {
    // unSP: R1 = 10; R1 = R1 + 142; jmp +0 to 0x20A.
    let code: [u8; 10] = [0x09, 0x93, 0x0a, 0x00, 0x09, 0x03, 0x8e, 0x00, 0x00, 0xee];
    let mut emu = build_raw_emulator_at(&code, "unsp:LE:16:default", 0x200, 64);
    let outcome = emu.run_until_pc(0x20a).expect("unSP");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("r1").unwrap(), 152);
}

#[test]
fn wave22_nd100_match_oracle() {
    // ND100: SAA #10; AAA #32; AAA #110; JMP +1 word to word 0x104.
    let code: [u8; 8] = [0xf1, 0x0a, 0xf5, 0x20, 0xf5, 0x6e, 0xa8, 0x01];
    let mut emu = build_raw_emulator_at(&code, "ND100:BE:16:default", 0x200, 64);
    let outcome = emu.run_until_pc(0x208).expect("ND100");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("A").unwrap(), 152);
}

#[test]
fn wave22_adsp218x_match_oracle() {
    // ADSP218x: AX0 = 10; AY0 = 32; AR = AX0 + AY0; JUMP 0x104.
    let code: [u8; 12] = [
        0x40, 0x00, 0xA0, 0x40, 0x02, 0x04, 0x22, 0x60, 0x0F, 0x18, 0x10, 0x4F,
    ];
    let mut emu = build_raw_emulator_at(&code, "ADSP218x:BE:16:default", 0x300, 64);
    let outcome = emu.run_until_pc(0x30c).expect("ADSP218x");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("AR").unwrap(), 42);
}

#[test]
fn wave22_dsp56000_match_oracle() {
    // DSP56000: move #10,R0; move #32,R1; jmp 0x43.
    let code: [u8; 12] = [
        0x00, 0x30, 0x0A, 0x00, 0x00, 0x31, 0x20, 0x00, 0x00, 0x0C, 0x00, 0x43,
    ];
    let mut emu = build_raw_emulator_at(&code, "DSP56000:BE:16:default", 0x100, 64);
    let outcome = emu.run_until_pc(0x10c).expect("DSP56000");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("R0").unwrap(), 10);
    assert_eq!(emu.read_register_u64("R1").unwrap(), 32);
}

#[test]
fn wave22_dsp56300_match_oracle() {
    // DSP56300: add #10,a; add #32,a; jmp 0x103.
    let code: [u8; 9] = [0x80, 0x4A, 0x01, 0x80, 0x60, 0x01, 0x03, 0x01, 0x0C];
    let mut emu = build_raw_emulator_at(&code, "DSP56300:LE:24:default", 0x300, 64);
    let outcome = emu.run_until_pc(0x309).expect("DSP56300");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("a").unwrap(), 0x2A00_0000);
}

#[test]
fn wave22_tms320c24x_match_oracle() {
    // TMS320c24x: LACL #10; ADD #32; ADD #110; B word 0x105.
    let code: [u8; 10] = [0x0A, 0xB9, 0x20, 0xB8, 0x6E, 0xB8, 0x80, 0x79, 0x05, 0x01];
    let mut emu = build_raw_emulator_at(&code, "TMS320c24x:LE:16:default", 0x200, 64);
    let outcome = emu.run_until_pc(0x20a).expect("TMS320c24x");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("ACC").unwrap(), 152);
}

#[test]
fn wave22_tms320c2x_match_oracle() {
    // TMS320C2x: LACK #10; ADDK #32; ADDK #110; B word 0x105.
    let code: [u8; 10] = [0xCA, 0x0A, 0xCC, 0x20, 0xCC, 0x6E, 0xFF, 0x80, 0x01, 0x05];
    let mut emu = build_raw_emulator_at(&code, "TMS320C2x:BE:16:default", 0x200, 64);
    let outcome = emu.run_until_pc(0x20a).expect("TMS320C2x");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("ACC").unwrap(), 152);
}

#[test]
fn wave22_tms320c3x_match_oracle() {
    // TMS320C3x: LDI #10,R0; LDI #32,R1; ADDI R0,R1; BR 0x104.
    let code: [u8; 16] = [
        0x0A, 0x00, 0x60, 0x08, 0x20, 0x00, 0x61, 0x08, 0x00, 0x00, 0x01, 0x02, 0x04, 0x01, 0x00,
        0x60,
    ];
    let mut emu = build_raw_emulator_at(&code, "TMS320C3x:LE:32:default", 0x400, 64);
    let outcome = emu.run_until_pc(0x410).expect("TMS320C3x");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("R0").unwrap(), 10);
    assert_eq!(emu.read_register_u64("R1").unwrap(), 42);
}

#[test]
fn wave22_cil_match_oracle() {
    // CIL: ldc.i4.1; br.s +0 to 0x103. The CIL SLEIGH module decodes every
    // instruction under loader-painted context; raw bytes have no loader, so
    // set ok=1 (bit 17) and stack depth sd=0 (bits 0..5).
    let code: [u8; 3] = [0x17, 0x2b, 0x00];
    let mut context = PackedContextOverride::default();
    context.set_bits(17, 1, 1).unwrap();
    context.set_bits(0, 6, 0).unwrap();
    let mut emu = build_raw_emulator_at(&code, "CIL:LE:64:default", 0x100, 64);
    emu.set_decode_context(Some(context));
    let outcome = emu.run_until_pc(0x103).expect("CIL");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("s0").unwrap(), 1);
}

#[test]
fn wave22_kvx_match_oracle() {
    // KVX kv3-1: addd $r0 = $r1, $r2; ret via ra = 0x108.
    let code: [u8; 8] = [0x81, 0x00, 0x01, 0x71, 0x00, 0x00, 0xd0, 0x0f];
    let mut emu = build_raw_emulator_at(&code, "KVX:LE:64:kv3-1", 0x100, 64);
    emu.write_register_u64("r1", 10).unwrap();
    emu.write_register_u64("r2", 32).unwrap();
    emu.write_register_u64("ra", 0x108).unwrap();
    let outcome = emu.run_until_pc(0x108).expect("KVX");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("r0").unwrap(), 42);
}

#[test]
fn kvx_scalar_word_count_instructions() {
    // Single-syllable ALU encodings from the pinned KV3-1/KV3-2 specs:
    // clzw / ctzw / cbsw r0 = r1; ret via ra. Upper source bits must be ignored.
    for language in ["KVX:LE:64:kv3-1", "KVX:LE:64:kv3-2"] {
        for (opcode, source, expected) in [
            (0x7002_3001u32, 0xFFFF_FFFF_0000_0080u64, 24u64),
            (0x7002_3001, 0xFFFF_FFFF_0000_0000, 32),
            (0x7302_3001, 0xFFFF_FFFF_0000_0080, 7),
            (0x7302_3001, 0x0000_0000_8000_0000, 31),
            (0x7202_3001, 0xFFFF_FFFF_0000_0000, 0),
            (0x7202_3001, 0xFFFF_FFFF_AAAA_5555, 16),
            (0x7202_3001, 0x0000_0000_FFFF_FFFF, 32),
            // Existing ordinary P-code paths for CLZD, CTZD and CBSD.
            (0x7002_2001, 0, 64),
            (0x7002_2001, 0x0000_0001_0000_0000, 31),
            (0x7302_2001, 0x0000_0001_0000_0000, 32),
            (0x7302_2001, 0x8000_0000_0000_0000, 63),
            (0x7202_2001, 0xFFFF_FFFF_0000_0000, 32),
            (0x7202_2001, u64::MAX, 64),
        ] {
            let mut code = [0u8; 8];
            code[..4].copy_from_slice(&opcode.to_le_bytes());
            code[4..].copy_from_slice(&[0x00, 0x00, 0xd0, 0x0f]);
            let mut emu = build_raw_emulator_at(&code, language, 0x100, 64);
            emu.write_register_u64("r0", u64::MAX).unwrap();
            emu.write_register_u64("r1", source).unwrap();
            emu.write_register_u64("ra", 0x108).unwrap();
            let outcome = emu.run_until_pc(0x108).expect("KVX word count");
            assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
            assert_eq!(
                emu.read_register_u64("r0").unwrap(),
                expected,
                "{language}, opcode {opcode:#x}, source {source:#x}"
            );
        }
    }
}

#[test]
fn wave22_frv_match_oracle() {
    // FRV: setlos 10,gr8; addi gr8,32,gr8; setlos 0x1010,gr9; jmpl @(gr9,gr0).
    let code: [u8; 16] = [
        0x90, 0xfc, 0x00, 0x0a, 0x90, 0x40, 0x80, 0x20, 0x92, 0xfc, 0x10, 0x10, 0x80, 0x30, 0x90,
        0x00,
    ];
    let mut emu = build_raw_emulator_at(&code, "FRV:BE:32:default", 0x1000, 64);
    let outcome = emu.run_until_pc(0x1010).expect("FRV");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("gr8").unwrap(), 42);
}

#[test]
fn wave22_meta_match_oracle() {
    // META: MOV D0Re0,#10; ADD D0Re0,#32; B +1 to 0x100C.
    let code: [u8; 12] = [
        0x54, 0x00, 0x00, 0x02, 0x00, 0x01, 0x00, 0x02, 0x20, 0x00, 0x00, 0xa0,
    ];
    let mut emu = build_raw_emulator_at(&code, "META:LE:32:default", 0x1000, 64);
    let outcome = emu.run_until_pc(0x100c).expect("META");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("D0Re0").unwrap(), 42);
}

#[test]
fn wave22_nfp_match_oracle() {
    // NFP: ALU ADD a2,a0,b1,no_cc; BR to instruction 0x202 (byte 0x1010).
    let code: [u8; 16] = [
        0x00, 0x04, 0x20, 0x80, 0xa0, 0x01, 0x00, 0x00, 0x38, 0x00, 0x80, 0x80, 0xd8, 0x00, 0x00,
        0x00,
    ];
    let mut emu = build_raw_emulator_at(&code, "NFP:LE:32:ME28", 0x1000, 64);
    emu.write_register_u64("a0", 10).unwrap();
    emu.write_register_u64("b1", 32).unwrap();
    let outcome = emu.run_until_pc(0x1010).expect("NFP");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("a2").unwrap(), 42);
}

#[test]
fn wave22_sharc_match_oracle() {
    // SHARC 214xx: COMP R2 = R0 + R1; JUMP (REL24) +2 short-words.
    let code: [u8; 12] = [
        0x01, 0x3e, 0x00, 0x00, 0x12, 0x01, 0x07, 0x3e, 0x00, 0x00, 0x00, 0x02,
    ];
    let mut emu = build_raw_emulator_at(&code, "SHARC:BE:32:214xx", 0x1000, 64);
    emu.write_register_u64("R0", 10).unwrap();
    emu.write_register_u64("R1", 32).unwrap();
    let outcome = emu.run_until_pc(0x1012).expect("SHARC");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("R2").unwrap(), 42);
}

#[test]
fn wave22_starcore_match_oracle() {
    // StarCore SC140: ADD #21,D0; ADD #21,D0; BRA +1 to 0x1006.
    let code: [u8; 6] = [0x55, 0x78, 0x55, 0x78, 0x03, 0x88];
    let mut emu = build_raw_emulator_at(&code, "StarCore:LE:32:SC140", 0x1000, 64);
    let outcome = emu.run_until_pc(0x1006).expect("StarCore");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("D0").unwrap(), 42);
}

#[test]
fn wave22_tilegx_match_oracle() {
    // TILEGX bundles: {moveli r0,10; moveli r1,32}; {add r2,r0,r1; j +1}.
    let code: [u8; 16] = [
        0xc0, 0xaf, 0x00, 0x90, 0xe0, 0x07, 0x01, 0x00, 0x02, 0x10, 0x0c, 0xd0, 0x00, 0x00, 0x00,
        0x24,
    ];
    let mut emu = build_raw_emulator_at(&code, "TILEGX:LE:64:default", 0x1000, 64);
    let outcome = emu.run_until_pc(0x1010).expect("TILEGX");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("r2").unwrap(), 42);
}

#[test]
fn wave23_arc_match_oracle() {
    // Synopsys ARC: the same 26-halfword sequence (add/sub/mul/load/store
    // and a return path) in both byte orders and both language variants.
    let arc_le: [u8; 52] = [
        0x4a, 0x20, 0x80, 0x02, 0x4a, 0x21, 0x00, 0x08, 0x00, 0x20, 0x42, 0x00, 0x42, 0x22, 0x42,
        0x01, 0x47, 0x22, 0xc2, 0x00, 0x40, 0x2a, 0x83, 0x00, 0x04, 0x1c, 0xc0, 0x00, 0x04, 0x14,
        0x05, 0x00, 0x4a, 0x26, 0x00, 0x00, 0x4a, 0x27, 0x80, 0x02, 0x00, 0x26, 0xc6, 0x01, 0x42,
        0x27, 0x47, 0x80, 0xf8, 0x07, 0xc2, 0xff,
    ];
    let arc_be: [u8; 52] = [
        0x20, 0x4a, 0x02, 0x80, 0x21, 0x4a, 0x08, 0x00, 0x20, 0x00, 0x00, 0x42, 0x22, 0x42, 0x01,
        0x42, 0x22, 0x47, 0x00, 0xc2, 0x2a, 0x40, 0x00, 0x83, 0x1c, 0x04, 0x00, 0xc0, 0x14, 0x04,
        0x00, 0x05, 0x26, 0x4a, 0x00, 0x00, 0x27, 0x4a, 0x02, 0x80, 0x26, 0x00, 0x01, 0xc6, 0x27,
        0x42, 0x80, 0x47, 0x07, 0xf8, 0xff, 0xc2,
    ];

    let (elf, _) = make_elf32(195, false, 0, &arc_le);
    let (mut emu, entry) = build_emulator(elf, "ARC:LE:32:ARCv2", 128);
    emu.write_register_u64("r4", DATA_ADDR).unwrap();
    let outcome = emu
        .run_until_pc(entry + arc_le.len() as u64)
        .expect("ARCv2 LE run");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("r5").unwrap(), 152);
    assert_eq!(emu.read_register_u64("r6").unwrap(), 55);

    let (elf, _) = make_elf32(195, true, 0, &arc_be);
    let (mut emu, entry) = build_emulator(elf, "ARC:BE:32:ARCv2", 128);
    emu.write_register_u64("r4", DATA_ADDR).unwrap();
    let outcome = emu
        .run_until_pc(entry + arc_be.len() as u64)
        .expect("ARCv2 BE run");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("r5").unwrap(), 152);
    assert_eq!(emu.read_register_u64("r6").unwrap(), 55);

    let (elf, _) = make_elf32(93, false, 0, &arc_le);
    let (mut emu, entry) = build_emulator(elf, "ARC:LE:32:ARCompact", 128);
    emu.write_register_u64("r4", DATA_ADDR).unwrap();
    let outcome = emu
        .run_until_pc(entry + arc_le.len() as u64)
        .expect("ARCompact LE run");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("r5").unwrap(), 152);
    assert_eq!(emu.read_register_u64("r6").unwrap(), 55);

    let (elf, _) = make_elf32(93, true, 0, &arc_be);
    let (mut emu, entry) = build_emulator(elf, "ARC:BE:32:ARCompact", 128);
    emu.write_register_u64("r4", DATA_ADDR).unwrap();
    let outcome = emu
        .run_until_pc(entry + arc_be.len() as u64)
        .expect("ARCompact BE run");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("r5").unwrap(), 152);
    assert_eq!(emu.read_register_u64("r6").unwrap(), 55);
}

#[test]
fn wave23_nanomips_match_oracle() {
    // nanoMIPS32: li a0,10; addiu a0,a0,32; addiu a0,a0,110; bc +0.
    let le_code: [u8; 14] = [
        0x80, 0x00, 0x0a, 0x00, 0x84, 0x00, 0x20, 0x00, 0x84, 0x00, 0x6e, 0x00, 0x00, 0x18,
    ];
    let mut emu = build_raw_emulator_at(&le_code, "nanoMIPS:LE:32:default", 0x1000, 64);
    let outcome = emu.run_until_pc(0x100e).expect("nanoMIPS LE");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("a0").unwrap(), 152);

    let be_code: [u8; 14] = [
        0x00, 0x80, 0x00, 0x0a, 0x00, 0x84, 0x00, 0x20, 0x00, 0x84, 0x00, 0x6e, 0x18, 0x00,
    ];
    let mut emu = build_raw_emulator_at(&be_code, "nanoMIPS:BE:32:default", 0x1000, 64);
    let outcome = emu.run_until_pc(0x100e).expect("nanoMIPS BE");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("a0").unwrap(), 152);
}

#[test]
fn wave24_radeonf32_le_match_oracle() {
    // RadeonF32 little endian: mov r2,#10; add r2,r2,#32; add r2,r2,#110; b +0x80 words.
    let code: [u8; 16] = [
        0x0A, 0x00, 0x08, 0x04, 0x20, 0x00, 0x88, 0x04, 0x6E, 0x00, 0x88, 0x04, 0x80, 0x00, 0x00,
        0x80,
    ];
    let mut emu = build_raw_emulator_at(&code, "F32:LE:64:default", 0x100, 64);
    let outcome = emu.run_until_pc(0x200).expect("RadeonF32 LE");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("r2").unwrap(), 152);
}

#[test]
fn wave24_sh5_le_match_oracle() {
    // SH5 LE: movi #42,r2; addi r2,#110,r2; blink tr0,r63 (tr0 = 0x200).
    let code: [u8; 12] = [
        0x20, 0xA8, 0x00, 0xCC, 0x20, 0xB8, 0x21, 0xD0, 0xF0, 0xFF, 0x01, 0x44,
    ];
    let mut emu = build_raw_emulator_at(&code, "SH5:LE:64:SHmedia", 0x100, 64);
    emu.write_register_u64("tr0", 0x200).unwrap();
    let outcome = emu.run_until_pc(0x200).expect("SH5 LE");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("r2").unwrap(), 152);
}

#[test]
fn wave24_dsp56300_modulo_match_oracle() {
    // DSP56300 modulo: add #10,a; add #32,a; jmp 0x103.
    let code: [u8; 9] = [0x80, 0x4A, 0x01, 0x80, 0x60, 0x01, 0x03, 0x01, 0x0C];
    let mut emu = build_raw_emulator_at(&code, "DSP56300:LE:24:modulo", 0x300, 64);
    let outcome = emu.run_until_pc(0x309).expect("DSP56300 modulo");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("a").unwrap(), 0x2A00_0000);
}

#[test]
fn wave24_teaklite_match_oracle() {
    // Teak: mov #5,a0; add #3,a0; brr +12 words to word 0x110.
    let code: [u8; 8] = [0x18, 0x5e, 0x05, 0x00, 0x03, 0xc6, 0xc0, 0x50];
    let mut emu = build_raw_emulator_at(&code, "teak:LE:16:default", 0x200, 64);
    let outcome = emu.run_until_pc(0x220).expect("teak default");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("a0").unwrap(), 8);
    let mut emu = build_raw_emulator_at(&code, "teak:LE:16:modulo", 0x200, 64);
    let outcome = emu.run_until_pc(0x220).expect("teak modulo");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("a0").unwrap(), 8);
}

#[test]
fn wave24_tms320_variants_match_oracle() {
    // TMS320C24x BE: LACL #10; ADD #32; ADD #110; B word 0x105.
    let code: [u8; 10] = [0xB9, 0x0A, 0xB8, 0x20, 0xB8, 0x6E, 0x79, 0x80, 0x01, 0x05];
    let mut emu = build_raw_emulator_at(&code, "TMS320c24x:BE:16:default", 0x200, 64);
    let outcome = emu.run_until_pc(0x20A).expect("TMS320c24x BE");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("ACC").unwrap(), 152);

    // TMS320C2x LE: LACK #10; ADDK #32; ADDK #110; B word 0x105.
    let code: [u8; 10] = [0x0A, 0xCA, 0x20, 0xCC, 0x6E, 0xCC, 0x80, 0xFF, 0x05, 0x01];
    let mut emu = build_raw_emulator_at(&code, "TMS320C2x:LE:16:default", 0x200, 64);
    let outcome = emu.run_until_pc(0x20A).expect("TMS320C2x LE");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("ACC").unwrap(), 152);

    // TMS320C5x BE/LE: LACL #10; ADD #32; ADD #110; B word 0x105.
    let be_code: [u8; 10] = [0xB9, 0x0A, 0xB8, 0x20, 0xB8, 0x6E, 0x79, 0x80, 0x01, 0x05];
    let mut emu = build_raw_emulator_at(&be_code, "TMS320C5x:BE:16:default", 0x200, 64);
    let outcome = emu.run_until_pc(0x20A).expect("TMS320C5x BE");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("ACC").unwrap(), 152);

    let le_code: [u8; 10] = [0x0A, 0xB9, 0x20, 0xB8, 0x6E, 0xB8, 0x80, 0x79, 0x05, 0x01];
    let mut emu = build_raw_emulator_at(&le_code, "TMS320C5x:LE:16:default", 0x200, 64);
    let outcome = emu.run_until_pc(0x20A).expect("TMS320C5x LE");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("ACC").unwrap(), 152);
}

#[test]
fn wave25_c7x_variants_match_oracle() {
    // C7x: ADDW B0,B1,B2; RET (RP = 0x108).
    let code: [u8; 8] = [0x8e, 0x03, 0x10, 0x08, 0x1e, 0x0c, 0x00, 0x00];
    let mut emu = build_raw_emulator_at(&code, "C7x:LE:64:C7120", 0x100, 64);
    emu.write_register_u64("B0", 10).unwrap();
    emu.write_register_u64("B1", 32).unwrap();
    emu.write_register_u64("RP", 0x108).unwrap();
    let outcome = emu.run_until_pc(0x108).expect("C7x C7120");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("B2").unwrap(), 42);

    let mut emu = build_raw_emulator_at(&code, "C7x:LE:64:C7504", 0x100, 64);
    emu.write_register_u64("B0", 10).unwrap();
    emu.write_register_u64("B1", 32).unwrap();
    emu.write_register_u64("RP", 0x108).unwrap();
    let outcome = emu.run_until_pc(0x108).expect("C7x C7504");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("B2").unwrap(), 42);

    let mut emu = build_raw_emulator_at(&code, "C7x:LE:64:C7524", 0x100, 64);
    emu.write_register_u64("B0", 10).unwrap();
    emu.write_register_u64("B1", 32).unwrap();
    emu.write_register_u64("RP", 0x108).unwrap();
    let outcome = emu.run_until_pc(0x108).expect("C7x C7524");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("B2").unwrap(), 42);
}

#[test]
fn wave25_dsp56156_match_oracle() {
    // DSP56156: move #10,X0; move #32,Y0; move #110,X1; rts (empty stack
    // returns to address 0).
    let code: [u8; 8] = [0x20, 0x0A, 0x21, 0x20, 0x22, 0x6E, 0x00, 0x06];
    let mut emu = build_raw_emulator_at(&code, "DSP56000:BE:16:DSP56156", 0x100, 64);
    let outcome = emu.run_until_pc(0).expect("DSP56156");
    assert!(
        matches!(outcome, RunOutcome::Returned),
        "pc={:#x} {outcome:?}",
        emu.pc
    );
    assert_eq!(emu.read_register_u64("X0").unwrap(), 10);
    assert_eq!(emu.read_register_u64("Y0").unwrap(), 32);
    assert_eq!(emu.read_register_u64("X1").unwrap(), 110);
}

#[test]
fn wave25_kvx_kv3_2_match_oracle() {
    // KVX kv3-2: addd $r0 = $r1, $r2; ret via ra = 0x108.
    let code: [u8; 8] = [0x81, 0x00, 0x01, 0x72, 0x00, 0x00, 0xd0, 0x0f];
    let mut emu = build_raw_emulator_at(&code, "KVX:LE:64:kv3-2", 0x100, 64);
    emu.write_register_u64("r1", 10).unwrap();
    emu.write_register_u64("r2", 32).unwrap();
    emu.write_register_u64("ra", 0x108).unwrap();
    let outcome = emu.run_until_pc(0x108).expect("KVX kv3-2");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("r0").unwrap(), 42);
}

#[test]
fn wave25_ns32532_match_oracle() {
    // NS32532: ADDQD #5,R0; BR +0x1e to 0x120.
    let code: [u8; 4] = [0x8f, 0x02, 0xea, 0x1e];
    let mut emu = build_raw_emulator_at(&code, "NS32016:LE:32:NS32532", 0x100, 64);
    emu.write_register_u64("R0", 10).unwrap();
    let outcome = emu.run_until_pc(0x120).expect("NS32532");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("R0").unwrap(), 15);
}

#[test]
fn wave25_propeller2_match_oracle() {
    // Propeller 2: mov r0,#10; add r0,#32; add r0,#110; jmp 0x110.
    let words: [u32; 4] = [0xF604_000A, 0xF104_0020, 0xF104_006E, 0xFD90_0000];
    let mut code = Vec::new();
    for word in words {
        code.extend_from_slice(&word.to_le_bytes());
    }
    let mut emu = build_raw_emulator_at(&code, "propeller2:LE:32:default", 0x100, 64);
    let outcome = emu.run_until_pc(0x110).expect("Propeller2");
    assert!(
        matches!(outcome, RunOutcome::Returned),
        "pc={:#x} {outcome:?}",
        emu.pc
    );
    let cog = emu.state.spaces_layout.by_name["cog"];
    assert_eq!(
        emu.state.read_space(cog, 0, 4).unwrap(),
        152u32.to_le_bytes()
    );
}

#[test]
fn wave25_s1c33_match_oracle() {
    // S1C33: ld.w r4,#10; add r4,#32; add r4,#63; add r4,#47; jp 0x120.
    let code: [u8; 10] = [0xA4, 0x6C, 0x04, 0x62, 0xF4, 0x63, 0xF4, 0x62, 0x0C, 0x1E];
    let mut emu = build_raw_emulator_at(&code, "S1C33:LE:32:default", 0x100, 64);
    let outcome = emu.run_until_pc(0x120).expect("S1C33");
    assert!(
        matches!(outcome, RunOutcome::Returned),
        "pc={:#x} {outcome:?}",
        emu.pc
    );
    assert_eq!(emu.read_register_u64("r4").unwrap(), 152);
}

#[test]
fn wave25_tms34020_match_oracle() {
    // TMS34020: MOVI #10,A0; MOVI #32,A1; ADD A0,A1; MOVI #110,A2;
    // ADD A2,A1; JRUC +1 to 0x214.
    let code: [u8; 18] = [
        0xc0, 0x09, 0x0a, 0x00, 0xc1, 0x09, 0x20, 0x00, 0x01, 0x40, 0xc2, 0x09, 0x6e, 0x00, 0x41,
        0x40, 0x01, 0xc0,
    ];
    let mut emu = build_raw_emulator_at(&code, "tms34020:LE:32:default", 0x200, 64);
    let outcome = emu.run_until_pc(0x214).expect("TMS34020");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("A1").unwrap(), 152);
}

/// An ARM ELF marks a Thumb entry point with the address's low bit
/// (ELF for the Arm Architecture, `e_entry`). Loading the image starts at the
/// instruction and decodes Thumb, not ARM at the odd byte.
#[test]
fn a_thumb_entry_point_is_aligned_and_decoded_as_thumb() {
    // movs r0, #7; nop
    let (mut elf, entry) = make_elf32(40, false, 0x0500_0000, &[0x07, 0x20, 0x00, 0xbf]);
    elf[24] |= 1; // e_entry
    let binary = LoadedBinary::from_bytes(elf, "thumb.elf".into()).expect("load ELF bytes");
    let language = binary
        .load_spec()
        .unwrap()
        .pair
        .language_id
        .as_str()
        .to_owned();
    let (mut emu, start) = build_emulator_with_spec(binary, &language, 10);
    assert_eq!(start, entry);
    emu.run_until_pc(entry + 2).expect("run movs");
    assert_eq!(emu.read_register_u64("r0").unwrap(), 7);
}

/// PowerPC64 ELFv1 `e_entry` names a `.opd` descriptor {code, TOC, env}. The
/// kernel enters at the code word with the TOC word in `r2`.
#[test]
fn a_ppc64_elfv1_entry_starts_with_the_descriptor_toc_in_r2() {
    const TOC: u64 = 0x1002_8000;
    // mr r3,r2 ; blr
    let mut image = vec![0x7c, 0x43, 0x13, 0x78, 0x4e, 0x80, 0x00, 0x20];
    let opd_offset = image.len();
    let code = BASE_ADDR + 120; // the headers `make_elf64` emits
    push_u64(&mut image, code, true);
    push_u64(&mut image, TOC, true);
    push_u64(&mut image, 0, true);
    let names_offset = image.len();
    let names = b"\0.text\0.opd\0.shstrtab\0";
    image.extend_from_slice(names);
    let (mut elf, _) = make_elf64(21, true, 1, &image);

    let shoff = elf.len() as u64;
    let file = |offset: usize| 120 + offset as u64;
    let sections: [(u32, u32, u64, u64, u64, u64); 4] = [
        (0, 0, 0, 0, 0, 0),
        (1, 1, 6, code, file(0), 8), // .text: ALLOC | EXECINSTR
        (7, 1, 3, BASE_ADDR + file(opd_offset), file(opd_offset), 24), // .opd
        (12, 3, 0, 0, file(names_offset), names.len() as u64),
    ];
    for (name, kind, flags, address, offset, size) in sections {
        push_u32(&mut elf, name, true);
        push_u32(&mut elf, kind, true);
        for word in [flags, address, offset, size, 0, 1, 0] {
            push_u64(&mut elf, word, true);
        }
    }
    let descriptor = BASE_ADDR + file(opd_offset);
    elf[24..32].copy_from_slice(&descriptor.to_be_bytes()); // e_entry
    elf[40..48].copy_from_slice(&shoff.to_be_bytes()); // e_shoff
    elf[58..60].copy_from_slice(&64u16.to_be_bytes()); // e_shentsize
    elf[60..62].copy_from_slice(&4u16.to_be_bytes()); // e_shnum
    elf[62..64].copy_from_slice(&3u16.to_be_bytes()); // e_shstrndx

    let binary = LoadedBinary::from_bytes(elf, "elfv1.elf".into()).expect("load ELF bytes");
    let language = binary
        .load_spec()
        .unwrap()
        .pair
        .language_id
        .as_str()
        .to_owned();
    let (mut emu, start) = build_emulator_with_spec(binary, &language, 10);
    assert_eq!(start, code);
    emu.run_until_pc(code + 4).expect("run mr");
    assert_eq!(emu.read_register_u64("r3").unwrap(), TOC);
}

/// A static Alpha Linux guest covering `callsys` (numbers, `a0..a5`, the `a3`
/// error flag, errno and `mmap` flag numbering, the second result of
/// `getxpid`), `stq_c`/`stl_c`, the barrier, hint and thread-pointer userops,
/// `amask` and the process-entry FPCR. It leaves 18 quadwords at `sp`; the
/// expected values are what `qemu-alpha` (8.2) wrote for the same code,
/// assembled with `alpha-linux-gnu-gcc -nostdlib -static -mcpu=ev67`.
#[test]
fn alpha_linux_syscalls_and_userops_match_qemu() {
    #[rustfmt::skip]
    const CODE: [u32; 97] = [
        0x23deff00, 0x47e09400, 0x47e03410, 0x47fe0411, 0xb7fe00c8, 0x223e00c8,
        0x47e01412, 0x00000083, 0xb41e0000, 0xb67e0008, 0x47e09400, 0x47ec7410,
        0x223e00c8, 0x47e03412, 0x00000083, 0xb41e0010, 0xb67e0018, 0x201f018a,
        0x221e00c8, 0x47e01411, 0x47e03412, 0x47e01413, 0x00000083, 0xb41e0020,
        0xb67e0028, 0x47e8f400, 0x47e01410, 0x223f2000, 0x47e07412, 0x47e25413,
        0x229fffff, 0x47e01415, 0x00000083, 0xb67e0038, 0xb7fe0030, 0xf6600004,
        0x47e55401, 0xb4200000, 0xa4200000, 0xb43e0030, 0xac3e00c8, 0x47e0f401,
        0xbc3e00c8, 0xb43e0040, 0xa45e00c8, 0xb45e0048, 0xa83e00c8, 0x47e13401,
        0xb83e00c8, 0xb43e0050, 0xa05e00c8, 0xb45e0058, 0x60004000, 0x60004400,
        0x60000400, 0x60000000, 0x00000086, 0xa3fe00c8, 0x63fef800, 0x221f1234,
        0x0000009f, 0x0000009e, 0xb41e0060, 0x203fffff, 0x47e10c22, 0xb45e0068,
        0x5c2104a1, 0x9c3e0070, 0xa43e0070, 0x48275681, 0x44207001, 0xb43e0070,
        0x47e03401, 0xb43e00c8, 0x8c5e00c8, 0x5be217c2, 0x47e07401, 0xb43e00c8,
        0x8c7e00c8, 0x5be317c3, 0x58431c64, 0x9c9e0078, 0x47e29400, 0x47e01414,
        0x00000083, 0x43f403a1, 0xb43e0080, 0x43e003a1, 0xb43e0088, 0x47e09400,
        0x47e03410, 0x47fe0411, 0x47f21412, 0x00000083, 0x201f0195, 0x47e01410,
        0x00000083,
    ];
    #[rustfmt::skip]
    const EXPECTED: [u64; 18] = [
        0x0000000000000000, 0x0000000000000000, 0x0000000000000009,
        0x0000000000000001, 0x0000000000000023, 0x0000000000000001,
        0x000000000000002a, 0x0000000000000000, 0x0000000000000001,
        0x0000000000000007, 0x0000000000000001, 0x0000000000000009,
        0x0000000000001234, 0xffffffffffffecf8, 0x0000000000000002,
        0x3fd5555555555555, 0x0000000000000001, 0x0000000000000001,
    ];
    let code: Vec<u8> = CODE.iter().flat_map(|word| word.to_le_bytes()).collect();
    let (elf, _) = make_elf64(36902, false, 0, &code);
    let (mut emu, _) = build_emulator(elf, "21264:LE:64:unix", 4096);
    emu.run().expect("Alpha Linux run");
    assert!(emu.halt_requested, "{}", emu.metrics.summary_line());
    assert_eq!(emu.exit_code, Some(0));
    let sp = emu.read_register_u64("SP").unwrap();
    let ram = emu.state.ram_space();
    let bytes = emu.state.read_space(ram, sp, 18 * 8).unwrap();
    let results: Vec<u64> = bytes
        .chunks_exact(8)
        .map(|chunk| u64::from_le_bytes(chunk.try_into().unwrap()))
        .collect();
    assert_eq!(results, EXPECTED, "{}", emu.metrics.summary_line());
}

// The oracles below are the architecture manuals' definitions; no simulator for
// ARC, AMDGPU or SBF is installed, so none of them was run on hardware.

/// ARCv2: a predicated instruction in a delay slot that does not execute must
/// not skip the delayed jump that owns the slot, and `bl.d` links to the
/// address after its slot.
#[test]
fn arc_delay_slot_predicate_and_delayed_link_match_the_manual() {
    // pred_slot: mov r0,1; cmp r1,0; j_s.d [blink]; mov.eq r0,2; mov r0,99; j_s [blink]
    // callee (+0x14): j_s [blink]
    // bld (+0x16): mov r12,blink; bl.d callee; nop_s; add r0,r0,1; j_s [r12]
    let code: [u8; 38] = [
        0x4a, 0x20, 0x40, 0x00, 0x4c, 0x21, 0x00, 0x80, 0xe0, 0x7f, 0xca, 0x20, 0xa1, 0x00, 0x8a,
        0x20, 0xc1, 0x08, 0xe0, 0x7e, 0xe0, 0x7e, 0x0a, 0x24, 0xc0, 0x17, 0xfe, 0x0f, 0xef, 0xff,
        0xe0, 0x78, 0x40, 0x20, 0x40, 0x00, 0x00, 0x7c,
    ];
    for (offset, r0, r1, expected) in [(0, 0, 0, 2), (0, 0, 5, 1), (0x16, 5, 0, 6)] {
        let (elf, entry) = make_elf32(195, false, 0, &code);
        let (mut emu, _) = build_emulator(elf, "ARC:LE:32:ARCv2", 64);
        emu.pc = entry + offset;
        emu.write_register_u64("r0", r0).unwrap();
        emu.write_register_u64("r1", r1).unwrap();
        emu.write_register_u64("blink", STOP_ADDR).unwrap();
        let outcome = emu.run_until_pc(STOP_ADDR).expect("ARC run");
        assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
        assert_eq!(
            emu.read_register_u64("r0").unwrap(),
            expected,
            "+{offset:#x} r1={r1}"
        );
    }
}

/// ARCv2 HS: `mpyd`/`mpydu` write a register pair and the accumulator, and
/// `std`/`ldd` move a pair with the lower address in the even register.
#[test]
fn arc_64_bit_multiply_load_and_store_match_the_manual() {
    // mpydu r0,r0,r1; mpyd r8,r7,r7; mpyd r10,r7,5; std r0r1,[r4];
    // ldd r2r3,[r4]; mpydu r12,r2,3; mov r5,r58; mov r6,r59; j_s [blink]
    let code: [u8; 34] = [
        0x19, 0x28, 0x40, 0x00, 0x18, 0x2f, 0xc8, 0x01, 0x58, 0x2f, 0x4a, 0x01, 0x00, 0x1c, 0x06,
        0x00, 0x00, 0x14, 0x82, 0x01, 0x59, 0x2a, 0xcc, 0x00, 0x0a, 0x25, 0x80, 0x0e, 0x0a, 0x26,
        0xc0, 0x0e, 0xe0, 0x7e,
    ];
    let (elf, _) = make_elf32(195, false, 0, &code);
    let (mut emu, _) = build_emulator(elf, "ARC:LE:32:ARCv2", 64);
    for (register, value) in [
        ("r0", 0x4000_0001),
        ("r1", 8),
        ("r4", DATA_ADDR),
        ("r7", 0xffff_fffd),
        ("blink", STOP_ADDR),
    ] {
        emu.write_register_u64(register, value).unwrap();
    }
    let outcome = emu.run_until_pc(STOP_ADDR).expect("ARC run");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    for (register, expected) in [
        ("r0", 8),
        ("r1", 2),
        ("r2", 8),
        ("r3", 2),
        ("r8", 9),
        ("r9", 0),
        ("r10", 0xffff_fff1),
        ("r11", 0xffff_ffff),
        ("r12", 24),
        ("r13", 0),
        ("r5", 24),
        ("r6", 0),
    ] {
        assert_eq!(
            emu.read_register_u64(register).unwrap(),
            expected,
            "{register}"
        );
    }
}

/// GCN bit searches, bit reverse and `v_perm_b32` (ISA manual definitions).
#[test]
fn amdgpu_bit_operations_match_the_isa_manual() {
    // v_bfrev_b32 v1,v0; v_ffbh_u32 v2,v0; v_ffbl_b32 v3,v0; v_ffbh_i32 v4,v0;
    // s_brev_b32 s4,s0; s_ff1_i32_b64 s5,s[0:1]; s_ff0_i32_b32 s6,s0;
    // s_flbit_i32_i64 s7,s[0:1]; v_perm_b32 v5,v0,v1_in,v6
    // (the perm reads v1 after v_bfrev_b32 wrote it); s_setpc_b64 s[30:31]
    let code: [u8; 44] = [
        0x00, 0x59, 0x02, 0x7e, 0x00, 0x5b, 0x04, 0x7e, 0x00, 0x5d, 0x06, 0x7e, 0x00, 0x5f, 0x08,
        0x7e, 0x00, 0x08, 0x84, 0xbe, 0x00, 0x11, 0x85, 0xbe, 0x00, 0x0e, 0x86, 0xbe, 0x00, 0x15,
        0x87, 0xbe, 0x05, 0x00, 0xed, 0xd1, 0x00, 0x03, 0x1a, 0x04, 0x1e, 0x1d, 0x80, 0xbe,
    ];
    let (elf, _) = make_elf64(224, false, 0x2c, &code);
    let (mut emu, _) = build_emulator(elf, "AMDGPU:LE:64:GFX9", 64);
    for (register, value) in [
        ("exec", 1),
        ("v0", 0x0001_2340),
        ("s0", 0x0001_2340),
        ("s1", 0x8899_aabb),
        ("v6", 0x0d09_0500),
        ("s30_31", STOP_ADDR),
    ] {
        emu.write_register_u64(register, value).unwrap();
    }
    let outcome = emu.run_until_pc(STOP_ADDR).expect("AMDGPU run");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    for (register, expected) in [
        ("v1", 0x02c4_8000),
        ("v2", 15),
        ("v3", 6),
        ("v4", 15),
        ("s4", 0x02c4_8000),
        ("s5", 6),
        ("s6", 0),
        ("s7", 1),
    ] {
        assert_eq!(
            emu.read_register_u64(register).unwrap(),
            expected,
            "{register}"
        );
    }
    // v_perm_b32 over {S0 = v0, S1 = v1 = bitreverse(v0)}: byte 0 of S1, byte 1
    // of S0, the sign of S1's byte 3, and 0xff.
    assert_eq!(emu.read_register_u64("v5").unwrap(), 0xff00_2300);
}

/// Hexagon `swiz` and SBF `be64` reverse the byte order.
#[test]
fn hexagon_swiz_and_sbpf_be64_reverse_bytes() {
    // { r0 = swiz(r0) }; { jumpr r31 }
    let code = [0xe0, 0xc0, 0x80, 0x8c, 0x00, 0xc0, 0x9f, 0x52];
    let mut emu = build_raw_emulator(&code, "Hexagon:LE:32:default", 64);
    emu.write_register_u64("R0", 0x0102_0304).unwrap();
    emu.write_register_u64("LR", STOP_ADDR).unwrap();
    let outcome = emu.run_until_pc(STOP_ADDR).expect("Hexagon run");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("R0").unwrap(), 0x0403_0201);

    // be64 r0; exit
    let code = [
        0xdc, 0, 0, 0, 0x40, 0, 0, 0, //
        0x95, 0, 0, 0, 0, 0, 0, 0,
    ];
    let (elf, _) = make_elf64(263, false, 0, &code);
    let (mut emu, _) = build_emulator(elf, "sBPF:LE:64:v1", 64);
    emu.write_register_u64("r0", 0x1122_3344_5566_7788).unwrap();
    emu.write_register_u64("r10", DATA_ADDR + 0x4000).unwrap();
    emu.write_register_u64("RA", STOP_ADDR).unwrap();
    let outcome = emu.run_until_pc(STOP_ADDR).expect("sBPF run");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("r0").unwrap(), 0x8877_6655_4433_2211);
}
