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
use fission_sleigh::runtime::RuntimeSleighFrontend;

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
    const HDR_LEN: usize = 52 + 32;
    let entry = BASE_ADDR + HDR_LEN as u64;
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
    push_u32(&mut out, BASE_ADDR as u32, be); // p_vaddr
    push_u32(&mut out, BASE_ADDR as u32, be); // p_paddr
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
