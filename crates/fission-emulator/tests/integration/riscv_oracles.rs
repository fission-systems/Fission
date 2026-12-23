//! Oracle-pinned execution tests for RISC-V (`RISCV:LE:64:default` and `RISCV:LE:32:default`).
//!
//! Each byte sequence and expected register/memory state below was compiled with
//! `clang` / `llvm-mc` and validated independently against BOTH `qemu-system-riscv{64,32}`
//! and Unicorn (`UC_ARCH_RISCV`).

use fission_emulator::MachineState;
use fission_emulator::TaintSource;
use fission_emulator::arch::ArchInfo;
use fission_emulator::core::{Emulator, RunOutcome};
use fission_emulator::observe::ShadowMode;
use fission_emulator::os::LinuxEnv;
use fission_emulator::pcode::page_map::prot;
use fission_loader::loader::{DataBuffer, LoadedBinary, LoadedBinaryBuilder, SectionInfo};
use fission_sleigh::runtime::RuntimeSleighFrontend;

const BASE_ADDR: u64 = 0x8000_0000;
const DATA_ADDR: u64 = 0x8010_0000;
const STOP_ADDR: u64 = 0x8000_f000;
const EM_RISCV: u16 = 243;

fn make_rv64_elf(e_flags: u32, code: &[u8]) -> Vec<u8> {
    const HDR_LEN: usize = 64 + 56;
    let entry = BASE_ADDR + HDR_LEN as u64;
    let file_size = (HDR_LEN + code.len()) as u64;
    let mem_size = file_size + 0x4000;

    let mut out = Vec::with_capacity(file_size as usize);
    out.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    out.extend_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    out.extend_from_slice(&EM_RISCV.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    out.extend_from_slice(&entry.to_le_bytes());
    out.extend_from_slice(&64u64.to_le_bytes()); // e_phoff
    out.extend_from_slice(&0u64.to_le_bytes()); // e_shoff
    out.extend_from_slice(&e_flags.to_le_bytes());
    out.extend_from_slice(&64u16.to_le_bytes()); // e_ehsize
    out.extend_from_slice(&56u16.to_le_bytes()); // e_phentsize
    out.extend_from_slice(&1u16.to_le_bytes()); // e_phnum
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());

    out.extend_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    out.extend_from_slice(&7u32.to_le_bytes()); // PF_R | PF_W | PF_X
    out.extend_from_slice(&0u64.to_le_bytes()); // p_offset
    out.extend_from_slice(&BASE_ADDR.to_le_bytes());
    out.extend_from_slice(&BASE_ADDR.to_le_bytes());
    out.extend_from_slice(&file_size.to_le_bytes());
    out.extend_from_slice(&mem_size.to_le_bytes());
    out.extend_from_slice(&0x1000u64.to_le_bytes());
    out.extend_from_slice(code);
    out
}

fn build_rv64_emulator(code: &[u8], max_inst: u64) -> (Emulator, u64) {
    let elf = make_rv64_elf(0x5, code);
    let binary = LoadedBinary::from_bytes(elf, "rv64_oracle.elf".into()).expect("load rv64 ELF");
    let load_spec = binary
        .load_spec()
        .expect("RISCV64 ELF must auto-select load spec")
        .clone();
    assert_eq!(load_spec.pair.language_id.as_str(), "RISCV:LE:64:default");

    let mut state = MachineState::new();
    let info =
        fission_emulator::os::linux::loader::load_elf(&mut state, &binary).expect("load_elf");
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
        .expect("rv64 candidate frontends")
        .into_iter()
        .next()
        .expect("rv64 sleigh frontend");
    let arch = ArchInfo::from_language_id(load_spec.pair.language_id.as_str(), Some(&binary))
        .expect("rv64 ArchInfo");
    let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(LinuxEnv::new()))
        .expect("rv64 Emulator::new")
        .with_max_inst(Some(max_inst));
    emu.apply_linux_image(info).expect("apply_linux_image");
    emu.state
        .page_map
        .map_region(DATA_ADDR, 0x1_0000, prot::RW, true);
    emu.state
        .page_map
        .map_region(STOP_ADDR & !0xfff, 0x1000, prot::RX, true);
    emu.write_register_u64("s0", DATA_ADDR).unwrap();
    emu.write_register_u64("ra", STOP_ADDR).unwrap();
    let entry = emu.pc;
    (emu, entry)
}

fn build_rv32_emulator(code: &[u8], max_inst: u64) -> Emulator {
    let binary =
        LoadedBinaryBuilder::new("rv32_oracle.elf".into(), DataBuffer::Heap(code.to_vec()))
            .format("ELF")
            .is_64bit(false)
            .image_base(BASE_ADDR)
            .entry_point(BASE_ADDR)
            .add_section(SectionInfo {
                name: ".text".into(),
                virtual_address: BASE_ADDR,
                virtual_size: 0x1000,
                file_offset: 0,
                file_size: code.len() as u64,
                is_executable: true,
                is_readable: true,
                is_writable: false,
            })
            .arch_spec("RISCV:LE:32:default")
            .build()
            .expect("build rv32 binary");
    let load_spec = binary.load_spec().expect("rv32 load_spec").clone();
    assert_eq!(load_spec.pair.language_id.as_str(), "RISCV:LE:32:default");

    let mut state = MachineState::new();
    state
        .page_map
        .map_region(BASE_ADDR, 0x2000, prot::RWX, true);
    state
        .page_map
        .map_region(DATA_ADDR, 0x1_0000, prot::RW, true);
    state
        .page_map
        .map_region(STOP_ADDR & !0xfff, 0x1000, prot::RX, true);
    let ram = state.ram_space();
    state
        .write_space(ram, BASE_ADDR, code)
        .expect("write rv32 code");

    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
        .expect("rv32 candidate frontends")
        .into_iter()
        .next()
        .expect("rv32 sleigh frontend");
    let arch =
        ArchInfo::from_language_id("RISCV:LE:32:default", Some(&binary)).expect("rv32 ArchInfo");
    let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(LinuxEnv::new()))
        .expect("rv32 Emulator::new")
        .with_max_inst(Some(max_inst));
    emu.pc = BASE_ADDR;
    emu.write_register_u64("s0", DATA_ADDR).unwrap();
    emu.write_register_u64("ra", STOP_ADDR).unwrap();
    emu
}

#[test]
fn rv64imc_arith_shifts_mul_div_and_mem_match_qemu_and_unicorn() {
    // li a0,0x1234; addi a1,zero,-7; add/sub/slli/srai/slt/sltu/mul/div/rem/addiw;
    // c.addi a0,5; c.slli a0,1; sw/lw/lwu/lb/lbu/sd/ld; ret
    let code: [u8; 76] = [
        0x05, 0x65, 0x13, 0x05, 0x45, 0x23, 0xe5, 0x55, 0x33, 0x06, 0xb5, 0x00, 0xb3, 0x06, 0xb5,
        0x40, 0x13, 0x17, 0x36, 0x00, 0x93, 0xd7, 0x15, 0x40, 0xb3, 0xa2, 0xa5, 0x00, 0x33, 0xb3,
        0xa5, 0x00, 0xb3, 0x03, 0xb5, 0x02, 0x33, 0x4e, 0xb5, 0x02, 0xb3, 0x6e, 0xb5, 0x02, 0x1b,
        0x8f, 0x45, 0x06, 0x15, 0x05, 0x06, 0x05, 0x0c, 0xc0, 0x04, 0x40, 0x03, 0x69, 0x04, 0x00,
        0x83, 0x09, 0x04, 0x00, 0x03, 0x4a, 0x04, 0x00, 0x10, 0xe4, 0x83, 0x3a, 0x84, 0x00, 0x82,
        0x80,
    ];
    let (mut emu, _) = build_rv64_emulator(&code, 256);
    let outcome = emu.run_until_pc(STOP_ADDR).expect("rv64 arith run");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("a0").unwrap(), 0x0000_0000_0000_2472);
    assert_eq!(emu.read_register_u64("a1").unwrap(), 0xffff_ffff_ffff_fff9);
    assert_eq!(emu.read_register_u64("a2").unwrap(), 0x0000_0000_0000_122d);
    assert_eq!(emu.read_register_u64("a3").unwrap(), 0x0000_0000_0000_123b);
    assert_eq!(emu.read_register_u64("a4").unwrap(), 0x0000_0000_0000_9168);
    assert_eq!(emu.read_register_u64("a5").unwrap(), 0xffff_ffff_ffff_fffc);
    assert_eq!(emu.read_register_u64("t0").unwrap(), 1);
    assert_eq!(emu.read_register_u64("t1").unwrap(), 0);
    assert_eq!(emu.read_register_u64("t2").unwrap(), 0xffff_ffff_ffff_8094);
    assert_eq!(emu.read_register_u64("t3").unwrap(), 0xffff_ffff_ffff_fd67);
    assert_eq!(emu.read_register_u64("t4").unwrap(), 5);
    assert_eq!(emu.read_register_u64("t5").unwrap(), 0x5d);
    assert_eq!(emu.read_register_u64("s1").unwrap(), 0xffff_ffff_ffff_fff9);
    assert_eq!(emu.read_register_u64("s2").unwrap(), 0x0000_0000_ffff_fff9);
    assert_eq!(emu.read_register_u64("s3").unwrap(), 0xffff_ffff_ffff_fff9);
    assert_eq!(emu.read_register_u64("s4").unwrap(), 0xf9);
    assert_eq!(emu.read_register_u64("s5").unwrap(), 0x122d);
}

#[test]
fn rv64imc_branches_w_sign_extension_and_compressed_match_qemu_and_unicorn() {
    // Sum loop 1..10, lui/addiw/slliw/srliw/sraiw, divw/remw/divuw/remuw, c.li/c.add, bge/j, ret
    let code: [u8; 74] = [
        0x01, 0x45, 0xa9, 0x45, 0x2e, 0x95, 0xfd, 0x15, 0xf5, 0xfd, 0x37, 0x16, 0x00, 0x80, 0x7d,
        0x36, 0x9b, 0x16, 0x46, 0x00, 0x1b, 0x57, 0x46, 0x00, 0x9b, 0x57, 0x46, 0x40, 0x93, 0x02,
        0xc0, 0xf9, 0x1d, 0x43, 0xbb, 0xc3, 0x62, 0x02, 0x3b, 0xee, 0x62, 0x02, 0xbb, 0xde, 0x62,
        0x02, 0x3b, 0xff, 0x62, 0x02, 0xf5, 0x54, 0xaa, 0x94, 0x63, 0xd6, 0x04, 0x00, 0x39, 0x69,
        0x13, 0x09, 0xd9, 0xea, 0x21, 0xa0, 0x05, 0x69, 0x13, 0x09, 0x49, 0x23, 0x82, 0x80,
    ];
    let (mut emu, _) = build_rv64_emulator(&code, 512);
    let outcome = emu.run_until_pc(STOP_ADDR).expect("rv64 branch run");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("a0").unwrap(), 0x37);
    assert_eq!(emu.read_register_u64("a1").unwrap(), 0);
    assert_eq!(emu.read_register_u64("a2").unwrap(), 0xffff_ffff_8000_0fff);
    assert_eq!(emu.read_register_u64("a3").unwrap(), 0xfff0);
    assert_eq!(emu.read_register_u64("a4").unwrap(), 0x0800_00ff);
    assert_eq!(emu.read_register_u64("a5").unwrap(), 0xffff_ffff_f800_00ff);
    assert_eq!(emu.read_register_u64("t0").unwrap(), (-100i64) as u64);
    assert_eq!(emu.read_register_u64("t1").unwrap(), 7);
    assert_eq!(emu.read_register_u64("t2").unwrap(), (-14i64) as u64);
    assert_eq!(emu.read_register_u64("t3").unwrap(), (-2i64) as u64);
    assert_eq!(emu.read_register_u64("t4").unwrap(), 0x2492_4916);
    assert_eq!(emu.read_register_u64("t5").unwrap(), 2);
    assert_eq!(emu.read_register_u64("s1").unwrap(), 0x34);
    assert_eq!(emu.read_register_u64("s2").unwrap(), 0x1234);
}

#[test]
fn rv64imc_auipc_jal_mulh_and_compressed_mem_match_qemu_and_unicorn() {
    // auipc t4, 0; mulh/mulhu/mulhsu; c.sw/c.lw/c.sd/c.ld; jal ra, helper (bltu)
    let code: [u8; 54] = [
        0x06, 0x8e, 0x97, 0x0e, 0x00, 0x00, 0xed, 0x55, 0x35, 0x46, 0xb3, 0x96, 0xc5, 0x02, 0x33,
        0xb7, 0xc5, 0x02, 0xb3, 0xa7, 0xc5, 0x02, 0x0c, 0xc0, 0x04, 0x40, 0x1c, 0xe4, 0x08, 0x64,
        0xef, 0x00, 0x60, 0x00, 0x02, 0x8e, 0x85, 0x42, 0x7d, 0x53, 0x63, 0xe4, 0x62, 0x00, 0x81,
        0x43, 0x82, 0x80, 0x93, 0x03, 0xd0, 0x04, 0x82, 0x80,
    ];
    let (mut emu, entry) = build_rv64_emulator(&code, 256);
    let outcome = emu.run_until_pc(STOP_ADDR).expect("rv64 call run");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("t4").unwrap(), entry + 2);
    assert_eq!(emu.read_register_u64("a0").unwrap(), u64::MAX);
    assert_eq!(emu.read_register_u64("a3").unwrap(), u64::MAX);
    assert_eq!(emu.read_register_u64("a4").unwrap(), 12);
    assert_eq!(emu.read_register_u64("a5").unwrap(), u64::MAX);
    assert_eq!(emu.read_register_u64("s1").unwrap(), (-5i64) as u64);
    assert_eq!(emu.read_register_u64("t2").unwrap(), 77);
}

#[test]
fn rv32imc_arith_div_branches_and_compressed_match_qemu_and_unicorn() {
    // 1) Arith, shifts, mul/div/rem/divu/remu, c.addi/c.slli, sw/lw/lb/lbu/sh/lh/lhu
    let arith_code: [u8; 82] = [
        0x05, 0x65, 0x13, 0x05, 0x45, 0x23, 0xe5, 0x55, 0x33, 0x06, 0xb5, 0x00, 0xb3, 0x06, 0xb5,
        0x40, 0x13, 0x17, 0x36, 0x00, 0x93, 0xd7, 0x15, 0x40, 0xb3, 0xa2, 0xa5, 0x00, 0x33, 0xb3,
        0xa5, 0x00, 0xb3, 0x03, 0xb5, 0x02, 0x33, 0x4e, 0xb5, 0x02, 0xb3, 0x6e, 0xb5, 0x02, 0x33,
        0x5f, 0xb5, 0x02, 0xb3, 0x7f, 0xb5, 0x02, 0x15, 0x05, 0x06, 0x05, 0x0c, 0xc0, 0x04, 0x40,
        0x03, 0x09, 0x04, 0x00, 0x83, 0x49, 0x04, 0x00, 0x23, 0x12, 0xc4, 0x00, 0x03, 0x1a, 0x44,
        0x00, 0x83, 0x5a, 0x44, 0x00, 0x82, 0x80,
    ];
    let mut emu = build_rv32_emulator(&arith_code, 256);
    let outcome = emu.run_until_pc(STOP_ADDR).expect("rv32 arith run");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("a0").unwrap() as u32, 0x0000_2472);
    assert_eq!(emu.read_register_u64("a1").unwrap() as u32, 0xffff_fff9);
    assert_eq!(emu.read_register_u64("a2").unwrap() as u32, 0x0000_122d);
    assert_eq!(emu.read_register_u64("a3").unwrap() as u32, 0x0000_123b);
    assert_eq!(emu.read_register_u64("a4").unwrap() as u32, 0x0000_9168);
    assert_eq!(emu.read_register_u64("a5").unwrap() as u32, 0xffff_fffc);
    assert_eq!(emu.read_register_u64("t0").unwrap() as u32, 1);
    assert_eq!(emu.read_register_u64("t1").unwrap() as u32, 0);
    assert_eq!(emu.read_register_u64("t2").unwrap() as u32, 0xffff_8094);
    assert_eq!(emu.read_register_u64("t3").unwrap() as u32, 0xffff_fd67);
    assert_eq!(emu.read_register_u64("t4").unwrap() as u32, 5);
    assert_eq!(emu.read_register_u64("t5").unwrap() as u32, 0);
    assert_eq!(emu.read_register_u64("t6").unwrap() as u32, 0x1234);
    assert_eq!(emu.read_register_u64("s1").unwrap() as u32, 0xffff_fff9);
    assert_eq!(emu.read_register_u64("s2").unwrap() as u32, 0xffff_fff9);
    assert_eq!(emu.read_register_u64("s3").unwrap() as u32, 0xf9);
    assert_eq!(emu.read_register_u64("s4").unwrap() as u32, 0x122d);
    assert_eq!(emu.read_register_u64("s5").unwrap() as u32, 0x122d);

    // 2) Loop + shifts + div/rem + compressed + jal/mulh
    let branch_code: [u8; 74] = [
        0x01, 0x45, 0xa9, 0x45, 0x2e, 0x95, 0xfd, 0x15, 0xf5, 0xfd, 0x37, 0x16, 0x00, 0x80, 0x7d,
        0x16, 0x93, 0x16, 0x46, 0x00, 0x13, 0x57, 0x46, 0x00, 0x93, 0x57, 0x46, 0x40, 0x93, 0x02,
        0xc0, 0xf9, 0x1d, 0x43, 0xb3, 0xc3, 0x62, 0x02, 0x33, 0xee, 0x62, 0x02, 0xb3, 0xde, 0x62,
        0x02, 0x33, 0xff, 0x62, 0x02, 0xf5, 0x54, 0xaa, 0x94, 0x63, 0xd6, 0x04, 0x00, 0x39, 0x69,
        0x13, 0x09, 0xd9, 0xea, 0x21, 0xa0, 0x05, 0x69, 0x13, 0x09, 0x49, 0x23, 0x82, 0x80,
    ];
    let mut emu = build_rv32_emulator(&branch_code, 512);
    let outcome = emu.run_until_pc(STOP_ADDR).expect("rv32 branch run");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("a0").unwrap() as u32, 0x37);
    assert_eq!(emu.read_register_u64("a2").unwrap() as u32, 0x8000_0fff);
    assert_eq!(emu.read_register_u64("a3").unwrap() as u32, 0xfff0);
    assert_eq!(emu.read_register_u64("a4").unwrap() as u32, 0x0800_00ff);
    assert_eq!(emu.read_register_u64("a5").unwrap() as u32, 0xf800_00ff);
    assert_eq!(emu.read_register_u64("t2").unwrap() as u32, (-14i32) as u32);
    assert_eq!(emu.read_register_u64("t3").unwrap() as u32, (-2i32) as u32);
    assert_eq!(emu.read_register_u64("t4").unwrap() as u32, 0x2492_4916);
    assert_eq!(emu.read_register_u64("t5").unwrap() as u32, 2);
    assert_eq!(emu.read_register_u64("s1").unwrap() as u32, 0x34);
    assert_eq!(emu.read_register_u64("s2").unwrap() as u32, 0x1234);

    // 3) auipc + mulh/mulhu/mulhsu + c.sw/c.lw + jal/bltu
    let call_code: [u8; 48] = [
        0x06, 0x8e, 0x97, 0x0e, 0x00, 0x00, 0xed, 0x55, 0x35, 0x46, 0xb3, 0x96, 0xc5, 0x02, 0x33,
        0xb7, 0xc5, 0x02, 0xb3, 0xa7, 0xc5, 0x02, 0x0c, 0xc0, 0x04, 0x40, 0x11, 0x20, 0x02, 0x8e,
        0x85, 0x42, 0x7d, 0x53, 0x63, 0xe4, 0x62, 0x00, 0x81, 0x43, 0x82, 0x80, 0x93, 0x03, 0xd0,
        0x04, 0x82, 0x80,
    ];
    let mut emu = build_rv32_emulator(&call_code, 256);
    let outcome = emu.run_until_pc(STOP_ADDR).expect("rv32 call run");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(
        emu.read_register_u64("t4").unwrap() as u32,
        (BASE_ADDR as u32) + 2
    );
    assert_eq!(emu.read_register_u64("a3").unwrap() as u32, u32::MAX);
    assert_eq!(emu.read_register_u64("a4").unwrap() as u32, 12);
    assert_eq!(emu.read_register_u64("a5").unwrap() as u32, u32::MAX);
    assert_eq!(emu.read_register_u64("s1").unwrap() as u32, (-5i32) as u32);
    assert_eq!(emu.read_register_u64("t2").unwrap() as u32, 77);
}

/// Run `fmv.d.x fa0,a0; fcvt.{wu,lu}.d a1,fa0,rtz; bnez a1,.+8; nop; ret` with
/// `a0` holding the double 5.0 under a taint or symbolic shadow, for both
/// conversions, and hand each finished run to `check`.
///
/// The conversion is the user operation `float_to_unsigned`, and its result
/// still depends on its operand.
fn check_unsigned_float_conversions(mode: ShadowMode, check: impl Fn(&mut Emulator, u32)) {
    // fcvt.wu.d a1,fa0,rtz; fcvt.lu.d a1,fa0,rtz
    for convert in [0xc215_15d3_u32, 0xc235_15d3] {
        let code: Vec<u8> = [0xf205_0553, convert, 0x0005_9463, 0x0000_0013, 0x0000_8067]
            .iter()
            .flat_map(|insn| u32::to_le_bytes(*insn))
            .collect();
        let (mut emu, _) = build_rv64_emulator(&code, 64);
        emu.set_shadow_mode(mode);
        emu.write_register_u64("a0", 5.0f64.to_bits()).unwrap();
        let source = if mode == ShadowMode::Taint {
            emu.taint.add_source(TaintSource {
                label: "a0".into(),
                pc: 0,
                addr: 0,
                len: 8,
            })
        } else {
            emu.solver.register_var("a0".into(), 64)
        };
        let &(space, offset, _) = emu
            .register_map
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("a0"))
            .map(|(_, location)| location)
            .expect("a0");
        for byte in 0..8 {
            emu.state.set_shadow_memory(space, offset + byte, source);
        }

        let outcome = emu.run_until_pc(STOP_ADDR).expect("run");
        assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
        assert_eq!(emu.read_register_u64("a1").unwrap(), 5);
        check(&mut emu, convert);
        assert!(
            emu.metrics.shadow_dependencies_dropped.is_empty(),
            "{:?}",
            emu.metrics.shadow_dependencies_dropped
        );
    }
}

#[test]
fn rv64_unsigned_float_conversion_keeps_the_operand_taint() {
    check_unsigned_float_conversions(ShadowMode::Taint, |emu, convert| {
        let set = emu.register_taint("a1");
        assert!(set.is_some(), "{convert:#x}: a1 is clean");
        assert_eq!(emu.taint.labels(set.unwrap()), ["a0"]);
    });
}

#[test]
fn rv64_unsigned_float_conversion_keeps_the_branch_symbolic() {
    check_unsigned_float_conversions(ShadowMode::Symbolic, |emu, convert| {
        let branches = emu
            .sym_events
            .iter()
            .filter(|event| event.condition_node.is_some())
            .count();
        assert_eq!(branches, 1, "{convert:#x}: the branch on a1");
    });
}
