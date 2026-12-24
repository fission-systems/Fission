//! End-to-end AArch64 vector / FP semantic regressions: lift and execute the
//! actual instruction bytes, then check the architectural result and flags.
//! These pin the cases fixed in the SLEIGH spec (#1793, #1796-#1800, #1871).

use std::path::PathBuf;

use fission_emulator::MachineState;
use fission_emulator::arch::ArchInfo;
use fission_emulator::core::Emulator;
use fission_emulator::os::LinuxEnv;
use fission_emulator::pcode::page_map::prot;
use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::RuntimeSleighFrontend;

const CODE: u64 = 0x5000_0000;

fn machine(code: &[u8]) -> Emulator {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/aarch64_control_flow.elf");
    let binary = LoadedBinary::from_file(&path).expect("load fixture");
    let mut state = MachineState::new();
    let info = fission_emulator::os::linux::loader::load_elf(&mut state, &binary).expect("elf");
    let load_spec = binary.load_spec().expect("spec").clone();
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
        .expect("frontend")
        .into_iter()
        .next()
        .expect("sleigh");
    let arch = ArchInfo::from_language_id(load_spec.pair.language_id.as_str(), Some(&binary))
        .expect("arch");
    let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(LinuxEnv::new()))
        .expect("emulator")
        .with_max_inst(Some(code.len() as u64 / 4));
    emu.apply_linux_image(info).expect("image");
    emu.state.page_map.map_region(CODE, 0x1000, prot::RX, true);
    let ram = emu.state.ram_space();
    let enforce = std::mem::replace(&mut emu.state.enforce_page_faults, false);
    emu.state.write_space(ram, CODE, code).expect("code");
    emu.state.enforce_page_faults = enforce;
    emu.pc = CODE;
    emu
}

fn reg_offset(emu: &Emulator, name: &str) -> u64 {
    emu.register_map
        .get(name)
        .map(|&(_, off, _)| off)
        .unwrap_or_else(|| panic!("missing register {name}"))
}

fn write_reg(emu: &mut Emulator, name: &str, data: &[u8]) {
    let off = reg_offset(emu, name);
    let sp = emu.state.register_space();
    emu.state.write_space(sp, off, data).expect("write reg");
}

fn read_reg(emu: &mut Emulator, name: &str, len: usize) -> Vec<u8> {
    let off = reg_offset(emu, name);
    let sp = emu.state.register_space();
    emu.state.read_space(sp, off, len).expect("read reg")
}

fn set_q(emu: &mut Emulator, q: &str, bytes: [u8; 16]) {
    write_reg(emu, q, &bytes);
}

fn get_q(emu: &mut Emulator, q: &str) -> [u8; 16] {
    read_reg(emu, q, 16).try_into().expect("q size")
}

fn u32_le(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

#[test]
fn bif_bit_bsl_64bit_forms_clear_the_upper_half() {
    // bif v12.8b, v19.8b, v12.8b (0x2eec1e6c)
    let mut emu = machine(&[0x6c, 0x1e, 0xec, 0x2e]);
    let rd = [0x02u8; 16];
    let rn = [0xA7u8; 16];
    set_q(&mut emu, "q12", rd);
    set_q(&mut emu, "q19", rn);
    emu.run().expect("run");
    let out = get_q(&mut emu, "q12");
    for i in 0..8 {
        assert_eq!(out[i], rd[i] ^ ((rd[i] ^ rn[i]) & !rd[i]));
    }
    assert_eq!(&out[8..16], &[0u8; 8], "upper half must be zero");
}

#[test]
fn sabd_4s_lane_two_uses_lane_two() {
    // sabd v28.4s, v29.4s, v20.4s (0x4eb477bc)
    let mut emu = machine(&[0xbc, 0x77, 0xb4, 0x4e]);
    let mut rn = [0u8; 16];
    let mut rm = [0u8; 16];
    let a = [3i32, -7, 100, i32::MIN];
    let b = [10i32, 2, -20, 5];
    for i in 0..4 {
        rn[i * 4..i * 4 + 4].copy_from_slice(&a[i].to_le_bytes());
        rm[i * 4..i * 4 + 4].copy_from_slice(&b[i].to_le_bytes());
    }
    set_q(&mut emu, "q29", rn);
    set_q(&mut emu, "q20", rm);
    emu.run().expect("run");
    let out = get_q(&mut emu, "q28");
    assert_eq!(u32_le(&out, 0), 7);
    assert_eq!(u32_le(&out, 4), 9);
    assert_eq!(u32_le(&out, 8), 120);
    assert_eq!(u32_le(&out, 12), 0x8000_0005);
}

#[test]
fn bfcvt_bfcvtn_bfcvtn2_use_bfloat16_rounding() {
    // bfcvt h23, s11 (0x1e634177): 0x3f818000 is halfway -> even 0x3f82.
    let mut emu = machine(&[0x77, 0x41, 0x63, 0x1e]);
    let mut q11 = [0u8; 16];
    q11[..4].copy_from_slice(&0x3f81_8000u32.to_le_bytes());
    set_q(&mut emu, "q11", q11);
    emu.run().expect("run");
    let out = get_q(&mut emu, "q23");
    assert_eq!(u16::from_le_bytes(out[0..2].try_into().unwrap()), 0x3f82);
    assert_eq!(&out[2..], &[0u8; 14]);

    // bfcvtn v26.4h, v23.4s (0x0ea16afa)
    let mut emu = machine(&[0xfa, 0x6a, 0xa1, 0x0e]);
    let lanes = [0x3f80_0000u32, 0x3f80_8000, 0x7fc0_0000, 0x3f81_8000];
    let mut q23 = [0u8; 16];
    for (i, lane) in lanes.into_iter().enumerate() {
        q23[i * 4..i * 4 + 4].copy_from_slice(&lane.to_le_bytes());
    }
    set_q(&mut emu, "q23", q23);
    emu.run().expect("run");
    let out = get_q(&mut emu, "q26");
    assert_eq!(&out[..8], &[0x80, 0x3f, 0x80, 0x3f, 0xc0, 0x7f, 0x82, 0x3f]);
    assert_eq!(&out[8..], &[0u8; 8]);

    // bfcvtn2 v25.8h, v6.4s (0x4ea168d9): upper half replaced, lower kept.
    let mut emu = machine(&[0xd9, 0x68, 0xa1, 0x4e]);
    let mut q25 = [0xA5u8; 16];
    let mut q6 = [0u8; 16];
    for (i, lane) in lanes.into_iter().enumerate() {
        q6[i * 4..i * 4 + 4].copy_from_slice(&lane.to_le_bytes());
    }
    q25[..8].copy_from_slice(&[0xA5; 8]);
    set_q(&mut emu, "q25", q25);
    set_q(&mut emu, "q6", q6);
    emu.run().expect("run");
    let out = get_q(&mut emu, "q25");
    assert_eq!(&out[..8], &[0xA5; 8]);
    assert_eq!(&out[8..], &[0x80, 0x3f, 0x80, 0x3f, 0xc0, 0x7f, 0x82, 0x3f]);
}

#[test]
fn fcvtxn_rounds_to_odd_and_sets_upper_lanes() {
    // fcvtxn s7, d1 (0x7e616827): 1 + 2^-52 rounds to odd 0x3f800001.
    let mut emu = machine(&[0x27, 0x68, 0x61, 0x7e]);
    let mut q1 = [0u8; 16];
    q1[..8].copy_from_slice(&0x3ff0_0000_0000_0001u64.to_le_bytes());
    set_q(&mut emu, "q1", q1);
    emu.run().expect("run");
    let out = get_q(&mut emu, "q7");
    assert_eq!(u32_le(&out, 0), 0x3f80_0001);
    assert_eq!(&out[4..], &[0u8; 12]);

    // fcvtxn2 v9.4s, v16.2d (0x6e616a09): upper half replaced, lower kept.
    let mut emu = machine(&[0x09, 0x6a, 0x61, 0x6e]);
    let mut q9 = [0x5Au8; 16];
    q9[..8].copy_from_slice(&[0x5A; 8]);
    let mut q16 = [0u8; 16];
    q16[..8].copy_from_slice(&0x3ff0_0000_1000_0000u64.to_le_bytes());
    q16[8..].copy_from_slice(&0x3ff0_0000_0000_0000u64.to_le_bytes());
    set_q(&mut emu, "q9", q9);
    set_q(&mut emu, "q16", q16);
    emu.run().expect("run");
    let out = get_q(&mut emu, "q9");
    assert_eq!(&out[..8], &[0x5A; 8]);
    assert_eq!(u32_le(&out, 8), 0x3f80_0001);
    assert_eq!(u32_le(&out, 12), 0x3f80_0000);
}

#[test]
fn fmov_half_immediate_and_gpr_moves_are_bitwise() {
    // fmov v27.4h, #1.0 (0x0f03fe1b)
    let mut emu = machine(&[0x1b, 0xfe, 0x03, 0x0f]);
    emu.run().expect("run");
    let out = get_q(&mut emu, "q27");
    for i in 0..4 {
        assert_eq!(
            u16::from_le_bytes(out[i * 2..i * 2 + 2].try_into().unwrap()),
            0x3c00
        );
    }
    assert_eq!(&out[8..], &[0u8; 8]);

    // fmov w0, h1 (0x1ee60020)
    let mut emu = machine(&[0x20, 0x00, 0xe6, 0x1e]);
    let mut q1 = [0u8; 16];
    q1[..2].copy_from_slice(&0x1234u16.to_le_bytes());
    set_q(&mut emu, "q1", q1);
    emu.run().expect("run");
    assert_eq!(emu.read_register_u64("x0").unwrap(), 0x1234);

    // fmov h0, x1 (0x9ee70020)
    let mut emu = machine(&[0x20, 0x00, 0xe7, 0x9e]);
    emu.write_register_u64("x1", 0xfeed_face_dead_beef).unwrap();
    emu.run().expect("run");
    let out = get_q(&mut emu, "q0");
    assert_eq!(u16::from_le_bytes(out[0..2].try_into().unwrap()), 0xbeef);
    assert_eq!(&out[2..], &[0u8; 14]);
}

#[test]
fn fjcvtzs_reports_exactness_and_ucvtf_64bit_is_unsigned() {
    // fjcvtzs w8, d21 (0x1e7e02a8) with 2147483647.0: exact -> ZR=1.
    let mut emu = machine(&[0xa8, 0x02, 0x7e, 0x1e]);
    let mut q21 = [0u8; 16];
    q21[..8].copy_from_slice(&2147483647.0f64.to_bits().to_le_bytes());
    set_q(&mut emu, "q21", q21);
    for flag in ["NG", "ZR", "CY", "OV"] {
        emu.write_register_u64(flag, 0).unwrap();
    }
    emu.run().expect("run");
    assert_eq!(emu.read_register_u64("x8").unwrap(), 0x7fff_ffff);
    assert_eq!(emu.read_register_u64("ZR").unwrap(), 1);
    assert_eq!(emu.read_register_u64("NG").unwrap(), 0);
    assert_eq!(emu.read_register_u64("CY").unwrap(), 0);
    assert_eq!(emu.read_register_u64("OV").unwrap(), 0);

    // ucvtf h30, x22, #46 (0x9ec34ade) with x22 = 0x8000000000000000:
    // 2^63 / 2^46 = 2^17 overflows half to +inf.
    let mut emu = machine(&[0xde, 0x4a, 0xc3, 0x9e]);
    emu.write_register_u64("x22", 0x8000_0000_0000_0000)
        .unwrap();
    emu.run().expect("run");
    let out = get_q(&mut emu, "q30");
    assert_eq!(u16::from_le_bytes(out[0..2].try_into().unwrap()), 0x7c00);
}

#[test]
fn rmif_preserves_unselected_flags() {
    // rmif x24, #45, #1 (0xba168701): mask selects V only; bit45 of x24 is 1.
    let mut emu = machine(&[0x01, 0x87, 0x16, 0xba]);
    emu.write_register_u64("x24", 1u64 << 45).unwrap();
    emu.write_register_u64("NG", 0).unwrap();
    emu.write_register_u64("ZR", 1).unwrap();
    emu.write_register_u64("CY", 1).unwrap();
    emu.write_register_u64("OV", 0).unwrap();
    emu.run().expect("run");
    assert_eq!(emu.read_register_u64("NG").unwrap(), 0);
    assert_eq!(emu.read_register_u64("ZR").unwrap(), 1);
    assert_eq!(emu.read_register_u64("CY").unwrap(), 1);
    assert_eq!(emu.read_register_u64("OV").unwrap(), 1);
}

fn u64x2(low: u64, high: u64) -> [u8; 16] {
    (u128::from(high) << 64 | u128::from(low)).to_le_bytes()
}

fn hex16(text: &str) -> [u8; 16] {
    u128::from_str_radix(text, 16)
        .expect("32 hex digits")
        .to_be_bytes()
}

/// `smaxp` takes the maximum of adjacent pairs of `Vn:Vm`, not of matching
/// lanes (Arm ARM C7.2 SMAXP); result recorded from `qemu-aarch64`.
#[test]
fn smaxp_16b_is_pairwise() {
    let mut emu = machine(&0x4e22_a420_u32.to_le_bytes());
    set_q(
        &mut emu,
        "q1",
        u64x2(0x7f80_0506_0481_0203, 0x3344_5566_10f0_1122),
    );
    set_q(
        &mut emu,
        "q2",
        u64x2(0xff00_0102_0102_0304, 0x5060_7080_20e0_3040),
    );
    emu.run().expect("run");
    assert_eq!(
        get_q(&mut emu, "q0"),
        hex16("0304067f221066440402020040207060")
    );
}
