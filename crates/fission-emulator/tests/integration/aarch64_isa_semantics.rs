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

/// Saturating absolute value, conversions from SIMD&FP sources and narrow
/// byte reorders, executed against results recorded from `qemu-aarch64
/// -cpu max` (QEMU 8.2): `Vd` starts as `0xaa` over the whole Z register.
#[test]
fn saturating_abs_int_to_float_and_narrow_writes_match_the_architecture() {
    // Little-endian lanes of `V1`; `V2` is the fixed pattern of `ext`.
    let wide = u64x2(0xffff_ffff_ffff_ffff, 0x8000_0000_0000_0401);
    let words = u64x2(0x8000_0000_ffff_ffff, 0x0000_0007_0100_0001);
    let halves = u64x2(0x0007_0801_8000_ffff, 0x1001_0001_7fff_fff0);
    let bytes: [u8; 16] = std::array::from_fn(|i| 0x11 + 0x0b * i as u8);
    let second: [u8; 16] = std::array::from_fn(|i| 0x93 + 0x07 * i as u8);
    let cases: &[(u32, &str, [u8; 16], &str)] = &[
        (
            0x5e20_7820,
            "sqabs b0, b1",
            u64x2(0x8080_8080_8080_8080, 0),
            "7f000000000000000000000000000000",
        ),
        (
            0x5e60_7820,
            "sqabs h0, h1",
            u64x2(0x8080_8080_8080_8080, 0),
            "807f0000000000000000000000000000",
        ),
        (
            0x5ea0_7820,
            "sqabs s0, s1",
            u64x2(0x8000_0000, 0),
            "ffffff7f000000000000000000000000",
        ),
        (
            0x5ee0_7820,
            "sqabs d0, d1",
            u64x2(0x8000_0000_0000_0000, 0),
            "ffffffffffffff7f0000000000000000",
        ),
        (
            0x0e20_7820,
            "sqabs v0.8b, v1.8b",
            u64x2(0x807f_81ff_0001_7ffe, 0x80fb_0580_007f_8180),
            "027f0100017f7f7f0000000000000000",
        ),
        (
            0x4e20_7820,
            "sqabs v0.16b, v1.16b",
            u64x2(0x807f_81ff_0001_7ffe, 0x80fb_0580_007f_8180),
            "027f0100017f7f7f7f7f7f007f05057f",
        ),
        (
            0x0e60_7820,
            "sqabs v0.4h, v1.4h",
            u64x2(0x8000_7fff_8001_ffff, 0x0001_8000_0005_8000),
            "0100ff7fff7fff7f0000000000000000",
        ),
        (
            0x4e60_7820,
            "sqabs v0.8h, v1.8h",
            u64x2(0x8000_7fff_8001_ffff, 0x0001_8000_0005_8000),
            "0100ff7fff7fff7fff7f0500ff7f0100",
        ),
        (
            0x0ea0_7820,
            "sqabs v0.2s, v1.2s",
            u64x2(0xffff_fffb_8000_0000, 0x8000_0001_7fff_ffff),
            "ffffff7f050000000000000000000000",
        ),
        (
            0x4ea0_7820,
            "sqabs v0.4s, v1.4s",
            u64x2(0xffff_fffb_8000_0000, 0x8000_0001_7fff_ffff),
            "ffffff7f05000000ffffff7fffffff7f",
        ),
        (
            0x4ee0_7820,
            "sqabs v0.2d, v1.2d",
            u64x2(0x8000_0000_0000_0000, 0xffff_ffff_ffff_ffff),
            "ffffffffffffff7f0100000000000000",
        ),
        (
            0x7e21_d820,
            "ucvtf s0, s1",
            wide,
            "0000804f000000000000000000000000",
        ),
        (
            0x5e21_d820,
            "scvtf s0, s1",
            wide,
            "000080bf000000000000000000000000",
        ),
        (
            0x7e61_d820,
            "ucvtf d0, d1",
            wide,
            "000000000000f0430000000000000000",
        ),
        (
            0x5e61_d820,
            "scvtf d0, d1",
            wide,
            "000000000000f0bf0000000000000000",
        ),
        (
            0x7e79_d820,
            "ucvtf h0, h1",
            wide,
            "007c0000000000000000000000000000",
        ),
        (
            0x5e79_d820,
            "scvtf h0, h1",
            wide,
            "00bc0000000000000000000000000000",
        ),
        (
            0x2e21_d820,
            "ucvtf v0.2s, v1.2s",
            words,
            "0000804f0000004f0000000000000000",
        ),
        (
            0x0e21_d820,
            "scvtf v0.2s, v1.2s",
            words,
            "000080bf000000cf0000000000000000",
        ),
        (
            0x6e21_d820,
            "ucvtf v0.4s, v1.4s",
            words,
            "0000804f0000004f0000804b0000e040",
        ),
        (
            0x4e21_d820,
            "scvtf v0.4s, v1.4s",
            words,
            "000080bf000000cf0000804b0000e040",
        ),
        (
            0x7f3d_e420,
            "ucvtf s0, s1, #3",
            words,
            "0000004e000000000000000000000000",
        ),
        (
            0x5f20_e420,
            "scvtf s0, s1, #32",
            words,
            "000080af000000000000000000000000",
        ),
        (
            0x2f3d_e420,
            "ucvtf v0.2s, v1.2s, #3",
            words,
            "0000004e0000804d0000000000000000",
        ),
        (
            0x4f3d_e420,
            "scvtf v0.4s, v1.4s, #3",
            words,
            "000000be000080cd0000004a0000603f",
        ),
        (
            0x6e61_d820,
            "ucvtf v0.2d, v1.2d",
            wide,
            "000000000000f043010000000000e043",
        ),
        (
            0x4e61_d820,
            "scvtf v0.2d, v1.2d",
            wide,
            "000000000000f0bfffffffffffffdfc3",
        ),
        (
            0x6f7d_e420,
            "ucvtf v0.2d, v1.2d, #3",
            wide,
            "000000000000c043010000000000b043",
        ),
        (
            0x4f40_e420,
            "scvtf v0.2d, v1.2d, #64",
            wide,
            "000000000000f0bbffffffffffffdfbf",
        ),
        (
            0x7f40_e420,
            "ucvtf d0, d1, #64",
            wide,
            "000000000000f03f0000000000000000",
        ),
        (
            0x5f7f_e420,
            "scvtf d0, d1, #1",
            wide,
            "000000000000e0bf0000000000000000",
        ),
        // A scalar fixed-point form passes (Dn, fbits), the shape of a vector
        // form's (Vn, lane size), and these shifts are also valid lane sizes:
        // they must not be taken for one.
        (
            0x7f7e_e420,
            "ucvtf d0, d1, #2",
            wide,
            "000000000000d0430000000000000000",
        ),
        (
            0x7f7c_e420,
            "ucvtf d0, d1, #4",
            wide,
            "000000000000b0430000000000000000",
        ),
        (
            0x5f7e_e420,
            "scvtf d0, d1, #2",
            wide,
            "000000000000d0bf0000000000000000",
        ),
        (
            0x2e79_d820,
            "ucvtf v0.4h, v1.4h",
            halves,
            "007c0078006800470000000000000000",
        ),
        (
            0x0e79_d820,
            "scvtf v0.4h, v1.4h",
            halves,
            "00bc00f8006800470000000000000000",
        ),
        (
            0x6e79_d820,
            "ucvtf v0.8h, v1.8h",
            halves,
            "007c007800680047007c0078003c006c",
        ),
        (
            0x4e79_d820,
            "scvtf v0.8h, v1.8h",
            halves,
            "00bc00f80068004700cc0078003c006c",
        ),
        (
            0x7f10_e420,
            "ucvtf h0, h1, #16",
            halves,
            "003c0000000000000000000000000000",
        ),
        (
            0x5f1d_e420,
            "scvtf h0, h1, #3",
            halves,
            "00b00000000000000000000000000000",
        ),
        (
            0x2f1d_e420,
            "ucvtf v0.4h, v1.4h, #3",
            halves,
            "0070006c005c003b0000000000000000",
        ),
        (
            0x0f1d_e420,
            "scvtf v0.4h, v1.4h, #3",
            halves,
            "00b000ec005c003b0000000000000000",
        ),
        (
            0x6f10_e420,
            "ucvtf v0.8h, v1.8h, #16",
            halves,
            "003c003800280007003c00380001002c",
        ),
        (
            0x4f1f_e420,
            "scvtf v0.8h, v1.8h, #1",
            halves,
            "00b800f40064004300c8007400380068",
        ),
        (
            0x0ea0_0820,
            "rev64 v0.2s, v1.2s",
            bytes,
            "3d48535e111c27320000000000000000",
        ),
        (
            0x2e20_0820,
            "rev32 v0.8b, v1.8b",
            bytes,
            "32271c115e53483d0000000000000000",
        ),
        (
            0x2e02_1820,
            "ext v0.8b, v1.8b, v2.8b, #3",
            bytes,
            "323d48535e939aa10000000000000000",
        ),
    ];
    let mut wrong = Vec::new();
    for &(word, text, source, expected) in cases {
        let mut emu = machine(&word.to_le_bytes());
        write_reg(&mut emu, "z0", &[0xaa; 32]);
        set_q(&mut emu, "q1", source);
        set_q(&mut emu, "q2", second);
        if let Err(e) = emu.run() {
            wrong.push(format!("{text}: {e:#}"));
            continue;
        }
        let z0 = read_reg(&mut emu, "z0", 32);
        if z0[..16] != hex16(expected) {
            wrong.push(format!("{text}: {:02x?}, want {expected}", &z0[..16]));
        }
        // A Q-form's SVE bytes are not asserted here: the spec does not
        // clear them for every 128-bit write yet.
        let operand = text.split_whitespace().nth(1).expect("destination");
        let narrow = !["16b,", "8h,", "4s,", "2d,"]
            .iter()
            .any(|q| operand.ends_with(q));
        if narrow && z0[16..] != [0; 16] {
            wrong.push(format!("{text}: SVE bytes of Z0 kept: {:02x?}", &z0[16..]));
        }
    }
    assert!(
        wrong.is_empty(),
        "{} wrong results:\n  {}",
        wrong.len(),
        wrong.join("\n  ")
    );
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
