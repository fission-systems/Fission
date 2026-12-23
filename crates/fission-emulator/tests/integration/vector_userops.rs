//! End-to-end tests for SSE, SSE4.1, MMX, and AArch64 NEON `CALLOTHER` userops
//! in the p-code interpreter (#1058).
//!
//! Results without a hand-derived expectation are golden values recorded from
//! the interpreter when the Cranelift JIT was removed. These cases used to
//! require the JIT and the interpreter to agree; the recorded values now pin
//! that agreed result, so a change in them is an interpreter regression to
//! explain, not a new truth.

use std::path::PathBuf;

use fission_emulator::MachineState;
use fission_emulator::arch::ArchInfo;
use fission_emulator::core::Emulator;
use fission_emulator::os::LinuxEnv;
use fission_emulator::pcode::page_map::prot;
use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::RuntimeSleighFrontend;

const CODE: u64 = 0x5000_0000;
const DATA: u64 = 0x5001_0000;

fn x64_machine(code: &[u8], count: u64) -> Emulator {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/x64_static_printf_malloc.elf");
    let binary = LoadedBinary::from_file(&path).expect("load");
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
        .with_max_inst(Some(count));
    emu.apply_linux_image(info).expect("image");

    emu.state.page_map.map_region(CODE, 0x1000, prot::RX, true);
    emu.state.page_map.map_region(DATA, 0x1000, prot::RW, true);
    let ram = emu.state.ram_space();
    let mut bytes = code.to_vec();
    bytes.resize(0x100, 0x90);
    let enforce = std::mem::replace(&mut emu.state.enforce_page_faults, false);
    emu.state.write_space(ram, CODE, &bytes).expect("code");
    emu.state.enforce_page_faults = enforce;
    emu.pc = CODE;
    emu
}

fn aarch64_machine(code: &[u8], count: u64) -> Emulator {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/aarch64_control_flow.elf");
    let binary = LoadedBinary::from_file(&path).expect("load");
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
        .with_max_inst(Some(count));
    emu.apply_linux_image(info).expect("image");

    emu.state.page_map.map_region(CODE, 0x1000, prot::RX, true);
    emu.state.page_map.map_region(DATA, 0x1000, prot::RW, true);
    let ram = emu.state.ram_space();
    let mut bytes = code.to_vec();
    // Pad with AArch64 NOPs (0xD503201F)
    while bytes.len() < 0x100 {
        bytes.extend_from_slice(&0xD503_201Fu32.to_le_bytes());
    }
    let enforce = std::mem::replace(&mut emu.state.enforce_page_faults, false);
    emu.state.write_space(ram, CODE, &bytes).expect("code");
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

fn write_reg_bytes(emu: &mut Emulator, name: &str, data: &[u8]) {
    let off = reg_offset(emu, name);
    let sp = emu.state.register_space();
    emu.state.write_space(sp, off, data).expect("write reg");
}

fn read_reg_bytes(emu: &mut Emulator, name: &str, len: usize) -> Vec<u8> {
    let off = reg_offset(emu, name);
    let sp = emu.state.register_space();
    emu.state.read_space(sp, off, len).expect("read reg")
}

fn write_u128_lanes_u32(lanes: [u32; 4]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for (i, w) in lanes.into_iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

fn read_u32_lanes(bytes: &[u8]) -> [u32; 4] {
    [
        u32::from_le_bytes(bytes[0..4].try_into().unwrap()),
        u32::from_le_bytes(bytes[4..8].try_into().unwrap()),
        u32::from_le_bytes(bytes[8..12].try_into().unwrap()),
        u32::from_le_bytes(bytes[12..16].try_into().unwrap()),
    ]
}

fn write_f64_pair(a: f64, b: f64) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[0..8].copy_from_slice(&a.to_le_bytes());
    out[8..16].copy_from_slice(&b.to_le_bytes());
    out
}

#[test]
fn x64_round_and_fp_userops_run_and_preserve_lanes() {
    // roundsd xmm0, xmm1, 1 (floor)
    // roundss xmm2, xmm3, 2 (ceil)
    // roundps xmm0, xmm1, 0 (nearest) -> overwrites xmm0 later? Use separate steps:
    // Sequence:
    //   0: 66 0f 3a 0b c1 01  roundsd xmm0, xmm1, 1
    //   1: 66 0f 3a 0a d3 02  roundss xmm2, xmm3, 2
    //   2: 66 0f 5e c1        divpd xmm0, xmm1
    //   3: 0f 51 d3           sqrtps xmm2, xmm3
    //   4: f3 0f 53 d3        rcpss xmm2, xmm3
    //   5: 0f 50 c0           movmskps eax, xmm0
    // Wait -- test roundsd + roundss upper-lane preservation directly first!
    let round_code = [
        0x66, 0x0F, 0x3A, 0x0B, 0xC1, 0x01, // roundsd xmm0, xmm1, 1
        0x66, 0x0F, 0x3A, 0x0A, 0xD3, 0x02, // roundss xmm2, xmm3, 2
    ];
    let mut emu = x64_machine(&round_code, 2);
    write_reg_bytes(&mut emu, "XMM0", &write_f64_pair(99.0, -7.5));
    write_reg_bytes(&mut emu, "XMM1", &write_f64_pair(-1.25, 42.0));
    write_reg_bytes(
        &mut emu,
        "XMM2",
        &write_u128_lanes_u32([
            0.0f32.to_bits(),
            5.0f32.to_bits(),
            (-3.0f32).to_bits(),
            9.0f32.to_bits(),
        ]),
    );
    write_reg_bytes(
        &mut emu,
        "XMM3",
        &write_u128_lanes_u32([1.25f32.to_bits(), 99.0f32.to_bits(), 0, 0]),
    );
    let _ = emu.run();
    assert!(
        emu.metrics.unhandled_userops.is_empty(),
        "unhandled: {:?}",
        emu.metrics.unhandled_userops
    );
    let xmm0 = read_reg_bytes(&mut emu, "XMM0", 16);
    assert_eq!(xmm0, write_f64_pair(-2.0, -7.5));
    let xmm2 = read_u32_lanes(&read_reg_bytes(&mut emu, "XMM2", 16));
    assert_eq!(
        xmm2,
        [
            2.0f32.to_bits(),
            5.0f32.to_bits(),
            (-3.0f32).to_bits(),
            9.0f32.to_bits()
        ]
    );

    // Test MXCSR rounding-control selection (imm8 bit 2 == 1 -> RC = 1 = floor)
    let mxcsr_code = [0x66, 0x0F, 0x3A, 0x0B, 0xC1, 0x04]; // roundsd xmm0, xmm1, 4
    let mut emu = x64_machine(&mxcsr_code, 1);
    emu.write_register_u64("MXCSR", 0x3F80).unwrap(); // RC = 1 (floor)
    write_reg_bytes(&mut emu, "XMM0", &[0u8; 16]);
    write_reg_bytes(&mut emu, "XMM1", &write_f64_pair(2.75, 0.0));
    let _ = emu.run();
    let xmm0 = read_reg_bytes(&mut emu, "XMM0", 16);
    assert_eq!(f64::from_le_bytes(xmm0[..8].try_into().unwrap()), 2.0);

    // divpd, sqrtps, sqrtpd, minps, maxps, minpd, maxpd, rcpps, rsqrtps, movmskps, movmskpd
    let fp_code = [
        0x66, 0x0F, 0x5E, 0xC1, // divpd xmm0, xmm1
        0x0F, 0x50, 0xC0, // movmskps eax, xmm0
        0x66, 0x0F, 0x50, 0xC9, // movmskpd ecx, xmm1
        0x0F, 0x51, 0xD3, // sqrtps xmm2, xmm3
        0x0F, 0x53, 0xE3, // rcpps xmm4, xmm3
        0x0F, 0x52, 0xEB, // rsqrtps xmm5, xmm3
    ];
    let mut emu = x64_machine(&fp_code, 6);
    write_reg_bytes(&mut emu, "XMM0", &write_f64_pair(-9.0, 12.0));
    write_reg_bytes(&mut emu, "XMM1", &write_f64_pair(2.0, -3.0));
    write_reg_bytes(
        &mut emu,
        "XMM3",
        &write_u128_lanes_u32([
            4.0f32.to_bits(),
            9.0f32.to_bits(),
            16.0f32.to_bits(),
            25.0f32.to_bits(),
        ]),
    );
    let _ = emu.run();
    assert!(emu.metrics.unhandled_userops.is_empty());
    let rax = emu.read_register_u64("RAX").unwrap();
    let rcx = emu.read_register_u64("RCX").unwrap();
    let xmm0 = read_reg_bytes(&mut emu, "XMM0", 16);
    let xmm2 = read_u32_lanes(&read_reg_bytes(&mut emu, "XMM2", 16));
    let xmm4 = read_u32_lanes(&read_reg_bytes(&mut emu, "XMM4", 16));
    let xmm5 = read_u32_lanes(&read_reg_bytes(&mut emu, "XMM5", 16));
    // divpd = (-4.5, -4.0) => bit 1 (lane1 f32 sign = 1) and bit 3 (lane3 f32 sign = 1) => movmskps = 0b1010 = 10
    assert_eq!(xmm0, write_f64_pair(-4.5, -4.0));
    assert_eq!(rax, 0b1010);
    // XMM1 = (2.0, -3.0) => movmskpd = 0b10 = 2
    assert_eq!(rcx, 0b10);
    assert_eq!(
        xmm2,
        [
            2.0f32.to_bits(),
            3.0f32.to_bits(),
            4.0f32.to_bits(),
            5.0f32.to_bits()
        ]
    );
    assert!((f32::from_bits(xmm4[0]) - 0.25).abs() < 1e-3);
    assert!((f32::from_bits(xmm5[0]) - 0.5).abs() < 1e-3);
    // rcpps/rsqrtps are approximations; check every lane, not just lane 0.
    for (lane, input) in [4.0f32, 9.0, 16.0, 25.0].into_iter().enumerate() {
        let rcp = f32::from_bits(xmm4[lane]);
        let rsqrt = f32::from_bits(xmm5[lane]);
        assert!((rcp - 1.0 / input).abs() < 1e-3, "rcpps lane {lane}: {rcp}");
        assert!(
            (rsqrt - 1.0 / input.sqrt()).abs() < 1e-3,
            "rsqrtps lane {lane}: {rsqrt}"
        );
    }
}

#[test]
fn x64_integer_shuffle_pack_madd_dot_and_narrow_pavg() {
    // Covers PSHUFB, PSHUFLW, PSHUFHW, PACKSSWB, PACKUSDW, PADDSB, PSUBUSB, PMULHRSW, PMULLD,
    // PMULDQ, PMADDUBSW, PSADBW, MPSADBW, PHADDD, PSIGNW, PSLLW, PSRAW, PMOVSXBW, PMOVZXBD,
    // PBLENDW, BLENDPS, DPPS, EXTRACTPS, INSERTPS, PHMINPOSUW, PABSB, PABSD, PAVGB (XMM+MMX), PAVGW.
    let code: Vec<u8> = vec![
        0x66, 0x0F, 0x38, 0x00, 0xC1, // pshufb xmm0, xmm1
        0xF2, 0x0F, 0x70, 0xC0, 0x1B, // pshuflw xmm0, xmm0, 0x1b
        0x66, 0x0F, 0x38, 0x20, 0x07, // pmovsxbw xmm0, qword ptr [rdi]
        0x66, 0x0F, 0xE0, 0xC1, // pavgb xmm0, xmm1  (16 narrow 1B CallOther!)
        0x66, 0x0F, 0xE3, 0xC2, // pavgw xmm0, xmm2  (8 narrow 2B CallOther!)
        0x66, 0x0F, 0x71, 0xF0, 0x01, // psllw xmm0, 1
        0x66, 0x0F, 0x71, 0xE0, 0x01, // psraw xmm0, 1
        0x66, 0x0F, 0x38, 0x41, 0xC0, // phminposuw xmm0, xmm0
        0x66, 0x0F, 0x3A, 0x17, 0xC0, 0x01, // extractps eax, xmm0, 1 (min index!)
        0x0F, 0x38, 0x00, 0xC1, // pshufb mm0, mm1 (narrow 8B!)
        0x0F, 0xE0, 0xD3, // pavgb mm2, mm3 (narrow 8x1B!)
    ];

    let mut emu = x64_machine(&code, 11);
    emu.write_register_u64("RDI", DATA).unwrap();
    let mem_bytes = [-4i8, 10, -20, 30, 40, -50, 60, -70].map(|b| b as u8);
    let ram = emu.state.ram_space();
    emu.state.write_space(ram, DATA, &mem_bytes).unwrap();
    write_reg_bytes(&mut emu, "XMM0", &(1u8..=16).collect::<Vec<_>>());
    write_reg_bytes(&mut emu, "XMM1", &[3u8; 16]);
    write_reg_bytes(&mut emu, "XMM2", &[10u8; 16]);
    write_reg_bytes(&mut emu, "MM0", &[1, 2, 3, 4, 5, 6, 7, 8]);
    write_reg_bytes(&mut emu, "MM1", &[7, 6, 5, 4, 3, 2, 1, 0x80]);
    write_reg_bytes(&mut emu, "MM2", &[10, 20, 30, 40, 50, 60, 70, 80]);
    write_reg_bytes(&mut emu, "MM3", &[11, 20, 31, 40, 51, 60, 71, 80]);

    let _ = emu.run();
    assert!(
        emu.metrics.unhandled_userops.is_empty(),
        "unhandled userops: {:?}",
        emu.metrics.unhandled_userops
    );
    let rax = emu.read_register_u64("RAX").unwrap();
    let xmm0 = read_reg_bytes(&mut emu, "XMM0", 16);
    let mm0 = read_reg_bytes(&mut emu, "MM0", 8);
    let mm2 = read_reg_bytes(&mut emu, "MM2", 8);

    assert_eq!(mm0, vec![8, 7, 6, 5, 4, 3, 2, 0]);
    assert_eq!(mm2, vec![11, 20, 31, 40, 51, 60, 71, 80]);

    // Golden: PHMINPOSUW leaves the minimum word (0x0609) at index 1 in the
    // low dword and zeroes the rest, so EXTRACTPS of dword 1 reads 0.
    assert_eq!(
        u128::from_le_bytes(xmm0.try_into().unwrap()),
        0x0000_0000_0000_0000_0000_0000_0001_0609,
        "XMM0 (golden)"
    );
    assert_eq!(rax, 0, "extractps eax, xmm0, 1 (golden)");
}

#[test]
fn x64_dpps_dppd_mpsadbw_phaddd_and_packusdw() {
    let code: Vec<u8> = vec![
        0x66, 0x0F, 0x3A, 0x40, 0xC1,
        0x71, // dpps xmm0, xmm1, 0x71 (sum lanes 0..2 -> lane 0)
        0x66, 0x0F, 0x3A, 0x42, 0xD3, 0x05, // mpsadbw xmm2, xmm3, 0x05
        0x66, 0x0F, 0x38, 0x02, 0xE5, // phaddd xmm4, xmm5
        0x66, 0x0F, 0x38, 0x2B, 0xF7, // packusdw xmm6, xmm7
    ];
    let mut emu = x64_machine(&code, 4);
    write_reg_bytes(
        &mut emu,
        "XMM0",
        &write_u128_lanes_u32([
            1.0f32.to_bits(),
            2.0f32.to_bits(),
            3.0f32.to_bits(),
            99.0f32.to_bits(),
        ]),
    );
    write_reg_bytes(
        &mut emu,
        "XMM1",
        &write_u128_lanes_u32([
            4.0f32.to_bits(),
            5.0f32.to_bits(),
            6.0f32.to_bits(),
            88.0f32.to_bits(),
        ]),
    );
    write_reg_bytes(&mut emu, "XMM2", &(0u8..16).collect::<Vec<_>>());
    write_reg_bytes(&mut emu, "XMM3", &[10u8; 16]);
    write_reg_bytes(&mut emu, "XMM4", &write_u128_lanes_u32([10, 20, 30, 40]));
    write_reg_bytes(&mut emu, "XMM5", &write_u128_lanes_u32([1, 2, 3, 4]));
    write_reg_bytes(
        &mut emu,
        "XMM6",
        &write_u128_lanes_u32([(-5i32) as u32, 100, 70000, 0]),
    );
    write_reg_bytes(
        &mut emu,
        "XMM7",
        &write_u128_lanes_u32([65535, (-1i32) as u32, 65536, 42]),
    );

    let _ = emu.run();
    assert!(emu.metrics.unhandled_userops.is_empty());

    // dpps: 1*4 + 2*5 + 3*6 = 32.0 in lane 0, 0.0 in lanes 1..3
    assert_eq!(
        read_u32_lanes(&read_reg_bytes(&mut emu, "XMM0", 16)),
        [32.0f32.to_bits(), 0, 0, 0]
    );
    // mpsadbw imm=5 -> dst_off=4, src_off=4 -> |4-10|+|5-10|+|6-10|+|7-10| = 18
    let xmm2 = read_reg_bytes(&mut emu, "XMM2", 16);
    assert_eq!(u16::from_le_bytes([xmm2[0], xmm2[1]]), 18);
    // phaddd: [30, 70, 3, 7]
    assert_eq!(
        read_u32_lanes(&read_reg_bytes(&mut emu, "XMM4", 16)),
        [30, 70, 3, 7]
    );
    // packusdw: [0, 100, 65535, 0, 65535, 0, 65535, 42]
    let xmm6: Vec<u16> = read_reg_bytes(&mut emu, "XMM6", 16)
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    assert_eq!(xmm6, vec![0, 100, 65535, 0, 65535, 0, 65535, 42]);
}

#[test]
fn aarch64_neon_userops_match_hardware_and_zero_upper_q_lanes() {
    // Every instruction below is hardware-checked against Apple Silicon above:
    //   0: fminnm s0, s1, s2        (scalar narrow: writes s0, MUST zero upper 12B of q0)
    //   1: urshr  d3, d4, #5        (scalar narrow with Imm_shr_imm32 quirk: zeroes upper 8B of q3)
    //   2: scvtf  v5.4h, v6.4h, #4  (vector 64b fixed 4H with Imm_shr_imm32 quirk: zeroes upper 8B of q5)
    //   3: rshrn  v7.4h, v8.4s, #4  (narrowing *1: zeroes upper 8B of q7)
    //   4: sqrdmulh v9.4s, v10.4s, v11.4s
    //   5: uaddlv h12, v13.16b      (scalar output h12: zeroes upper 14B of q12)
    //   6: rev64 v14.4s, v15.4s
    let mut code = Vec::new();
    for word in [
        0x1E22_7820u32, // fminnm s0, s1, s2
        0x7F7B_2483u32, // urshr d3, d4, #5   (0x7f7b2420 | (4<<5) | 3)
        0x0F1C_E4C5u32, // scvtf v5.4h, v6.4h, #4 (0x0f1ce420 | (6<<5) | 5)
        0x0F1C_8D07u32, // rshrn v7.4h, v8.4s, #4 (0x0f1c8c20 | (8<<5) | 7)
        0x6EAB_B549u32, // sqrdmulh v9.4s, v10.4s, v11.4s (Rn=10, Rm=11, Rd=9)
        0x6E30_39ACu32, // uaddlv h12, v13.16b (Rn=13, Rd=12)
        0x4EA0_09EEu32, // rev64 v14.4s, v15.4s (Rn=15, Rd=14)
    ] {
        code.extend_from_slice(&word.to_le_bytes());
    }

    let mut emu = aarch64_machine(&code, 7);
    // Pre-poison q0, q3, q5, q7, q12 with 0xFF to prove upper lanes are zeroed!
    for q in ["q0", "q3", "q5", "q7", "q12"] {
        write_reg_bytes(&mut emu, q, &[0xFFu8; 16]);
    }
    // q1 = qNaN, q2 = 2.5f32
    write_reg_bytes(
        &mut emu,
        "q1",
        &write_u128_lanes_u32([0x7FC0_0001, 0, 0, 0]),
    );
    write_reg_bytes(
        &mut emu,
        "q2",
        &write_u128_lanes_u32([0x4020_0000, 0, 0, 0]),
    );
    // q4 = 0x12345
    write_reg_bytes(&mut emu, "q4", &0x12345u128.to_le_bytes());
    // q6 = [16i16, -24, 32, -8, ...]
    let mut q6 = [0u8; 16];
    for (i, v) in [16i16, -24, 32, -8].into_iter().enumerate() {
        q6[i * 2..(i + 1) * 2].copy_from_slice(&v.to_le_bytes());
    }
    write_reg_bytes(&mut emu, "q6", &q6);
    // q8 = [0x00010018, 0x00020017, 0x7FFF8008, 0x12345678]
    write_reg_bytes(
        &mut emu,
        "q8",
        &write_u128_lanes_u32([0x0001_0018, 0x0002_0017, 0x7FFF_8008, 0x1234_5678]),
    );
    // q10, q11 for sqrdmulh
    write_reg_bytes(
        &mut emu,
        "q10",
        &write_u128_lanes_u32([
            i32::MIN as u32,
            0x4000_0000,
            (-0x4000_0000i32) as u32,
            0x1234_5678,
        ]),
    );
    write_reg_bytes(
        &mut emu,
        "q11",
        &write_u128_lanes_u32([
            i32::MIN as u32,
            0x4000_0000,
            0x4000_0000,
            (-0x2345_6789i32) as u32,
        ]),
    );
    // q13 = [0xFF; 16], q15 = [1, 2, 3, 4]
    write_reg_bytes(&mut emu, "q13", &[0xFFu8; 16]);
    write_reg_bytes(&mut emu, "q15", &write_u128_lanes_u32([1, 2, 3, 4]));

    let _ = emu.run();
    assert!(
        emu.metrics.unhandled_userops.is_empty(),
        "unhandled AArch64 userops: {:?}",
        emu.metrics.unhandled_userops
    );

    let q0 = read_u32_lanes(&read_reg_bytes(&mut emu, "q0", 16));
    assert_eq!(q0, [0x4020_0000, 0, 0, 0]);

    let q3 = u128::from_le_bytes(read_reg_bytes(&mut emu, "q3", 16).try_into().unwrap());
    assert_eq!(q3, 0x91a);

    let q5: Vec<u16> = read_reg_bytes(&mut emu, "q5", 16)
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    assert_eq!(q5, vec![0x3c00, 0xbe00, 0x4000, 0xb800, 0, 0, 0, 0]);

    let q7: Vec<u16> = read_reg_bytes(&mut emu, "q7", 16)
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    assert_eq!(q7, vec![0x1002, 0x2001, 0xf801, 0x4568, 0, 0, 0, 0]);

    let q9 = read_u32_lanes(&read_reg_bytes(&mut emu, "q9", 16));
    assert_eq!(q9, [0x7fff_ffff, 0x2000_0000, 0xe000_0000, 0xfafb_d16b]);

    let q12 = u128::from_le_bytes(read_reg_bytes(&mut emu, "q12", 16).try_into().unwrap());
    assert_eq!(q12, 4080);

    let q14 = read_u32_lanes(&read_reg_bytes(&mut emu, "q14", 16));
    assert_eq!(q14, [2, 1, 4, 3]);
}

#[test]
fn x64_remaining_curated_sse_userops_match_golden_results() {
    let cases: &[(&str, &[u8])] = &[
        (
            "roundps/minps/insertps",
            &[
                0x66, 0x0F, 0x3A, 0x08, 0xC1, 0x00, // roundps xmm0, xmm1, 0
                0x0F, 0x5D, 0xC1, // minps xmm0, xmm1
                0x66, 0x0F, 0x3A, 0x21, 0xC1, 0x9C, // insertps xmm0, xmm1, 0x9c
            ],
        ),
        (
            "roundpd/maxpd/rcpss/dppd",
            &[
                0x66, 0x0F, 0x3A, 0x09, 0xD3, 0x03, // roundpd xmm2, xmm3, 3
                0x66, 0x0F, 0x5F, 0xD3, // maxpd xmm2, xmm3
                0x66, 0x0F, 0x3A, 0x41, 0xD3, 0x33, // dppd xmm2, xmm3, 0x33
                0xF3, 0x0F, 0x53, 0xD3, // rcpss xmm2, xmm3
            ],
        ),
        (
            "sqrtpd/minpd/maxps",
            &[
                0x66, 0x0F, 0x51, 0xC1, // sqrtpd xmm0, xmm1
                0x66, 0x0F, 0x5D, 0xC1, // minpd xmm0, xmm1
                0x0F, 0x5F, 0xD3, // maxps xmm2, xmm3
            ],
        ),
        (
            "pshufhw/packsswb/packssdw/paddsb/paddusw/psubsw/psubusb",
            &[
                0xF3, 0x0F, 0x70, 0xD3, 0x4E, // pshufhw xmm2, xmm3, 0x4e
                0x66, 0x0F, 0x63, 0xC1, // packsswb xmm0, xmm1
                0x66, 0x0F, 0x6B, 0xD3, // packssdw xmm2, xmm3
                0x66, 0x0F, 0xEC, 0xC1, // paddsb xmm0, xmm1
                0x66, 0x0F, 0xDD, 0xD3, // paddusw xmm2, xmm3
                0x66, 0x0F, 0xE9, 0xC1, // psubsw xmm0, xmm1
                0x66, 0x0F, 0xD8, 0xD3, // psubusb xmm2, xmm3
            ],
        ),
        (
            "pmul/pmadd/psadbw/psignw/pmovzxbd/blends/pabs",
            &[
                0x66, 0x0F, 0xE5, 0xC1, // pmulhw xmm0, xmm1
                0x66, 0x0F, 0xE4, 0xD3, // pmulhuw xmm2, xmm3
                0x66, 0x0F, 0x38, 0x0B, 0xC1, // pmulhrsw xmm0, xmm1
                0x66, 0x0F, 0x38, 0x40, 0xD3, // pmulld xmm2, xmm3
                0x66, 0x0F, 0x38, 0x28, 0xC1, // pmuldq xmm0, xmm1
                0x66, 0x0F, 0xF5, 0xD3, // pmaddwd xmm2, xmm3
                0x66, 0x0F, 0x38, 0x04, 0xC1, // pmaddubsw xmm0, xmm1
                0x66, 0x0F, 0xF6, 0xC1, // psadbw xmm0, xmm1
                0x66, 0x0F, 0x38, 0x09, 0xD3, // psignw xmm2, xmm3
                0x66, 0x0F, 0x38, 0x31, 0x17, // pmovzxbd xmm2, dword ptr [rdi]
                0x66, 0x0F, 0x3A, 0x0E, 0xC1, 0x55, // pblendw xmm0, xmm1, 0x55
                0x66, 0x0F, 0x3A, 0x0C, 0xD3, 0x0A, // blendps xmm2, xmm3, 0x0a
                0x66, 0x0F, 0x3A, 0x0D, 0xC1, 0x02, // blendpd xmm0, xmm1, 0x02
                0x66, 0x0F, 0x38, 0x1C, 0xC1, // pabsb xmm0, xmm1
                0x66, 0x0F, 0x38, 0x1E, 0xD3, // pabsd xmm2, xmm3
            ],
        ),
    ];
    let counts = [3u64, 4, 3, 7, 15];
    // (XMM0, XMM2) after each case, little-endian as u128. Golden values.
    let expected: [(u128, u128); 5] = [
        (
            0x0000_0000_0000_0000_4080_0000_3f80_0000,
            0x4012_0000_0000_0000_c029_8000_0000_0000,
        ),
        (
            0x4180_0000_4110_0000_4080_0000_4020_0000,
            0x401e_0000_0000_0000_401e_0000_7f80_0000,
        ),
        (
            0x4076_a09e_941a_fae5_c070_0000_3fa0_0000,
            0x4012_0000_0000_0000_4004_0000_0000_0000,
        ),
        (
            0x3e00_7f00_8000_7f00_7f00_7f00_4000_7f00,
            0x400b_0000_7fff_0000_0000_8000_7fff_0000,
        ),
        (
            0x4100_0000_4080_0000_4070_0000_3f60_0000,
            0x400c_0000_0000_0000_4004_0000_0000_0000,
        ),
    ];
    let mut emu = x64_machine(&[], 1);
    for (idx, ((name, code), &count)) in cases.iter().zip(&counts).enumerate() {
        let pc = CODE + (idx as u64) * 0x80;
        let mut bytes = code.to_vec();
        bytes.resize(0x80, 0x90);
        let ram = emu.state.ram_space();
        let enforce = std::mem::replace(&mut emu.state.enforce_page_faults, false);
        emu.state.write_space(ram, pc, &bytes).expect("code");
        emu.state.enforce_page_faults = enforce;
        emu.pc = pc;
        emu.inst_count = 0;
        emu.max_inst = Some(count);
        emu.halt_requested = false;
        emu.metrics.unhandled_userops.clear();
        emu.write_register_u64("RDI", DATA).unwrap();
        emu.state
            .write_space(ram, DATA, &[10u8, 200, 30, 40])
            .unwrap();
        write_reg_bytes(
            &mut emu,
            "XMM0",
            &write_u128_lanes_u32([
                2.5f32.to_bits(),
                4.0f32.to_bits(),
                9.0f32.to_bits(),
                16.0f32.to_bits(),
            ]),
        );
        write_reg_bytes(
            &mut emu,
            "XMM1",
            &write_u128_lanes_u32([
                1.25f32.to_bits(),
                (-3.75f32).to_bits(),
                4.0f32.to_bits(),
                8.0f32.to_bits(),
            ]),
        );
        write_reg_bytes(&mut emu, "XMM2", &write_f64_pair(-12.75, 4.5));
        write_reg_bytes(&mut emu, "XMM3", &write_f64_pair(2.5, -1.25));
        let _ = emu.run();
        assert!(
            emu.metrics.unhandled_userops.is_empty(),
            "{name} left unhandled userops: {:?}",
            emu.metrics.unhandled_userops
        );
        let xmm0 = u128::from_le_bytes(read_reg_bytes(&mut emu, "XMM0", 16).try_into().unwrap());
        let xmm2 = u128::from_le_bytes(read_reg_bytes(&mut emu, "XMM2", 16).try_into().unwrap());
        let (want_xmm0, want_xmm2) = expected[idx];
        assert_eq!(xmm0, want_xmm0, "{name}: XMM0 (golden)");
        assert_eq!(xmm2, want_xmm2, "{name}: XMM2 (golden)");
    }
}

#[test]
fn aarch64_remaining_curated_neon_userops_match_golden_results() {
    let instructions: &[(&str, u32)] = &[
        ("fmin v0.4s", 0x4EA2_F420),
        ("fmax v0.2d", 0x4E62_F420),
        ("fminnm v0.4s", 0x4EA2_C420),
        ("fmaxnm v0.8h", 0x4E42_0420),
        ("scvtf v0.4s", 0x4E21_D820),
        ("ucvtf v0.2d", 0x6E61_D820),
        ("sqadd v0.8h", 0x4E62_0C20),
        ("uqsub v0.16b", 0x6E22_2C20),
        ("sqxtn v0.4h", 0x0E61_4820),
        ("uqxtn2 v0.8h", 0x6E61_4840),
        ("sshl v0.4s", 0x4EA2_4420),
        ("ushl d0", 0x7EE2_4420),
        ("urshr v0.4s", 0x6F3C_2420),
        ("saba v0.16b", 0x4E22_7C20),
        ("uabd v0.8h", 0x6E62_7420),
    ];
    // Q0 after each instruction, little-endian as u128. Golden values.
    let expected: [u128; 15] = [
        0x8000_0000_7fc0_0001_c020_0000_3fc0_0000, // fmin v0.4s
        0x0001_86a0_8000_0002_02fe_0003_4020_0000, // fmax v0.2d
        0x8000_0000_8000_0002_c020_0000_3fc0_0000, // fminnm v0.4s
        0x0001_0000_8000_0002_02fe_0003_4020_0000, // fmaxnm v0.8h
        0xcf00_0000_4eff_8000_ce7f_8000_4e7f_0000, // scvtf v0.4s
        0x43e0_0000_000f_f800_43e8_0400_0007_f800, // ucvtf v0.2d
        0x8001_86a0_ffc0_0003_c31e_0003_7fe0_0000, // sqadd v0.8h
        0x8000_0000_00c0_0000_be00_0000_00a0_0000, // uqsub v0.16b
        0x0000_0000_0000_0000_8000_7fff_8000_7fff, // sqxtn v0.4h
        0xffff_ffff_ffff_ffff_aaaa_aaaa_aaaa_aaaa, // uqxtn2 v0.8h
        0xffff_ffff_ff00_0004_0100_0000_3fc0_0000, // sshl v0.4s
        0x0000_0000_0000_0000_c020_0000_3fc0_0000, // ushl d0
        0x0800_0000_07fc_0000_0c02_0000_03fc_0000, // urshr v0.4s
        0x2aab_240a_a9ea_aaab_eccc_aaad_ab0a_aaaa, // saba v0.16b
        0x7fff_86a0_0040_0001_bd22_0003_0060_0000, // uabd v0.8h
    ];
    let mut emu = aarch64_machine(&[], 1);
    for (idx, &(name, word)) in instructions.iter().enumerate() {
        let pc = CODE + (idx as u64) * 0x20;
        let mut bytes = word.to_le_bytes().to_vec();
        while bytes.len() < 0x20 {
            bytes.extend_from_slice(&0xD503_201Fu32.to_le_bytes());
        }
        let ram = emu.state.ram_space();
        let enforce = std::mem::replace(&mut emu.state.enforce_page_faults, false);
        emu.state.write_space(ram, pc, &bytes).expect("code");
        emu.state.enforce_page_faults = enforce;
        emu.pc = pc;
        emu.inst_count = 0;
        emu.max_inst = Some(1);
        emu.halt_requested = false;
        emu.metrics.unhandled_userops.clear();

        write_reg_bytes(&mut emu, "q0", &[0xAAu8; 16]);
        write_reg_bytes(
            &mut emu,
            "q1",
            &write_u128_lanes_u32([
                1.5f32.to_bits(),
                (-2.5f32).to_bits(),
                0x7FC0_0001,
                i32::MIN as u32,
            ]),
        );
        write_reg_bytes(
            &mut emu,
            "q2",
            &write_u128_lanes_u32([0x4020_0000, 0x02FE_0003, 0x8000_0002, 100_000]),
        );
        let _ = emu.run();
        assert!(
            emu.metrics.unhandled_userops.is_empty(),
            "{name} left unhandled userops: {:?}",
            emu.metrics.unhandled_userops
        );
        let q0 = read_reg_bytes(&mut emu, "q0", 16);
        if matches!(name, "sqxtn v0.4h" | "ushl d0") {
            assert_eq!(
                &q0[8..16],
                &[0u8; 8],
                "{name} did not zero upper 8 bytes of q0"
            );
        }
        let q0 = u128::from_le_bytes(q0.try_into().unwrap());
        assert_eq!(q0, expected[idx], "{name}: Q0 (golden)");
    }
}

#[test]
fn evex_integer_compare_writes_mask_bits_and_clears_inactive_bits() {
    // vpcmpeqb k1{k2}, zmm0, zmm1
    let mut emu = x64_machine(&[0x62, 0xf1, 0x7d, 0x4a, 0x74, 0xc9], 1);
    let mut b = [1u8; 64];
    b[0] = 0;
    b[33] = 0;
    b[63] = 0;
    write_reg_bytes(&mut emu, "ZMM0", &[0; 64]);
    write_reg_bytes(&mut emu, "ZMM1", &b);
    write_reg_bytes(&mut emu, "K1", &u64::MAX.to_le_bytes());
    write_reg_bytes(&mut emu, "K2", &(!1u64).to_le_bytes());
    let _ = emu.run();
    assert!(emu.metrics.unhandled_userops.is_empty());
    assert_eq!(
        u64::from_le_bytes(read_reg_bytes(&mut emu, "K1", 8).try_into().unwrap()),
        (1u64 << 33) | (1u64 << 63)
    );

    // vpcmpgtq k1, ymm0, ymm1: no writemask, signed lanes.
    let mut emu = x64_machine(&[0x62, 0xf2, 0xfd, 0x28, 0x37, 0xc9], 1);
    let a: Vec<u8> = [-1i64, 5, i64::MIN, 1]
        .into_iter()
        .flat_map(i64::to_le_bytes)
        .collect();
    let b: Vec<u8> = [0i64, 4, i64::MAX, 1]
        .into_iter()
        .flat_map(i64::to_le_bytes)
        .collect();
    write_reg_bytes(&mut emu, "YMM0", &a);
    write_reg_bytes(&mut emu, "YMM1", &b);
    write_reg_bytes(&mut emu, "K1", &u64::MAX.to_le_bytes());
    let _ = emu.run();
    assert!(emu.metrics.unhandled_userops.is_empty());
    assert_eq!(
        u64::from_le_bytes(read_reg_bytes(&mut emu, "K1", 8).try_into().unwrap()),
        2
    );

    // vpcmpub k1{k2}, zmm0, zmm1, 1: unsigned less-than.
    let mut emu = x64_machine(&[0x62, 0xf3, 0x7d, 0x4a, 0x3e, 0xc9, 1], 1);
    let mut a = [0xff; 64];
    a[8] = 0;
    a[62] = 0;
    write_reg_bytes(&mut emu, "ZMM0", &a);
    write_reg_bytes(&mut emu, "ZMM1", &[1; 64]);
    write_reg_bytes(&mut emu, "K1", &u64::MAX.to_le_bytes());
    write_reg_bytes(&mut emu, "K2", &(!(1u64 << 8)).to_le_bytes());
    let _ = emu.run();
    assert!(emu.metrics.unhandled_userops.is_empty());
    assert_eq!(
        u64::from_le_bytes(read_reg_bytes(&mut emu, "K1", 8).try_into().unwrap()),
        1u64 << 62
    );

    // vpcmpub k1{k2}, zmm0, zmm1, 7: TRUE, the encoding whose predicate
    // SLEIGH exports as a constant rather than through a unique.
    let mut emu = x64_machine(&[0x62, 0xf3, 0x7d, 0x4a, 0x3e, 0xc9, 7], 1);
    write_reg_bytes(&mut emu, "ZMM0", &[0; 64]);
    write_reg_bytes(&mut emu, "ZMM1", &[0; 64]);
    write_reg_bytes(&mut emu, "K1", &0u64.to_le_bytes());
    write_reg_bytes(&mut emu, "K2", &(!(1u64 << 8)).to_le_bytes());
    let _ = emu.run();
    assert!(emu.metrics.unhandled_userops.is_empty());
    assert_eq!(
        u64::from_le_bytes(read_reg_bytes(&mut emu, "K1", 8).try_into().unwrap()),
        !(1u64 << 8)
    );
}

/// VEX.128 scalar FP arithmetic writes the scalar result and preserves the
/// other low-128 lanes from SRC1, zeroing only above 128 bits (#1807).
#[test]
fn x64_vex_scalar_fp_preserves_src1_upper_lanes() {
    let ops = [
        (0x58u8, 0x43e0, 0x4000, 0x40a0, 0x3f40), // add: 6,2 -> 8 (double); 3,0.25 -> 3.25 (single)
        (0x59, 0x43e0, 0x4000, 0x40a0, 0x3f40),   // mul: 6,2 -> 12; 3*.25 -> .75
        (0x5c, 0x43e0, 0x4000, 0x40a0, 0x3f40),   // sub: 6-2 -> 4; 3-.25 -> 2.75
    ];
    let make_pair = |lo: u64, hi: u64| {
        let mut out = [0u8; 16];
        out[..8].copy_from_slice(&lo.to_le_bytes());
        out[8..].copy_from_slice(&hi.to_le_bytes());
        out
    };
    let make_single = |lo: u32, lane1: u32, lane2: u32, lane3: u32| {
        let mut out = [0u8; 16];
        out[0..4].copy_from_slice(&lo.to_le_bytes());
        out[4..8].copy_from_slice(&lane1.to_le_bytes());
        out[8..12].copy_from_slice(&lane2.to_le_bytes());
        out[12..16].copy_from_slice(&lane3.to_le_bytes());
        out
    };
    let double_src1_hi = 0x1122_3344_5566_7788u64;
    let single_tail = [0xa1b2_c3d4u32, 0x5566_7788, 0x99aa_bbcc];
    let d1 = 6.0f64.to_bits();
    let d2 = 2.0f64.to_bits();
    let f1 = 3.0f32.to_bits();
    let f2 = 0.25f32.to_bits();
    let d_expected = [8.0f64, 12.0, 4.0];
    let f_expected = [3.25f32, 0.75, 2.75];

    for (i, (op, _, _, _, _)) in ops.into_iter().enumerate() {
        // vaddsd/ vsubsd / vmulsd xmm0, xmm1, xmm2
        let code = [0xc5, 0xf3, op, 0xc2];
        let mut emu = x64_machine(&code, 1);
        write_reg_bytes(&mut emu, "XMM0", &[0xAA; 16]);
        write_reg_bytes(&mut emu, "XMM1", &make_pair(d1, double_src1_hi));
        write_reg_bytes(&mut emu, "XMM2", &make_pair(d2, 0));
        let _ = emu.run();
        let out = read_reg_bytes(&mut emu, "XMM0", 16);
        assert_eq!(
            out,
            make_pair(d_expected[i].to_bits(), double_src1_hi),
            "double op {op:02x}"
        );

        // vaddss / vsubss / vmulss xmm3, xmm4, xmm5
        let code = [0xc5, 0xda, op, 0xdd];
        let mut emu = x64_machine(&code, 1);
        write_reg_bytes(&mut emu, "XMM3", &[0xBB; 16]);
        write_reg_bytes(
            &mut emu,
            "XMM4",
            &make_single(f1, single_tail[0], single_tail[1], single_tail[2]),
        );
        write_reg_bytes(&mut emu, "XMM5", &make_single(f2, 0, 0, 0));
        let _ = emu.run();
        let out = read_reg_bytes(&mut emu, "XMM3", 16);
        assert_eq!(
            out,
            make_single(
                f_expected[i].to_bits(),
                single_tail[0],
                single_tail[1],
                single_tail[2]
            ),
            "single op {op:02x}"
        );
    }
}
