//! End-to-end SIMD register-view, upper-bit, alias, and shape-contract tests (#1242).

use std::collections::BTreeMap;
use std::path::PathBuf;

use fission_emulator::MachineState;
use fission_emulator::arch::ArchInfo;
use fission_emulator::arch::vector::{
    UpperBitsPolicy, VectorContractError, VectorIsa, VectorRegisterBank, answer_vector_userop,
    apply_vector_write, describe_vector_op,
};
use fission_emulator::core::Emulator;
use fission_emulator::observe::ShadowMode;
use fission_emulator::os::LinuxEnv;
use fission_emulator::pcode::page_map::prot;
use fission_loader::loader::LoadedBinary;
use fission_pcode_ir::ir::{PcodeOp, PcodeOpcode, Varnode};
use fission_sleigh::runtime::RuntimeSleighFrontend;

const CODE: u64 = 0x5000_0000;
const DATA: u64 = 0x5001_0000;

fn x64_machine(code: &[u8], count: u64) -> Emulator {
    x86_machine("x64_static_printf_malloc.elf", code, count)
}

fn x86_machine(fixture: &str, code: &[u8], count: u64) -> Emulator {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(fixture);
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
    while bytes.len() < 0x100 {
        bytes.extend_from_slice(&0xD503_201Fu32.to_le_bytes());
    }
    let enforce = std::mem::replace(&mut emu.state.enforce_page_faults, false);
    emu.state.write_space(ram, CODE, &bytes).expect("code");
    emu.state.enforce_page_faults = enforce;
    emu.pc = CODE;
    emu
}

fn lookup_reg(emu: &Emulator, name: &str) -> Option<(u64, u64, u32)> {
    emu.register_map.get(name).copied().or_else(|| {
        emu.register_map
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, &v)| v)
    })
}

fn write_reg(emu: &mut Emulator, name: &str, data: &[u8]) {
    let (sp, off, size) = lookup_reg(emu, name).unwrap_or_else(|| panic!("missing {name}"));
    assert!(data.len() <= size as usize);
    emu.state.write_space(sp, off, data).expect("write reg");
}

fn read_reg(emu: &mut Emulator, name: &str, len: usize) -> Vec<u8> {
    let (sp, off, size) = lookup_reg(emu, name).unwrap_or_else(|| panic!("missing {name}"));
    assert!(len <= size as usize);
    emu.state.read_space(sp, off, len).expect("read reg")
}

fn find_userop_id(map: &BTreeMap<u32, String>, name: &str) -> u32 {
    *map.iter()
        .find(|(_, v)| v.as_str() == name)
        .unwrap_or_else(|| panic!("missing userop {name}"))
        .0
}

#[test]
fn aarch64_narrow_and_aliased_neon_views_zero_upper_q_bits() {
    // 0: ext v0.8b, v0.8b, v0.8b, #3     -> 0x2E00_1800  (64-bit Q=0 self-alias, imm4=3: [14:11]=3)
    // 1: umaxp v1.4h, v1.4h, v2.4h       -> 0x2E62_A421  (64-bit pairwise self-alias Rd=Rn=v1, Rm=v2)
    // 2: rev32 v3.8b, v3.8b              -> 0x2E20_0863  (64-bit rev32 self-alias Rd=Rn=v3)
    // 3: fminnm s4, s4, s5               -> 0x1E25_7884  (32-bit scalar self-alias Rd=Rn=s4, Rm=s5)
    // 4: uaddlv h6, v7.8b                -> 0x2E30_38E6  (16-bit scalar h6 output)
    // 5: sqxtn v8.4h, v9.4s              -> 0x0E61_4928  (64-bit narrowing zeroes upper 64b of q8)
    // 6: sqxtn2 v8.8h, v10.4s            -> 0x4E61_4948  (128-bit part-2 preserves q8[63:0])
    let words: [u32; 7] = [
        0x2E00_1800,
        0x2E62_A421,
        0x2E20_0863,
        0x1E25_7884,
        0x2E30_38E6,
        0x0E61_4928,
        0x4E61_4948,
    ];
    let mut code = Vec::new();
    for w in words {
        code.extend_from_slice(&w.to_le_bytes());
    }

    let mut q_inputs = [[0u8; 16]; 11];
    // q0: low 8 bytes = [1..=8], high 8 bytes poisoned nonzero!
    q_inputs[0] = [
        1, 2, 3, 4, 5, 6, 7, 8, 0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE,
    ];
    // q1, q2: 4H lanes + poisoned upper 64 bits
    q_inputs[1][0..8].copy_from_slice(
        &[10u16, 40, 30, 20]
            .into_iter()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>(),
    );
    q_inputs[1][8..16].copy_from_slice(&[0xFF; 8]);
    q_inputs[2][0..8].copy_from_slice(
        &[55u16, 5, 99, 100]
            .into_iter()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>(),
    );
    q_inputs[2][8..16].copy_from_slice(&[0xEE; 8]);
    // q3: [1,2,3,4,5,6,7,8] + poisoned upper
    q_inputs[3] = [
        1, 2, 3, 4, 5, 6, 7, 8, 0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44,
    ];
    // q4/q5: s4=qNaN, s5=3.5f32 -> fminnm picks 3.5f32 and zeroes upper 12B of q4
    q_inputs[4] = [0xAA; 16];
    q_inputs[4][0..4].copy_from_slice(&0x7FC0_0001u32.to_le_bytes());
    q_inputs[5][0..4].copy_from_slice(&3.5f32.to_le_bytes());
    // q6/q7: uaddlv h6, v7.8b ([10, 20, 30, 40, 50, 60, 70, 80] => sum=360)
    q_inputs[6] = [0x99; 16];
    q_inputs[7][0..8].copy_from_slice(&[10, 20, 30, 40, 50, 60, 70, 80]);
    // q8 (pre-poisoned), q9 (part-1 4x i32), q10 (part-2 4x i32)
    q_inputs[8] = [0x77; 16];
    for (i, val) in [-50000i32, 40000, -100, 100].into_iter().enumerate() {
        q_inputs[9][i * 4..(i + 1) * 4].copy_from_slice(&val.to_le_bytes());
    }
    for (i, val) in [1i32, -2, 300000, -300000].into_iter().enumerate() {
        q_inputs[10][i * 4..(i + 1) * 4].copy_from_slice(&val.to_le_bytes());
    }

    let mut emu = aarch64_machine(&code, words.len() as u64);
    for (idx, bytes) in q_inputs.iter().enumerate() {
        write_reg(&mut emu, &format!("q{idx}"), bytes);
    }
    emu.run().expect("run aarch64 neon contract sequence");

    let q0 = read_reg(&mut emu, "q0", 16);
    assert_eq!(q0, vec![4, 5, 6, 7, 8, 1, 2, 3, 0, 0, 0, 0, 0, 0, 0, 0]);

    let q1 = read_reg(&mut emu, "q1", 16);
    let mut exp_q1 = [0u8; 16];
    exp_q1[0..8].copy_from_slice(
        &[40u16, 30, 55, 100]
            .into_iter()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>(),
    );
    assert_eq!(q1, exp_q1);

    let q3 = read_reg(&mut emu, "q3", 16);
    assert_eq!(q3, vec![4, 3, 2, 1, 8, 7, 6, 5, 0, 0, 0, 0, 0, 0, 0, 0]);

    let q4 = read_reg(&mut emu, "q4", 16);
    let mut exp_q4 = [0u8; 16];
    exp_q4[0..4].copy_from_slice(&3.5f32.to_le_bytes());
    assert_eq!(q4, exp_q4);

    let q6 = read_reg(&mut emu, "q6", 16);
    let mut exp_q6 = [0u8; 16];
    exp_q6[0..2].copy_from_slice(&360u16.to_le_bytes());
    assert_eq!(q6, exp_q6);

    let q8 = read_reg(&mut emu, "q8", 16);
    let exp_q8: Vec<u8> = [i16::MIN, i16::MAX, -100, 100, 1, -2, i16::MAX, i16::MIN]
        .into_iter()
        .flat_map(i16::to_le_bytes)
        .collect();
    assert_eq!(q8, exp_q8);
}

#[cfg(target_arch = "aarch64")]
#[test]
fn aarch64_native_host_matches_full_128bit_neon_views() {
    // 1. ext v0.8b, v0.8b, v0.8b, #3 (must zero upper 64 bits despite poisoned v0[127:64])
    // 2. sqxtn v0.4h, v1.4s -> sqxtn2 v0.8h, v2.4s (part1+part2 sequence)
    let in_ext: [u8; 16] = [
        0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA,
        0xBE,
    ];
    let mut native_ext_out = [0u8; 16];
    // SAFETY: the asm reads 16 bytes from `in_ext` and writes 16 bytes to `native_ext_out`, both
    // live 16-byte locals; `v0` is declared clobbered, the stack is untouched (`nostack`), and the
    // NEON instructions need no privilege.
    unsafe {
        core::arch::asm!(
            "ldr q0, [{inp}]",
            "ext v0.8b, v0.8b, v0.8b, #3",
            "str q0, [{outp}]",
            inp = in(reg) in_ext.as_ptr(),
            outp = in(reg) native_ext_out.as_mut_ptr(),
            out("v0") _,
            options(nostack),
        );
    }

    let ext_code = 0x2E00_1800u32.to_le_bytes();
    let mut emu = aarch64_machine(&ext_code, 1);
    write_reg(&mut emu, "q0", &in_ext);
    emu.run().expect("run ext");
    let got = read_reg(&mut emu, "q0", 16);
    assert_eq!(
        got.as_slice(),
        &native_ext_out,
        "native AArch64 host disagrees on full 128b q0"
    );

    // Native part1 + part2 narrowing with pre-poisoned q0
    let mut in_v0 = [0xFFu8; 16];
    in_v0[0..8].copy_from_slice(&[0x55; 8]);
    let mut in_v1 = [0u8; 16];
    let mut in_v2 = [0u8; 16];
    for (i, v) in [-40_000i32, 40_000, -17, 19].into_iter().enumerate() {
        in_v1[i * 4..(i + 1) * 4].copy_from_slice(&v.to_le_bytes());
    }
    for (i, v) in [12i32, -34, 50_000, -50_000].into_iter().enumerate() {
        in_v2[i * 4..(i + 1) * 4].copy_from_slice(&v.to_le_bytes());
    }
    let mut native_xtn_out = [0u8; 16];
    // SAFETY: the asm reads 16 bytes from each of `in_v0`, `in_v1` and `in_v2` and writes 16 bytes
    // to `native_xtn_out`, all live 16-byte locals; `v0`-`v2` are declared clobbered, and the
    // saturating narrows may set FPSR.QC, which the default asm options allow.
    unsafe {
        core::arch::asm!(
            "ldr q0, [{v0}]",
            "ldr q1, [{v1}]",
            "ldr q2, [{v2}]",
            "sqxtn v0.4h, v1.4s",
            "sqxtn2 v0.8h, v2.4s",
            "str q0, [{outp}]",
            v0 = in(reg) in_v0.as_ptr(),
            v1 = in(reg) in_v1.as_ptr(),
            v2 = in(reg) in_v2.as_ptr(),
            outp = in(reg) native_xtn_out.as_mut_ptr(),
            out("v0") _,
            out("v1") _,
            out("v2") _,
            options(nostack),
        );
    }
    let mut xtn_code = Vec::new();
    // sqxtn v0.4h, v1.4s = 0x0E61_4820; sqxtn2 v0.8h, v2.4s = 0x4E61_4840
    xtn_code.extend_from_slice(&0x0E61_4820u32.to_le_bytes());
    xtn_code.extend_from_slice(&0x4E61_4840u32.to_le_bytes());
    let mut emu = aarch64_machine(&xtn_code, 2);
    write_reg(&mut emu, "q0", &in_v0);
    write_reg(&mut emu, "q1", &in_v1);
    write_reg(&mut emu, "q2", &in_v2);
    emu.run().expect("run sqxtn+sqxtn2");
    let got = read_reg(&mut emu, "q0", 16);
    assert_eq!(
        got.as_slice(),
        &native_xtn_out,
        "native AArch64 host disagrees on sqxtn/sqxtn2"
    );
}

#[test]
fn x86_64_legacy_sse_preserves_enclosing_ymm_and_scalar_upper_lanes() {
    // 0: 66 0f 3a 0b c0 01    roundsd xmm0, xmm0, 1  (floor f64[0], preserve XMM0[127:64] & YMM0[255:128])
    // 1: 66 0f 3a 0a c9 02    roundss xmm1, xmm1, 2  (ceil  f32[0], preserve XMM1[127:32] & YMM1[255:128])
    // 2: 66 0f 38 00 d2       pshufb  xmm2, xmm2     (self-alias byte shuffle)
    // 3: 66 0f 3a 0e dc 55    pblendw xmm3, xmm4, 0x55
    let code = [
        0x66, 0x0F, 0x3A, 0x0B, 0xC0, 0x01, 0x66, 0x0F, 0x3A, 0x0A, 0xC9, 0x02, 0x66, 0x0F, 0x38,
        0x00, 0xD2, 0x66, 0x0F, 0x3A, 0x0E, 0xDC, 0x55,
    ];

    let mut emu = x64_machine(&code, 4);
    let has_ymm0 = lookup_reg(&emu, "YMM0").is_some();

    let mut ymm0 = [0xA5u8; 32];
    ymm0[0..8].copy_from_slice(&(-1.25f64).to_le_bytes());
    ymm0[8..16].copy_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());

    let mut ymm1 = [0x5Au8; 32];
    ymm1[0..4].copy_from_slice(&1.25f32.to_le_bytes());
    ymm1[4..16].copy_from_slice(&[0xCC; 12]);

    let mut xmm2 = [0u8; 16];
    for i in 0..16 {
        xmm2[i] = ((15 - i) as u8) & 0x0F;
    }
    let mut xmm3 = [0x11u8; 16];
    let mut xmm4 = [0x22u8; 16];
    xmm3[0..2].copy_from_slice(&0x1111u16.to_le_bytes());
    xmm4[0..2].copy_from_slice(&0x2222u16.to_le_bytes());

    if has_ymm0 {
        write_reg(&mut emu, "YMM0", &ymm0);
        write_reg(&mut emu, "YMM1", &ymm1);
    } else {
        write_reg(&mut emu, "XMM0", &ymm0[..16]);
        write_reg(&mut emu, "XMM1", &ymm1[..16]);
    }
    write_reg(&mut emu, "XMM2", &xmm2);
    write_reg(&mut emu, "XMM3", &xmm3);
    write_reg(&mut emu, "XMM4", &xmm4);

    emu.run().expect("run x86 legacy sse sequence");

    let out_xmm0 = read_reg(&mut emu, "XMM0", 16);
    assert_eq!(&out_xmm0[0..8], &(-2.0f64).to_le_bytes());
    assert_eq!(
        &out_xmm0[8..16],
        &0x1122_3344_5566_7788u64.to_le_bytes(),
        "roundsd corrupted XMM0[127:64]"
    );

    let out_xmm1 = read_reg(&mut emu, "XMM1", 16);
    assert_eq!(&out_xmm1[0..4], &2.0f32.to_le_bytes());
    assert_eq!(
        &out_xmm1[4..16],
        &[0xCC; 12],
        "roundss corrupted XMM1[127:32]"
    );

    let out_xmm2 = read_reg(&mut emu, "XMM2", 16);
    let expected_xmm2: Vec<u8> = (0..16).map(|i| xmm2[(xmm2[i] & 0x0F) as usize]).collect();
    assert_eq!(out_xmm2, expected_xmm2);

    if has_ymm0 {
        let out_ymm0 = read_reg(&mut emu, "YMM0", 32);
        let out_ymm1 = read_reg(&mut emu, "YMM1", 32);
        assert_eq!(
            &out_ymm0[16..32],
            &[0xA5u8; 16],
            "legacy roundsd must preserve YMM0[255:128]"
        );
        assert_eq!(
            &out_ymm1[16..32],
            &[0x5Au8; 16],
            "legacy roundss must preserve YMM1[255:128]"
        );

        // Contrast with VEX-128 ZeroUpperTo { full_reg_bytes: 32 } through apply_vector_write.
        let (sp, off, _) = lookup_reg(&emu, "XMM0").unwrap();
        let xmm0_vn = Varnode {
            space_id: sp,
            offset: off,
            size: 16,
            is_constant: false,
            constant_val: 0,
        };
        let slot = VectorRegisterBank::resolve_enclosing_slot(&emu, &xmm0_vn, VectorIsa::X86)
            .expect("x86 slot");
        assert!(slot.full_bytes >= 32);
        let audit = apply_vector_write(
            &mut emu,
            &xmm0_vn,
            &[0x33u8; 16],
            VectorIsa::X86,
            UpperBitsPolicy::ZeroUpperTo { full_reg_bytes: 32 },
        )
        .expect("vex128 zero-upper");
        assert_eq!(audit.zeroed_upper_bytes, 16);
        assert_eq!(&read_reg(&mut emu, "YMM0", 32)[16..32], &[0u8; 16]);
    }
}

#[test]
fn vector_contract_rejects_unsupported_widths_endianness_and_unknown_policies() {
    // 1. x86 unmodeled widths (32B AVX2 pblendw, 6B odd paddsb, 24B divps) must return false.
    let mut emu = x64_machine(&[], 1);
    let reg_space = emu.state.register_space();
    let base_off = lookup_reg(&emu, "XMM0").unwrap().1;

    for (name, size, extra_imm) in [
        ("pblendw", 32u32, Some(0x55i64)),
        ("paddsb", 6u32, None),
        ("divps", 24u32, None),
    ] {
        let uid = find_userop_id(&emu.userop_map, name);
        let dst = Varnode {
            space_id: reg_space,
            offset: base_off,
            size,
            is_constant: false,
            constant_val: 0,
        };
        let src = Varnode {
            space_id: reg_space,
            offset: base_off + 64,
            size,
            is_constant: false,
            constant_val: 0,
        };
        let mut inputs = vec![Varnode::constant(uid as i64, 4), dst.clone(), src];
        if let Some(imm) = extra_imm {
            inputs.push(Varnode::constant(imm, 1));
        }
        let op = PcodeOp {
            seq_num: 0,
            opcode: PcodeOpcode::CallOther,
            address: CODE,
            output: Some(dst),
            inputs,
            asm_mnemonic: None,
        };
        assert!(
            !answer_vector_userop(&mut emu, &op),
            "{name} at {size}B must fail cleanly instead of truncating or mis-masking"
        );
    }

    // 2. apply_vector_write refuses mismatched slice length and UnknownUpper policy.
    let xmm0 = Varnode {
        space_id: reg_space,
        offset: base_off,
        size: 16,
        is_constant: false,
        constant_val: 0,
    };
    assert_eq!(
        apply_vector_write(
            &mut emu,
            &xmm0,
            &[0u8; 8],
            VectorIsa::X86,
            UpperBitsPolicy::PreserveUpper
        ),
        Err(VectorContractError::ExactWidthMismatch {
            expected: 16,
            actual: 8
        })
    );
    assert_eq!(
        apply_vector_write(
            &mut emu,
            &xmm0,
            &[0u8; 16],
            VectorIsa::X86,
            UpperBitsPolicy::UnknownUpper
        ),
        Err(VectorContractError::UnknownUpperPolicy)
    );
    assert!(describe_vector_op("NEON_ext", 16).is_some());

    // 3. AArch64 unmodeled 32B width for NEON_umaxp returns false, AND big-endian refuses.
    let mut arm_emu = aarch64_machine(&[], 1);
    let arm_reg_space = arm_emu.state.register_space();
    let q0_off = lookup_reg(&arm_emu, "q0").unwrap().1;
    let umaxp_id = find_userop_id(&arm_emu.userop_map, "NEON_umaxp");
    let wide_q0 = Varnode {
        space_id: arm_reg_space,
        offset: q0_off,
        size: 32,
        is_constant: false,
        constant_val: 0,
    };
    let op32 = PcodeOp {
        seq_num: 0,
        opcode: PcodeOpcode::CallOther,
        address: CODE,
        output: Some(wide_q0.clone()),
        inputs: vec![
            Varnode::constant(umaxp_id as i64, 4),
            wide_q0.clone(),
            wide_q0.clone(),
            Varnode::constant(4, 1),
        ],
        asm_mnemonic: None,
    };
    assert!(
        !answer_vector_userop(&mut arm_emu, &op32),
        "32B unmodeled SVE-width NEON_umaxp must fail"
    );

    // Big-endian AArch64 reverses registers into the handlers' lane order; no
    // other big-endian machine gets them.
    arm_emu.arch.name = "ARM:BE:32:v8";
    arm_emu.arch.endian = fission_emulator::arch::Endianness::Big;
    let q0_16 = Varnode {
        size: 16,
        ..wide_q0
    };
    let op_be = PcodeOp {
        seq_num: 1,
        opcode: PcodeOpcode::CallOther,
        address: CODE,
        output: Some(q0_16.clone()),
        inputs: vec![
            Varnode::constant(umaxp_id as i64, 4),
            q0_16.clone(),
            q0_16,
            Varnode::constant(4, 1),
        ],
        asm_mnemonic: None,
    };
    assert!(
        !answer_vector_userop(&mut arm_emu, &op_be),
        "big-endian emulator must refuse little-endian SIMD handlers"
    );
}

#[test]
fn typed_aarch64_call_uses_independent_gpr_and_simd_banks() {
    use fission_emulator::arch::typed_abi::{AbiType, AbiValue};

    // fadd d0,d0,d1; ret. x0 is unrelated to v0/v1.
    let code = [0x1e612800u32, 0xd65f03c0]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect::<Vec<_>>();
    let mut emu = aarch64_machine(&code, 16);
    let sp = emu.read_register_u64("sp").unwrap() & !15;
    emu.write_register_u64("sp", sp).unwrap();
    let args = [
        AbiValue::new(AbiType::F64, 2.0f64.to_bits().into()).unwrap(),
        AbiValue::new(AbiType::I64, 0x1234).unwrap(),
        AbiValue::new(AbiType::F64, 3.5f64.to_bits().into()).unwrap(),
    ];
    emu.set_typed_call_frame(&args, 0).unwrap();
    assert_eq!(emu.read_register_u64("x0").unwrap(), 0x1234);
    assert_eq!(
        emu.read_typed_args(&[AbiType::F64, AbiType::I64, AbiType::F64])
            .unwrap(),
        args
    );
    assert!(matches!(
        emu.run_until_pc(0).unwrap(),
        fission_emulator::RunOutcome::Returned
    ));
    assert_eq!(
        emu.read_typed_return(AbiType::F64).unwrap().bits,
        u128::from(5.5f64.to_bits())
    );
}

#[test]
fn typed_win64_indirect_vector_is_a_caller_copy_not_xmm_argument() {
    use fission_emulator::arch::{
        Win64Cc,
        typed_abi::{AbiType, AbiValue},
    };

    // Test the Win64 calling-convention marshaller against the actual x86-64
    // SLA register map without requiring a Windows loader for this unit.
    let mut emu = x64_machine(&[0xc3], 16);
    emu.arch.cc = Box::new(Win64Cc);
    let sp = ((emu.read_register_u64("rsp").unwrap() - 256) & !15) + 8;
    emu.write_register_u64("rsp", sp).unwrap();
    let args = [
        AbiValue::new(AbiType::I64, 0x1234).unwrap(),
        AbiValue::new(AbiType::F32, 0x8000_0000).unwrap(),
        AbiValue::new(
            AbiType::Vector128,
            0x1234_5678_abcd_ef00_ffff_eeee_aaaa_bbbb,
        )
        .unwrap(),
    ];
    emu.set_typed_call_frame(&args, 0).unwrap();
    assert_eq!(emu.read_register_u64("rcx").unwrap(), 0x1234);
    assert_eq!(read_reg(&mut emu, "xmm1", 4), 0x8000_0000u32.to_le_bytes());
    let address = emu.read_register_u64("r8").unwrap();
    assert_eq!(address % 16, 0);
    assert_eq!(address, sp + 40);
    let ram = emu.state.ram_space();
    assert_eq!(
        emu.state.read_space(ram, address, 16).unwrap(),
        args[2].bits.to_le_bytes()
    );
    assert_eq!(
        emu.read_typed_args(&[AbiType::I64, AbiType::F32, AbiType::Vector128])
            .unwrap(),
        args
    );
    emu.write_typed_return(args[2]).unwrap();
    assert_eq!(read_reg(&mut emu, "xmm0", 16), args[2].bits.to_le_bytes());
}

#[test]
fn typed_variadic_sysv_sets_al_without_clobbering_rax_upper_bits() {
    use fission_emulator::arch::{
        SysV64Cc,
        typed_abi::{AbiType, AbiValue},
    };

    // movzx eax,al; ret -- a callee observing the hidden vector count.
    let mut emu = x64_machine(&[0x0f, 0xb6, 0xc0, 0xc3], 16);
    emu.arch.cc = Box::new(SysV64Cc);
    let sp = ((emu.read_register_u64("rsp").unwrap() - 256) & !15) + 8;
    emu.write_register_u64("rsp", sp).unwrap();
    emu.write_register_u64("rax", 0x1234_5678_abcd_ef00)
        .unwrap();
    let args = [
        AbiValue::new(AbiType::I64, 1).unwrap(),
        AbiValue::new(AbiType::F64, 0x8000_0000_0000_0000).unwrap(),
    ];
    emu.set_typed_variadic_call_frame(&args, 1, 0).unwrap();
    assert_eq!(emu.read_register_u64("rax").unwrap(), 0x1234_5678_abcd_ef01);
    assert_eq!(
        emu.read_typed_args(&[AbiType::I64, AbiType::F64]).unwrap(),
        args
    );
    assert!(matches!(
        emu.run_until_pc(0).unwrap(),
        fission_emulator::RunOutcome::Returned
    ));
    assert_eq!(emu.read_typed_return(AbiType::I32).unwrap().bits, 1);
}

#[test]
fn typed_variadic_win64_duplicates_fp_bits_in_positional_integer_registers() {
    use fission_emulator::arch::{
        Win64Cc,
        typed_abi::{AbiType, AbiValue},
    };

    // mov rax,rdx; ret -- a variadic callee reading the duplicate.
    let mut emu = x64_machine(&[0x48, 0x89, 0xd0, 0xc3], 16);
    emu.arch.cc = Box::new(Win64Cc);
    let sp = ((emu.read_register_u64("rsp").unwrap() - 256) & !15) + 8;
    emu.write_register_u64("rsp", sp).unwrap();
    let args = [
        AbiValue::new(AbiType::F32, 0x8000_0000).unwrap(),
        AbiValue::new(AbiType::F64, 0x7ff8_0000_0000_0123).unwrap(),
    ];
    emu.set_typed_variadic_call_frame(&args, 1, 0).unwrap();
    assert_eq!(emu.read_register_u64("rcx").unwrap(), args[0].bits as u64);
    assert_eq!(emu.read_register_u64("rdx").unwrap(), args[1].bits as u64);
    assert_eq!(
        read_reg(&mut emu, "xmm1", 8),
        (args[1].bits as u64).to_le_bytes()
    );
    assert!(matches!(
        emu.run_until_pc(0).unwrap(),
        fission_emulator::RunOutcome::Returned
    ));
    assert_eq!(
        emu.read_typed_return(AbiType::I64).unwrap().bits,
        args[1].bits
    );
}

#[test]
fn ordinary_win64_call_detects_xmm6_clobber_and_ignores_mxcsr_status() {
    use fission_emulator::arch::Win64Cc;
    // pxor xmm6,xmm6; ret
    let mut emu = x64_machine(&[0x66, 0x0f, 0xef, 0xf6, 0xc3], 16);
    emu.arch.cc = Box::new(Win64Cc);
    let sp = ((emu.read_register_u64("rsp").unwrap() - 256) & !15) + 8;
    emu.write_register_u64("rsp", sp).unwrap();
    emu.set_typed_call_frame(&[], 0).unwrap();
    emu.seed_preserved_simd().unwrap();
    let entry = emu.snapshot_preserved_fp().unwrap();
    let mxcsr = emu.read_register_u64("MXCSR").unwrap();
    emu.write_register_u64("MXCSR", mxcsr ^ 0x3f).unwrap();
    assert!(
        entry
            .changed(&emu.snapshot_preserved_fp().unwrap())
            .unwrap()
            .is_empty()
    );
    emu.write_register_u64("MXCSR", mxcsr ^ (1 << 13)).unwrap();
    assert_eq!(
        entry
            .changed(&emu.snapshot_preserved_fp().unwrap())
            .unwrap(),
        ["MXCSR"]
    );
    emu.write_register_u64("MXCSR", mxcsr).unwrap();
    assert!(matches!(
        emu.run_until_pc(0).unwrap(),
        fission_emulator::RunOutcome::Returned
    ));
    assert_eq!(
        entry
            .changed(&emu.snapshot_preserved_fp().unwrap())
            .unwrap(),
        ["xmm6"]
    );
}

#[test]
fn aapcs64_saved_vector_slice_excludes_volatile_upper_half() {
    let mut emu = aarch64_machine(&[], 16);
    emu.seed_preserved_simd().unwrap();
    let entry = emu.snapshot_preserved_fp().unwrap();
    let mut q8 = read_reg(&mut emu, "q8", 16);
    q8[15] ^= 0xff;
    write_reg(&mut emu, "q8", &q8);
    assert!(
        entry
            .changed(&emu.snapshot_preserved_fp().unwrap())
            .unwrap()
            .is_empty()
    );
    q8[7] ^= 0xff;
    write_reg(&mut emu, "q8", &q8);
    assert_eq!(
        entry
            .changed(&emu.snapshot_preserved_fp().unwrap())
            .unwrap(),
        ["q8"]
    );
}

#[test]
fn sysv_wide_vector_spills_require_full_entry_alignment_and_round_trip() {
    use fission_emulator::arch::{
        SysV64Cc, Win64Cc,
        typed_abi::{AbiBytes, AbiType},
    };
    let mut emu = x64_machine(&[0xc3], 16);
    emu.arch.cc = Box::new(SysV64Cc);
    let mut types = vec![AbiType::Vector512; 9];
    types.push(AbiType::Vector256);
    let args = types
        .iter()
        .enumerate()
        .map(|(n, &ty)| {
            AbiBytes::new(
                ty,
                (0..ty.bytes())
                    .map(|i| (n as u8).wrapping_mul(17) ^ i as u8)
                    .collect(),
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    let layout = emu.typed_byte_call_layout(&types).unwrap();
    assert_eq!(layout.entry_sp_alignment, 64);
    let sp = ((emu.read_register_u64("rsp").unwrap() - 512) & !63) + 56;
    emu.write_register_u64("rsp", sp - 16).unwrap();
    assert!(emu.set_typed_byte_call_frame(&args, 0).is_err());
    emu.write_register_u64("rsp", sp).unwrap();
    emu.set_typed_byte_call_frame(&args, 0).unwrap();
    assert_eq!(emu.read_typed_byte_args(&types).unwrap(), args);
    emu.write_typed_byte_return(&args[8]).unwrap();
    assert_eq!(
        emu.read_typed_byte_return(AbiType::Vector512).unwrap(),
        args[8]
    );
    assert!(emu.read_typed_return(AbiType::Vector512).is_err());
    emu.arch.cc = Box::new(Win64Cc);
    assert!(emu.typed_byte_call_layout(&types).is_err());
}

#[test]
fn aapcs64_hfa_members_use_separate_fp_registers_and_return_same_class() {
    use fission_emulator::arch::typed_abi::{
        AbiBytes, AbiType, HomogeneousAggregate, HomogeneousMember,
    };
    let ty = AbiType::Homogeneous(HomogeneousAggregate::new(HomogeneousMember::F64, 2).unwrap());
    let code = [0x1e612800u32, 0xd65f03c0]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect::<Vec<_>>();
    let mut emu = aarch64_machine(&code, 16);
    let sp = emu.read_register_u64("sp").unwrap() & !15;
    emu.write_register_u64("sp", sp).unwrap();
    let value =
        |a: f64, b: f64| AbiBytes::new(ty, [a.to_le_bytes(), b.to_le_bytes()].concat()).unwrap();
    let input = value(2.0, 3.5);
    emu.set_typed_byte_call_frame(std::slice::from_ref(&input), 0)
        .unwrap();
    assert_eq!(emu.read_typed_byte_args(&[ty]).unwrap(), [input]);
    // fadd d0,d0,d1; ret. The second member is retained.
    assert!(matches!(
        emu.run_until_pc(0).unwrap(),
        fission_emulator::RunOutcome::Returned
    ));
    assert_eq!(emu.read_typed_byte_return(ty).unwrap(), value(5.5, 3.5));
}

#[test]
fn aapcs64_hva_spill_is_whole_aggregate_and_leaves_no_vector_slots() {
    use fission_emulator::arch::typed_abi::{
        AbiBytes, AbiType, HomogeneousAggregate, HomogeneousMember,
    };
    let mut emu = aarch64_machine(&[], 16);
    let ty =
        AbiType::Homogeneous(HomogeneousAggregate::new(HomogeneousMember::Vector128, 2).unwrap());
    let sp = (emu.read_register_u64("sp").unwrap() - 128) & !15;
    emu.write_register_u64("sp", sp).unwrap();
    let mut args = (0..7)
        .map(|i| AbiBytes::new(AbiType::F64, vec![i; 8]).unwrap())
        .collect::<Vec<_>>();
    let hva = AbiBytes::new(ty, (0..32).map(|i| i ^ 0xc5).collect()).unwrap();
    args.push(hva.clone());
    args.push(AbiBytes::new(AbiType::F32, vec![0x55; 4]).unwrap());
    let types = args.iter().map(AbiBytes::ty).collect::<Vec<_>>();
    write_reg(&mut emu, "q7", &[0x77; 16]);
    emu.set_typed_byte_call_frame(&args, 0).unwrap();
    assert_eq!(read_reg(&mut emu, "q7", 16), [0x77; 16]);
    let ram = emu.state.ram_space();
    assert_eq!(emu.state.read_space(ram, sp, 32).unwrap(), hva.bytes());
    assert_eq!(emu.state.read_space(ram, sp + 32, 4).unwrap(), [0x55; 4]);
    assert_eq!(emu.read_typed_byte_args(&types).unwrap(), args);
    emu.write_typed_byte_return(&hva).unwrap();
    assert_eq!(emu.read_typed_byte_return(ty).unwrap(), hva);
}

#[test]
fn sysv_x87_extended_argument_and_return_preserve_ten_payload_bytes() {
    use fission_emulator::arch::{
        SysV64Cc, Win64Cc,
        typed_abi::{AbiBytes, AbiType},
    };
    // fld tbyte ptr [rsp+8]; ret
    let mut emu = x64_machine(&[0xdb, 0x6c, 0x24, 0x08, 0xc3], 16);
    emu.arch.cc = Box::new(SysV64Cc);
    let ty = AbiType::X87Extended;
    let sp = ((emu.read_register_u64("rsp").unwrap() - 64) & !15) + 8;
    emu.write_register_u64("rsp", sp).unwrap();
    let input = AbiBytes::new(ty, vec![1, 0, 0, 0, 0, 0, 0, 0x80, 0xff, 0x3f]).unwrap();
    let ram = emu.state.ram_space();
    emu.state.write_space(ram, sp + 18, &[0xa5; 6]).unwrap();
    emu.set_typed_byte_call_frame(std::slice::from_ref(&input), 0)
        .unwrap();
    assert_eq!(emu.state.read_space(ram, sp + 18, 6).unwrap(), [0xa5; 6]);
    assert_eq!(
        emu.read_typed_byte_args(&[ty]).unwrap(),
        std::slice::from_ref(&input)
    );
    assert!(emu.read_typed_return(ty).is_err());
    assert!(matches!(
        emu.run_until_pc(0).unwrap(),
        fission_emulator::RunOutcome::Returned
    ));
    assert_eq!(emu.read_typed_byte_return(ty).unwrap(), input);
    emu.arch.cc = Box::new(Win64Cc);
    assert!(emu.typed_byte_call_layout(&[ty]).is_err());
}

#[test]
fn live_mxcsr_controls_addsd_rounding_and_inexact_status() {
    // addsd xmm0,xmm1; 1 + 2^-53: halfway between adjacent doubles.
    let code = [0xf2, 0x0f, 0x58, 0xc1];
    let mut emu = x64_machine(&code, 1);
    assert_eq!(emu.read_register_u64("MXCSR").unwrap(), 0x1f80);
    emu.write_register_u64("MXCSR", 0x1f80 | (2 << 13) | 1)
        .unwrap();
    write_reg(&mut emu, "xmm0", &0x3ff0000000000000u64.to_le_bytes());
    write_reg(&mut emu, "xmm1", &0x3ca0000000000000u64.to_le_bytes());
    emu.run().unwrap();
    assert_eq!(
        read_reg(&mut emu, "xmm0", 8),
        0x3ff0000000000001u64.to_le_bytes()
    );
    assert_eq!(
        emu.read_register_u64("MXCSR").unwrap(),
        0x1f80 | (2 << 13) | 0x21
    );
}

#[test]
fn mxcsr_daz_reads_a_denormal_source_as_zero_and_raises_no_denormal_flag() {
    // mulsd xmm0,xmm1 with xmm0 = the smallest denormal, xmm1 = 2.0.
    let code = [0xf2, 0x0f, 0x59, 0xc1];
    let run = |mxcsr: u64| {
        let mut emu = x64_machine(&code, 1);
        emu.write_register_u64("MXCSR", mxcsr).unwrap();
        write_reg(&mut emu, "xmm0", &1u64.to_le_bytes());
        write_reg(&mut emu, "xmm1", &0x4000000000000000u64.to_le_bytes());
        emu.run().unwrap();
        (
            read_reg(&mut emu, "xmm0", 8),
            emu.read_register_u64("MXCSR").unwrap(),
        )
    };
    // Without DAZ the denormal is a real operand: 2 * 2^-1074, DE raised.
    assert_eq!(run(0x1f80), (2u64.to_le_bytes().to_vec(), 0x1f80 | 0x2));
    // With DAZ it is a zero: the product is 0 and nothing is flagged.
    assert_eq!(
        run(0x1f80 | (1 << 6)),
        (0u64.to_le_bytes().to_vec(), 0x1f80 | (1 << 6))
    );
}

#[test]
fn mxcsr_ftz_flushes_a_tiny_result_to_zero_and_sets_underflow_and_inexact() {
    // mulsd xmm0,xmm1: 2^-1022 (smallest normal) * 0.5 = 2^-1023, a denormal.
    let code = [0xf2, 0x0f, 0x59, 0xc1];
    let run = |mxcsr: u64| {
        let mut emu = x64_machine(&code, 1);
        emu.write_register_u64("MXCSR", mxcsr).unwrap();
        write_reg(&mut emu, "xmm0", &0x0010000000000000u64.to_le_bytes());
        write_reg(&mut emu, "xmm1", &0x3fe0000000000000u64.to_le_bytes());
        emu.run().unwrap();
        (
            read_reg(&mut emu, "xmm0", 8),
            emu.read_register_u64("MXCSR").unwrap(),
        )
    };
    assert_eq!(
        run(0x1f80),
        (0x0008000000000000u64.to_le_bytes().to_vec(), 0x1f80)
    );
    assert_eq!(
        run(0x1f80 | (1 << 15)),
        (
            0u64.to_le_bytes().to_vec(),
            0x1f80 | (1 << 15) | 0x10 | 0x20
        )
    );
}

/// DAZ is modelled only for the arithmetic that runs in the FP environment.
/// The other ops that read an FP source (compares, roundings, the host-math
/// userops) stop on a denormal source under DAZ instead of answering for
/// the unflushed value; without DAZ, or with no denormal, they run.
#[test]
fn mxcsr_daz_stops_unmodelled_fp_ops_on_a_denormal_source() {
    let qwords = |v: &[u64]| v.iter().flat_map(|x| x.to_le_bytes()).collect::<Vec<_>>();
    let run = |code: &[u8], mxcsr: u64, xmm0: &[u64], xmm1: &[u64]| {
        let mut emu = x64_machine(code, 1);
        emu.write_register_u64("MXCSR", mxcsr).unwrap();
        write_reg(&mut emu, "xmm0", &qwords(xmm0));
        write_reg(&mut emu, "xmm1", &qwords(xmm1));
        emu.run().is_ok()
    };
    const DAZ: u64 = 1 << 6;
    let one = 0x3ff0000000000000u64;
    // ucomisd xmm0,xmm1: p-code compares.
    let ucomisd = [0x66, 0x0f, 0x2e, 0xc1];
    assert!(run(&ucomisd, 0x1f80, &[1, 0], &[0, 0]));
    assert!(!run(&ucomisd, 0x1f80 | DAZ, &[1, 0], &[0, 0]));
    assert!(run(&ucomisd, 0x1f80 | DAZ, &[one, 0], &[0, 0]));
    // minpd xmm0,xmm1: a host-math userop; the denormal is in the upper lane.
    let minpd = [0x66, 0x0f, 0x5d, 0xc1];
    assert!(run(&minpd, 0x1f80, &[one, 1], &[one, one]));
    assert!(!run(&minpd, 0x1f80 | DAZ, &[one, 1], &[one, one]));
    assert!(run(&minpd, 0x1f80 | DAZ, &[one, one], &[one, one]));
}

/// FTZ is refused on host-math userops whose result can be tiny.
#[test]
fn mxcsr_ftz_stops_a_host_math_divide() {
    let qwords = |v: &[u64]| v.iter().flat_map(|x| x.to_le_bytes()).collect::<Vec<_>>();
    // divpd xmm0,xmm1
    let run = |mxcsr: u64| {
        let mut emu = x64_machine(&[0x66, 0x0f, 0x5e, 0xc1], 1);
        emu.write_register_u64("MXCSR", mxcsr).unwrap();
        write_reg(&mut emu, "xmm0", &qwords(&[0x3ff0000000000000; 2]));
        write_reg(&mut emu, "xmm1", &qwords(&[0x4000000000000000; 2]));
        emu.run().is_ok()
    };
    assert!(run(0x1f80));
    assert!(!run(0x1f80 | (1 << 15)));
}

#[test]
fn live_fpcr_controls_fadd_and_preserves_fpsr_sticky_state() {
    // fadd d0,d0,d1; same halfway case, Arm's upward encoding differs.
    let mut emu = aarch64_machine(&0x1e612800u32.to_le_bytes(), 1);
    emu.write_register_u64("FPCR", 1 << 22).unwrap();
    emu.write_register_u64("FPSR", 1 << 27).unwrap();
    write_reg(&mut emu, "q0", &0x3ff0000000000000u64.to_le_bytes());
    write_reg(&mut emu, "q1", &0x3ca0000000000000u64.to_le_bytes());
    emu.run().unwrap();
    assert_eq!(
        read_reg(&mut emu, "q0", 8),
        0x3ff0000000000001u64.to_le_bytes()
    );
    assert_eq!(emu.read_register_u64("FPCR").unwrap(), 1 << 22);
    assert_eq!(emu.read_register_u64("FPSR").unwrap(), (1 << 27) | 0x10);
}

#[test]
fn avx2_and_avx512_byte_shuffle_preserve_128_bit_lane_boundaries() {
    let cases: &[(&[u8], usize, bool)] = &[
        (&[0xc4, 0xe2, 0x75, 0x00, 0xc2], 32, false), // vpshufb ymm0,ymm1,ymm2
        (&[0x62, 0xf2, 0x75, 0x48, 0x00, 0xc2], 64, false), // vpshufb zmm0,zmm1,zmm2
        (&[0x62, 0xf2, 0x75, 0xc9, 0x00, 0xc2], 64, true), // vpshufb zmm0{k1}{z},zmm1,zmm2
    ];
    for &(code, width, zero_mask) in cases {
        let mut emu = x64_machine(code, 1);
        write_reg(&mut emu, "zmm0", &[0xb5; 64]);
        write_reg(&mut emu, "zmm1", &(0..64u8).collect::<Vec<_>>());
        write_reg(&mut emu, "zmm2", &[0x0f; 64]);
        if zero_mask {
            emu.write_register_u64("K1", 0x5555555555555555).unwrap();
        }
        emu.run().unwrap();
        let expected: Vec<u8> = (0..64)
            .map(|i| {
                if i >= width || (zero_mask && i % 2 == 1) {
                    0
                } else {
                    (i / 16 * 16 + 15) as u8
                }
            })
            .collect();
        assert_eq!(read_reg(&mut emu, "zmm0", 64), expected);
    }
}

#[test]
fn aapcs64_classified_mixed_record_roundtrips_in_gprs_with_variadic_fp_tail() {
    use fission_emulator::arch::typed_abi::{
        AbiBytes, AbiType, AggregateField, classify_aapcs64_record,
    };
    let ty = classify_aapcs64_record(
        16,
        8,
        &[
            AggregateField {
                offset: 0,
                ty: AbiType::F64,
            },
            AggregateField {
                offset: 8,
                ty: AbiType::I32,
            },
        ],
    )
    .unwrap();
    let record = AbiBytes::new(ty, (0..16u8).map(|i| i ^ 0x91).collect()).unwrap();
    let arg = AbiBytes::new(AbiType::F64, 1.5f64.to_le_bytes().to_vec()).unwrap();
    let args = [record.clone(), arg.clone()];
    let mut emu = aarch64_machine(&0xd65f03c0u32.to_le_bytes(), 4);
    let sp = (emu.read_register_u64("sp").unwrap() - 64) & !15;
    emu.write_register_u64("sp", sp).unwrap();
    emu.set_typed_variadic_byte_call_frame(&args, 1, 0).unwrap();
    assert_eq!(read_reg(&mut emu, "x0", 8), &record.bytes()[..8]);
    assert_eq!(read_reg(&mut emu, "x1", 8), &record.bytes()[8..]);
    assert_eq!(read_reg(&mut emu, "q0", 8), arg.bytes());
    assert_eq!(emu.read_typed_byte_args(&[ty, AbiType::F64]).unwrap(), args);
    assert!(
        emu.typed_variadic_byte_call_layout(&[ty, AbiType::F32], 1)
            .is_err()
    );
    assert!(matches!(
        emu.run_until_pc(0).unwrap(),
        fission_emulator::RunOutcome::Returned
    ));
    assert_eq!(emu.read_typed_byte_return(ty).unwrap(), record);
}

#[test]
fn avx_integer_compare_and_minmax_keep_signedness_and_evex_mask() {
    // Assembled with GNU as: vpminsb xmm0,xmm1,xmm2;
    // vpcmpgtq ymm0,ymm1,ymm2; vpmaxuq zmm0{k1}{z},zmm1,zmm2.
    let mut emu = x64_machine(&[0xc4, 0xe2, 0x71, 0x38, 0xc2], 1);
    write_reg(&mut emu, "zmm0", &[0xff; 64]);
    write_reg(&mut emu, "zmm1", &[0x80; 64]);
    write_reg(&mut emu, "zmm2", &[0x7f; 64]);
    emu.run().unwrap();
    assert_eq!(
        read_reg(&mut emu, "zmm0", 64),
        [vec![0x80; 16], vec![0; 48]].concat()
    );

    let bytes = |v: &[i64]| v.iter().flat_map(|x| x.to_le_bytes()).collect::<Vec<_>>();
    let a = bytes(&[i64::MIN, -1, 0, i64::MAX, -2, 3, 1, -9]);
    let b = bytes(&[0, -1, -1, i64::MIN, -3, 4, 2, -9]);
    let mut emu = x64_machine(&[0xc4, 0xe2, 0x75, 0x37, 0xc2], 1);
    write_reg(&mut emu, "zmm0", &[0x5a; 64]);
    write_reg(&mut emu, "zmm1", &a);
    write_reg(&mut emu, "zmm2", &b);
    emu.run().unwrap();
    assert_eq!(
        read_reg(&mut emu, "zmm0", 64),
        bytes(&[0, 0, -1, -1, 0, 0, 0, 0])
    );

    let mut emu = x64_machine(&[0x62, 0xf2, 0xf5, 0xc9, 0x3f, 0xc2], 1);
    write_reg(&mut emu, "zmm0", &[0x5a; 64]);
    write_reg(&mut emu, "zmm1", &a);
    write_reg(&mut emu, "zmm2", &b);
    emu.write_register_u64("K1", 0x55).unwrap();
    emu.run().unwrap();
    assert_eq!(
        read_reg(&mut emu, "zmm0", 64),
        bytes(&[i64::MIN, 0, -1, 0, -2, 0, 2, 0])
    );
}

#[test]
fn avx_variable_shifts_saturate_per_lane_and_preserve_evex_mask() {
    let dwords = |v: &[u32]| v.iter().flat_map(|x| x.to_le_bytes()).collect::<Vec<_>>();
    let qwords = |v: &[u64]| v.iter().flat_map(|x| x.to_le_bytes()).collect::<Vec<_>>();
    let data = dwords(&[0x80000001, 0xffffffff, 3, 7, 0x80000000, 1, 0xffffffff, 8]);
    let counts = dwords(&[1, 31, 32, u32::MAX, 31, 0, 33, 2]);
    for (code, expected) in [
        (
            &[0xc4, 0xe2, 0x71, 0x47, 0xc2][..], // vpsllvd xmm0,xmm1,xmm2
            dwords(&[2, 0x80000000, 0, 0]),
        ),
        (
            &[0xc4, 0xe2, 0x75, 0x45, 0xc2][..], // vpsrlvd ymm0,ymm1,ymm2
            dwords(&[0x40000000, 1, 0, 0, 1, 1, 0, 2]),
        ),
    ] {
        let mut emu = x64_machine(code, 1);
        write_reg(&mut emu, "zmm0", &[0x5a; 64]);
        write_reg(&mut emu, "ymm1", &data);
        write_reg(&mut emu, "ymm2", &counts);
        emu.run().unwrap();
        let mut expected = expected;
        expected.resize(64, 0);
        assert_eq!(read_reg(&mut emu, "zmm0", 64), expected);
    }

    // vpsravq zmm0{k1}{z},zmm1,zmm2
    let mut emu = x64_machine(&[0x62, 0xf2, 0xf5, 0xc9, 0x46, 0xc2], 1);
    write_reg(&mut emu, "zmm0", &[0x5a; 64]);
    write_reg(
        &mut emu,
        "zmm1",
        &qwords(&[1 << 63, 1, u64::MAX, 0, 16, 8, 1 << 63, 4]),
    );
    write_reg(&mut emu, "zmm2", &qwords(&[64, 0, u64::MAX, 0, 2, 1, 1, 1]));
    emu.write_register_u64("K1", 0x55).unwrap();
    emu.run().unwrap();
    assert_eq!(
        read_reg(&mut emu, "zmm0", 64),
        qwords(&[u64::MAX, 0, u64::MAX, 0, 4, 0, 0xc000000000000000, 0])
    );
}

#[test]
fn vex_packed_fp_uses_guest_rounding_and_combines_lane_flags() {
    let dwords = |v: &[u32]| v.iter().flat_map(|x| x.to_le_bytes()).collect::<Vec<_>>();
    let qwords = |v: &[u64]| v.iter().flat_map(|x| x.to_le_bytes()).collect::<Vec<_>>();

    // vsubps ymm0,ymm1,ymm2: 1 - (-2^-24) rounds upward.
    let mut emu = x64_machine(&[0xc5, 0xf4, 0x5c, 0xc2], 1);
    emu.write_register_u64("MXCSR", 0x5f81).unwrap();
    write_reg(&mut emu, "zmm0", &[0x5a; 64]);
    write_reg(
        &mut emu,
        "ymm1",
        &dwords(&[0x3f800000, 0x40000000, 0, 0x3f800000].repeat(2)),
    );
    write_reg(
        &mut emu,
        "ymm2",
        &dwords(&[0xb3800000, 0x3f800000, 0, 0x3f800000].repeat(2)),
    );
    emu.run().unwrap();
    let mut expected = dwords(&[0x3f800001, 0x3f800000, 0, 0].repeat(2));
    expected.resize(64, 0);
    assert_eq!(read_reg(&mut emu, "zmm0", 64), expected);
    assert_eq!(emu.read_register_u64("MXCSR").unwrap(), 0x5fa1);

    // vdivpd xmm0,xmm1,xmm2: one divide-by-zero and one inexact lane.
    let mut emu = x64_machine(&[0xc5, 0xf1, 0x5e, 0xc2], 1);
    emu.write_register_u64("MXCSR", 0x5f81).unwrap();
    write_reg(&mut emu, "zmm0", &[0x5a; 64]);
    write_reg(&mut emu, "xmm1", &qwords(&[0x3ff0000000000000; 2]));
    write_reg(&mut emu, "xmm2", &qwords(&[0, 0x4008000000000000]));
    emu.run().unwrap();
    let mut expected = qwords(&[0x7ff0000000000000, 0x3fd5555555555556]);
    expected.resize(64, 0);
    assert_eq!(read_reg(&mut emu, "zmm0", 64), expected);
    assert_eq!(emu.read_register_u64("MXCSR").unwrap(), 0x5fa5);
}

#[test]
fn vex_packed_fp_refuses_unmodeled_trap_without_register_write() {
    // vdivpd xmm0,xmm1,xmm2: last lane would raise an enabled divide-by-zero.
    let mut emu = x64_machine(&[0xc5, 0xf1, 0x5e, 0xc2], 1);
    emu.write_register_u64("MXCSR", 0x1d80).unwrap();
    write_reg(&mut emu, "zmm0", &[0x5a; 64]);
    let qwords = |v: &[u64]| v.iter().flat_map(|x| x.to_le_bytes()).collect::<Vec<_>>();
    write_reg(&mut emu, "xmm1", &qwords(&[0x3ff0000000000000; 2]));
    write_reg(&mut emu, "xmm2", &qwords(&[0x3ff0000000000000, 0]));
    assert!(emu.run().is_err());
    assert_eq!(read_reg(&mut emu, "zmm0", 64), vec![0x5a; 64]);
    assert_eq!(emu.read_register_u64("MXCSR").unwrap(), 0x1d80);
}

#[test]
fn avx512_rotate_and_ternary_logic_follow_lane_counts_and_masks() {
    let dwords = |v: &[u32]| v.iter().flat_map(|x| x.to_le_bytes()).collect::<Vec<_>>();
    let qwords = |v: &[u64]| v.iter().flat_map(|x| x.to_le_bytes()).collect::<Vec<_>>();

    // vprolvd zmm0{k1}{z},zmm1,zmm2
    let mut emu = x64_machine(&[0x62, 0xf2, 0x75, 0xc9, 0x15, 0xc2], 1);
    write_reg(&mut emu, "zmm0", &[0x5a; 64]);
    write_reg(&mut emu, "zmm1", &dwords(&[0x80000001; 16]));
    write_reg(
        &mut emu,
        "zmm2",
        &dwords(&[0, 1, 31, 32, 33, u32::MAX, 2, 30].repeat(2)),
    );
    emu.write_register_u64("K1", 0x5555).unwrap();
    emu.run().unwrap();
    assert_eq!(
        read_reg(&mut emu, "zmm0", 64),
        dwords(&[0x80000001, 0, 0xc0000000, 0, 3, 0, 6, 0].repeat(2))
    );

    // vprorq xmm0,xmm1,65: counts wrap modulo 64 and upper bits zero.
    let mut emu = x64_machine(&[0x62, 0xf1, 0xfd, 0x08, 0x72, 0xc1, 0x41], 1);
    write_reg(&mut emu, "zmm0", &[0x5a; 64]);
    write_reg(&mut emu, "xmm1", &qwords(&[0x8000000000000001, 1]));
    emu.run().unwrap();
    assert_eq!(
        read_reg(&mut emu, "zmm0", 64),
        qwords(&[0xc000000000000000, 0x8000000000000000, 0, 0, 0, 0, 0, 0])
    );

    // vpternlogd zmm0{k1},zmm1,zmm2,0xca: old destination is input A.
    let mut emu = x64_machine(&[0x62, 0xf3, 0x75, 0x49, 0x25, 0xc2, 0xca], 1);
    write_reg(&mut emu, "zmm0", &[0xf0; 64]);
    write_reg(&mut emu, "zmm1", &[0xcc; 64]);
    write_reg(&mut emu, "zmm2", &[0xaa; 64]);
    emu.write_register_u64("K1", 0x5555).unwrap();
    emu.run().unwrap();
    assert_eq!(
        read_reg(&mut emu, "zmm0", 64),
        dwords(&[0xcacacaca, 0xf0f0f0f0].repeat(8))
    );
}

#[test]
fn x87_narrowing_stores_use_fcw_and_update_precision_status() {
    // FST m32fp/m64fp [rax], both signs and every rounding mode.
    for (opcode, width, halfway, one, sign_bit) in [
        (0xd9, 4usize, 39, 0x3f800000u64, 31),
        (0xdd, 8usize, 10, 0x3ff0000000000000u64, 63),
    ] {
        for negative in [false, true] {
            for mode in 0u64..4 {
                let mut emu = x64_machine(&[opcode, 0x10], 1);
                emu.write_register_u64("RAX", DATA).unwrap();
                emu.write_register_u64("MXCSR", 0x1f80).unwrap();
                emu.write_register_u64("FPUControlWord", 0x037f | (mode << 10))
                    .unwrap();
                emu.write_register_u64("FPUStatusWord", 0x4204).unwrap();
                emu.write_register_u64("C1", 1).unwrap();
                let bits = (0x3fffu128 << 64)
                    | (1u128 << 63)
                    | (1u128 << halfway)
                    | (u128::from(negative) << 79);
                write_reg(&mut emu, "ST0", &bits.to_le_bytes()[..10]);
                emu.run().unwrap();

                let rounded_up = (!negative && mode == 2) || (negative && mode == 1);
                let expected = one | (u64::from(negative) << sign_bit) | u64::from(rounded_up);
                let ram = emu.state.ram_space();
                assert_eq!(
                    emu.state.read_space(ram, DATA, width).unwrap(),
                    expected.to_le_bytes()[..width]
                );
                assert_eq!(
                    emu.read_register_u64("FPUStatusWord").unwrap(),
                    0x4024 | (u64::from(rounded_up) << 9)
                );
                assert_eq!(emu.read_register_u64("C1").unwrap(), u64::from(rounded_up));
                assert_eq!(emu.read_register_u64("MXCSR").unwrap(), 0x1f80);
                assert_eq!(read_reg(&mut emu, "ST0", 10), bits.to_le_bytes()[..10]);
            }
        }
    }
}

#[test]
fn x87_narrowing_store_refuses_unmasked_precision_exception() {
    let mut emu = x64_machine(&[0xd9, 0x10], 1); // FST m32fp [rax]
    emu.write_register_u64("RAX", DATA).unwrap();
    emu.write_register_u64("FPUControlWord", 0x035f).unwrap();
    emu.write_register_u64("FPUStatusWord", 0).unwrap();
    let bits = (0x3fffu128 << 64) | (1u128 << 63) | (1u128 << 39);
    write_reg(&mut emu, "ST0", &bits.to_le_bytes()[..10]);
    let ram = emu.state.ram_space();
    emu.state.write_space(ram, DATA, &[0x5a; 4]).unwrap();
    assert!(emu.run().is_err());
    assert_eq!(emu.state.read_space(ram, DATA, 4).unwrap(), vec![0x5a; 4]);
    assert_eq!(emu.read_register_u64("FPUStatusWord").unwrap(), 0);
}

#[test]
fn x87_arithmetic_uses_fcw_precision_and_rounding_without_narrowing_exponent() {
    // FADD ST0, ST1. A halfway increment at each selected precision,
    // with both signs and all four rounding modes.
    for (pc, precision) in [(0u64, 24u32), (2, 53), (3, 64)] {
        for negative in [false, true] {
            for rc in 0u64..4 {
                let mut emu = x64_machine(&[0xd8, 0xc1], 1);
                let control = (0x037f & !0x0300) | (pc << 8) | (rc << 10);
                emu.write_register_u64("FPUControlWord", control).unwrap();
                emu.write_register_u64("FPUStatusWord", 0x4204).unwrap();
                emu.write_register_u64("C1", 1).unwrap();
                emu.write_register_u64("MXCSR", 0x1f80).unwrap();
                // 2^2000 + 2^(2000-p): exceeds even binary64's
                // exponent range, but is a normal extended number.
                let sign = u128::from(negative) << 79;
                let exponent = 0x3fffu128 + 2000;
                let a = sign | (exponent << 64) | (1u128 << 63);
                let b = sign | ((exponent - u128::from(precision)) << 64) | (1u128 << 63);
                write_reg(&mut emu, "ST0", &a.to_le_bytes()[..10]);
                write_reg(&mut emu, "ST1", &b.to_le_bytes()[..10]);
                emu.run().unwrap();
                let up = (!negative && rc == 2) || (negative && rc == 1);
                let expected = a | (u128::from(up) << (64 - precision));
                assert_eq!(read_reg(&mut emu, "ST0", 10), expected.to_le_bytes()[..10]);
                assert_eq!(
                    emu.read_register_u64("FPUStatusWord").unwrap(),
                    0x4024 | (u64::from(up) << 9)
                );
                assert_eq!(emu.read_register_u64("C1").unwrap(), u64::from(up));
                assert_eq!(emu.read_register_u64("MXCSR").unwrap(), 0x1f80);
            }
        }
    }
}

#[test]
fn x87_arithmetic_refuses_unmasked_precision_and_reserved_pc() {
    for control in [0x005fu64, 0x017f] {
        let mut emu = x64_machine(&[0xd8, 0xc1], 1);
        emu.write_register_u64("FPUControlWord", control).unwrap();
        emu.write_register_u64("FPUStatusWord", 0).unwrap();
        let a = (0x3fffu128 << 64) | (1u128 << 63);
        let b = (0x3fe7u128 << 64) | (1u128 << 63);
        write_reg(&mut emu, "ST0", &a.to_le_bytes()[..10]);
        write_reg(&mut emu, "ST1", &b.to_le_bytes()[..10]);
        assert!(emu.run().is_err());
        assert_eq!(read_reg(&mut emu, "ST0", 10), a.to_le_bytes()[..10]);
        assert_eq!(emu.read_register_u64("FPUStatusWord").unwrap(), 0);
    }
}

#[test]
fn x87_other_arithmetic_obeys_single_precision_with_extended_exponents() {
    // Native x86 oracle: register forms of FDIV, FSQRT, FMUL and FSUB.
    let ext =
        |exponent: u16, significand: u64| (u128::from(exponent) << 64) | u128::from(significand);
    let bit = 1u64 << 63;
    for (code, a, b, expected, flags) in [
        (
            [0xd8, 0xf1],
            ext(0x3fff, bit),
            ext(0x4000, 0xc000000000000000),
            ext(0x3ffd, 0xaaaaab0000000000),
            0x220,
        ),
        (
            [0xd9, 0xfa],
            ext(0x4000, bit),
            ext(0x4000, bit),
            ext(0x3fff, 0xb504f30000000000),
            0x020,
        ),
        (
            [0xd8, 0xc9],
            ext(0x3fff + 2000, bit),
            ext(0x4000, bit),
            ext(0x3fff + 2001, bit),
            0,
        ),
        (
            [0xd8, 0xe1],
            ext(0x3fff + 2000, bit),
            ext(0x3fff + 1999, bit),
            ext(0x3fff + 1999, bit),
            0,
        ),
    ] {
        let mut emu = x64_machine(&code, 1);
        emu.write_register_u64("FPUControlWord", 0x007f).unwrap();
        emu.write_register_u64("FPUStatusWord", 0).unwrap();
        write_reg(&mut emu, "ST0", &a.to_le_bytes()[..10]);
        write_reg(&mut emu, "ST1", &b.to_le_bytes()[..10]);
        emu.run().unwrap();
        assert_eq!(read_reg(&mut emu, "ST0", 10), expected.to_le_bytes()[..10]);
        assert_eq!(emu.read_register_u64("FPUStatusWord").unwrap(), flags);
        assert_eq!(emu.read_register_u64("C1").unwrap(), (flags >> 9) & 1);
    }
}

/// Intel SDM vol. 1 table 4-8: FIST(P) and FRNDINT round by FCW.RC.
#[test]
fn x87_integer_rounding_follows_the_control_word() {
    // (value, result by RC: nearest-even, down, up, toward zero)
    let cases: [(f64, [i64; 4]); 4] = [
        (2.5, [2, 2, 3, 2]),
        (-2.5, [-2, -3, -2, -2]),
        (2.7, [3, 2, 3, 2]),
        (0.3, [0, 0, 1, 0]),
    ];
    for (value, expected) in cases {
        for (rc, &want) in expected.iter().enumerate() {
            let control = 0x037f | ((rc as u64) << 10);
            let input = ext_from_f64(value);
            let (stored, _) = x87_store_integer(FISTP_M64, &input, control, ShadowMode::Off);
            assert_eq!(stored, Some(want as u64), "fistp {value} rc={rc}");
            let rounded = ext_from_f64((want as f64).copysign(value));
            assert_eq!(frndint(&input, control), rounded, "frndint {value} rc={rc}");
        }
    }
}

/// `ST0` after FRNDINT of `value` under `control`.
fn frndint(value: &[u8], control: u64) -> Vec<u8> {
    let mut emu = x64_machine(&[0xd9, 0xfc], 1);
    emu.write_register_u64("FPUControlWord", control).unwrap();
    emu.write_register_u64("FPUStatusWord", 0).unwrap();
    write_reg(&mut emu, "ST0", value);
    emu.run().unwrap();
    read_reg(&mut emu, "ST0", 10)
}

/// FPREM1's quotient is rounded to nearest-even whatever FCW.RC says:
/// 5 rem 2 is 5 - 2*2.
#[test]
fn x87_fprem1_quotient_ignores_the_rounding_control() {
    for rc in 0u64..4 {
        let mut emu = x64_machine(&[0xd9, 0xf5], 1);
        emu.write_register_u64("FPUControlWord", 0x037f | (rc << 10))
            .unwrap();
        emu.write_register_u64("FPUStatusWord", 0).unwrap();
        write_reg(&mut emu, "ST0", &ext_from_f64(5.0));
        write_reg(&mut emu, "ST1", &ext_from_f64(2.0));
        emu.run().unwrap();
        assert_eq!(read_reg(&mut emu, "ST0", 10), ext_from_f64(1.0), "rc={rc}");
        // The quotient 2.5 is inexact, FPREM1 is not: PE stays clear.
        assert_eq!(emu.read_register_u64("FPUStatusWord").unwrap(), 0);
    }
}

/// An ext80 value from its sign/exponent word and significand.
fn ext(se: u16, significand: u64) -> Vec<u8> {
    let mut bytes = significand.to_le_bytes().to_vec();
    bytes.extend_from_slice(&se.to_le_bytes());
    bytes
}

/// Of two NaNs with equal significands the positive one is returned, in
/// either operand order (as hardware and QEMU do).
#[test]
fn x87_nan_significand_tie_returns_the_positive_nan() {
    for (significand, status) in [
        (0xc000_0000_0000_0000u64, 0x00u64),
        (0x8000_0000_0000_0001, 0x01),
    ] {
        for (a, b) in [(0xffffu16, 0x7fffu16), (0x7fff, 0xffff)] {
            let mut emu = x64_machine(&[0xd8, 0xc1], 1);
            emu.write_register_u64("FPUControlWord", 0x037f).unwrap();
            emu.write_register_u64("FPUStatusWord", 0).unwrap();
            write_reg(&mut emu, "ST0", &ext(a, significand));
            write_reg(&mut emu, "ST1", &ext(b, significand));
            emu.run().unwrap();
            assert_eq!(
                read_reg(&mut emu, "ST0", 10),
                ext(0x7fff, significand | 0x4000_0000_0000_0000),
                "{a:x} {b:x}"
            );
            assert_eq!(emu.read_register_u64("FPUStatusWord").unwrap(), status);
        }
    }
}

/// `FIST(P)`/`FISTTP` to `[rax]` under `control`: the stored bytes and the
/// status word, or the status word of a run that stopped.
fn x87_store_integer(
    (code, bytes): ([u8; 2], usize),
    value: &[u8],
    control: u64,
    mode: ShadowMode,
) -> (Option<u64>, u64) {
    let mut emu = x64_machine(&code, 1);
    emu.set_shadow_mode(mode);
    emu.write_register_u64("RAX", DATA).unwrap();
    emu.write_register_u64("FPUControlWord", control).unwrap();
    emu.write_register_u64("FPUStatusWord", 0).unwrap();
    write_reg(&mut emu, "ST0", value);
    let ran = emu.run().is_ok();
    let stored = ran.then(|| {
        let ram = emu.state.ram_space();
        let mut wide = [0u8; 8];
        wide[..bytes].copy_from_slice(&emu.state.read_space(ram, DATA, bytes).unwrap());
        u64::from_le_bytes(wide)
    });
    (stored, emu.read_register_u64("FPUStatusWord").unwrap())
}

const FISTP_M16: ([u8; 2], usize) = ([0xdf, 0x18], 2);
const FISTP_M32: ([u8; 2], usize) = ([0xdb, 0x18], 4);
const FISTP_M64: ([u8; 2], usize) = ([0xdf, 0x38], 8);
const FISTTP_M32: ([u8; 2], usize) = ([0xdb, 0x08], 4);

/// Expected values and status words are native x86-64 results. An integer
/// that does not fit raises IE and not PE; a denormal raises only PE.
#[test]
fn x87_integer_stores_report_invalid_and_precision_as_hardware_does() {
    // 3000000000.5 and 2147483647.5.
    let large = ext(0x401e, 0xb2d0_5e00_8000_0000);
    let edge = ext(0x401d, 0xffff_ffff_0000_0000);
    let infinity = ext(0x7fff, 1 << 63);
    let nan = ext(0x7fff, 0xc000_0000_0000_0000);
    let unnormal = ext(0x3fff, 0x4000_0000_0000_0000);
    let denormal = ext(0, 1);
    for (insn, value, rc, want, status) in [
        (FISTP_M32, &large, 0u64, 0x8000_0000u64, 0x01u64),
        (FISTP_M16, &large, 0, 0x8000, 0x01),
        (FISTP_M64, &large, 2, 3_000_000_001, 0x220),
        (FISTTP_M32, &large, 0, 0x8000_0000, 0x01),
        (FISTP_M32, &edge, 0, 0x8000_0000, 0x01),
        (FISTTP_M32, &edge, 0, 0x7fff_ffff, 0x20),
        (FISTP_M32, &infinity, 0, 0x8000_0000, 0x01),
        (FISTTP_M32, &nan, 0, 0x8000_0000, 0x01),
        (FISTP_M32, &unnormal, 0, 0x8000_0000, 0x01),
        (FISTP_M32, &denormal, 0, 0, 0x20),
        (FISTP_M32, &denormal, 2, 1, 0x220),
        (FISTTP_M32, &denormal, 2, 0, 0x20),
    ] {
        let control = 0x037f | (rc << 10);
        let (stored, got) = x87_store_integer(insn, value, control, ShadowMode::Off);
        // TOP moves with the pop.
        assert_eq!(
            (stored, got & !0x3800),
            (Some(want), status),
            "{insn:x?} {value:x?} rc={rc}"
        );
    }
    // With the invalid exception unmasked nothing is stored or popped.
    for insn in [FISTP_M32, FISTTP_M32] {
        let got = x87_store_integer(insn, &nan, 0x037e, ShadowMode::Off);
        assert_eq!(got, (None, 0), "{insn:x?}");
    }
}

/// FRNDINT of a denormal completes with DE and PE; unmasked DE stops it.
#[test]
fn x87_frndint_of_a_denormal_rounds_and_reports_it() {
    for (se, rc, want, status) in [
        (0u16, 0u64, ext(0, 0), 0x22u64),
        (0, 2, ext(0x3fff, 1 << 63), 0x222),
        (0x8000, 0, ext(0x8000, 0), 0x22),
    ] {
        let mut emu = x64_machine(&[0xd9, 0xfc], 1);
        emu.write_register_u64("FPUControlWord", 0x037f | (rc << 10))
            .unwrap();
        emu.write_register_u64("FPUStatusWord", 0).unwrap();
        write_reg(&mut emu, "ST0", &ext(se, 1));
        emu.run().unwrap();
        assert_eq!(read_reg(&mut emu, "ST0", 10), want, "{se:x} rc={rc}");
        assert_eq!(emu.read_register_u64("FPUStatusWord").unwrap(), status);
    }
    let mut emu = x64_machine(&[0xd9, 0xfc], 1);
    emu.write_register_u64("FPUControlWord", 0x037d).unwrap();
    emu.write_register_u64("FPUStatusWord", 0).unwrap();
    write_reg(&mut emu, "ST0", &ext(0, 1));
    assert!(emu.run().is_err());
}

/// No symbolic value models an x87 operand, so rounding one to an integer
/// claims nothing symbolic and runs whatever FCW.RC says.
#[test]
fn x87_integer_rounding_runs_under_symbolic_execution() {
    let value = ext_from_f64(2.5);
    for (insn, want) in [(FISTP_M32, 3), (FISTTP_M32, 2)] {
        let (stored, _) = x87_store_integer(insn, &value, 0x0b7f, ShadowMode::Symbolic);
        assert_eq!(stored, Some(want), "{insn:x?}");
    }
    for code in [[0xd9, 0xfc], [0xd9, 0xf5]] {
        let mut emu = x64_machine(&code, 1);
        emu.set_shadow_mode(ShadowMode::Symbolic);
        emu.write_register_u64("FPUControlWord", 0x037f).unwrap();
        emu.write_register_u64("FPUStatusWord", 0).unwrap();
        write_reg(&mut emu, "ST0", &ext_from_f64(5.0));
        write_reg(&mut emu, "ST1", &ext_from_f64(2.0));
        // FPREM1's divide and multiply still take the arithmetic domain,
        // which symbolic execution refuses.
        let ran = emu.run();
        assert_eq!(ran.is_ok(), code == [0xd9, 0xfc], "{code:x?}: {ran:?}");
    }
}

/// The masked responses of Intel SDM vol. 1 section 4.9: the real indefinite
/// for invalid, a signed infinity for divide-by-zero, NaN propagation.
#[test]
fn x87_masked_exceptions_deliver_the_default_response() {
    let one = ext(0x3fff, 1 << 63);
    let zero = ext(0, 0);
    let inf = ext(0x7fff, 1 << 63);
    let indefinite = ext(0xffff, 0xc000_0000_0000_0000);
    let quiet = ext(0x7fff, 0xc000_0000_0000_0001);
    let signaling = ext(0x7fff, 0x8000_0000_0000_0002);
    let big = ext(0x7ffe, 1 << 63);
    let negative_one = ext(0xbfff, 1 << 63);
    // (code, ST0, ST1, result, status)
    for (code, a, b, want, status) in [
        ([0xd8, 0xf1], &zero, &zero, &indefinite, 0x01u64), // fdiv 0/0
        ([0xd8, 0xf1], &one, &zero, &inf, 0x04),            // fdiv 1/0
        ([0xd9, 0xfa], &negative_one, &zero, &indefinite, 0x01), // fsqrt -1
        ([0xd8, 0xc9], &big, &big, &inf, 0x28),             // fmul overflow
        ([0xd8, 0xc1], &one, &quiet, &quiet, 0x00),         // fadd qNaN
        ([0xd8, 0xc1], &signaling, &quiet, &quiet, 0x01),   // fadd sNaN, qNaN
    ] {
        let mut emu = x64_machine(&code, 1);
        emu.write_register_u64("FPUControlWord", 0x037f).unwrap();
        emu.write_register_u64("FPUStatusWord", 0).unwrap();
        write_reg(&mut emu, "ST0", a);
        write_reg(&mut emu, "ST1", b);
        emu.run().unwrap();
        assert_eq!(&read_reg(&mut emu, "ST0", 10), want, "{code:x?}");
        let got = emu.read_register_u64("FPUStatusWord").unwrap();
        assert_eq!(got & !(1 << 9), status, "{code:x?}");
    }

    // FST m32fp [rax] of a NaN, an infinity and a value too large.
    let large = ext(0x3fff + 200, 1 << 63);
    for (value, rc, want, status) in [
        (&quiet, 0u64, 0x7fc0_0000u32, 0x00u64),
        (&inf, 0, 0x7f80_0000, 0x00),
        (&large, 0, 0x7f80_0000, 0x28),
        (&large, 3, 0x7f7f_ffff, 0x28),
    ] {
        let mut emu = x64_machine(&[0xd9, 0x10], 1);
        emu.write_register_u64("RAX", DATA).unwrap();
        emu.write_register_u64("FPUControlWord", 0x037f | (rc << 10))
            .unwrap();
        emu.write_register_u64("FPUStatusWord", 0).unwrap();
        write_reg(&mut emu, "ST0", value);
        emu.run().unwrap();
        let ram = emu.state.ram_space();
        let got = emu.state.read_space(ram, DATA, 4).unwrap();
        assert_eq!(got, want.to_le_bytes());
        let got = emu.read_register_u64("FPUStatusWord").unwrap();
        assert_eq!(got & !(1 << 9), status);
    }

    // With the zero-divide exception unmasked the run still stops.
    let mut emu = x64_machine(&[0xd8, 0xf1], 1);
    emu.write_register_u64("FPUControlWord", 0x037b).unwrap();
    emu.write_register_u64("FPUStatusWord", 0).unwrap();
    write_reg(&mut emu, "ST0", &one);
    write_reg(&mut emu, "ST1", &zero);
    assert!(emu.run().is_err());
    assert_eq!(read_reg(&mut emu, "ST0", 10), one);
}

/// The ext80 encoding of a zero or normal `f64`.
fn ext_from_f64(v: f64) -> Vec<u8> {
    let bits = v.to_bits();
    let exponent = ((bits >> 52) & 0x7ff) as u16;
    let (significand, biased) = if v == 0.0 {
        (0, 0)
    } else {
        ((1u64 << 63) | (bits << 11), exponent + 16383 - 1023)
    };
    let mut out = significand.to_le_bytes().to_vec();
    out.extend_from_slice(&(biased | (((bits >> 63) as u16) << 15)).to_le_bytes());
    out
}

#[test]
fn x87_stack_top_tags_and_logical_views_follow_native_transitions() {
    // FNINIT, FLD1, FLDZ, FXCH ST1, FSTP ST1, FINCSTP, FDECSTP, FFREE ST0.
    // Each prefix is run independently so the checks observe every boundary.
    let code = [
        0xdb, 0xe3, 0xd9, 0xe8, 0xd9, 0xee, 0xd9, 0xc9, 0xdd, 0xd9, 0xd9, 0xf7, 0xd9, 0xf6, 0xdd,
        0xc0,
    ];
    let one = ((0x3fffu128 << 64) | (1u128 << 63)).to_le_bytes();
    for (count, top, tags, live_one) in [
        (1, 0, 0xffff, None),
        (2, 7, 0x3fff, Some("ST0")),
        (3, 6, 0x1fff, Some("ST1")),
        (4, 6, 0x4fff, Some("ST0")),
        (5, 7, 0x3fff, Some("ST0")),
        (6, 0, 0x3fff, Some("ST7")),
        (7, 7, 0x3fff, Some("ST0")),
        (8, 7, 0xffff, None),
    ] {
        let mut emu = x64_machine(&code, count);
        assert_eq!(emu.read_register_u64("FPUTagWord").unwrap(), 0xffff);
        emu.run().unwrap();
        assert_eq!(
            (emu.read_register_u64("FPUStatusWord").unwrap() >> 11) & 7,
            top,
            "instruction {count}"
        );
        assert_eq!(
            emu.read_register_u64("FPUTagWord").unwrap(),
            tags,
            "instruction {count}"
        );
        if let Some(reg) = live_one {
            assert_eq!(read_reg(&mut emu, reg, 10), one[..10]);
        }
    }
}

#[test]
fn x87_stack_tags_follow_arithmetic_free_and_non_normal_loads() {
    // FNINIT; FLD1; FLD1; FSUBP ST1,ST0. The surviving R7 becomes zero.
    let mut emu = x64_machine(&[0xdb, 0xe3, 0xd9, 0xe8, 0xd9, 0xe8, 0xde, 0xe9], 4);
    emu.run().unwrap();
    assert_eq!(emu.read_register_u64("FPUTagWord").unwrap(), 0x7fff);
    assert_eq!(
        (emu.read_register_u64("FPUStatusWord").unwrap() >> 11) & 7,
        7
    );
    assert_eq!(read_reg(&mut emu, "ST0", 10), [0; 10]);

    // FFREE ST1 only clears physical R7; R6 is still zero.
    let mut emu = x64_machine(&[0xdb, 0xe3, 0xd9, 0xe8, 0xd9, 0xee, 0xdd, 0xc1], 4);
    emu.run().unwrap();
    assert_eq!(emu.read_register_u64("FPUTagWord").unwrap(), 0xdfff);
    assert_eq!(
        (emu.read_register_u64("FPUStatusWord").unwrap() >> 11) & 7,
        6
    );

    // FLD m80 [rax]: an extended infinity receives the special tag.
    let mut emu = x64_machine(&[0xdb, 0xe3, 0xdb, 0x28], 2);
    let inf = ((0x7fffu128 << 64) | (1u128 << 63)).to_le_bytes();
    emu.write_register_u64("RAX", DATA).unwrap();
    let ram = emu.state.ram_space();
    emu.state.write_space(ram, DATA, &inf[..10]).unwrap();
    emu.run().unwrap();
    assert_eq!(emu.read_register_u64("FPUTagWord").unwrap(), 0xbfff);
    assert_eq!(read_reg(&mut emu, "ST0", 10), inf[..10]);
}

#[test]
fn x87_compare_does_not_erase_top_or_existing_sticky_status() {
    // FLD1; FLDZ; FCOM ST1; FNSTSW AX.
    let mut emu = x64_machine(&[0xd9, 0xe8, 0xd9, 0xee, 0xd8, 0xd1, 0xdf, 0xe0], 4);
    emu.write_register_u64("FPUStatusWord", 0x20).unwrap();
    emu.run().unwrap();
    // Zero < one => C0. TOP is 6, the existing precision sticky flag remains.
    assert_eq!(emu.read_register_u64("FPUStatusWord").unwrap(), 0x3120);
    assert_eq!(emu.read_register_u64("AX").unwrap(), 0x3120);
    assert_eq!(emu.read_register_u64("FPUTagWord").unwrap(), 0x1fff);
}

#[test]
fn x87_fldenv_top_change_preserves_physical_register_values() {
    // FLD1; FLDZ; FLDENV [rax]. Restore TOP=7 without loading data registers.
    let mut emu = x64_machine(&[0xd9, 0xe8, 0xd9, 0xee, 0xd9, 0x20], 3);
    let mut env = [0u8; 28];
    env[..2].copy_from_slice(&0x037fu16.to_le_bytes());
    env[4..6].copy_from_slice(&0x3a20u16.to_le_bytes());
    env[8..10].copy_from_slice(&0x1fffu16.to_le_bytes());
    emu.write_register_u64("RAX", DATA).unwrap();
    let ram = emu.state.ram_space();
    emu.state.write_space(ram, DATA, &env).unwrap();
    emu.run().unwrap();
    assert_eq!(emu.read_register_u64("FPUStatusWord").unwrap(), 0x3a20);
    assert_eq!(emu.read_register_u64("FPUTagWord").unwrap(), 0x1fff);
    assert_eq!(emu.read_register_u64("C1").unwrap(), 1);
    let one = ((0x3fffu128 << 64) | (1u128 << 63)).to_le_bytes();
    assert_eq!(read_reg(&mut emu, "ST0", 10), one[..10]);
    assert_eq!(read_reg(&mut emu, "ST7", 10), [0; 10]);
}

#[test]
fn x87_finit_resets_metadata_without_discarding_physical_data() {
    // FLD1; FLDZ; FNINIT; FLDENV [rax] with the original TOP/tag.
    let mut emu = x64_machine(&[0xd9, 0xe8, 0xd9, 0xee, 0xdb, 0xe3, 0xd9, 0x20], 4);
    let mut env = [0u8; 28];
    env[..2].copy_from_slice(&0x037fu16.to_le_bytes());
    env[4..6].copy_from_slice(&0x3000u16.to_le_bytes());
    env[8..10].copy_from_slice(&0x1fffu16.to_le_bytes());
    emu.write_register_u64("RAX", DATA).unwrap();
    let ram = emu.state.ram_space();
    emu.state.write_space(ram, DATA, &env).unwrap();
    emu.run().unwrap();
    assert_eq!(emu.read_register_u64("FPUStatusWord").unwrap(), 0x3000);
    assert_eq!(emu.read_register_u64("FPUTagWord").unwrap(), 0x1fff);
    let one = ((0x3fffu128 << 64) | (1u128 << 63)).to_le_bytes();
    assert_eq!(read_reg(&mut emu, "ST0", 10), [0; 10]);
    assert_eq!(read_reg(&mut emu, "ST1", 10), one[..10]);
}

#[test]
fn x87_masked_and_unmasked_stack_overflow_match_native_state() {
    for (control, status, tags, top) in [(0x037f, 0x3a41, 0x8000, 7), (0x037e, 0x82c1, 0, 0)] {
        let mut code = vec![];
        for _ in 0..9 {
            code.extend([0xd9, 0xe8]); // FLD1
        }
        code.extend([0xdf, 0xe0]); // FNSTSW AX is non-waiting.
        let mut emu = x64_machine(&code, 10);
        emu.write_register_u64("FPUControlWord", control).unwrap();
        emu.run().unwrap();
        assert_eq!(emu.read_register_u64("FPUStatusWord").unwrap(), status);
        assert_eq!(emu.read_register_u64("AX").unwrap(), status);
        assert_eq!(emu.read_register_u64("FPUTagWord").unwrap(), tags);
        assert_eq!((status >> 11) & 7, top);
        assert_eq!(emu.read_register_u64("C1").unwrap(), 1);
        let expected = if control & 1 == 1 {
            (0xffffu128 << 64) | 0xc000000000000000
        } else {
            (0x3fffu128 << 64) | 0x8000000000000000
        };
        assert_eq!(read_reg(&mut emu, "ST0", 10), expected.to_le_bytes()[..10]);
    }
}

#[test]
fn x87_empty_register_load_and_extended_store_follow_exception_mask() {
    for (control, load_status, load_tags, store_status) in [
        (0x037f, 0x3841, 0xbfff, 0x0841),
        (0x037e, 0x80c1, 0xffff, 0x80c1),
    ] {
        let indefinite = ((0xffffu128 << 64) | 0xc000000000000000).to_le_bytes();
        // FLD ST0 with all tags empty.
        let mut emu = x64_machine(&[0xd9, 0xc0], 1);
        emu.write_register_u64("FPUControlWord", control).unwrap();
        emu.run().unwrap();
        assert_eq!(emu.read_register_u64("FPUStatusWord").unwrap(), load_status);
        assert_eq!(emu.read_register_u64("FPUTagWord").unwrap(), load_tags);
        if control & 1 == 1 {
            assert_eq!(read_reg(&mut emu, "ST0", 10), indefinite[..10]);
        }

        // FSTP m80 [rax] with empty ST0: masked writes indefinite and pops;
        // unmasked does not write or pop.
        let mut emu = x64_machine(&[0xdb, 0x38], 1);
        emu.write_register_u64("FPUControlWord", control).unwrap();
        emu.write_register_u64("RAX", DATA).unwrap();
        let ram = emu.state.ram_space();
        emu.state.write_space(ram, DATA, &[0x5a; 10]).unwrap();
        emu.run().unwrap();
        assert_eq!(
            emu.read_register_u64("FPUStatusWord").unwrap(),
            store_status
        );
        assert_eq!(emu.read_register_u64("FPUTagWord").unwrap(), 0xffff);
        let expected = if control & 1 == 1 {
            indefinite[..10].to_vec()
        } else {
            vec![0x5a; 10]
        };
        assert_eq!(emu.state.read_space(ram, DATA, 10).unwrap(), expected);
    }
}

#[test]
fn x87_unmasked_stack_fault_is_deferred_until_waiting_instruction() {
    // FLD ST0 (empty); FNSTSW AX; WAIT. The first two instructions
    // execute, #MF is reported only when WAIT tests the pending state.
    let mut emu = x64_machine(&[0xd9, 0xc0, 0xdf, 0xe0, 0x9b], 3);
    emu.write_register_u64("FPUControlWord", 0x037e).unwrap();
    let error = emu.run().unwrap_err();
    assert_eq!(
        error.downcast_ref::<fission_emulator::GuestTrap>(),
        Some(&fission_emulator::GuestTrap::X87FloatingPoint {
            pc: CODE + 4,
            status: 0x80c1,
        })
    );
    assert_eq!(emu.read_register_u64("AX").unwrap(), 0x80c1);

    // FNCLEX is non-waiting: clear pending state then WAIT succeeds.
    let mut emu = x64_machine(&[0xd9, 0xc0, 0xdb, 0xe2, 0x9b, 0xd9, 0xe8], 4);
    emu.write_register_u64("FPUControlWord", 0x037e).unwrap();
    emu.run().unwrap();
    assert_eq!(emu.read_register_u64("FPUStatusWord").unwrap(), 0x3800);
    assert_eq!(emu.read_register_u64("FPUTagWord").unwrap(), 0x3fff);
}

#[test]
fn x87_fxsave64_fxrstor64_roundtrip_legacy_fp_state() {
    // FXSAVE64 [rax]; FNINIT; PXOR XMM0,XMM0; FXRSTOR64 [rax].
    let code = [
        0x48, 0x0f, 0xae, 0x00, 0xdb, 0xe3, 0x66, 0x0f, 0xef, 0xc0, 0x48, 0x0f, 0xae, 0x08,
    ];
    let mut emu = x64_machine(&code, 4);
    let ram = emu.state.ram_space();
    emu.write_register_u64("RAX", DATA).unwrap();
    emu.state.write_space(ram, DATA, &[0xa5; 512]).unwrap();
    for (name, val) in [
        ("FPUControlWord", 0x077f),
        ("FPUStatusWord", 0x3000),
        ("FPUTagWord", 0x1fff),
        ("FPULastInstructionOpcode", 0x123),
        ("FPUInstructionPointer", 0x1122334455667788),
        ("FPUDataPointer", 0x8877665544332211),
        ("MXCSR", 0x3f80),
    ] {
        emu.write_register_u64(name, val).unwrap();
    }
    let one = ((0x3fffu128 << 64) | (1u128 << 63)).to_le_bytes();
    write_reg(&mut emu, "ST0", &[0; 10]);
    write_reg(&mut emu, "ST1", &one[..10]);
    for i in 2..8 {
        write_reg(&mut emu, &format!("ST{i}"), &[i as u8; 10]);
    }
    for i in 0..16 {
        write_reg(&mut emu, &format!("XMM{i}"), &[0x40 + i as u8; 16]);
    }
    write_reg(&mut emu, "YMM0", &[0x40; 32]);
    let before = emu.snapshot_legacy_fp().unwrap();
    emu.run().unwrap();
    assert_eq!(emu.snapshot_legacy_fp().unwrap(), before);
    assert_eq!(read_reg(&mut emu, "YMM0", 32), [0x40; 32]);
    let image = emu.state.read_space(ram, DATA, 512).unwrap();
    assert_eq!(&image[..8], &[0x7f, 0x07, 0, 0x30, 0xc0, 0, 0x23, 1]);
    assert_eq!(&image[8..16], &0x1122334455667788u64.to_le_bytes());
    assert_eq!(&image[32..42], &[0; 10]);
    assert_eq!(&image[48..58], &one[..10]);
    assert_eq!(&image[160..176], &[0x40; 16]);
    assert_eq!(&image[400..416], &[0x4f; 16]);
    assert_eq!(&image[416..], &[0xa5; 96]);
}

#[test]
fn x87_fxsave_fxrstor_legacy_pointer_layout_in_long_mode() {
    let mut emu = x64_machine(&[0x0f, 0xae, 0, 0x0f, 0xae, 8], 2);
    emu.write_register_u64("RAX", DATA).unwrap();
    emu.write_register_u64("FPUInstructionPointer", 0x1122334455667788)
        .unwrap();
    emu.write_register_u64("FPUDataPointer", 0x8877665544332211)
        .unwrap();
    emu.write_register_u64("FPUPointerSelector", 0x23).unwrap();
    emu.write_register_u64("FPUDataSelector", 0x2b).unwrap();
    emu.run().unwrap();
    let ram = emu.state.ram_space();
    let image = emu.state.read_space(ram, DATA, 32).unwrap();
    assert_eq!(&image[8..16], &[0x88, 0x77, 0x66, 0x55, 0x23, 0, 0, 0]);
    assert_eq!(&image[16..24], &[0x11, 0x22, 0x33, 0x44, 0x2b, 0, 0, 0]);
    assert_eq!(
        emu.read_register_u64("FPUInstructionPointer").unwrap(),
        0x55667788
    );
    assert_eq!(emu.read_register_u64("FPUDataPointer").unwrap(), 0x44332211);
}

#[test]
fn x87_fxrstor_invalid_mxcsr_and_unaligned_fxsave_do_not_commit() {
    for (code, address) in [([0x0f, 0xae, 8], DATA), ([0x0f, 0xae, 0], DATA + 1)] {
        let mut emu = x64_machine(&code, 1);
        let ram = emu.state.ram_space();
        let mut image = [0xa5; 512];
        image[24..28].copy_from_slice(&0x80000000u32.to_le_bytes());
        emu.state.write_space(ram, DATA, &image).unwrap();
        emu.write_register_u64("RAX", address).unwrap();
        let before = emu.snapshot_legacy_fp().unwrap();
        let error = emu.run().unwrap_err();
        assert_eq!(
            error.downcast_ref::<fission_emulator::GuestTrap>(),
            Some(&fission_emulator::GuestTrap::X86GeneralProtection { pc: CODE })
        );
        assert_eq!(emu.snapshot_legacy_fp().unwrap(), before);
        assert_eq!(emu.state.read_space(ram, DATA, 512).unwrap(), image);
    }
}

#[test]
fn x87_fxsave_fxrstor_32bit_eight_xmm_registers() {
    let mut emu = x86_machine("linux_x86_32_abi.elf", &[0x0f, 0xae, 0, 0x0f, 0xae, 8], 2);
    emu.write_register_u64("EAX", DATA).unwrap();
    let ram = emu.state.ram_space();
    emu.state.write_space(ram, DATA, &[0xa5; 512]).unwrap();
    emu.write_register_u64("FPUStatusWord", 0x3800).unwrap();
    emu.write_register_u64("FPUTagWord", 0xbfff).unwrap();
    write_reg(&mut emu, "ST0", &[0xff; 10]);
    write_reg(&mut emu, "XMM7", &[0x57; 16]);
    let before = emu.snapshot_legacy_fp().unwrap();
    emu.run().unwrap();
    assert_eq!(emu.snapshot_legacy_fp().unwrap(), before);
    let image = emu.state.read_space(ram, DATA, 512).unwrap();
    assert_eq!(image[4], 0x80);
    assert_eq!(&image[272..288], &[0x57; 16]);
    assert_eq!(&image[288..], &[0xa5; 224]);
}

#[test]
fn x87_mmx_move_uses_physical_slots_and_emms_clears_tags() {
    // FLD1; FLDZ; MOVQ MM2,[RAX]; FXSAVE64 [RBX]; EMMS.
    let code = [
        0xd9, 0xe8, 0xd9, 0xee, 0x0f, 0x6f, 0x10, 0x48, 0x0f, 0xae, 0x03, 0x0f, 0x77,
    ];
    let mut emu = x64_machine(&code, 5);
    let ram = emu.state.ram_space();
    emu.write_register_u64("RAX", DATA).unwrap();
    emu.write_register_u64("RBX", DATA + 16).unwrap();
    emu.state
        .write_space(ram, DATA, &0x1122334455667788u64.to_le_bytes())
        .unwrap();
    emu.run().unwrap();
    let image = emu.state.read_space(ram, DATA + 16, 512).unwrap();
    assert_eq!(&image[2..5], &[0, 0, 0xff]);
    assert_eq!(
        &image[64..74],
        &[0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0xff, 0xff]
    );
    assert_eq!(&image[144..154], &[0, 0, 0, 0, 0, 0, 0, 0x80, 0xff, 0x3f]);
    assert_eq!(emu.read_register_u64("FPUTagWord").unwrap(), 0xffff);
    assert_eq!(emu.read_register_u64("FPUStatusWord").unwrap() & 0x3800, 0);
    assert_eq!(read_reg(&mut emu, "ST2", 10), image[64..74]);
}

#[test]
fn x87_mmx_source_only_and_packed_integer_write_have_physical_aliases() {
    // FLD1; FLDZ; MOVQ [RAX],MM7 (source-only); PXOR MM7,MM7.
    let mut emu = x64_machine(
        &[0xd9, 0xe8, 0xd9, 0xee, 0x0f, 0x7f, 0x38, 0x0f, 0xef, 0xff],
        4,
    );
    emu.write_register_u64("RAX", DATA).unwrap();
    emu.run().unwrap();
    let ram = emu.state.ram_space();
    assert_eq!(
        emu.state.read_space(ram, DATA, 8).unwrap(),
        0x8000000000000000u64.to_le_bytes()
    );
    assert_eq!(emu.read_register_u64("FPUTagWord").unwrap(), 0);
    assert_eq!(emu.read_register_u64("FPUStatusWord").unwrap() & 0x3800, 0);
    assert_eq!(
        read_reg(&mut emu, "ST7", 10),
        [0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff]
    );

    // EMMS resets TOP even if no MMX data instruction ran.
    let mut emu = x64_machine(&[0xd9, 0xe8, 0x0f, 0x77], 2);
    emu.run().unwrap();
    assert_eq!(emu.read_register_u64("FPUStatusWord").unwrap() & 0x3800, 0);
    assert_eq!(emu.read_register_u64("FPUTagWord").unwrap(), 0xffff);
    assert_eq!(
        read_reg(&mut emu, "ST7", 10),
        [0, 0, 0, 0, 0, 0, 0, 0x80, 0xff, 0x3f]
    );
}

#[test]
fn x87_strict_machine_snapshot_checks_upper_lanes_masks_and_raw_stack_state() {
    let mut left = x64_machine(&[0xd9, 0xe8], 1);
    let mut right = x64_machine(&[0xd9, 0xe8], 1);
    left.run().unwrap();
    right.run().unwrap();
    let before = left.snapshot_x86_fp_machine().unwrap();
    assert!(
        before
            .differences(&right.snapshot_x86_fp_machine().unwrap())
            .unwrap()
            .is_empty()
    );
    write_reg(&mut right, "ST7", &[0x5a; 10]);
    let mut zmm = [0; 64];
    zmm[63] = 0x19;
    write_reg(&mut right, "ZMM31", &zmm);
    right.write_register_u64("K7", 1 << 63).unwrap();
    right.write_register_u64("MXCSR", 0x1f81).unwrap();
    right.write_register_u64("C1", 1).unwrap();
    let changes = before
        .differences(&right.snapshot_x86_fp_machine().unwrap())
        .unwrap();
    assert_eq!(
        changes.iter().map(|c| c.name.as_str()).collect::<Vec<_>>(),
        ["MXCSR", "C1", "ST7", "ZMM31", "K7"]
    );
    assert_eq!(changes[3].after[63], 0x19);
    assert_eq!(changes[4].after[7], 0x80);
    // Refuse cross-mode comparisons instead of treating absent registers as zeros.
    let mut x86 = x86_machine("linux_x86_32_abi.elf", &[0xd9, 0xe8], 1);
    assert!(
        before
            .differences(&x86.snapshot_x86_fp_machine().unwrap())
            .is_err()
    );
}
