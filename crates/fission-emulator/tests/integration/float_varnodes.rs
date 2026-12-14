//! Float p-code on the sizes real code uses: half-precision (2-byte),
//! single-precision constants, and x87 80-bit registers.
//!
//! A two- or four-byte float constant is the raw bits of an `f16` / `f32`;
//! reading them as the low bits of an `f64` gives zero or a denormal near
//! zero, so `x + 1.0` added nothing. Half-precision inputs were previously
//! read as `0.0` and never written back at all; the x87 store wrote an
//! `f64`'s bits where the 80-bit significand belongs and left the exponent
//! bytes zero, so every value stored then loaded came back as zero.

use std::path::PathBuf;

use fission_emulator::MachineState;
use fission_emulator::arch::{ArchInfo, NanPolicy};
use fission_emulator::core::Emulator;
use fission_emulator::os::LinuxEnv;
use fission_emulator::pcode::eval::Evaluator;
use fission_emulator::pcode::page_map::prot;
use fission_loader::loader::LoadedBinary;
use fission_pcode_ir::ir::{PcodeOp, PcodeOpcode, Varnode};
use fission_sleigh::runtime::RuntimeSleighFrontend;
use fission_solver::Solver;

fn slot(offset: u64, size: u32) -> Varnode {
    Varnode {
        space_id: 1,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

fn constant(value: u64, size: u32) -> Varnode {
    Varnode {
        space_id: 0,
        offset: value,
        size,
        is_constant: true,
        constant_val: value as i64,
    }
}

fn run(state: &mut MachineState, opcode: PcodeOpcode, inputs: &[Varnode], out: &Varnode) {
    let mut solver = Solver::new();
    let mut ev = Evaluator::new(state, &mut solver);
    ev.step(&PcodeOp {
        seq_num: 0,
        opcode,
        address: 0x1000,
        output: Some(out.clone()),
        inputs: inputs.to_vec(),
        asm_mnemonic: None,
    })
    .expect("step");
    assert!(ev.unimplemented.is_none(), "{opcode:?} not implemented");
}

#[test]
fn a_single_precision_constant_is_read_as_an_f32() {
    let mut state = MachineState::new();
    let x = slot(0x100, 4);
    let out = slot(0x200, 4);
    state
        .write_space(x.space_id, x.offset, &2.0f32.to_bits().to_le_bytes())
        .unwrap();
    run(
        &mut state,
        PcodeOpcode::FloatAdd,
        &[x, constant(1.0f32.to_bits() as u64, 4)],
        &out,
    );
    let got = state.read_space(out.space_id, out.offset, 4).unwrap();
    assert_eq!(f32::from_le_bytes(got[..4].try_into().unwrap()), 3.0);
}

/// On a big-endian guest a float in memory is most significant byte first,
/// both when it is read and when the result is written back.
#[test]
fn a_big_endian_guest_reads_and_writes_floats_in_its_byte_order() {
    let mut state = MachineState::new();
    state.spaces_layout.big_endian = true;
    for size in [4u32, 8] {
        let (x, y, out) = (slot(0x100, size), slot(0x120, size), slot(0x140, size));
        let bytes = |v: f64| -> Vec<u8> {
            if size == 4 {
                (v as f32).to_be_bytes().to_vec()
            } else {
                v.to_be_bytes().to_vec()
            }
        };
        state
            .write_space(x.space_id, x.offset, &bytes(1.5))
            .unwrap();
        state
            .write_space(y.space_id, y.offset, &bytes(2.25))
            .unwrap();
        run(&mut state, PcodeOpcode::FloatAdd, &[x, y], &out);
        let got = state
            .read_space(out.space_id, out.offset, size as usize)
            .unwrap();
        assert_eq!(got, bytes(3.75), "{size}-byte float");
    }
}

#[test]
fn an_x87_value_survives_being_stored_and_loaded() {
    let mut state = MachineState::new();
    let (a, b, out) = (slot(0x100, 10), slot(0x120, 10), slot(0x140, 10));
    // 1.5 = 0xC000.. x 2^0 ; 2.25 = 0x9000.. x 2^1, in x87 extended encoding.
    let enc = |frac: u64, se: u16| {
        let mut v = [0u8; 10];
        v[..8].copy_from_slice(&frac.to_le_bytes());
        v[8..].copy_from_slice(&se.to_le_bytes());
        v
    };
    state
        .write_space(a.space_id, a.offset, &enc(0xc000_0000_0000_0000, 0x3fff))
        .unwrap();
    state
        .write_space(b.space_id, b.offset, &enc(0x9000_0000_0000_0000, 0x4000))
        .unwrap();
    run(&mut state, PcodeOpcode::FloatAdd, &[a, b], &out);
    // 3.75 = 0xF000.. x 2^1
    let got = state.read_space(out.space_id, out.offset, 10).unwrap();
    assert_eq!(got, enc(0xf000_0000_0000_0000, 0x4000).to_vec());
}

fn read_u16_slot(state: &mut MachineState, vn: &Varnode) -> u16 {
    let got = state.read_space(vn.space_id, vn.offset, 2).unwrap();
    u16::from_le_bytes(got[..2].try_into().unwrap())
}

fn write_u16_slot(state: &mut MachineState, vn: &Varnode, bits: u16) {
    state
        .write_space(vn.space_id, vn.offset, &bits.to_le_bytes())
        .unwrap();
}

#[test]
fn a_half_precision_constant_and_arithmetic_round_trip() {
    let mut state = MachineState::new();
    let x = slot(0x100, 2);
    let y = slot(0x110, 2);
    let out = slot(0x200, 2);

    // 2.0h + const(1.0h) = 3.0h (0x4000 + 0x3c00 = 0x4200)
    write_u16_slot(&mut state, &x, 0x4000);
    run(
        &mut state,
        PcodeOpcode::FloatAdd,
        &[x.clone(), constant(0x3c00, 2)],
        &out,
    );
    assert_eq!(read_u16_slot(&mut state, &out), 0x4200);

    // 3.0h - 1.5h = 1.5h (0x4200 - 0x3e00 = 0x3e00)
    write_u16_slot(&mut state, &x, 0x4200);
    write_u16_slot(&mut state, &y, 0x3e00);
    run(
        &mut state,
        PcodeOpcode::FloatSub,
        &[x.clone(), y.clone()],
        &out,
    );
    assert_eq!(read_u16_slot(&mut state, &out), 0x3e00);

    // 1.5h * -2.0h = -3.0h (0x3e00 * 0xc000 = 0xc200)
    write_u16_slot(&mut state, &x, 0x3e00);
    write_u16_slot(&mut state, &y, 0xc000);
    run(
        &mut state,
        PcodeOpcode::FloatMult,
        &[x.clone(), y.clone()],
        &out,
    );
    assert_eq!(read_u16_slot(&mut state, &out), 0xc200);

    // 3.0h / 2.0h = 1.5h (0x4200 / 0x4000 = 0x3e00)
    write_u16_slot(&mut state, &x, 0x4200);
    write_u16_slot(&mut state, &y, 0x4000);
    run(&mut state, PcodeOpcode::FloatDiv, &[x.clone(), y], &out);
    assert_eq!(read_u16_slot(&mut state, &out), 0x3e00);

    // sqrt(4.0h) = 2.0h (0x4400 -> 0x4000)
    write_u16_slot(&mut state, &x, 0x4400);
    run(
        &mut state,
        PcodeOpcode::FloatSqrt,
        std::slice::from_ref(&x),
        &out,
    );
    assert_eq!(read_u16_slot(&mut state, &out), 0x4000);

    // neg(2.0h) = -2.0h, abs(-2.0h) = 2.0h
    write_u16_slot(&mut state, &x, 0x4000);
    run(&mut state, PcodeOpcode::FloatNeg, &[x], &out);
    assert_eq!(read_u16_slot(&mut state, &out), 0xc000);
    run(
        &mut state,
        PcodeOpcode::FloatAbs,
        std::slice::from_ref(&out),
        &out,
    );
    assert_eq!(read_u16_slot(&mut state, &out), 0x4000);
}

#[test]
fn half_precision_conversions_and_comparisons() {
    let mut state = MachineState::new();
    let h = slot(0x100, 2);
    let s = slot(0x110, 4);
    let d = slot(0x120, 8);
    let i4 = slot(0x130, 4);
    let b1 = slot(0x140, 1);

    // 2 -> 4 -> 2 and 2 -> 8 -> 2 on 0x3555 (~1/3)
    write_u16_slot(&mut state, &h, 0x3555);
    run(
        &mut state,
        PcodeOpcode::FloatFloat2Float,
        std::slice::from_ref(&h),
        &s,
    );
    assert_eq!(
        u32::from_le_bytes(
            state.read_space(s.space_id, s.offset, 4).unwrap()[..4]
                .try_into()
                .unwrap()
        ),
        0x3eaa_a000
    );
    run(
        &mut state,
        PcodeOpcode::FloatFloat2Float,
        std::slice::from_ref(&s),
        &h,
    );
    assert_eq!(read_u16_slot(&mut state, &h), 0x3555);

    run(
        &mut state,
        PcodeOpcode::FloatFloat2Float,
        std::slice::from_ref(&h),
        &d,
    );
    assert_eq!(
        u64::from_le_bytes(
            state.read_space(d.space_id, d.offset, 8).unwrap()[..8]
                .try_into()
                .unwrap()
        ),
        0x3fd5_5400_0000_0000
    );
    run(&mut state, PcodeOpcode::FloatFloat2Float, &[d], &h);
    assert_eq!(read_u16_slot(&mut state, &h), 0x3555);

    // Int2Float (4 -> 2) and Trunc (2 -> 4)
    state
        .write_space(i4.space_id, i4.offset, &(-7i32).to_le_bytes())
        .unwrap();
    run(
        &mut state,
        PcodeOpcode::FloatInt2Float,
        std::slice::from_ref(&i4),
        &h,
    );
    assert_eq!(read_u16_slot(&mut state, &h), 0xc700);

    write_u16_slot(&mut state, &h, 0xc300); // -3.5
    run(
        &mut state,
        PcodeOpcode::FloatTrunc,
        std::slice::from_ref(&h),
        &i4,
    );
    assert_eq!(
        i32::from_le_bytes(
            state.read_space(i4.space_id, i4.offset, 4).unwrap()[..4]
                .try_into()
                .unwrap()
        ),
        -3
    );

    // Comparisons and NaN predicate on 2-byte varnodes
    let h2 = slot(0x108, 2);
    write_u16_slot(&mut state, &h, 0x3c00); // 1.0
    write_u16_slot(&mut state, &h2, 0x4000); // 2.0
    run(
        &mut state,
        PcodeOpcode::FloatEqual,
        &[h.clone(), h.clone()],
        &b1,
    );
    assert_eq!(state.read_space(b1.space_id, b1.offset, 1).unwrap()[0], 1);
    run(
        &mut state,
        PcodeOpcode::FloatNotEqual,
        &[h.clone(), h2.clone()],
        &b1,
    );
    assert_eq!(state.read_space(b1.space_id, b1.offset, 1).unwrap()[0], 1);
    run(
        &mut state,
        PcodeOpcode::FloatLess,
        &[h.clone(), h2.clone()],
        &b1,
    );
    assert_eq!(state.read_space(b1.space_id, b1.offset, 1).unwrap()[0], 1);
    run(
        &mut state,
        PcodeOpcode::FloatLessEqual,
        &[h2, h.clone()],
        &b1,
    );
    assert_eq!(state.read_space(b1.space_id, b1.offset, 1).unwrap()[0], 0);

    write_u16_slot(&mut state, &h, 0x7e01);
    run(&mut state, PcodeOpcode::FloatNan, &[h], &b1);
    assert_eq!(state.read_space(b1.space_id, b1.offset, 1).unwrap()[0], 1);
}

const AARCH64_CODE: u64 = 0x5000_0000;

fn aarch64_machine(insns: &[u32]) -> Emulator {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/aarch64_control_flow.elf");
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
        .with_max_inst(Some(insns.len() as u64));
    emu.apply_linux_image(info).expect("image");

    emu.state
        .page_map
        .map_region(AARCH64_CODE, 0x1000, prot::RX, true);
    let ram = emu.state.ram_space();
    let mut bytes = Vec::with_capacity(0x40);
    for insn in insns {
        bytes.extend_from_slice(&insn.to_le_bytes());
    }
    while bytes.len() < 0x40 {
        bytes.extend_from_slice(&0xd503_201fu32.to_le_bytes()); // nop
    }
    let enforce = std::mem::replace(&mut emu.state.enforce_page_faults, false);
    emu.state
        .write_space(ram, AARCH64_CODE, &bytes)
        .expect("code");
    emu.state.enforce_page_faults = enforce;
    emu.pc = AARCH64_CODE;
    emu
}

fn write_reg_bytes(emu: &mut Emulator, name: &str, data: &[u8]) {
    let &(space, offset, size) = emu
        .register_map
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v)
        .unwrap_or_else(|| panic!("missing register {name}"));
    assert_eq!(data.len(), size as usize, "register {name} size mismatch");
    emu.state.write_space(space, offset, data).unwrap();
}

#[test]
fn aarch64_fp16_scalar_and_indexed_ops_match_hardware() {
    // 1) fadd h0, h1, h2 (0x1ee22820)
    // 2) fmul h16, h2, v1.h[5] (0x5f119850)
    let code = [0x1ee2_2820u32, 0x5f11_9850u32];
    let mut emu = aarch64_machine(&code);
    // Preload garbage in destinations to verify 2-byte stores overwrite them.
    emu.write_register_u64("h0", 0xBEEF).unwrap();
    emu.write_register_u64("h16", 0xDEAD).unwrap();
    emu.write_register_u64("h1", 0x3134).unwrap();
    emu.write_register_u64("h2", 0x3800).unwrap();
    let mut q1 = [0u8; 16];
    // Note: setting h1 above touched q1[0..2]; preserve lane 0 = 0x3134 and
    // set lane h[5] (bytes 10..12) to 0x3e00 (1.5).
    q1[0..2].copy_from_slice(&0x3134u16.to_le_bytes());
    q1[10..12].copy_from_slice(&0x3e00u16.to_le_bytes());
    write_reg_bytes(&mut emu, "q1", &q1);

    emu.run().expect("run");
    assert_eq!(emu.inst_count, 2, "executed both instructions");
    assert_eq!(
        emu.read_register_u64("h0").unwrap(),
        0x394d,
        "fadd h0, h1, h2"
    );
    // After fadd, h2 = 0x3800 (0.5) and v1.h[5] = 0x3e00 (1.5) -> 0.75 = 0x3a00.
    assert_eq!(
        emu.read_register_u64("h16").unwrap(),
        0x3a00,
        "fmul h16, h2, v1.h[5]"
    );

    // Also check issue #1065's exact h2=0x3134 * v1.h[5]=0x3e00 -> 0x33ce.
    let mut emu2 = aarch64_machine(&[0x5f11_9850u32]);
    emu2.write_register_u64("h16", 0xDEAD).unwrap();
    let mut q1_b = [0u8; 16];
    q1_b[10..12].copy_from_slice(&0x3e00u16.to_le_bytes());
    write_reg_bytes(&mut emu2, "q1", &q1_b);
    emu2.write_register_u64("h2", 0x3134).unwrap();
    emu2.run().expect("run");
    assert_eq!(
        emu2.read_register_u64("h16").unwrap(),
        0x33ce,
        "fmul h16, h2(0x3134), v1.h[5](0x3e00)"
    );
}

#[test]
fn aarch64_fp16_vector_fdiv_and_conversions_match_hardware() {
    // 1) fdiv v0.4h, v1.4h, v2.4h (0x2e423c20)
    // 2) fcvt s1, h0 (0x1ee24001)  [h0 is lane 0 of v0 = 0x3800 (0.5)]
    // 3) fcvt d3, h3 (0x1ee2c063)
    // 4) fcvt h4, d3 (0x1e63c064)
    // 5) scvtf h5, w0 (0x1ee20005)
    // 6) fcvtzs w2, h5 (0x1ef800a2)
    let code = [
        0x2e42_3c20u32,
        0x1ee2_4001u32,
        0x1ee2_c063u32,
        0x1e63_c064u32,
        0x1ee2_0005u32,
        0x1ef8_00a2u32,
    ];
    let mut emu = aarch64_machine(&code);
    emu.write_register_u64("d0", 0xDEAD_BEEF_DEAD_BEEF).unwrap();
    emu.write_register_u64("d1", 0x4400_4200_4000_3c00).unwrap(); // [1.0, 2.0, 3.0, 4.0]
    emu.write_register_u64("d2", 0x4000_3c00_4000_4000).unwrap(); // [2.0, 2.0, 1.0, 2.0]
    emu.write_register_u64("h3", 0x3555).unwrap(); // ~1/3
    emu.write_register_u64("w0", (-7i32) as u32 as u64).unwrap();

    emu.run().expect("run");
    assert_eq!(emu.inst_count, 6, "ran all 6 instructions");
    assert_eq!(
        emu.read_register_u64("d0").unwrap(),
        0x4000_4200_3c00_3800,
        "fdiv v0.4h, v1.4h, v2.4h"
    );
    assert_eq!(
        emu.read_register_u64("s1").unwrap(),
        0.5f32.to_bits() as u64,
        "fcvt s1, h0"
    );
    assert_eq!(
        emu.read_register_u64("d3").unwrap(),
        0x3fd5_5400_0000_0000,
        "fcvt d3, h3"
    );
    assert_eq!(emu.read_register_u64("h4").unwrap(), 0x3555, "fcvt h4, d3");
    assert_eq!(
        emu.read_register_u64("h5").unwrap(),
        0xc700,
        "scvtf h5, w0(-7)"
    );
    assert_eq!(
        emu.read_register_u64("w2").unwrap(),
        (-7i32) as u32 as u64,
        "fcvtzs w2, h5"
    );
}

fn run_with_policy(
    state: &mut MachineState,
    policy: NanPolicy,
    opcode: PcodeOpcode,
    inputs: &[Varnode],
    out: &Varnode,
) {
    let mut solver = Solver::new();
    let mut ev = Evaluator::new(state, &mut solver).with_nan_policy(policy);
    ev.step(&PcodeOp {
        seq_num: 0,
        opcode,
        address: 0x1000,
        output: Some(out.clone()),
        inputs: inputs.to_vec(),
        asm_mnemonic: None,
    })
    .expect("step");
    assert!(ev.unimplemented.is_none(), "{opcode:?} not implemented");
}

#[test]
fn binary_float_nan_propagation_respects_nan_policy() {
    let mut state = MachineState::new();
    let (a4, b4, out4) = (slot(0x100, 4), slot(0x110, 4), slot(0x120, 4));
    let (a8, b8, out8) = (slot(0x200, 8), slot(0x210, 8), slot(0x220, 8));

    let q1 = 0xffff_ff64u32;
    let q2 = 0xffff_ffffu32;
    let s2 = 0xffac_ffc4u32;
    let q_arm = 0xffc0_0001u32;

    for opcode in [
        PcodeOpcode::FloatAdd,
        PcodeOpcode::FloatSub,
        PcodeOpcode::FloatMult,
        PcodeOpcode::FloatDiv,
    ] {
        // FirstOperand: first NaN wins (q1 over q2, and q1 over s2).
        state
            .write_space(a4.space_id, a4.offset, &q1.to_le_bytes())
            .unwrap();
        state
            .write_space(b4.space_id, b4.offset, &q2.to_le_bytes())
            .unwrap();
        run_with_policy(
            &mut state,
            NanPolicy::FirstOperand,
            opcode,
            &[a4.clone(), b4.clone()],
            &out4,
        );
        assert_eq!(
            u32::from_le_bytes(
                state.read_space(out4.space_id, out4.offset, 4).unwrap()[..4]
                    .try_into()
                    .unwrap()
            ),
            q1,
            "FirstOperand QNaN1+QNaN2 ({opcode:?})"
        );

        state
            .write_space(a4.space_id, a4.offset, &q_arm.to_le_bytes())
            .unwrap();
        state
            .write_space(b4.space_id, b4.offset, &s2.to_le_bytes())
            .unwrap();
        run_with_policy(
            &mut state,
            NanPolicy::FirstOperand,
            opcode,
            &[a4.clone(), b4.clone()],
            &out4,
        );
        assert_eq!(
            u32::from_le_bytes(
                state.read_space(out4.space_id, out4.offset, 4).unwrap()[..4]
                    .try_into()
                    .unwrap()
            ),
            q_arm,
            "FirstOperand QNaN+SNaN ({opcode:?})"
        );

        // SignalingFirst: sNaN takes priority over qNaN and is quieted.
        run_with_policy(
            &mut state,
            NanPolicy::SignalingFirst,
            opcode,
            &[a4.clone(), b4.clone()],
            &out4,
        );
        assert_eq!(
            u32::from_le_bytes(
                state.read_space(out4.space_id, out4.offset, 4).unwrap()[..4]
                    .try_into()
                    .unwrap()
            ),
            s2 | 0x0040_0000,
            "SignalingFirst QNaN+SNaN ({opcode:?})"
        );
    }

    // 8-byte double NaN propagation
    let dq1 = 0x7ff8_0000_0000_0011u64;
    let ds2 = 0x7ff0_0000_0000_0033u64;
    state
        .write_space(a8.space_id, a8.offset, &dq1.to_le_bytes())
        .unwrap();
    state
        .write_space(b8.space_id, b8.offset, &ds2.to_le_bytes())
        .unwrap();
    run_with_policy(
        &mut state,
        NanPolicy::FirstOperand,
        PcodeOpcode::FloatSub,
        &[a8.clone(), b8.clone()],
        &out8,
    );
    assert_eq!(
        u64::from_le_bytes(
            state.read_space(out8.space_id, out8.offset, 8).unwrap()[..8]
                .try_into()
                .unwrap()
        ),
        dq1
    );
    run_with_policy(
        &mut state,
        NanPolicy::SignalingFirst,
        PcodeOpcode::FloatSub,
        &[a8, b8],
        &out8,
    );
    assert_eq!(
        u64::from_le_bytes(
            state.read_space(out8.space_id, out8.offset, 8).unwrap()[..8]
                .try_into()
                .unwrap()
        ),
        ds2 | 0x0008_0000_0000_0000
    );
}

const TEST_CODE: u64 = 0x5000_0000;

fn setup_machine(fixture: &str, code: &[u8], pad_word: &[u8], count: u64) -> Emulator {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("testdata")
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

    emu.state
        .page_map
        .map_region(TEST_CODE, 0x1000, prot::RX, true);
    let ram = emu.state.ram_space();
    let mut bytes = code.to_vec();
    while bytes.len() < 0x40 {
        bytes.extend_from_slice(pad_word);
    }
    let enforce = std::mem::replace(&mut emu.state.enforce_page_faults, false);
    emu.state.write_space(ram, TEST_CODE, &bytes).expect("code");
    emu.state.enforce_page_faults = enforce;
    emu.pc = TEST_CODE;
    emu
}

fn write_xmm_lanes(emu: &mut Emulator, name: &str, lanes: [u32; 4]) {
    let &(space, offset, size) = emu
        .register_map
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v)
        .unwrap_or_else(|| panic!("missing register {name}"));
    assert_eq!(size, 16);
    let mut bytes = [0u8; 16];
    for (i, lane) in lanes.into_iter().enumerate() {
        bytes[i * 4..(i + 1) * 4].copy_from_slice(&lane.to_le_bytes());
    }
    emu.state.write_space(space, offset, &bytes).unwrap();
}

fn read_xmm_lanes(emu: &mut Emulator, name: &str) -> [u32; 4] {
    let &(space, offset, size) = emu
        .register_map
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v)
        .unwrap_or_else(|| panic!("missing register {name}"));
    assert_eq!(size, 16);
    let bytes = emu.state.read_space(space, offset, 16).unwrap();
    [
        u32::from_le_bytes(bytes[0..4].try_into().unwrap()),
        u32::from_le_bytes(bytes[4..8].try_into().unwrap()),
        u32::from_le_bytes(bytes[8..12].try_into().unwrap()),
        u32::from_le_bytes(bytes[12..16].try_into().unwrap()),
    ]
}

#[test]
fn x86_64_float_nan_propagation_matches_intel_sdm() {
    // Issue #1055 repro 1: addps xmm0, xmm1 (0f 58 c1)
    // Lane 0: (QNaN1, QNaN2) -> QNaN1 (0xffff_ff64)
    // Lane 1: (QNaN, SNaN)   -> QNaN  (0xffff_ff64, NOT SNaN!)
    // Lane 2: (SNaN, QNaN)   -> quiet(SNaN)
    // Lane 3: (finite, SNaN) -> quiet(SNaN)
    let addps = [0x0f, 0x58, 0xc1];
    let xmm0_lanes = [0xffff_ff64, 0xffff_ff64, 0x7fa0_0001, 1.0f32.to_bits()];
    let xmm1_lanes = [0xffff_ffff, 0xffac_ffc4, 0xffff_ff23, 0xffac_ffc4];
    let addps_expected = [0xffff_ff64, 0xffff_ff64, 0x7fe0_0001, 0xffec_ffc4];

    let mut emu = setup_machine("x64_static_printf_malloc.elf", &addps, &[0x90], 1);
    write_xmm_lanes(&mut emu, "XMM0", xmm0_lanes);
    write_xmm_lanes(&mut emu, "XMM1", xmm1_lanes);
    emu.run().expect("run");
    assert_eq!(
        read_xmm_lanes(&mut emu, "XMM0"),
        addps_expected,
        "addps xmm0, xmm1"
    );

    // Issue #1055 repro 2: addsubps xmm0, xmm1 (f2 0f d0 c1)
    let addsubps = [0xf2, 0x0f, 0xd0, 0xc1];
    let as_xmm0 = [0xffff_ffff, 0xffff_ff64, 0x7fa0_0005, 0xffff_ff01];
    let as_xmm1 = [0xffff_ff23, 0xffff_ff99, 0xffff_ff10, 0x7fa0_0007];
    let as_expected = [0xffff_ffff, 0xffff_ff64, 0x7fe0_0005, 0xffff_ff01];
    let mut emu = setup_machine("x64_static_printf_malloc.elf", &addsubps, &[0x90], 1);
    write_xmm_lanes(&mut emu, "XMM0", as_xmm0);
    write_xmm_lanes(&mut emu, "XMM1", as_xmm1);
    emu.run().expect("run");
    assert_eq!(
        read_xmm_lanes(&mut emu, "XMM0"),
        as_expected,
        "addsubps xmm0, xmm1"
    );

    // Scalar double addsd xmm0, xmm1 (f2 0f 58 c1) and subsd xmm0, xmm1 (f2 0f 5c c1)
    let addsd = [0xf2, 0x0f, 0x58, 0xc1];
    let subsd = [0xf2, 0x0f, 0x5c, 0xc1];
    let dq1 = 0x7ff8_0000_0000_0011u64;
    let dq2 = 0x7ff8_0000_0000_0022u64;
    let ds2 = 0x7ff0_0000_0000_0033u64;
    for (insn, b_val, name) in [(&addsd, dq2, "addsd"), (&subsd, ds2, "subsd")] {
        let mut emu = setup_machine("x64_static_printf_malloc.elf", insn, &[0x90], 1);
        emu.write_register_u64("XMM0_Qa", dq1).unwrap();
        emu.write_register_u64("XMM1_Qa", b_val).unwrap();
        emu.run().expect("run");
        assert_eq!(emu.read_register_u64("XMM0_Qa").unwrap(), dq1, "{name}");
    }
}

#[test]
fn aarch64_float_nan_propagation_matches_arm_fpprocessnans() {
    let nop = 0xd503_201fu32.to_le_bytes();
    // 1) fsub s0, s1, s2 (0x1e223820): qNaN 0xffc00001 - sNaN 0xffacffc4 -> quieted sNaN 0xffecffc4
    // 2) fadd s3, s4, s5 (0x1e252883): qNaN 0xffffff64 + qNaN 0xffffffff -> first qNaN 0xffffff64
    // 3) fsub d6, d7, d8 (0x1e6838e6): qNaN64 + sNaN64 -> quieted sNaN64
    let mut code = Vec::new();
    for insn in [0x1e22_3820u32, 0x1e25_2883u32, 0x1e68_38e6u32] {
        code.extend_from_slice(&insn.to_le_bytes());
    }

    let dq1 = 0x7ff8_0000_0000_0011u64;
    let ds2 = 0x7ff0_0000_0000_0033u64;

    let mut emu = setup_machine("aarch64_control_flow.elf", &code, &nop, 3);
    emu.write_register_u64("s1", 0xffc0_0001).unwrap();
    emu.write_register_u64("s2", 0xffac_ffc4).unwrap();
    emu.write_register_u64("s4", 0xffff_ff64).unwrap();
    emu.write_register_u64("s5", 0xffff_ffff).unwrap();
    emu.write_register_u64("d7", dq1).unwrap();
    emu.write_register_u64("d8", ds2).unwrap();

    emu.run().expect("run");
    assert_eq!(emu.inst_count, 3, "ran all 3 instructions");
    assert_eq!(
        emu.read_register_u64("s0").unwrap(),
        0xffec_ffc4,
        "fsub s0, s1, s2"
    );
    assert_eq!(
        emu.read_register_u64("s3").unwrap(),
        0xffff_ff64,
        "fadd s3, s4, s5"
    );
    assert_eq!(
        emu.read_register_u64("d6").unwrap(),
        ds2 | 0x0008_0000_0000_0000,
        "fsub d6, d7, d8"
    );
}

/// Half precision follows the guest's NaN policy, the way single and double
/// precision do, rather than the host CPU's own rule.
///
/// Both policies are checked so the test fails on either host: an x86 host
/// propagates the first operand, an Arm host the signaling one, and only one
/// of them is the guest's. Negation and absolute value only touch the sign
/// bit, so a signaling NaN stays signaling (as `FNEG`/`FABS` leave it).
#[test]
fn half_precision_nan_propagation_follows_the_guest_policy() {
    let mut state = MachineState::new();
    let (a, b, out) = (slot(0x100, 2), slot(0x110, 2), slot(0x120, 2));
    let qnan = 0x7e01u16; // quiet, payload 1
    let snan = 0xfd02u16; // signaling, negative, payload 0x102
    write_u16_slot(&mut state, &a, qnan);
    write_u16_slot(&mut state, &b, snan);
    for opcode in [
        PcodeOpcode::FloatAdd,
        PcodeOpcode::FloatSub,
        PcodeOpcode::FloatMult,
        PcodeOpcode::FloatDiv,
    ] {
        run_with_policy(
            &mut state,
            NanPolicy::FirstOperand,
            opcode,
            &[a.clone(), b.clone()],
            &out,
        );
        assert_eq!(
            read_u16_slot(&mut state, &out),
            qnan,
            "FirstOperand {opcode:?}"
        );
        run_with_policy(
            &mut state,
            NanPolicy::SignalingFirst,
            opcode,
            &[a.clone(), b.clone()],
            &out,
        );
        assert_eq!(
            read_u16_slot(&mut state, &out),
            snan | 0x0200,
            "SignalingFirst {opcode:?}"
        );
    }

    let snan_pos = 0x7d01u16;
    write_u16_slot(&mut state, &a, snan_pos);
    for (opcode, want) in [
        (PcodeOpcode::FloatNeg, 0xfd01u16),
        (PcodeOpcode::FloatAbs, 0x7d01u16),
    ] {
        run_with_policy(
            &mut state,
            NanPolicy::SignalingFirst,
            opcode,
            std::slice::from_ref(&a),
            &out,
        );
        assert_eq!(read_u16_slot(&mut state, &out), want, "{opcode:?}");
    }
}

// ── Host-independence (#1930) ────────────────────────────────────────────────
//
// The NaN an invalid float operation produces is the guest's: the x86 SSE and
// x87 "real indefinite" has its sign bit set, the AArch64 `FPDefaultNaN` does
// not. The host FPU picks its own (an x86 host the first, an Arm host the
// second), so a result that came from the host is right on one guest and wrong
// on the other. Each case below is asserted for both guests; whichever
// architecture runs the test, one of the two fails if a host float
// instruction produced the value.

const X64_FIXTURE: &str = "x64_static_printf_malloc.elf";
const AARCH64_FIXTURE: &str = "aarch64_control_flow.elf";

/// x86-64 `op xmm0, xmm1` over scalar lanes, returning XMM0's low quad.
fn x86_scalar(code: [u8; 4], xmm0: u64, xmm1: u64) -> u64 {
    let mut emu = setup_machine(X64_FIXTURE, &code, &[0x90], 1);
    emu.write_register_u64("XMM0_Qa", xmm0).unwrap();
    emu.write_register_u64("XMM1_Qa", xmm1).unwrap();
    emu.run().expect("run");
    emu.read_register_u64("XMM0_Qa").unwrap()
}

#[test]
fn x86_invalid_operations_return_the_negative_default_nan() {
    let inf32 = u64::from(f32::INFINITY.to_bits());
    let zero32 = 0u64;
    let neg1_32 = u64::from((-1.0f32).to_bits());
    let inf64 = f64::INFINITY.to_bits();
    let neg1_64 = (-1.0f64).to_bits();
    // 0xffc00000 / 0xfff8000000000000: sign set, quiet bit, empty payload.
    let nan32 = 0xffc0_0000u64;
    let nan64 = 0xfff8_0000_0000_0000u64;
    // The scalar-single result keeps the destination's upper 32 bits; the
    // operands here have none, so the whole quad is the lane.
    assert_eq!(
        x86_scalar([0xf3, 0x0f, 0x5c, 0xc1], inf32, inf32),
        nan32,
        "subss inf-inf"
    );
    assert_eq!(
        x86_scalar([0xf3, 0x0f, 0x59, 0xc1], zero32, inf32),
        nan32,
        "mulss 0*inf"
    );
    assert_eq!(
        x86_scalar([0xf3, 0x0f, 0x5e, 0xc1], zero32, zero32),
        nan32,
        "divss 0/0"
    );
    assert_eq!(
        x86_scalar([0xf3, 0x0f, 0x51, 0xc1], 0, neg1_32),
        nan32,
        "sqrtss -1"
    );
    assert_eq!(
        x86_scalar([0xf2, 0x0f, 0x5c, 0xc1], inf64, inf64),
        nan64,
        "subsd inf-inf"
    );
    assert_eq!(
        x86_scalar([0xf2, 0x0f, 0x59, 0xc1], 0, inf64),
        nan64,
        "mulsd 0*inf"
    );
    assert_eq!(
        x86_scalar([0xf2, 0x0f, 0x5e, 0xc1], 0, 0),
        nan64,
        "divsd 0/0"
    );
    assert_eq!(
        x86_scalar([0xf2, 0x0f, 0x51, 0xc1], 0, neg1_64),
        nan64,
        "sqrtsd -1"
    );
}

#[test]
fn aarch64_invalid_operations_return_the_positive_default_nan() {
    let nop = 0xd503_201fu32.to_le_bytes();
    // fsub s0, s1, s2 ; fmul s3, s4, s5 ; fdiv d6, d7, d8 ; fsqrt s9, s10
    let mut code = Vec::new();
    for insn in [
        0x1e22_3820u32,
        0x1e25_0883u32,
        0x1e68_18e6u32,
        0x1e21_c149u32,
    ] {
        code.extend_from_slice(&insn.to_le_bytes());
    }
    let inf32 = u64::from(f32::INFINITY.to_bits());
    let mut emu = setup_machine(AARCH64_FIXTURE, &code, &nop, 4);
    emu.write_register_u64("s1", inf32).unwrap();
    emu.write_register_u64("s2", inf32).unwrap();
    emu.write_register_u64("s4", 0).unwrap();
    emu.write_register_u64("s5", inf32).unwrap();
    emu.write_register_u64("d7", 0).unwrap();
    emu.write_register_u64("d8", 0).unwrap();
    emu.write_register_u64("s10", u64::from((-1.0f32).to_bits()))
        .unwrap();
    emu.run().expect("run");
    assert_eq!(emu.inst_count, 4, "ran all 4 instructions");
    assert_eq!(
        emu.read_register_u64("s0").unwrap(),
        0x7fc0_0000,
        "fsub inf-inf"
    );
    assert_eq!(
        emu.read_register_u64("s3").unwrap(),
        0x7fc0_0000,
        "fmul 0*inf"
    );
    assert_eq!(
        emu.read_register_u64("d6").unwrap(),
        0x7ff8_0000_0000_0000,
        "fdiv 0/0"
    );
    assert_eq!(
        emu.read_register_u64("s9").unwrap(),
        0x7fc0_0000,
        "fsqrt -1"
    );
}

/// The x87 extended format had no float helper at all: `FLOAT_SUB` on a
/// ten-byte operand ran on the host `f64` and its NaN. The default NaN is
/// the extended "real indefinite": sign set, integer bit, quiet bit.
#[test]
fn x87_invalid_operation_returns_the_extended_default_nan() {
    let mut state = MachineState::new();
    let (a, b, out) = (slot(0x100, 10), slot(0x120, 10), slot(0x140, 10));
    let inf = {
        let mut v = [0u8; 10];
        v[..8].copy_from_slice(&(1u64 << 63).to_le_bytes());
        v[8..].copy_from_slice(&0x7fffu16.to_le_bytes());
        v
    };
    state.write_space(a.space_id, a.offset, &inf).unwrap();
    state.write_space(b.space_id, b.offset, &inf).unwrap();
    for (default_nan, sign) in [
        (fission_emulator::arch::DefaultNan::Negative, 0xffffu16),
        (fission_emulator::arch::DefaultNan::Positive, 0x7fffu16),
    ] {
        let mut solver = Solver::new();
        let mut ev = Evaluator::new(&mut state, &mut solver).with_default_nan(default_nan);
        ev.step(&PcodeOp {
            seq_num: 0,
            opcode: PcodeOpcode::FloatSub,
            address: 0x1000,
            output: Some(out.clone()),
            inputs: vec![a.clone(), b.clone()],
            asm_mnemonic: None,
        })
        .expect("step");
        let got = state.read_space(out.space_id, out.offset, 10).unwrap();
        assert_eq!(
            u64::from_le_bytes(got[..8].try_into().unwrap()),
            0xc000_0000_0000_0000,
            "{default_nan:?}: integer + quiet bit"
        );
        assert_eq!(
            u16::from_le_bytes(got[8..10].try_into().unwrap()),
            sign,
            "{default_nan:?}: sign and exponent"
        );
    }
}

/// `INT2FLOAT` into a single used to round twice (integer -> f64 -> f32).
/// 2^53 + 2^29 + 1 lands exactly on the f32 tie after the first rounding drops
/// the `+ 1`, and the tie goes the wrong way.
#[test]
fn int2float_into_a_single_rounds_once() {
    let mut state = MachineState::new();
    let (src, out) = (slot(0x100, 8), slot(0x120, 4));
    let i = (1i64 << 53) + (1i64 << 29) + 1;
    state
        .write_space(src.space_id, src.offset, &i.to_le_bytes())
        .unwrap();
    run(&mut state, PcodeOpcode::FloatInt2Float, &[src], &out);
    let got = state.read_space(out.space_id, out.offset, 4).unwrap();
    assert_eq!(
        u32::from_le_bytes(got[..4].try_into().unwrap()),
        (i as f32).to_bits()
    );
}

/// A NaN keeps its sign and its top payload bits across a precision change
/// and comes out quiet, whichever host runs the conversion.
#[test]
fn float2float_keeps_a_nan_payload_and_quiets_it() {
    let mut state = MachineState::new();
    let (s, d) = (slot(0x100, 4), slot(0x120, 8));
    state
        .write_space(s.space_id, s.offset, &0xffa0_0001u32.to_le_bytes())
        .unwrap();
    run(
        &mut state,
        PcodeOpcode::FloatFloat2Float,
        std::slice::from_ref(&s),
        &d,
    );
    let got = state.read_space(d.space_id, d.offset, 8).unwrap();
    assert_eq!(
        u64::from_le_bytes(got[..8].try_into().unwrap()),
        0xfffc_0000_2000_0000
    );
    // And back: the low 29 payload bits are what narrowing drops.
    let back = slot(0x140, 4);
    run(&mut state, PcodeOpcode::FloatFloat2Float, &[d], &back);
    let got = state.read_space(back.space_id, back.offset, 4).unwrap();
    assert_eq!(
        u32::from_le_bytes(got[..4].try_into().unwrap()),
        0xffe0_0001
    );
}

/// An architecture whose default NaN nobody has checked against its manual
/// fails closed: `inf - inf`, `0 * inf`, `0 / 0` and `sqrt(-1)` stop the run
/// with an error instead of writing a NaN whose sign (or payload) is a guess.
/// Ordinary arithmetic and a NaN propagated from an operand still run.
#[test]
fn an_unverified_default_nan_refuses_invalid_operations() {
    use fission_emulator::arch::DefaultNan;
    let mut state = MachineState::new();
    let (a, b, out) = (slot(0x100, 4), slot(0x120, 4), slot(0x140, 4));
    let step = |state: &mut MachineState, opcode, x: f32, y: Option<f32>| {
        state
            .write_space(a.space_id, a.offset, &x.to_bits().to_le_bytes())
            .unwrap();
        let mut inputs = vec![a.clone()];
        if let Some(y) = y {
            state
                .write_space(b.space_id, b.offset, &y.to_bits().to_le_bytes())
                .unwrap();
            inputs.push(b.clone());
        }
        let mut solver = Solver::new();
        let mut ev = Evaluator::new(state, &mut solver).with_default_nan(DefaultNan::Unverified);
        ev.step(&PcodeOp {
            seq_num: 0,
            opcode,
            address: 0x1000,
            output: Some(out.clone()),
            inputs,
            asm_mnemonic: None,
        })
        .map(|_| {
            let got = state.read_space(out.space_id, out.offset, 4).unwrap();
            f32::from_bits(u32::from_le_bytes(got.try_into().unwrap()))
        })
    };
    let inf = f32::INFINITY;
    for (name, opcode, x, y) in [
        ("inf - inf", PcodeOpcode::FloatSub, inf, Some(inf)),
        ("0 * inf", PcodeOpcode::FloatMult, 0.0, Some(inf)),
        ("0 / 0", PcodeOpcode::FloatDiv, 0.0, Some(0.0)),
        ("sqrt(-1)", PcodeOpcode::FloatSqrt, -1.0, None),
    ] {
        let error = step(&mut state, opcode, x, y).expect_err(name);
        assert!(error.to_string().contains("default NaN"), "{name}: {error}");
    }
    assert_eq!(
        step(&mut state, PcodeOpcode::FloatAdd, 1.0, Some(2.0)).unwrap(),
        3.0
    );
    assert!(
        step(&mut state, PcodeOpcode::FloatAdd, f32::NAN, Some(1.0))
            .unwrap()
            .is_nan(),
        "a NaN operand propagates"
    );
    // The imported families whose manuals were not checked use it.
    for arch in [ArchInfo::s390x(), ArchInfo::alpha_unix(), ArchInfo::rx32()] {
        assert_eq!(arch.default_nan, DefaultNan::Unverified, "{}", arch.name);
    }
}

/// Runs one float p-code op on four-byte slots with the evaluator configured
/// by `configure`, returning the result as an `f32`.
fn run_f32_op(
    state: &mut MachineState,
    configure: impl Fn(Evaluator<'_>) -> Evaluator<'_>,
    opcode: PcodeOpcode,
    x: f32,
    y: Option<f32>,
) -> anyhow::Result<f32> {
    let (a, b, out) = (slot(0x100, 4), slot(0x120, 4), slot(0x140, 4));
    state
        .write_space(a.space_id, a.offset, &x.to_bits().to_le_bytes())
        .unwrap();
    let mut inputs = vec![a.clone()];
    if let Some(y) = y {
        state
            .write_space(b.space_id, b.offset, &y.to_bits().to_le_bytes())
            .unwrap();
        inputs.push(b);
    }
    let mut solver = Solver::new();
    let mut ev = configure(Evaluator::new(state, &mut solver));
    ev.step(&PcodeOp {
        seq_num: 0,
        opcode,
        address: 0x1000,
        output: Some(out.clone()),
        inputs,
        asm_mnemonic: None,
    })?;
    let got = state.read_space(out.space_id, out.offset, 4).unwrap();
    Ok(f32::from_bits(u32::from_le_bytes(got.try_into().unwrap())))
}

/// An architecture whose NaN propagation nobody has checked fails closed: an
/// op that would propagate or quiet a NaN operand is an error, since which
/// operand wins and what "quiet" means (the quiet bit is inverted on a
/// legacy-NaN encoding) are both unchecked. A NaN test, a negation and
/// arithmetic on ordinary values still run. The imported architectures use it.
#[test]
fn an_unverified_nan_policy_refuses_nan_propagation() {
    let mut state = MachineState::new();
    fn unverified(ev: Evaluator<'_>) -> Evaluator<'_> {
        ev.with_nan_policy(NanPolicy::Unverified)
    }
    let snan = f32::from_bits(0x7fa0_0000);
    for (name, opcode, x, y) in [
        ("qNaN + 1", PcodeOpcode::FloatAdd, f32::NAN, Some(1.0)),
        ("1 * sNaN", PcodeOpcode::FloatMult, 1.0, Some(snan)),
        ("sqrt(NaN)", PcodeOpcode::FloatSqrt, f32::NAN, None),
        (
            "float2float(sNaN)",
            PcodeOpcode::FloatFloat2Float,
            snan,
            None,
        ),
        ("round(NaN)", PcodeOpcode::FloatRound, f32::NAN, None),
    ] {
        let error = run_f32_op(&mut state, unverified, opcode, x, y).expect_err(name);
        assert!(
            error.to_string().contains("NaN propagation"),
            "{name}: {error}"
        );
    }
    assert_eq!(
        run_f32_op(
            &mut state,
            unverified,
            PcodeOpcode::FloatAdd,
            1.0,
            Some(2.0)
        )
        .unwrap(),
        3.0
    );
    assert_eq!(
        run_f32_op(
            &mut state,
            unverified,
            PcodeOpcode::FloatNan,
            f32::NAN,
            None
        )
        .unwrap()
        .to_bits(),
        1,
        "FLOAT_NAN only tests its operand"
    );
    assert!(
        run_f32_op(&mut state, unverified, PcodeOpcode::FloatNeg, snan, None)
            .unwrap()
            .is_nan(),
        "a negation flips the sign and quiets nothing"
    );
    // The default rule still propagates.
    assert!(
        run_f32_op(
            &mut state,
            |ev| ev,
            PcodeOpcode::FloatAdd,
            f32::NAN,
            Some(1.0)
        )
        .unwrap()
        .is_nan()
    );
    for arch in [
        ArchInfo::s390x(),
        ArchInfo::alpha_unix(),
        ArchInfo::microblaze32(true),
        ArchInfo::nios2(false),
        ArchInfo::superh32("sh3:LE:32:default"),
        ArchInfo::rx32(),
        ArchInfo::allegrex(),
        ArchInfo::r5900(),
    ] {
        assert_eq!(arch.nan_policy, NanPolicy::Unverified, "{}", arch.name);
    }
}

/// The EmotionEngine R5900's float unit is not IEEE 754 and is not
/// modelled: every float op is an error there, ordinary values included,
/// rather than an IEEE result the hardware may not produce. Allegrex, which
/// shares the MIPS core, computes as before.
#[test]
fn r5900_refuses_float_arithmetic_it_does_not_model() {
    use fission_emulator::arch::FloatArithmetic;
    let r5900 = ArchInfo::from_language_id("r5900:LE:32:default", None).unwrap();
    assert_eq!(r5900.float_arithmetic, FloatArithmetic::NotModelled);
    assert_eq!(r5900.name, "r5900:LE:32:default");
    let allegrex = ArchInfo::from_language_id("Allegrex:LE:32:default", None).unwrap();
    assert_eq!(allegrex.float_arithmetic, FloatArithmetic::Ieee754);

    let mut state = MachineState::new();
    fn not_modelled(ev: Evaluator<'_>) -> Evaluator<'_> {
        ev.with_float_arithmetic(FloatArithmetic::NotModelled)
    }
    for (name, opcode, y) in [
        ("1 + 2", PcodeOpcode::FloatAdd, Some(2.0)),
        ("1 < 2", PcodeOpcode::FloatLess, Some(2.0)),
        ("-1", PcodeOpcode::FloatNeg, None),
        ("trunc(1)", PcodeOpcode::FloatTrunc, None),
    ] {
        let error = run_f32_op(&mut state, not_modelled, opcode, 1.0, y).expect_err(name);
        assert!(
            error.to_string().contains("not IEEE 754"),
            "{name}: {error}"
        );
    }
    fn ieee(ev: Evaluator<'_>) -> Evaluator<'_> {
        ev.with_float_arithmetic(FloatArithmetic::Ieee754)
    }
    assert_eq!(
        run_f32_op(&mut state, ieee, PcodeOpcode::FloatAdd, 1.0, Some(2.0)).unwrap(),
        3.0
    );
}

/// A float op on a size with no float format here is an error, never a
/// value. s390x lifts its binary128 instructions (`axbr`, `mxbr`, `sqxbr`,
/// `lxdbr`, ...) to 16-byte float p-code; `1.0 + 2.0` there used to log a
/// warning and write zero. The rule is the same for every architecture.
#[test]
fn a_float_op_on_a_size_without_a_format_is_an_error() {
    let s390x = ArchInfo::s390x();
    // binary128 1.0 and 2.0: sign 0, exponent 0x3fff / 0x4000, fraction 0.
    let one: u128 = 0x3fff << 112;
    let two: u128 = 0x4000 << 112;
    let (a, b, out) = (slot(0x100, 16), slot(0x120, 16), slot(0x140, 16));
    let mut state = MachineState::new();
    state
        .write_space(a.space_id, a.offset, &one.to_le_bytes())
        .unwrap();
    state
        .write_space(b.space_id, b.offset, &two.to_le_bytes())
        .unwrap();
    state
        .write_space(out.space_id, out.offset, &[0x5a; 16])
        .unwrap();
    let narrow = slot(0x160, 8);
    state
        .write_space(
            narrow.space_id,
            narrow.offset,
            &1.0f64.to_bits().to_le_bytes(),
        )
        .unwrap();
    for (name, opcode, inputs) in [
        (
            "binary128 add",
            PcodeOpcode::FloatAdd,
            vec![a.clone(), b.clone()],
        ),
        ("binary128 sqrt", PcodeOpcode::FloatSqrt, vec![a.clone()]),
        (
            "binary64 to binary128",
            PcodeOpcode::FloatFloat2Float,
            vec![narrow.clone()],
        ),
    ] {
        let mut solver = Solver::new();
        let error = Evaluator::new(&mut state, &mut solver)
            .with_nan_policy(s390x.nan_policy)
            .with_default_nan(s390x.default_nan)
            .with_trunc_overflow(s390x.trunc_overflow)
            .with_float_arithmetic(s390x.float_arithmetic)
            .step(&PcodeOp {
                seq_num: 0,
                opcode,
                address: 0x1000,
                output: Some(out.clone()),
                inputs,
                asm_mnemonic: None,
            })
            .err()
            .unwrap_or_else(|| panic!("{name}: computed a value"));
        assert!(
            error.to_string().contains("no float format"),
            "{name}: {error}"
        );
        assert_eq!(
            state.read_space(out.space_id, out.offset, 16).unwrap(),
            [0x5a; 16],
            "{name}: the output was written"
        );
    }
    // The default evaluator (x86's rules) refuses it too.
    let mut solver = Solver::new();
    Evaluator::new(&mut state, &mut solver)
        .step(&PcodeOp {
            seq_num: 0,
            opcode: PcodeOpcode::FloatMult,
            address: 0x1000,
            output: Some(out.clone()),
            inputs: vec![a, b],
            asm_mnemonic: None,
        })
        .err()
        .expect("binary128 multiply on the default evaluator computed a value");
}

/// `FLOAT_TRUNC` through the evaluator with each architecture's own rule
/// (taken from its `ArchInfo`, not hard-coded here). The lifted x86 and
/// AArch64 conversions guard the out-of-range case themselves; raw `TRUNC`
/// is what every other lift relies on.
#[test]
fn trunc_out_of_range_follows_the_arch_rule_at_four_bytes() {
    // (arch, 3e9, -3e9, NaN, +inf, 1e20). 3e9, -3e9 and NaN are the same under
    // AArch64's modulo rule and the default; +inf and 1e20 (past `i64`) are
    // where they differ, so those rows are what pins the AArch64 entry.
    let cases = [
        (
            ArchInfo::x86_64_sysv(),
            [
                0x8000_0000u32,
                0x8000_0000,
                0x8000_0000,
                0x8000_0000,
                0x8000_0000,
            ],
        ),
        // AArch64's raw FLOAT_TRUNC serves only FJCVTZS: modulo 2^32, NaN and
        // infinity 0. The default would give +inf and 1e20 0xffffffff.
        (ArchInfo::aarch64(), [0xb2d0_5e00, 0x4d2f_a200, 0, 0, 0]),
    ];
    for (arch, [over, under, nan, inf, big]) in cases {
        for (value, want) in [
            (3e9f32, over),
            (-3e9, under),
            (f32::NAN, nan),
            (f32::INFINITY, inf),
            (1e20, big),
            (-7.9, 0xffff_fff9),
        ] {
            let mut state = MachineState::new();
            let (src, out) = (slot(0x100, 4), slot(0x120, 4));
            state
                .write_space(src.space_id, src.offset, &value.to_bits().to_le_bytes())
                .unwrap();
            let mut solver = Solver::new();
            let mut ev =
                Evaluator::new(&mut state, &mut solver).with_trunc_overflow(arch.trunc_overflow);
            ev.step(&PcodeOp {
                seq_num: 0,
                opcode: PcodeOpcode::FloatTrunc,
                address: 0x1000,
                output: Some(out.clone()),
                inputs: vec![src.clone()],
                asm_mnemonic: None,
            })
            .expect("step");
            let got = state.read_space(out.space_id, out.offset, 4).unwrap();
            assert_eq!(
                u32::from_le_bytes(got[..4].try_into().unwrap()),
                want,
                "{} trunc({value:e})",
                arch.name
            );
        }
    }
}

/// A machine whose sleigh frontend is `language` and whose first instruction
/// is `insn` (the bytes as the guest stores them), padded with `pad`. The ARM
/// ELF only supplies the `LoadedBinary`; no Linux image is applied (its
/// register names are the v7 frontend's). Runs exactly one instruction.
fn one_insn_machine(language: &str, arch: ArchInfo, insn: [u8; 4], pad: [u8; 4]) -> Emulator {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../fission-loader/testdata/arm_mixed_mode.elf");
    let mut binary = LoadedBinary::from_file(&path).expect("load");
    // The emulator names registers and userops after the binary's own
    // language; point it at the frontend under test instead.
    binary
        .load_spec
        .as_mut()
        .expect("load spec")
        .pair
        .language_id
        .0 = language.to_string();
    let sleigh = RuntimeSleighFrontend::new_for_language(language).expect("frontend");
    let mut emu = Emulator::new(
        MachineState::new(),
        binary,
        sleigh,
        arch,
        Box::new(LinuxEnv::new()),
    )
    .expect("emulator")
    .with_max_inst(Some(1));
    emu.state
        .page_map
        .map_region(TEST_CODE, 0x1000, prot::RX, true);
    let ram = emu.state.ram_space();
    let mut bytes = insn.to_vec();
    while bytes.len() < 0x40 {
        bytes.extend_from_slice(&pad);
    }
    let enforce = std::mem::replace(&mut emu.state.enforce_page_faults, false);
    emu.state.write_space(ram, TEST_CODE, &bytes).expect("code");
    emu.state.enforce_page_faults = enforce;
    emu.pc = TEST_CODE;
    emu
}

/// One A32 `vcvt` to a 32-bit integer: `s1` (or `d1`) holds `src`, the result
/// is `s0`. `language` picks which constructor set lifts it: `ARM:LE:32:v8`
/// has the `ARMv8.sinc` forms, `ARM:LE:32:v7` the `ARMneon.sinc` ones.
fn arm32_vcvt(language: &str, insn: u32, src: u64) -> u32 {
    let mut emu = one_insn_machine(
        language,
        ArchInfo::arm32(),
        insn.to_le_bytes(),
        0xe320_f000u32.to_le_bytes(), // nop
    );
    // d1 overlaps s2/s3; s1 is the single-precision source.
    emu.write_register_u64("d1", src).unwrap();
    emu.write_register_u64("s1", src).unwrap();
    emu.run().expect("run");
    assert_eq!(emu.inst_count, 1, "ran the vcvt");
    emu.read_register_u64("s0").unwrap() as u32
}

/// F6.1.61 VCVT with `FPToFixed(.., FPRounding_ZERO)` saturates. The upstream
/// signed forms are a raw `trunc`, so under the default rule 3e9 came out as
/// 0xB2D05E00 (the first failure with the upstream spec is `vcvt.s32.f32 3e9`);
/// the unsigned `vcvt.u32.f32 3e9` was right only through that mask, and
/// 4.5e9, -1 and NaN were not.
#[test]
fn arm32_vcvt_to_integer_saturates_per_the_manual() {
    const V8: &str = "ARM:LE:32:v8";
    let f = |v: f32| u64::from(v.to_bits());
    let d = |v: f64| v.to_bits();
    // vcvt.u32.f32 s0,s1 ; vcvt.s32.f32 s0,s1 ; vcvt.u32.f64 s0,d1 ; vcvt.s32.f64 s0,d1
    let (u32_f32, s32_f32, u32_f64, s32_f64) = (0xeebc_0ae0, 0xeebd_0ae0, 0xeebc_0bc1, 0xeebd_0bc1);
    for (v, unsigned, signed) in [
        (3e9, 3_000_000_000u32, 0x7fff_ffffu32),
        (4.5e9, 0xffff_ffff, 0x7fff_ffff),
        (-1.0, 0, 0xffff_ffff),
        (-3e9, 0, 0x8000_0000),
        (f64::NAN, 0, 0),
        (f64::INFINITY, 0xffff_ffff, 0x7fff_ffff),
        (2147483648.0, 0x8000_0000, 0x7fff_ffff),
        (4294967295.0, 0xffff_ffff, 0x7fff_ffff),
        (-0.5, 0, 0),
        (2.9, 2, 2),
    ] {
        if v as f32 as f64 == v || v.is_nan() {
            let s = f(v as f32);
            assert_eq!(arm32_vcvt(V8, u32_f32, s), unsigned, "vcvt.u32.f32 {v:e}");
            assert_eq!(arm32_vcvt(V8, s32_f32, s), signed, "vcvt.s32.f32 {v:e}");
        }
        assert_eq!(
            arm32_vcvt(V8, u32_f64, d(v)),
            unsigned,
            "vcvt.u32.f64 {v:e}"
        );
        assert_eq!(arm32_vcvt(V8, s32_f64, d(v)), signed, "vcvt.s32.f64 {v:e}");
    }
}

/// An x87 extended encoding of `v` (finite, normal, an infinity, or a NaN).
fn x87_ext(v: f64) -> [u8; 10] {
    let bits = v.to_bits();
    let (sign, exp, frac) = (
        (bits >> 63) as u16,
        ((bits >> 52) & 0x7ff) as i32,
        bits & ((1 << 52) - 1),
    );
    let (mant, se): (u64, u16) = if v.is_nan() {
        (0xc000_0000_0000_0000, 0x7fff)
    } else if v.is_infinite() {
        (1 << 63, 0x7fff)
    } else if v == 0.0 {
        (0, 0)
    } else {
        ((1 << 63) | (frac << 11), (exp - 1023 + 16383) as u16)
    };
    let mut out = [0u8; 10];
    out[..8].copy_from_slice(&mant.to_le_bytes());
    out[8..].copy_from_slice(&(se | (sign << 15)).to_le_bytes());
    out
}

/// `opcode modrm=[rsp-8]` with `ST0 = v`: the integer the store left at
/// `[rsp-8]`, zero-extended from `bytes`.
fn x87_integer_store(opcode: u8, modrm: u8, v: f64, bytes: usize) -> u64 {
    let code = [opcode, modrm, 0x24, 0xf8];
    let mut emu = setup_machine(X64_FIXTURE, &code, &[0x90], 1);
    let &(space, offset, size) = emu
        .register_map
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("ST0"))
        .map(|(_, v)| v)
        .expect("ST0");
    assert_eq!(size, 10);
    emu.state.write_space(space, offset, &x87_ext(v)).unwrap();
    let addr = emu.read_register_u64("RSP").unwrap() - 8;
    let ram = emu.state.ram_space();
    emu.state.write_space(ram, addr, &[0u8; 8]).unwrap();
    emu.run().expect("run");
    assert_eq!(emu.inst_count, 1, "ran the store");
    let got = emu.state.read_space(ram, addr, bytes).unwrap();
    let mut b = [0u8; 8];
    b[..bytes].copy_from_slice(&got);
    u64::from_le_bytes(b)
}

/// x87 `FIST`/`FISTP`/`FISTTP` lower to a raw `FLOAT_TRUNC` of the ten-byte
/// register, so they follow the guest's out-of-range rule at the memory
/// operand's width: the integer indefinite (Intel SDM Vol. 2A, FIST/FISTP and
/// FISTTP). They used to keep the low bytes of an `i64` saturation, so 3e9
/// stored as `0xB2D05E00`.
#[test]
fn x87_integer_stores_write_the_integer_indefinite_out_of_range() {
    // (opcode, modrm, bytes, name)
    let fisttp = [
        (0xdf, 0x4c, 2, "fisttp m16"),
        (0xdb, 0x4c, 4, "fisttp m32"),
        (0xdd, 0x4c, 8, "fisttp m64"),
    ];
    let fistp = [
        (0xdf, 0x5c, 2, "fistp m16"),
        (0xdb, 0x5c, 4, "fistp m32"),
        (0xdf, 0x7c, 8, "fistp m64"),
    ];
    let fist = [(0xdf, 0x54, 2, "fist m16"), (0xdb, 0x54, 4, "fist m32")];
    let indef = |bytes: usize| 1u64 << (bytes * 8 - 1);
    let fits = |v: f64, bytes: usize| v.is_finite() && v.abs() < (1u128 << (bytes * 8 - 1)) as f64;
    let mask = |bytes: usize| {
        if bytes == 8 {
            u64::MAX
        } else {
            (1u64 << (bytes * 8)) - 1
        }
    };
    for (v, trunc) in [
        (3e9, 3_000_000_000i64),
        (-3e9, -3_000_000_000),
        (40000.0, 40000),
        (-40000.0, -40000),
        (2.9, 2),
        (-2.9, -2),
        (9.3e18, 0),
        (f64::NAN, 0),
        (f64::INFINITY, 0),
        (f64::NEG_INFINITY, 0),
    ] {
        for (op, modrm, bytes, name) in fisttp {
            let want = if fits(v, bytes) {
                (trunc as u64) & mask(bytes)
            } else {
                indef(bytes)
            };
            assert_eq!(x87_integer_store(op, modrm, v, bytes), want, "{name} {v:e}");
        }
        // FIST/FISTP round to nearest first: only the in-range value differs.
        let nearest = v.round() as i64;
        for (op, modrm, bytes, name) in fistp.iter().chain(fist.iter()).copied() {
            let want = if fits(v.round(), bytes) {
                (nearest as u64) & mask(bytes)
            } else {
                indef(bytes)
            };
            assert_eq!(x87_integer_store(op, modrm, v, bytes), want, "{name} {v:e}");
        }
    }
}

/// On ARM:LE:32:v7 the signed `vcvt.s32.f32` and `vcvt.s32.f16` are the
/// `ARMneon.sinc` constructors (the `ARMv8.sinc` ones are not built). They
/// saturate and give 0 for a NaN (F6.1.61), including an f16 infinity.
#[test]
fn arm32_v7_signed_vcvt_saturates_per_the_manual() {
    const V7: &str = "ARM:LE:32:v7";
    let (s32_f32, s32_f16) = (0xeebd_0ae0, 0xeebd_09e0);
    for (bits, want) in [
        (3e9f32.to_bits(), 0x7fff_ffffu32),
        ((-3e9f32).to_bits(), 0x8000_0000),
        (f32::NAN.to_bits(), 0),
        (f32::INFINITY.to_bits(), 0x7fff_ffff),
        (f32::NEG_INFINITY.to_bits(), 0x8000_0000),
        ((-1.5f32).to_bits(), 0xffff_ffff),
        (2147483520.0f32.to_bits(), 0x7fff_ff80),
    ] {
        assert_eq!(
            arm32_vcvt(V7, s32_f32, u64::from(bits)),
            want,
            "vcvt.s32.f32 {:#x}",
            bits
        );
    }
    // binary16: 65504 is the largest finite value.
    for (bits, want) in [
        (0x7bffu64, 65504u32),
        (0xfbff, (-65504i32) as u32),
        (0x7c00, 0x7fff_ffff),
        (0xfc00, 0x8000_0000),
        (0x7e00, 0),
        (0xbe00, 0xffff_ffff), // -1.5
    ] {
        assert_eq!(
            arm32_vcvt(V7, s32_f16, bits),
            want,
            "vcvt.s32.f16 {bits:#x}"
        );
    }
}

/// One big-endian PowerPC instruction: `f2` holds `src`, the result is `f1`.
fn ppc_fcti(language: &str, arch: ArchInfo, insn: u32, src: f64) -> u64 {
    let mut emu = one_insn_machine(
        language,
        arch,
        insn.to_be_bytes(),
        0x6000_0000u32.to_be_bytes(),
    );
    emu.write_register_u64("f2", src.to_bits()).unwrap();
    emu.run().expect("run");
    assert_eq!(emu.inst_count, 1, "ran the fcti");
    emu.read_register_u64("f1").unwrap()
}

/// Power ISA `fctiw[z]`/`fctid[z]`: out of range saturates and a NaN gives the
/// most negative value, in the constructor itself (the arch rule is the
/// default `SaturateI64Mask`, which would give a NaN 0).
///
/// Rounding-sensitive rows (-2.9) are asserted for the round-toward-zero forms
/// only: `fctiw`/`fctid` round per FPSCR[RN] (nearest, -3, by default on
/// hardware) and the constructors truncate, a known deviation (README).
#[test]
fn ppc_fcti_saturates_and_a_nan_is_the_most_negative_value() {
    let d32 = "PowerPC:BE:32:default";
    let d64 = "PowerPC:BE:64:default";
    // fctiw f1,f2 ; fctiwz f1,f2 ; fctid f1,f2 ; fctidz f1,f2
    let (fctiw, fctiwz, fctid, fctidz) = (0xfc20_101cu32, 0xfc20_101e, 0xfc20_165c, 0xfc20_165e);
    for (v, w, dword, rounding_sensitive) in [
        (3e9, 0x7fff_ffffu32, 3_000_000_000u64, false),
        (-3e9, 0x8000_0000, (-3_000_000_000i64) as u64, false),
        (f64::NAN, 0x8000_0000, 0x8000_0000_0000_0000, false),
        (f64::INFINITY, 0x7fff_ffff, 0x7fff_ffff_ffff_ffff, false),
        (f64::NEG_INFINITY, 0x8000_0000, 0x8000_0000_0000_0000, false),
        (2147483648.0, 0x7fff_ffff, 2147483648, false),
        (-2147483648.0, 0x8000_0000, (-2147483648i64) as u64, false),
        (-2.9, 0xffff_fffe, (-2i64) as u64, true),
        (9.3e18, 0x7fff_ffff, 0x7fff_ffff_ffff_ffff, false),
        (-9.3e18, 0x8000_0000, 0x8000_0000_0000_0000, false),
    ] {
        for (insn, name, rounds) in [(fctiw, "fctiw", true), (fctiwz, "fctiwz", false)] {
            if rounds && rounding_sensitive {
                continue;
            }
            let got = ppc_fcti(d32, ArchInfo::ppc32(), insn, v) as u32;
            assert_eq!(got, w, "{name} {v:e}");
        }
        for (insn, name, rounds) in [(fctid, "fctid", true), (fctidz, "fctidz", false)] {
            if rounds && rounding_sensitive {
                continue;
            }
            let got = ppc_fcti(d64, ArchInfo::ppc64(), insn, v);
            assert_eq!(got, dword, "{name} {v:e}");
        }
    }
}

/// One e500 SPE instruction with `rB = b`; the result is `rD`.
fn e500_convert(insn: u32, b: u64) -> u64 {
    e500_convert_for_endian(insn, b, false)
}

fn e500_convert_for_endian(insn: u32, b: u64, big_endian: bool) -> u64 {
    let (language, code, padding) = if big_endian {
        (
            "PowerPC:BE:32:e500",
            insn.to_be_bytes(),
            0x6000_0000u32.to_be_bytes(),
        )
    } else {
        (
            "PowerPC:LE:32:e500",
            insn.to_le_bytes(),
            0x6000_0000u32.to_le_bytes(),
        )
    };
    let mut emu = one_insn_machine(language, ArchInfo::ppc32(), code, padding);
    assert_eq!(emu.state.spaces_layout.big_endian, big_endian);
    // efdctsiz r5,r4 / efdctui r5,r4 (binutils e500.d) read r4, write r5;
    // evfsctsiz r1,r2 reads r2, writes r1.
    let (src, dst) = if insn == 0x1020_129a {
        ("r2", "r1")
    } else {
        ("r4", "r5")
    };
    emu.write_register_u64(src, b).unwrap();
    emu.run().expect("run");
    assert_eq!(emu.inst_count, 1);
    emu.read_register_u64(dst).unwrap()
}

/// The e500 SPE conversion shares the raw `FLOAT_TRUNC` with the PowerPC
/// ones above, and its constructor clips with an unsigned compare: a NaN comes
/// out as 0 and an over-large value as 0x7FFFFFFF. A NaN-gives-minimum arch
/// rule would turn the NaN into 0x7FFFFFFF. The NaN-is-0 behaviour is pinned
/// as it was before the rule existed; it is not re-derived from the e500 SPE
/// PEM.
#[test]
fn e500_efdctsiz_a_nan_is_zero() {
    let insn = 0x10a0_22fau32; // efdctsiz r5,r4
    for (v, want) in [
        (f64::NAN, 0u64),
        (3e9, 0x7fff_ffff),
        (-3e9, 0x8000_0000),
        (2.9, 2),
    ] {
        assert_eq!(
            e500_convert(insn, v.to_bits()) & 0xffff_ffff,
            want,
            "efdctsiz {v:e}"
        );
    }
}

/// Direct P-code probe: the same low lane is at different byte offsets
/// in the LE and BE backing storage.
#[test]
fn unique_low_word_uses_the_guest_byte_order() {
    let pattern = 0x1234_5678_7fff_ffffu64;
    for big_endian in [false, true] {
        let mut state = MachineState::new();
        state.spaces_layout.big_endian = big_endian;
        let wide = slot(0x100, 8);
        run(
            &mut state,
            PcodeOpcode::Copy,
            &[constant(pattern, 8)],
            &wide,
        );
        let low = slot(wide.offset + if big_endian { 4 } else { 0 }, 4);
        let zero_extended = slot(0x200, 8);
        run(&mut state, PcodeOpcode::IntZExt, &[low], &zero_extended);
        let bytes: [u8; 8] = state
            .read_space(zero_extended.space_id, zero_extended.offset, 8)
            .unwrap()
            .try_into()
            .unwrap();
        let value = if big_endian {
            u64::from_be_bytes(bytes)
        } else {
            u64::from_le_bytes(bytes)
        };
        assert_eq!(value, 0x7fff_ffff, "big_endian={big_endian}");
    }
}

/// #2010: the low half of an eight-byte unique lies at +4 on BE,
/// not at its base. Both languages must return the clipped low word.
#[test]
fn e500_big_endian_efdctsiz_reads_the_low_unique_word() {
    let insn = 0x10a0_22fau32;
    for (value, expected) in [
        (f64::NAN, 0u64),
        (3e9, 0x7fff_ffff),
        (-3e9, 0x8000_0000),
        (2.9, 2),
        (-2.9, 0xffff_fffe),
    ] {
        assert_eq!(
            e500_convert_for_endian(insn, value.to_bits(), true) & 0xffff_ffff,
            expected,
            "PowerPC:BE:32:e500 efdctsiz {value:e}"
        );
    }
}

/// The SPE unsigned and vector conversions clip a value into range and then a
/// four-byte `trunc` has to keep its low bits: the value is already
/// in `[0, 2^32 - 1]`, but not in `i32`. Clamping `FLOAT_TRUNC` at the output
/// width gave `efdctui 3e9` 0x7FFFFFFF and `evfsctsiz -3e9` 0x80000001
/// (the third arch rule to break an SPE lift). The expected values are what
/// the evaluator produced before the per-arch rule; 3e9 and -3e9 are also what
/// the integer conversion of those values is (3000000000 = 0xB2D05E00, and
/// -3e9 saturates to the signed minimum), the NaN row is pinned, not derived
/// from the PEM.
#[test]
fn e500_unsigned_and_vector_conversions_keep_their_own_clip() {
    let efdctui = 0x10a0_22f4u32; // efdctui r5,r4
    for (v, want) in [
        (3e9, 0xb2d0_5e00u64),
        (4294967295.0, 0xffff_ffff),
        (5e9, 0xffff_ffff),
        (f64::NAN, 0xffff_ffff),
        (2.9, 3), // rounds first (`trunc(round(x))`)
    ] {
        assert_eq!(
            e500_convert(efdctui, v.to_bits()) & 0xffff_ffff,
            want,
            "efdctui {v:e}"
        );
    }
    // evfsctsiz r1,r2: two single-precision lanes, low word then high word.
    let evfsctsiz = 0x1020_129au32;
    let lanes = |lo: f32, hi: f32| u64::from(hi.to_bits()) << 32 | u64::from(lo.to_bits());
    for (lo, hi, want_lo, want_hi) in [
        (3e9f32, -1.5f32, 0x7fff_ffffu64, 0xffff_ffffu64),
        (-3e9, 2.9, 0x8000_0000, 2),
        (-1.5, 3e9, 0xffff_ffff, 0x7fff_ffff),
    ] {
        let got = e500_convert(evfsctsiz, lanes(lo, hi));
        assert_eq!(got & 0xffff_ffff, want_lo, "evfsctsiz low {lo:e}");
        assert_eq!(got >> 32, want_hi, "evfsctsiz high {hi:e}");
    }
}

#[test]
fn x86_scalar_conversions_use_mxcsr_rounding_and_sticky_status() {
    // CVTSI2SS of 2^24+1 and CVTSD2SS of 1+2^-24 are exact halfway cases.
    for (rc, integer, narrow) in [
        (0u64, 0x4b80_0000, 0x3f80_0000),
        (1, 0x4b80_0000, 0x3f80_0000),
        (2, 0x4b80_0001, 0x3f80_0001),
        (3, 0x4b80_0000, 0x3f80_0000),
    ] {
        let initial = (0x1f80 | (rc << 13)) | 4;
        let mut emu = setup_machine(
            X64_FIXTURE,
            &[0xf3, 0x0f, 0x2a, 0xc0],
            &[0x90],
            1,
        );
        emu.write_register_u64("MXCSR", initial).unwrap();
        emu.write_register_u64("EAX", (1 << 24) + 1).unwrap();
        write_xmm_lanes(&mut emu, "XMM0", [0, 11, 22, 33]);
        emu.run().expect("cvtsi2ss");
        assert_eq!(read_xmm_lanes(&mut emu, "XMM0"), [integer, 11, 22, 33]);
        assert_eq!(emu.read_register_u64("MXCSR").unwrap(), initial | 0x20);

        let mut emu = setup_machine(
            X64_FIXTURE,
            &[0xf2, 0x0f, 0x5a, 0xc1],
            &[0x90],
            1,
        );
        emu.write_register_u64("MXCSR", initial).unwrap();
        emu.write_register_u64("XMM1_Qa", 0x3ff0_0000_1000_0000).unwrap();
        write_xmm_lanes(&mut emu, "XMM0", [0, 11, 22, 33]);
        emu.run().expect("cvtsd2ss");
        assert_eq!(read_xmm_lanes(&mut emu, "XMM0"), [narrow, 11, 22, 33]);
        assert_eq!(emu.read_register_u64("MXCSR").unwrap(), initial | 0x20);
    }
}

#[test]
fn aarch64_generic_conversions_use_fpcr_and_fpsr() {
    // SCVTF H5,W0: 2049 is halfway between two adjacent half values.
    // FCVT H4,D3: 1 + 2^-11 is the analogous halfway point.
    for (rc, integer, narrow) in [(0u64, 0x6800, 0x3c00), (1, 0x6801, 0x3c01)] {
        let mut emu = aarch64_machine(&[0x1ee2_0005, 0x1e63_c064]);
        emu.write_register_u64("FPCR", rc << 22).unwrap();
        emu.write_register_u64("FPSR", 1 << 27).unwrap();
        emu.write_register_u64("w0", 2049).unwrap();
        emu.write_register_u64("d3", 0x3ff0_0200_0000_0000).unwrap();
        emu.run().expect("scvtf/fcvt");
        assert_eq!(emu.read_register_u64("h5").unwrap(), integer);
        assert_eq!(emu.read_register_u64("h4").unwrap(), narrow);
        assert_eq!(emu.read_register_u64("FPSR").unwrap(), (1 << 27) | (1 << 4));
    }
}
