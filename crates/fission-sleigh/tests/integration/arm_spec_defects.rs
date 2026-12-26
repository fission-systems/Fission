//! A32 NEON and VFP shifts and conversions the spec lifted to the wrong operation, lifted again
//! after `scripts/sleigh/apply_arm_neon_shift_vcvt.py` (see the change log in `specs/README.md`).
//! The expected operation of each instruction is the Arm ARM's (VQSHL and VQRSHL saturate, VCVT
//! between floating-point and fixed-point, VSHR). Encodings are from
//! `llvm-mc -triple=armv8.2a-none-eabi`; `fission-emulator`'s `arm_neon_semantics` checks the
//! saturating results against qemu-arm.

use std::collections::BTreeMap;

use fission_core::architecture::BinaryLoadSpec;
use fission_pcode_ir::space::is_unique_space_id;
use fission_pcode_ir::{PcodeOp, PcodeOpcode, Varnode};
use fission_sleigh::runtime::{userop_map_for_load_spec, RuntimeSleighFrontend};

const LANGUAGES: [&str; 2] = ["ARM:LE:32:v7", "ARM:LE:32:v8"];

struct Lifter {
    frontend: RuntimeSleighFrontend,
    userops: BTreeMap<u32, String>,
}

/// The user operations of one lifted instruction: name and constant arguments (`None` for an
/// operand that is not a constant).
type Calls = Vec<(String, Vec<Option<u64>>)>;

impl Lifter {
    fn new(language: &str) -> Self {
        let spec = BinaryLoadSpec::new("ELF", 0, language, "default", "unit-test");
        Self {
            frontend: RuntimeSleighFrontend::new_for_language(language).expect("ARM frontend"),
            userops: userop_map_for_load_spec(&spec).expect("userops"),
        }
    }

    fn lift(&self, word: u32) -> Vec<PcodeOp> {
        let mut window = word.to_le_bytes().to_vec();
        window.extend_from_slice(&[0u8; 12]);
        self.frontend
            .decode_and_lift_with_len(&window, 0x1000)
            .unwrap_or_else(|err| panic!("lift {word:#010x}: {err:#}"))
            .0
    }

    /// Lifts the T32 encoding of an A32 Advanced SIMD data-processing word (`1111001U` becomes
    /// `111U1111`), halfword by halfword.
    fn lift_thumb(&self, word: u32) -> Vec<PcodeOp> {
        let top = if word & (1 << 24) == 0 { 0xef } else { 0xff };
        let thumb = (word & 0x00ff_ffff) | (top << 24);
        let mut window = ((thumb >> 16) as u16).to_le_bytes().to_vec();
        window.extend_from_slice(&(thumb as u16).to_le_bytes());
        window.extend_from_slice(&[0u8; 12]);
        self.frontend
            .decode_and_lift_with_context_override(
                &window,
                0x1000,
                self.frontend.low_bit_code_mode_override(),
            )
            .unwrap_or_else(|err| panic!("lift T32 of {word:#010x}: {err:#}"))
            .0
    }

    /// The user operations, with a constant an operand holds through a `Copy` folded in.
    fn calls(&self, word: u32) -> Calls {
        let ops = self.lift(word);
        let mut copies = BTreeMap::new();
        let mut calls = Vec::new();
        for op in &ops {
            if op.opcode == PcodeOpcode::Copy && op.inputs[0].is_constant {
                let out = op.output.as_ref().expect("copy output");
                copies.insert((out.space_id, out.offset), op.inputs[0].offset);
            }
            if op.opcode != PcodeOpcode::CallOther {
                continue;
            }
            let id = u32::try_from(op.inputs[0].offset).expect("userop id");
            let args = op.inputs[1..]
                .iter()
                .map(|v| {
                    if v.is_constant {
                        Some(v.offset)
                    } else {
                        copies.get(&(v.space_id, v.offset)).copied()
                    }
                })
                .collect();
            calls.push((self.userops[&id].clone(), args));
        }
        calls
    }
}

/// `FPToFixed(fp, M, N, fbits, unsigned, rounding)` / `FixedToFP(..)`: name, M, N, fbits,
/// unsigned.
fn assert_conversion(lifter: &Lifter, word: u32, asm: &str, name: &str, m: u64, n: u64, u: u64) {
    let calls = lifter.calls(word);
    let found = calls.iter().any(|(op, args)| {
        op == name && args.len() == 6 && args[1..5] == [Some(m), Some(n), Some(3), Some(u)]
    });
    assert!(
        found,
        "{asm}: expected {name}(x, {m}, {n}, 3, {u}), got {calls:x?}"
    );
}

#[test]
fn vector_half_precision_fixed_point_vcvt_keeps_its_lane_size() {
    // (word, asm, userop, unsigned)
    let cases = [
        (0xf2bd_0d11, "vcvt.s16.f16 d0, d1, #3", "FPToFixed", 0),
        (0xf3bd_0d11, "vcvt.u16.f16 d0, d1, #3", "FPToFixed", 1),
        (0xf2bd_0c11, "vcvt.f16.s16 d0, d1, #3", "FixedToFP", 0),
        (0xf3bd_0c11, "vcvt.f16.u16 d0, d1, #3", "FixedToFP", 1),
        (0xf2bd_0d52, "vcvt.s16.f16 q0, q1, #3", "FPToFixed", 0),
        (0xf3bd_0d52, "vcvt.u16.f16 q0, q1, #3", "FPToFixed", 1),
        (0xf2bd_0c52, "vcvt.f16.s16 q0, q1, #3", "FixedToFP", 0),
        (0xf3bd_0c52, "vcvt.f16.u16 q0, q1, #3", "FixedToFP", 1),
    ];
    for language in LANGUAGES {
        let lifter = Lifter::new(language);
        for (word, asm, name, unsigned) in cases {
            assert_conversion(&lifter, word, asm, name, 16, 16, unsigned);
        }
    }
}

#[test]
fn vfp_half_precision_fixed_point_vcvt_names_both_sizes() {
    // (word, asm, userop, M, N, unsigned): VFP, one value in an S register
    let cases = [
        (
            0xeebe_0966,
            "vcvt.s16.f16 s0, s0, #3",
            "FPToFixed",
            16,
            16,
            0,
        ),
        (
            0xeebf_0966,
            "vcvt.u16.f16 s0, s0, #3",
            "FPToFixed",
            16,
            16,
            1,
        ),
        (
            0xeebe_09ee,
            "vcvt.s32.f16 s0, s0, #3",
            "FPToFixed",
            16,
            32,
            0,
        ),
        (
            0xeebf_09ee,
            "vcvt.u32.f16 s0, s0, #3",
            "FPToFixed",
            16,
            32,
            1,
        ),
        (
            0xeeba_0966,
            "vcvt.f16.s16 s0, s0, #3",
            "FixedToFP",
            16,
            16,
            0,
        ),
        (
            0xeebb_0966,
            "vcvt.f16.u16 s0, s0, #3",
            "FixedToFP",
            16,
            16,
            1,
        ),
        (
            0xeeba_09ee,
            "vcvt.f16.s32 s0, s0, #3",
            "FixedToFP",
            32,
            16,
            0,
        ),
        (
            0xeebb_09ee,
            "vcvt.f16.u32 s0, s0, #3",
            "FixedToFP",
            32,
            16,
            1,
        ),
    ];
    for language in LANGUAGES {
        let lifter = Lifter::new(language);
        for (word, asm, name, m, n, unsigned) in cases {
            assert_conversion(&lifter, word, asm, name, m, n, unsigned);
        }
    }
}

#[test]
fn vfp_unsigned_fixed_point_converts_to_floating_point() {
    let cases = [
        (0xeebb_0a66, "vcvt.f32.u16 s0, s0, #3"),
        (0xeebb_0aee, "vcvt.f32.u32 s0, s0, #3"),
        (0xeebb_0b66, "vcvt.f64.u16 d0, d0, #3"),
        (0xeebb_0bee, "vcvt.f64.u32 d0, d0, #3"),
    ];
    for language in LANGUAGES {
        let lifter = Lifter::new(language);
        for (word, asm) in cases {
            let names: Vec<String> = lifter.calls(word).into_iter().map(|c| c.0).collect();
            assert_eq!(names, ["VectorUnsignedFixedToFloat"], "{language} {asm}");
        }
    }
}

#[test]
fn vshr_of_a_q_register_by_32_bit_lanes_is_a_shift_not_a_conversion() {
    let cases = [
        (0xf2a0_0052, "vshr.s32 q0, q1, #32"),
        (0xf3bd_0052, "vshr.u32 q0, q1, #3"),
    ];
    for language in LANGUAGES {
        let lifter = Lifter::new(language);
        for (word, asm) in cases {
            let names: Vec<String> = lifter.calls(word).into_iter().map(|c| c.0).collect();
            assert_eq!(names, ["VectorShiftRight"], "{language} {asm}");
        }
    }
}

/// A saturating shift is not the plain shift of the same operands: it used to be, to the operation.
#[test]
fn saturating_shifts_are_distinct_from_plain_shifts() {
    for language in LANGUAGES {
        let lifter = Lifter::new(language);
        for (plain, saturating, asm) in [
            (0xf202_0401, 0xf202_0411, "vqshl.s8 d0,d1,d2"),
            (0xf304_0442, 0xf304_0452, "vqshl.u8 q0,q1,q2"),
            (0xf212_0501, 0xf212_0511, "vqrshl.s16 d0,d1,d2"),
            (0xf2a3_0511, 0xf2a3_0711, "vqshl.s32 d0,d1,#3"),
            (0xf2a3_0511, 0xf3a3_0711, "vqshl.u32 d0,d1,#3"),
            (0xf2a3_0511, 0xf3a3_0611, "vqshlu.s32 d0,d1,#3"),
        ] {
            let saturates = lifter
                .calls(saturating)
                .iter()
                .any(|(name, _)| name.starts_with("lane_sat_"));
            assert!(
                saturates,
                "{language} {asm} does not saturate: {:?}",
                lifter.lift(saturating)
            );
            assert_ne!(
                format!("{:?}", lifter.lift(plain)),
                format!("{:?}", lifter.lift(saturating)),
                "{language} {asm} lifts as the plain shift"
            );
        }
    }
}

/// VQSHL, VQRSHL and VQSHLU, register and immediate, of every lane size.
fn saturating_shift_words() -> Vec<u32> {
    let mut words = Vec::new();
    for u in [0, 1] {
        for q in [0, 1] {
            // d0, d2, d4 or q0, q1, q2
            for opcode in [4, 5] {
                for size in 0..4 {
                    words.push(0xf204_0012 | u << 24 | size << 20 | opcode << 8 | q << 6);
                }
            }
            // A left shift by 3 of every lane size: VQSHL (opcode 7), and VQSHLU (6, U = 1)
            for (long, imm6) in [(0, 11), (0, 19), (0, 35), (1, 3)] {
                for opcode in [7, 6] {
                    if opcode == 7 || u == 1 {
                        words.push(
                            0xf280_0012 | u << 24 | imm6 << 16 | opcode << 8 | long << 7 | q << 6,
                        );
                    }
                }
            }
        }
    }
    words
}

/// An op without what the address and the temporaries it was given decide.
fn shape(ops: &[PcodeOp]) -> String {
    let mut temporaries = BTreeMap::new();
    let mut operand = |v: &Varnode| {
        if is_unique_space_id(v.space_id) {
            let next = temporaries.len();
            format!(
                "t{}:{}",
                temporaries.entry(v.offset).or_insert(next),
                v.size
            )
        } else {
            format!("{}:{:x}:{}", v.space_id, v.offset, v.size)
        }
    };
    ops.iter()
        .map(|op| {
            let out = op.output.as_ref().map(&mut operand);
            let inputs: Vec<_> = op.inputs.iter().map(&mut operand).collect();
            format!("{:?} {out:?} {inputs:?}\n", op.opcode)
        })
        .collect()
}

#[test]
fn t32_saturating_shifts_lift_like_their_a32_encodings() {
    for language in LANGUAGES {
        let lifter = Lifter::new(language);
        for word in saturating_shift_words() {
            assert_eq!(
                shape(&lifter.lift(word)),
                shape(&lifter.lift_thumb(word)),
                "{language} {word:#010x}"
            );
        }
    }
}
