//! The userop calls of AArch64 Advanced SIMD lifts: which userop, which
//! operands, which destination.
//!
//! A userop has no p-code body, so its operand list is the only record of
//! what the instruction reads. Each expectation below is the instruction's
//! operation in the Arm ARM (C7.2): an accumulating form reads `Vd`, the
//! lane size is the arrangement's, a by-element form passes the whole
//! element (a 4-byte group for the dot products, a complex pair for FCMLA),
//! and a saturating narrow reads `Vn`, not `Vd`.

use std::collections::{BTreeMap, HashMap};

use fission_core::architecture::BinaryLoadSpec;
use fission_pcode_ir::{PcodeOp, PcodeOpcode, Varnode};
use fission_sleigh::runtime::{
    register_map_for_load_spec, userop_map_for_load_spec, RuntimeSleighFrontend,
};

const LANGUAGE: &str = "AARCH64:LE:64:v8A";

struct Aarch64 {
    frontend: RuntimeSleighFrontend,
    registers: BTreeMap<(u64, u64, u32), String>,
    userops: BTreeMap<u32, String>,
}

impl Aarch64 {
    fn new() -> Self {
        let spec = BinaryLoadSpec::new("ELF", 0, LANGUAGE, "gcc", "unit-test");
        let by_name: HashMap<String, (u64, u64, u32)> =
            register_map_for_load_spec(&spec).expect("register map");
        let mut registers = BTreeMap::new();
        for (name, location) in by_name {
            let view = name.starts_with(['b', 'h', 's', 'd', 'q'])
                && name[1..].chars().all(|c| c.is_ascii_digit());
            if view {
                registers.insert(location, name);
            }
        }
        Self {
            frontend: RuntimeSleighFrontend::new_for_language(LANGUAGE).expect(LANGUAGE),
            registers,
            userops: userop_map_for_load_spec(&spec).expect("userop map"),
        }
    }

    /// The `CALLOTHER` ops of one instruction, one line each.
    fn calls(&self, word: u32) -> Vec<String> {
        let mut bytes = word.to_le_bytes().to_vec();
        bytes.resize(16, 0);
        let (ops, len) = self
            .frontend
            .decode_and_lift_with_len(&bytes, 0x1000)
            .unwrap_or_else(|e| panic!("{word:#010x}: does not lift: {e:#}"));
        assert_eq!(len, 4, "{word:#010x}");
        let mut temporaries: Vec<(u64, u64, u32)> = Vec::new();
        ops.iter()
            .filter(|op| op.opcode == PcodeOpcode::CallOther)
            .map(|op| self.render(op, &mut temporaries))
            .collect()
    }

    fn render(&self, op: &PcodeOp, temporaries: &mut Vec<(u64, u64, u32)>) -> String {
        let id = u32::try_from(op.inputs[0].offset).expect("userop id");
        let name = self.userops.get(&id).expect("userop name");
        let mut operand = |v: &Varnode| {
            if v.is_constant {
                return v.offset.to_string();
            }
            let location = (v.space_id, v.offset, v.size);
            if let Some(register) = self.registers.get(&location) {
                return register.clone();
            }
            let index = temporaries
                .iter()
                .position(|t| *t == location)
                .unwrap_or_else(|| {
                    temporaries.push(location);
                    temporaries.len() - 1
                });
            format!("t{index}:{}", v.size)
        };
        let output = op.output.as_ref().map(&mut operand).unwrap_or_default();
        let arguments: Vec<String> = op.inputs[1..].iter().map(&mut operand).collect();
        format!("{output} = {name}({})", arguments.join(", "))
    }
}

/// Every mismatch at once, so one run shows each defective constructor.
fn check(cases: &[(u32, &str, &[&str])]) {
    let aarch64 = Aarch64::new();
    let wrong: Vec<String> = cases
        .iter()
        .filter_map(|&(word, text, expected)| {
            let actual = aarch64.calls(word);
            (actual != expected).then(|| format!("{text}: {actual:?}, want {expected:?}"))
        })
        .collect();
    assert!(
        wrong.is_empty(),
        "{} of {} lifts are wrong:\n  {}",
        wrong.len(),
        cases.len(),
        wrong.join("\n  ")
    );
}

#[test]
fn dot_products_read_the_accumulator_and_index_a_four_byte_group() {
    check(&[
        (
            0x0e82_9420,
            "sdot v0.2s, v1.8b, v2.8b",
            &["d0 = NEON_sdot(d0, d1, d2, 1)"],
        ),
        (
            0x4fa2_e020,
            "sdot v0.4s, v1.16b, v2.4b[1]",
            &[
                "t0:4 = SIMD_PIECE(q2, 1)",
                "q0 = NEON_sdot(q0, q1, t0:4, 1)",
            ],
        ),
        (
            0x2e82_9420,
            "udot v0.2s, v1.8b, v2.8b",
            &["d0 = NEON_udot(d0, d1, d2, 1)"],
        ),
        (
            0x6fa2_e820,
            "udot v0.4s, v1.16b, v2.4b[3]",
            &[
                "t0:4 = SIMD_PIECE(q2, 3)",
                "q0 = NEON_udot(q0, q1, t0:4, 1)",
            ],
        ),
        (
            0x0f22_f020,
            "sudot v0.2s, v1.8b, v2.4b[1]",
            &["t0:4 = SIMD_PIECE(q2, 1)", "d0 = NEON_sudot(d0, d1, t0:4)"],
        ),
        (
            0x4f02_f820,
            "sudot v0.4s, v1.16b, v2.4b[2]",
            &["t0:4 = SIMD_PIECE(q2, 2)", "q0 = NEON_sudot(q0, q1, t0:4)"],
        ),
        (
            0x0fa2_f020,
            "usdot v0.2s, v1.8b, v2.4b[1]",
            &["t0:4 = SIMD_PIECE(q2, 1)", "d0 = NEON_usdot(d0, d1, t0:4)"],
        ),
        (
            0x4fa2_f820,
            "usdot v0.4s, v1.16b, v2.4b[3]",
            &["t0:4 = SIMD_PIECE(q2, 3)", "q0 = NEON_usdot(q0, q1, t0:4)"],
        ),
        (
            0x0e82_9c20,
            "usdot v0.2s, v1.8b, v2.8b",
            &["d0 = NEON_usdot(d0, d1, d2)"],
        ),
        (
            0x2e42_fc20,
            "bfdot v0.2s, v1.4h, v2.4h",
            &["d0 = NEON_bfdot(d0, d1, d2)"],
        ),
        (
            0x6e42_fc20,
            "bfdot v0.4s, v1.8h, v2.8h",
            &["q0 = NEON_bfdot(q0, q1, q2)"],
        ),
        (
            0x0f62_f020,
            "bfdot v0.2s, v1.4h, v2.2h[1]",
            &["t0:4 = SIMD_PIECE(q2, 1)", "d0 = NEON_bfdot(d0, d1, t0:4)"],
        ),
        (
            0x4f62_f820,
            "bfdot v0.4s, v1.8h, v2.2h[3]",
            &["t0:4 = SIMD_PIECE(q2, 3)", "q0 = NEON_bfdot(q0, q1, t0:4)"],
        ),
    ]);
}

#[test]
fn fcmla_reads_the_accumulator_with_the_arrangement_lane_size() {
    check(&[
        (
            0x2e82_cc20,
            "fcmla v0.2s, v1.2s, v2.2s, #90",
            &["d0 = NEON_fcmla(d0, d1, d2, 90, 4)"],
        ),
        (
            0x2e42_c420,
            "fcmla v0.4h, v1.4h, v2.4h, #0",
            &["d0 = NEON_fcmla(d0, d1, d2, 0, 2)"],
        ),
        (
            0x6e42_c420,
            "fcmla v0.8h, v1.8h, v2.8h, #0",
            &["q0 = NEON_fcmla(q0, q1, q2, 0, 2)"],
        ),
        (
            0x6ec2_c420,
            "fcmla v0.2d, v1.2d, v2.2d, #0",
            &["q0 = NEON_fcmla(q0, q1, q2, 0, 8)"],
        ),
        (
            0x2f62_3020,
            "fcmla v0.4h, v1.4h, v2.h[1], #90",
            &[
                "t0:4 = SIMD_PIECE(q2, 1)",
                "d0 = NEON_fcmla(d0, d1, t0:4, 90, 2)",
            ],
        ),
        (
            0x6f62_3820,
            "fcmla v0.8h, v1.8h, v2.h[3], #90",
            &[
                "t0:4 = SIMD_PIECE(q2, 3)",
                "q0 = NEON_fcmla(q0, q1, t0:4, 90, 2)",
            ],
        ),
        (
            0x6f82_3820,
            "fcmla v0.4s, v1.4s, v2.s[1], #90",
            &[
                "t0:8 = SIMD_PIECE(q2, 1)",
                "q0 = NEON_fcmla(q0, q1, t0:8, 90, 4)",
            ],
        ),
    ]);
}

#[test]
fn narrowing_shifts_call_the_right_half_and_read_the_source() {
    check(&[
        (
            0x6f0d_9c20,
            "uqrshrn2 v0.16b, v1.8h, #3",
            &["q0 = NEON_uqrshrn2(q0, q1, 3, 2)"],
        ),
        (
            0x6f1d_9c20,
            "uqrshrn2 v0.8h, v1.4s, #3",
            &["q0 = NEON_uqrshrn2(q0, q1, 3, 4)"],
        ),
        (
            0x6f3d_9c20,
            "uqrshrn2 v0.4s, v1.2d, #3",
            &["q0 = NEON_uqrshrn2(q0, q1, 3, 8)"],
        ),
        (
            0x0f0d_9c20,
            "sqrshrn v0.8b, v1.8h, #3",
            &["d0 = NEON_sqrshrn(d0, q1, 3, 2)"],
        ),
        (
            0x5f0d_9420,
            "sqshrn b0, h1, #3",
            &["b0 = NEON_sqshrn(b0, h1, 3)"],
        ),
        (
            0x5f1d_9420,
            "sqshrn h0, s1, #3",
            &["h0 = NEON_sqshrn(h0, s1, 3)"],
        ),
        (
            0x5f3d_9420,
            "sqshrn s0, d1, #3",
            &["s0 = NEON_sqshrn(s0, d1, 3)"],
        ),
        (
            0x7f0d_8420,
            "sqshrun b0, h1, #3",
            &["b0 = NEON_sqshrun(b0, h1, 3)"],
        ),
        (
            0x7f1d_8420,
            "sqshrun h0, s1, #3",
            &["h0 = NEON_sqshrun(h0, s1, 3)"],
        ),
        (
            0x7f3d_8420,
            "sqshrun s0, d1, #3",
            &["s0 = NEON_sqshrun(s0, d1, 3)"],
        ),
        (0x7f7d_2420, "urshr d0, d1, #3", &["d0 = NEON_urshr(d1, 3)"]),
    ]);
}

#[test]
fn pairwise_halving_and_reciprocal_step_forms_call_their_own_operation() {
    check(&[
        (
            0x4e22_a420,
            "smaxp v0.16b, v1.16b, v2.16b",
            &["q0 = NEON_smaxp(q1, q2, 1)"],
        ),
        (
            0x4e22_1420,
            "srhadd v0.16b, v1.16b, v2.16b",
            &["q0 = NEON_srhadd(q1, q2, 1)"],
        ),
        (
            0x0e22_1420,
            "srhadd v0.8b, v1.8b, v2.8b",
            &["d0 = NEON_srhadd(d1, d2, 1)"],
        ),
        (
            0x2ea2_1420,
            "urhadd v0.2s, v1.2s, v2.2s",
            &["d0 = NEON_urhadd(d1, d2, 4)"],
        ),
        (
            0x5ec2_3c20,
            "frsqrts h0, h1, h2",
            &["h0 = NEON_frsqrts(h1, h2)"],
        ),
        (0x7e70_f820, "fmaxp d0, v1.2d", &["d0 = NEON_fmaxp(q1, 8)"]),
    ]);
}

/// A scalar `SQABS` is p-code; a vector one is one operation on the whole
/// arrangement, because the decompiler does not put lane writes back together
/// (Arm ARM C7.2 SQABS).
#[test]
fn saturating_abs_is_pcode_for_a_scalar_and_one_operation_for_a_vector() {
    check(&[
        (0x5e20_7820, "sqabs b0, b1", &[]),
        (0x5e60_7820, "sqabs h0, h1", &[]),
        (0x5ea0_7820, "sqabs s0, s1", &[]),
        (0x5ee0_7820, "sqabs d0, d1", &[]),
        (
            0x0e20_7820,
            "sqabs v0.8b, v1.8b",
            &["d0 = NEON_sqabs(d1, 1)"],
        ),
        (
            0x4e20_7820,
            "sqabs v0.16b, v1.16b",
            &["q0 = NEON_sqabs(q1, 1)"],
        ),
        (
            0x0e60_7820,
            "sqabs v0.4h, v1.4h",
            &["d0 = NEON_sqabs(d1, 2)"],
        ),
        (
            0x4e60_7820,
            "sqabs v0.8h, v1.8h",
            &["q0 = NEON_sqabs(q1, 2)"],
        ),
        (
            0x0ea0_7820,
            "sqabs v0.2s, v1.2s",
            &["d0 = NEON_sqabs(d1, 4)"],
        ),
        (
            0x4ea0_7820,
            "sqabs v0.4s, v1.4s",
            &["q0 = NEON_sqabs(q1, 4)"],
        ),
        (
            0x4ee0_7820,
            "sqabs v0.2d, v1.2d",
            &["q0 = NEON_sqabs(q1, 8)"],
        ),
    ]);
}

/// The operands of `SCVTF`/`UCVTF` from a SIMD&FP source: the source, the
/// `fbits` of a fixed-point form (`.4H` and `.8H` included) and the lane size
/// of a vector form. The signed scalar integer forms are `INT2FLOAT`, like
/// the general-register ones (Arm ARM C7.2 SCVTF, UCVTF).
#[test]
fn conversions_from_a_vector_register_pass_their_shift_and_lane_size() {
    check(&[
        (0x5e21_d820, "scvtf s0, s1", &[]),
        (0x5e61_d820, "scvtf d0, d1", &[]),
        (0x5e79_d820, "scvtf h0, h1", &[]),
        (0x7e21_d820, "ucvtf s0, s1", &["s0 = NEON_ucvtf(s1)"]),
        (0x7e61_d820, "ucvtf d0, d1", &["d0 = NEON_ucvtf(d1)"]),
        (0x7e79_d820, "ucvtf h0, h1", &["h0 = NEON_ucvtf(h1)"]),
        (
            0x0e21_d820,
            "scvtf v0.2s, v1.2s",
            &["d0 = NEON_scvtf(d1, 4)"],
        ),
        (
            0x4e21_d820,
            "scvtf v0.4s, v1.4s",
            &["q0 = NEON_scvtf(q1, 4)"],
        ),
        (
            0x4e61_d820,
            "scvtf v0.2d, v1.2d",
            &["q0 = NEON_scvtf(q1, 8)"],
        ),
        (
            0x0e79_d820,
            "scvtf v0.4h, v1.4h",
            &["d0 = NEON_scvtf(d1, 2)"],
        ),
        (
            0x4e79_d820,
            "scvtf v0.8h, v1.8h",
            &["q0 = NEON_scvtf(q1, 2)"],
        ),
        (
            0x2e21_d820,
            "ucvtf v0.2s, v1.2s",
            &["d0 = NEON_ucvtf(d1, 4)"],
        ),
        (
            0x6e21_d820,
            "ucvtf v0.4s, v1.4s",
            &["q0 = NEON_ucvtf(q1, 4)"],
        ),
        (
            0x6e61_d820,
            "ucvtf v0.2d, v1.2d",
            &["q0 = NEON_ucvtf(q1, 8)"],
        ),
        (
            0x2e79_d820,
            "ucvtf v0.4h, v1.4h",
            &["d0 = NEON_ucvtf(d1, 2)"],
        ),
        (
            0x6e79_d820,
            "ucvtf v0.8h, v1.8h",
            &["q0 = NEON_ucvtf(q1, 2)"],
        ),
        (
            0x5f20_e420,
            "scvtf s0, s1, #32",
            &["s0 = NEON_scvtf(s1, 32)"],
        ),
        (0x5f7f_e420, "scvtf d0, d1, #1", &["d0 = NEON_scvtf(d1, 1)"]),
        (0x5f1d_e420, "scvtf h0, h1, #3", &["h0 = NEON_scvtf(h1, 3)"]),
        (0x7f3d_e420, "ucvtf s0, s1, #3", &["s0 = NEON_ucvtf(s1, 3)"]),
        (
            0x7f40_e420,
            "ucvtf d0, d1, #64",
            &["d0 = NEON_ucvtf(d1, 64)"],
        ),
        (
            0x7f10_e420,
            "ucvtf h0, h1, #16",
            &["h0 = NEON_ucvtf(h1, 16)"],
        ),
        (
            0x4f3d_e420,
            "scvtf v0.4s, v1.4s, #3",
            &["q0 = NEON_scvtf(q1, 3, 4)"],
        ),
        (
            0x4f40_e420,
            "scvtf v0.2d, v1.2d, #64",
            &["q0 = NEON_scvtf(q1, 64, 8)"],
        ),
        (
            0x0f1d_e420,
            "scvtf v0.4h, v1.4h, #3",
            &["d0 = NEON_scvtf(d1, 3, 2)"],
        ),
        (
            0x4f1f_e420,
            "scvtf v0.8h, v1.8h, #1",
            &["q0 = NEON_scvtf(q1, 1, 2)"],
        ),
        (
            0x2f3d_e420,
            "ucvtf v0.2s, v1.2s, #3",
            &["d0 = NEON_ucvtf(d1, 3, 4)"],
        ),
        (
            0x6f7d_e420,
            "ucvtf v0.2d, v1.2d, #3",
            &["q0 = NEON_ucvtf(q1, 3, 8)"],
        ),
        (
            0x2f1d_e420,
            "ucvtf v0.4h, v1.4h, #3",
            &["d0 = NEON_ucvtf(d1, 3, 2)"],
        ),
        (
            0x6f10_e420,
            "ucvtf v0.8h, v1.8h, #16",
            &["q0 = NEON_ucvtf(q1, 16, 2)"],
        ),
    ]);
}
