//! AArch64: register tables, curated instructions and host-safety filters.
//!
//! No masks: for every instruction here the Arm Architecture Reference Manual
//! for A-profile (DDI 0487, cited as "Arm ARM") defines all result bits and
//! NZCV in its pseudocode. Cumulative FPSR exception flags are not compared
//! (see `docs/CI_RELEASE_GATES.md`).

use crate::fission::{FissionMachine, Lifted, touches_registers};
use crate::model::{BUF_LEN, CpuState, Isa, Mask, int_value, vec_value};
use crate::native::buf_addr;
use crate::rng::Rng;
use crate::{Curated, Target};

pub static ISA: Isa = Isa {
    name: "aarch64",
    gpr: &[
        "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13",
        "x14", "x15", "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26",
        "x27", "x28", "x29", "x30", "sp",
    ],
    flags: &["NG", "ZR", "CY", "OV"],
    vec: &[
        "q0", "q1", "q2", "q3", "q4", "q5", "q6", "q7", "q8", "q9", "q10", "q11", "q12", "q13",
        "q14", "q15", "q16", "q17", "q18", "q19", "q20", "q21", "q22", "q23", "q24", "q25", "q26",
        "q27", "q28", "q29", "q30", "q31",
    ],
    control: ("fpcr", 0),
    status: Some("fpsr"),
    // macOS reserves x18 for the platform and may zero it at any context
    // switch, so its native value is not the instruction's.
    ignored_gprs: if cfg!(target_os = "macos") {
        1 << 18
    } else {
        0
    },
};

pub static TARGET: Target = Target {
    isa: &ISA,
    fixture: "aarch64_control_flow.elf",
    curated,
    state,
    random_insn,
    skip,
    repeats,
    mask,
    extra,
    directed_prefix,
    directed_late_prefix: None,
    directed_len: 4,
};

/// Bytes before a root-table pattern for the constructor-directed search:
/// AArch64 has no prefixes.
fn directed_prefix(_next: &mut dyn FnMut() -> u64) -> Vec<u8> {
    Vec::new()
}

const SP: usize = 31;
const X1: usize = 1;

/// Hand-picked instructions, assembled with `llvm-mc -triple=aarch64`.
/// Memory operands use x1 (or sp), which the curated states point into the buffer.
const CURATED: &[(&str, &[u8])] = &[
    ("adds x0, x1, x2", &[0x20, 0x00, 0x02, 0xab]),
    ("adds w0, w1, w2", &[0x20, 0x00, 0x02, 0x2b]),
    ("subs x0, x1, x2", &[0x20, 0x00, 0x02, 0xeb]),
    ("subs w0, w1, w2", &[0x20, 0x00, 0x02, 0x6b]),
    ("adcs x0, x1, x2", &[0x20, 0x00, 0x02, 0xba]),
    ("adcs w0, w1, w2", &[0x20, 0x00, 0x02, 0x3a]),
    ("sbcs x0, x1, x2", &[0x20, 0x00, 0x02, 0xfa]),
    ("sbcs w0, w1, w2", &[0x20, 0x00, 0x02, 0x7a]),
    ("adc x0, x1, x2", &[0x20, 0x00, 0x02, 0x9a]),
    ("sbc w0, w1, w2", &[0x20, 0x00, 0x02, 0x5a]),
    ("ands x0, x1, x2", &[0x20, 0x00, 0x02, 0xea]),
    ("ands w0, w1, #0xff", &[0x20, 0x1c, 0x00, 0x72]),
    ("bics x0, x1, x2", &[0x20, 0x00, 0x22, 0xea]),
    ("cmp x1, x2", &[0x3f, 0x00, 0x02, 0xeb]),
    ("cmn w1, w2", &[0x3f, 0x00, 0x02, 0x2b]),
    ("tst x1, #0x8000000000000000", &[0x3f, 0x00, 0x41, 0xf2]),
    ("negs x0, x1", &[0xe0, 0x03, 0x01, 0xeb]),
    ("ngcs w0, w1", &[0xe0, 0x03, 0x01, 0x7a]),
    ("add x0, x1, x2, lsl #3", &[0x20, 0x0c, 0x02, 0x8b]),
    ("sub w0, w1, w2, asr #5", &[0x20, 0x14, 0x82, 0x4b]),
    ("add x0, x1, w2, sxtw #2", &[0x20, 0xc8, 0x22, 0x8b]),
    ("adds x0, x1, #4095", &[0x20, 0xfc, 0x3f, 0xb1]),
    ("subs w0, w1, #1, lsl #12", &[0x20, 0x04, 0x40, 0x71]),
    ("add x0, sp, #16", &[0xe0, 0x43, 0x00, 0x91]),
    ("madd x0, x1, x2, x3", &[0x20, 0x0c, 0x02, 0x9b]),
    ("msub w0, w1, w2, w3", &[0x20, 0x8c, 0x02, 0x1b]),
    ("smulh x0, x1, x2", &[0x20, 0x7c, 0x42, 0x9b]),
    ("umulh x0, x1, x2", &[0x20, 0x7c, 0xc2, 0x9b]),
    ("smull x0, w1, w2", &[0x20, 0x7c, 0x22, 0x9b]),
    ("umaddl x0, w1, w2, x3", &[0x20, 0x0c, 0xa2, 0x9b]),
    ("sdiv x0, x1, x2", &[0x20, 0x0c, 0xc2, 0x9a]),
    ("sdiv w0, w1, w2", &[0x20, 0x0c, 0xc2, 0x1a]),
    ("udiv x0, x1, x2", &[0x20, 0x08, 0xc2, 0x9a]),
    ("udiv w0, w1, w2", &[0x20, 0x08, 0xc2, 0x1a]),
    ("lsl x0, x1, x2", &[0x20, 0x20, 0xc2, 0x9a]),
    ("lsr w0, w1, w2", &[0x20, 0x24, 0xc2, 0x1a]),
    ("asr x0, x1, x2", &[0x20, 0x28, 0xc2, 0x9a]),
    ("ror w0, w1, w2", &[0x20, 0x2c, 0xc2, 0x1a]),
    ("lsl x0, x1, #7", &[0x20, 0xe0, 0x79, 0xd3]),
    ("asr w0, w1, #31", &[0x20, 0x7c, 0x1f, 0x13]),
    ("extr x0, x1, x2, #13", &[0x20, 0x34, 0xc2, 0x93]),
    ("clz x0, x1", &[0x20, 0x10, 0xc0, 0xda]),
    ("clz w0, w1", &[0x20, 0x10, 0xc0, 0x5a]),
    ("cls x0, x1", &[0x20, 0x14, 0xc0, 0xda]),
    ("rbit w0, w1", &[0x20, 0x00, 0xc0, 0x5a]),
    ("rev x0, x1", &[0x20, 0x0c, 0xc0, 0xda]),
    ("rev16 w0, w1", &[0x20, 0x04, 0xc0, 0x5a]),
    ("rev32 x0, x1", &[0x20, 0x08, 0xc0, 0xda]),
    ("ubfx x0, x1, #5, #10", &[0x20, 0x38, 0x45, 0xd3]),
    ("sbfx w0, w1, #3, #7", &[0x20, 0x24, 0x03, 0x13]),
    ("bfi x0, x1, #8, #16", &[0x20, 0x3c, 0x78, 0xb3]),
    ("bfxil w0, w1, #4, #9", &[0x20, 0x30, 0x04, 0x33]),
    ("ubfiz x0, x1, #3, #20", &[0x20, 0x4c, 0x7d, 0xd3]),
    ("sxtb x0, w1", &[0x20, 0x1c, 0x40, 0x93]),
    ("sxth w0, w1", &[0x20, 0x3c, 0x00, 0x13]),
    ("sxtw x0, w1", &[0x20, 0x7c, 0x40, 0x93]),
    ("uxtb w0, w1", &[0x20, 0x1c, 0x00, 0x53]),
    ("movk x0, #0xbeef, lsl #16", &[0xe0, 0xdd, 0xb7, 0xf2]),
    ("movn w0, #5", &[0xa0, 0x00, 0x80, 0x12]),
    ("orn x0, x1, x2", &[0x20, 0x00, 0x22, 0xaa]),
    ("eon w0, w1, w2", &[0x20, 0x00, 0x22, 0x4a]),
    ("eor x0, x1, #0xff00ff00ff00ff00", &[0x20, 0x9c, 0x08, 0xd2]),
    ("csel x0, x1, x2, eq", &[0x20, 0x00, 0x82, 0x9a]),
    ("csel w0, w1, w2, ne", &[0x20, 0x10, 0x82, 0x1a]),
    ("csel x0, x1, x2, lt", &[0x20, 0xb0, 0x82, 0x9a]),
    ("csel x0, x1, x2, hi", &[0x20, 0x80, 0x82, 0x9a]),
    ("csel x0, x1, x2, ge", &[0x20, 0xa0, 0x82, 0x9a]),
    ("csel x0, x1, x2, ls", &[0x20, 0x90, 0x82, 0x9a]),
    ("csinc x0, x1, x2, eq", &[0x20, 0x04, 0x82, 0x9a]),
    ("csinc w0, w1, w2, lo", &[0x20, 0x34, 0x82, 0x1a]),
    ("csinv x0, x1, x2, gt", &[0x20, 0xc0, 0x82, 0xda]),
    ("csneg w0, w1, w2, le", &[0x20, 0xd4, 0x82, 0x5a]),
    ("cset x0, mi", &[0xe0, 0x57, 0x9f, 0x9a]),
    ("csetm w0, vs", &[0xe0, 0x73, 0x9f, 0x5a]),
    ("cinc x0, x1, pl", &[0x20, 0x44, 0x81, 0x9a]),
    ("ccmp x1, x2, #4, ne", &[0x24, 0x10, 0x42, 0xfa]),
    ("ccmn w1, #5, #2, eq", &[0x22, 0x08, 0x45, 0x3a]),
    ("ccmp x1, #31, #15, lt", &[0x2f, 0xb8, 0x5f, 0xfa]),
    ("ldr x0, [x1]", &[0x20, 0x00, 0x40, 0xf9]),
    ("ldr w0, [x1, #8]", &[0x20, 0x08, 0x40, 0xb9]),
    ("ldrb w0, [x1, #3]", &[0x20, 0x0c, 0x40, 0x39]),
    ("ldrsb x0, [x1]", &[0x20, 0x00, 0x80, 0x39]),
    ("ldrsh w0, [x1, #2]", &[0x20, 0x04, 0xc0, 0x79]),
    ("ldrsw x0, [x1, #4]", &[0x20, 0x04, 0x80, 0xb9]),
    ("ldaddb w2, w3, [x1]", &[0x23, 0x00, 0x22, 0x38]),
    ("ldclrh w2, w3, [x1]", &[0x23, 0x10, 0x22, 0x78]),
    ("ldsetah w2, w3, [x1]", &[0x23, 0x30, 0xa2, 0x78]),
    ("ldsminab w2, w3, [x1]", &[0x23, 0x50, 0xa2, 0x38]),
    ("ldumaxlh w2, w3, [x1]", &[0x23, 0x60, 0x62, 0x78]),
    ("lduminb w2, w3, [x1]", &[0x23, 0x70, 0x22, 0x38]),
    ("ldadd w2, w3, [x1]", &[0x23, 0x00, 0x22, 0xb8]),
    ("swp w2, w3, [x1]", &[0x23, 0x80, 0x22, 0xb8]),
    ("ld2 {v1.4h, v2.4h}, [x1]", &[0x21, 0x84, 0x40, 0x0c]),
    ("ld3 {v1.8b, v2.8b, v3.8b}, [x1]", &[0x21, 0x40, 0x40, 0x0c]),
    (
        "ld3r {v1.1d, v2.1d, v3.1d}, [x1]",
        &[0x21, 0xec, 0x40, 0x0d],
    ),
    (
        "ld4 {v1.2s, v2.2s, v3.2s, v4.2s}, [x1]",
        &[0x21, 0x08, 0x40, 0x0c],
    ),
    ("ldlarb w3, [x1]", &[0x23, 0x7c, 0xdf, 0x08]),
    ("ldtrsh w0, [x1, #8]", &[0x20, 0x88, 0xc0, 0x78]),
    ("swpab w2, w3, [x1]", &[0x23, 0x80, 0xa2, 0x38]),
    ("ldsmaxalb w2, w3, [x1]", &[0x23, 0x40, 0xe2, 0x38]),
    ("ldlar w3, [x1]", &[0x23, 0x7c, 0xdf, 0x88]),
    ("ldtrsb w0, [x1, #8]", &[0x20, 0x88, 0xc0, 0x38]),
    ("ld1 {v1.4h, v2.4h}, [x1]", &[0x21, 0xa4, 0x40, 0x0c]),
    ("ld1r {v3.4h}, [x1]", &[0x23, 0xc4, 0x40, 0x0d]),
    // W-form results of CAS, CASP and LDAPR zero bits 63:32 (#1067).
    ("casb w2, w3, [x1]", &[0x23, 0x7c, 0xa2, 0x08]),
    ("cash w2, w3, [x1]", &[0x23, 0x7c, 0xa2, 0x48]),
    ("cas w2, w3, [x1]", &[0x23, 0x7c, 0xa2, 0x88]),
    ("casal w2, w3, [x1]", &[0x23, 0xfc, 0xe2, 0x88]),
    ("casp w2, w3, w4, w5, [x1]", &[0x24, 0x7c, 0x22, 0x08]),
    ("casp x2, x3, x4, x5, [x1]", &[0x24, 0x7c, 0x22, 0x48]),
    // A pair that ends in XZR (Rs = 30): X[31] reads as zero and its writeback is dropped.
    ("casp x30, xzr, x2, x3, [x1]", &[0x22, 0x7c, 0x3e, 0x48]),
    ("casp w30, wzr, w2, w3, [x1]", &[0x22, 0x7c, 0x3e, 0x08]),
    ("ldapr w3, [x1]", &[0x23, 0xc0, 0xbf, 0xb8]),
    // MTE tag instructions: the lift keeps the allocation tag, the CPU does not (#1474).
    ("addg x8, x9, #0x60, #0xa", &[0x28, 0x29, 0x86, 0x91]),
    ("subg x10, x14, #0xa0, #0x8", &[0xca, 0x21, 0x8a, 0xd1]),
    ("ldg x28, [x16, #-0xc40]", &[0x1c, 0xc2, 0x73, 0xd9]),
    ("ldaprb w3, [x1]", &[0x23, 0xc0, 0xbf, 0x38]),
    ("ldaprh w3, [x1]", &[0x23, 0xc0, 0xbf, 0x78]),
    ("sqrdmulh v0.4h, v1.4h, v2.h[7]", &[0x20, 0xd8, 0x72, 0x0f]),
    ("srsra v0.4h, v1.4h, #1", &[0x20, 0x34, 0x1f, 0x0f]),
    ("sqdmlal v0.2d, v1.2s, v2.s[3]", &[0x20, 0x38, 0xa2, 0x0f]),
    ("suqadd v0.8b, v1.8b", &[0x20, 0x38, 0x20, 0x0e]),
    ("fcvtzu v0.4s, v1.4s", &[0x20, 0xb8, 0xa1, 0x6e]),
    ("fcvtnu v0.2d, v1.2d", &[0x20, 0xa8, 0x61, 0x6e]),
    ("fcvtas v0.2s, v1.2s", &[0x20, 0xc8, 0x21, 0x0e]),
    ("fcvtpu d0, d1", &[0x20, 0xa8, 0xe1, 0x7e]),
    ("fcvtzs w0, s1, #31", &[0x20, 0x84, 0x18, 0x1e]),
    ("fcvtzu w0, d1, #4", &[0x20, 0xf0, 0x59, 0x1e]),
    ("fcvtzu x0, d1, #64", &[0x20, 0x00, 0x59, 0x9e]),
    ("fcvtzu s0, s1, #3", &[0x20, 0xfc, 0x3d, 0x7f]),
    ("fcvtzu d0, d1, #40", &[0x20, 0xfc, 0x58, 0x7f]),
    ("fcvtzs h0, h1, #5", &[0x20, 0xfc, 0x1b, 0x5f]),
    ("fcvtzs s0, s1, #3", &[0x20, 0xfc, 0x3d, 0x5f]),
    ("fcvtzs d0, d1, #40", &[0x20, 0xfc, 0x58, 0x5f]),
    ("sqneg v0.4s, v1.4s", &[0x20, 0x78, 0xa0, 0x6e]),
    ("sqneg d0, d1", &[0x20, 0x78, 0xe0, 0x7e]),
    ("sqdmull v0.4s, v1.4h, v2.h[3]", &[0x20, 0xb0, 0x72, 0x0f]),
    ("sqdmull d0, s1, s2", &[0x20, 0xd0, 0xa2, 0x5e]),
    ("sqdmlsl d0, s1, s2", &[0x20, 0xb0, 0xa2, 0x5e]),
    ("sqdmlal2 v0.2d, v1.4s, v2.4s", &[0x20, 0x90, 0xa2, 0x4e]),
    ("sqdmulh v0.4s, v1.4s, v2.s[1]", &[0x20, 0xc0, 0xa2, 0x4f]),
    ("sqdmulh h0, h1, v2.h[5]", &[0x20, 0xc8, 0x52, 0x5f]),
    ("ursra v0.2d, v1.2d, #64", &[0x20, 0x34, 0x40, 0x6f]),
    ("srsra d0, d1, #64", &[0x20, 0x34, 0x40, 0x5f]),
    ("ursra v0.16b, v1.16b, #8", &[0x20, 0x34, 0x08, 0x6f]),
    ("suqadd d0, d1", &[0x20, 0x38, 0xe0, 0x5e]),
    ("suqadd v0.4s, v1.4s", &[0x20, 0x38, 0xa0, 0x4e]),
    ("frint32z s0, s1", &[0x20, 0x40, 0x28, 0x1e]),
    ("frint32x s0, s1", &[0x20, 0xc0, 0x28, 0x1e]),
    ("frint64z d0, d1", &[0x20, 0x40, 0x69, 0x1e]),
    ("frint64z s0, s1", &[0x20, 0x40, 0x29, 0x1e]),
    // Widening half-precision multiply-adds and half-precision fixed-point converts.
    ("fmlal2 v0.2s, v1.2h, v2.2h", &[0x20, 0xcc, 0x22, 0x2e]),
    ("fmlsl2 v0.2s, v1.2h, v2.2h", &[0x20, 0xcc, 0xa2, 0x2e]),
    ("fmlal2 v0.4s, v1.4h, v2.4h", &[0x20, 0xcc, 0x22, 0x6e]),
    ("fmlsl2 v0.4s, v1.4h, v2.4h", &[0x20, 0xcc, 0xa2, 0x6e]),
    ("faddp v0.4h, v1.4h, v2.4h", &[0x20, 0x14, 0x42, 0x2e]),
    ("fmlal v0.4s, v1.4h, v2.h[3]", &[0x20, 0x00, 0xb2, 0x4f]),
    ("fmlsl v0.4s, v1.4h, v2.h[3]", &[0x20, 0x40, 0xb2, 0x4f]),
    ("scvtf h0, x1, #53", &[0x20, 0x2c, 0xc2, 0x9e]),
    ("ucvtf h0, w1, #16", &[0x20, 0xc0, 0xc3, 0x1e]),
    ("ldlarh w6, [x1]", &[0x26, 0x54, 0xde, 0x48]),
    ("ldrsb w0, [x1]", &[0x20, 0x00, 0xc0, 0x39]),
    ("ldrsb w0, [x1, #5]", &[0x20, 0x14, 0xc0, 0x39]),
    ("ldrsh x0, [x1]", &[0x20, 0x00, 0x80, 0x79]),
    ("ldursh w0, [x1, #-3]", &[0x20, 0xd0, 0xdf, 0x78]),
    ("ldursb w0, [x1, #-1]", &[0x20, 0xf0, 0xdf, 0x38]),
    ("ldrsh w0, [x1, x2]", &[0x20, 0x68, 0xe2, 0x78]),
    ("str x0, [x1, #16]", &[0x20, 0x08, 0x00, 0xf9]),
    ("strb w0, [x1]", &[0x20, 0x00, 0x00, 0x39]),
    ("strh w0, [x1, #6]", &[0x20, 0x0c, 0x00, 0x79]),
    ("ldp x0, x2, [x1]", &[0x20, 0x08, 0x40, 0xa9]),
    ("stp w0, w2, [x1, #8]", &[0x20, 0x08, 0x01, 0x29]),
    ("ldr x0, [x1, #8]!", &[0x20, 0x8c, 0x40, 0xf8]),
    ("ldr x0, [x1], #8", &[0x20, 0x84, 0x40, 0xf8]),
    ("ldur x0, [x1, #-3]", &[0x20, 0xd0, 0x5f, 0xf8]),
    ("ldr q0, [x1]", &[0x20, 0x00, 0xc0, 0x3d]),
    ("str d0, [x1, #8]", &[0x20, 0x04, 0x00, 0xfd]),
    ("ldr s0, [x1, #4]", &[0x20, 0x04, 0x40, 0xbd]),
    ("ldr x0, [sp, #16]", &[0xe0, 0x0b, 0x40, 0xf9]),
    ("str x0, [sp, #-16]!", &[0xe0, 0x0f, 0x1f, 0xf8]),
    ("ldr x0, [x1, x2, lsl #3]", &[0x20, 0x78, 0x62, 0xf8]),
    ("fcvtzs x0, d1", &[0x20, 0x00, 0x78, 0x9e]),
    ("fcvtzs w0, s1", &[0x20, 0x00, 0x38, 0x1e]),
    ("fcvtzu x0, d1", &[0x20, 0x00, 0x79, 0x9e]),
    ("fcvtzu w0, s1", &[0x20, 0x00, 0x39, 0x1e]),
    ("fcvtas x0, d1", &[0x20, 0x00, 0x64, 0x9e]),
    ("fcvtas w0, s1", &[0x20, 0x00, 0x24, 0x1e]),
    ("fcvtau w0, d1", &[0x20, 0x00, 0x65, 0x1e]),
    ("fcvtau x0, s1", &[0x20, 0x00, 0x25, 0x9e]),
    ("fcvtms x0, d1", &[0x20, 0x00, 0x70, 0x9e]),
    ("fcvtms w0, s1", &[0x20, 0x00, 0x30, 0x1e]),
    ("fcvtmu x0, d1", &[0x20, 0x00, 0x71, 0x9e]),
    ("fcvtmu w0, s1", &[0x20, 0x00, 0x31, 0x1e]),
    ("fcvtns x0, d1", &[0x20, 0x00, 0x60, 0x9e]),
    ("fcvtns w0, s1", &[0x20, 0x00, 0x20, 0x1e]),
    ("fcvtnu x0, d1", &[0x20, 0x00, 0x61, 0x9e]),
    ("fcvtnu w0, s1", &[0x20, 0x00, 0x21, 0x1e]),
    ("fcvtps x0, d1", &[0x20, 0x00, 0x68, 0x9e]),
    ("fcvtps w0, s1", &[0x20, 0x00, 0x28, 0x1e]),
    ("fcvtpu x0, d1", &[0x20, 0x00, 0x69, 0x9e]),
    ("fcvtpu w0, s1", &[0x20, 0x00, 0x29, 0x1e]),
    ("fcvtzs x0, d1, #8", &[0x20, 0xe0, 0x58, 0x9e]),
    ("fcvtzs v0.4s, v1.4s", &[0x20, 0xb8, 0xa1, 0x4e]),
    ("fcvtns v0.2d, v1.2d", &[0x20, 0xa8, 0x61, 0x4e]),
    ("fcvtms v0.4s, v1.4s", &[0x20, 0xb8, 0x21, 0x4e]),
    ("fcvtau v0.4s, v1.4s", &[0x20, 0xc8, 0x21, 0x6e]),
    ("frinta d0, d1", &[0x20, 0x40, 0x66, 0x1e]),
    ("frinti d0, d1", &[0x20, 0xc0, 0x67, 0x1e]),
    ("frintm d0, d1", &[0x20, 0x40, 0x65, 0x1e]),
    ("frintn d0, d1", &[0x20, 0x40, 0x64, 0x1e]),
    ("frintp d0, d1", &[0x20, 0xc0, 0x64, 0x1e]),
    ("frintx d0, d1", &[0x20, 0x40, 0x67, 0x1e]),
    ("frintz d0, d1", &[0x20, 0xc0, 0x65, 0x1e]),
    ("frinta s0, s1", &[0x20, 0x40, 0x26, 0x1e]),
    ("frinti s0, s1", &[0x20, 0xc0, 0x27, 0x1e]),
    ("frintm s0, s1", &[0x20, 0x40, 0x25, 0x1e]),
    ("frintn s0, s1", &[0x20, 0x40, 0x24, 0x1e]),
    ("frintp s0, s1", &[0x20, 0xc0, 0x24, 0x1e]),
    ("frintx s0, s1", &[0x20, 0x40, 0x27, 0x1e]),
    ("frintz s0, s1", &[0x20, 0xc0, 0x25, 0x1e]),
    ("frintm v0.4s, v1.4s", &[0x20, 0x98, 0x21, 0x4e]),
    ("frintn v0.2d, v1.2d", &[0x20, 0x88, 0x61, 0x4e]),
    ("frintp v0.4s, v1.4s", &[0x20, 0x88, 0xa1, 0x4e]),
    ("frinta v0.2d, v1.2d", &[0x20, 0x88, 0x61, 0x6e]),
    ("scvtf d0, x1", &[0x20, 0x00, 0x62, 0x9e]),
    ("scvtf s0, w1", &[0x20, 0x00, 0x22, 0x1e]),
    ("scvtf d0, w1", &[0x20, 0x00, 0x62, 0x1e]),
    ("scvtf s0, x1", &[0x20, 0x00, 0x22, 0x9e]),
    ("ucvtf d0, x1", &[0x20, 0x00, 0x63, 0x9e]),
    ("ucvtf s0, w1", &[0x20, 0x00, 0x23, 0x1e]),
    ("ucvtf d0, w1", &[0x20, 0x00, 0x63, 0x1e]),
    ("ucvtf s0, x1", &[0x20, 0x00, 0x23, 0x9e]),
    ("scvtf d0, x1, #4", &[0x20, 0xf0, 0x42, 0x9e]),
    ("scvtf v0.4s, v1.4s", &[0x20, 0xd8, 0x21, 0x4e]),
    ("ucvtf v0.2d, v1.2d", &[0x20, 0xd8, 0x61, 0x6e]),
    ("fadd h0, h1, h2", &[0x20, 0x28, 0xe2, 0x1e]),
    ("fmul h0, h1, h2", &[0x20, 0x08, 0xe2, 0x1e]),
    ("fcvt s0, h1", &[0x20, 0x40, 0xe2, 0x1e]),
    ("fcvt h0, d1", &[0x20, 0xc0, 0x63, 0x1e]),
    ("fcvt d0, s1", &[0x20, 0xc0, 0x22, 0x1e]),
    ("fcvt s0, d1", &[0x20, 0x40, 0x62, 0x1e]),
    ("fmin d0, d1, d2", &[0x20, 0x58, 0x62, 0x1e]),
    ("fmax s0, s1, s2", &[0x20, 0x48, 0x22, 0x1e]),
    ("fminnm d0, d1, d2", &[0x20, 0x78, 0x62, 0x1e]),
    ("fmaxnm s0, s1, s2", &[0x20, 0x68, 0x22, 0x1e]),
    // The destination is also an operand: upstream wrote Rd before comparing (#1063).
    ("fmax d0, d1, d0", &[0x20, 0x48, 0x60, 0x1e]),
    ("fmin s2, s1, s2", &[0x22, 0x58, 0x22, 0x1e]),
    ("fmaxnm d0, d1, d0", &[0x20, 0x68, 0x60, 0x1e]),
    ("fminnm s0, s1, s2", &[0x20, 0x78, 0x22, 0x1e]),
    ("fmin v0.4s, v1.4s, v2.4s", &[0x20, 0xf4, 0xa2, 0x4e]),
    ("fmax v0.2d, v1.2d, v2.2d", &[0x20, 0xf4, 0x62, 0x4e]),
    ("fminnm v0.4s, v1.4s, v2.4s", &[0x20, 0xc4, 0xa2, 0x4e]),
    ("fmaxnm v0.2d, v1.2d, v2.2d", &[0x20, 0xc4, 0x62, 0x4e]),
    ("fadd d0, d1, d2", &[0x20, 0x28, 0x62, 0x1e]),
    ("fsub s0, s1, s2", &[0x20, 0x38, 0x22, 0x1e]),
    ("fmul d0, d1, d2", &[0x20, 0x08, 0x62, 0x1e]),
    ("fdiv s0, s1, s2", &[0x20, 0x18, 0x22, 0x1e]),
    ("fdiv d0, d1, d2", &[0x20, 0x18, 0x62, 0x1e]),
    ("fsqrt d0, d1", &[0x20, 0xc0, 0x61, 0x1e]),
    ("fsqrt s0, s1", &[0x20, 0xc0, 0x21, 0x1e]),
    ("fabs d0, d1", &[0x20, 0xc0, 0x60, 0x1e]),
    ("fneg s0, s1", &[0x20, 0x40, 0x21, 0x1e]),
    ("fmadd d0, d1, d2, d3", &[0x20, 0x0c, 0x42, 0x1f]),
    ("fmsub s0, s1, s2, s3", &[0x20, 0x8c, 0x02, 0x1f]),
    ("fnmadd d0, d1, d2, d3", &[0x20, 0x0c, 0x62, 0x1f]),
    ("fnmsub s0, s1, s2, s3", &[0x20, 0x8c, 0x22, 0x1f]),
    ("fmla v0.4s, v1.4s, v2.4s", &[0x20, 0xcc, 0x22, 0x4e]),
    ("fmls v0.2d, v1.2d, v2.2d", &[0x20, 0xcc, 0xe2, 0x4e]),
    ("fmla v0.4h, v1.4h, v2.h[2]", &[0x20, 0x10, 0x22, 0x0f]),
    ("fmls s0, s1, v2.s[3]", &[0x20, 0x58, 0xa2, 0x5f]),
    ("fnmul s0, s1, s2", &[0x20, 0x88, 0x22, 0x1e]),
    ("fabd d0, d1, d2", &[0x20, 0xd4, 0xe2, 0x7e]),
    ("fcmp d0, d1", &[0x00, 0x20, 0x61, 0x1e]),
    ("fcmpe s0, s1", &[0x10, 0x20, 0x21, 0x1e]),
    ("fcmp d0, #0.0", &[0x08, 0x20, 0x60, 0x1e]),
    ("fccmp d0, d1, #4, ne", &[0x04, 0x14, 0x61, 0x1e]),
    ("fcsel d0, d1, d2, gt", &[0x20, 0xcc, 0x62, 0x1e]),
    ("fmov x0, d1", &[0x20, 0x00, 0x66, 0x9e]),
    ("fmov d0, x1", &[0x20, 0x00, 0x67, 0x9e]),
    ("fmov s0, w1", &[0x20, 0x00, 0x27, 0x1e]),
    ("fmov w0, s1", &[0x20, 0x00, 0x26, 0x1e]),
    ("fmov d0, #1.5", &[0x00, 0x10, 0x6f, 0x1e]),
    ("fmov v0.d[1], x1", &[0x20, 0x00, 0xaf, 0x9e]),
    ("fadd v0.4s, v1.4s, v2.4s", &[0x20, 0xd4, 0x22, 0x4e]),
    ("fmul v0.2d, v1.2d, v2.2d", &[0x20, 0xdc, 0x62, 0x6e]),
    ("fsub v0.4s, v1.4s, v2.4s", &[0x20, 0xd4, 0xa2, 0x4e]),
    ("fdiv v0.2d, v1.2d, v2.2d", &[0x20, 0xfc, 0x62, 0x6e]),
    ("fcmeq v0.4s, v1.4s, v2.4s", &[0x20, 0xe4, 0x22, 0x4e]),
    ("fcmgt v0.2d, v1.2d, v2.2d", &[0x20, 0xe4, 0xe2, 0x6e]),
    ("fabs v0.4s, v1.4s", &[0x20, 0xf8, 0xa0, 0x4e]),
    ("add v0.4s, v1.4s, v2.4s", &[0x20, 0x84, 0xa2, 0x4e]),
    ("add v0.16b, v1.16b, v2.16b", &[0x20, 0x84, 0x22, 0x4e]),
    ("sub v0.2d, v1.2d, v2.2d", &[0x20, 0x84, 0xe2, 0x6e]),
    ("mul v0.8h, v1.8h, v2.8h", &[0x20, 0x9c, 0x62, 0x4e]),
    ("mla v0.4s, v1.4s, v2.4s", &[0x20, 0x94, 0xa2, 0x4e]),
    ("and v0.16b, v1.16b, v2.16b", &[0x20, 0x1c, 0x22, 0x4e]),
    ("orr v0.16b, v1.16b, v2.16b", &[0x20, 0x1c, 0xa2, 0x4e]),
    ("eor v0.16b, v1.16b, v2.16b", &[0x20, 0x1c, 0x22, 0x6e]),
    ("bic v0.16b, v1.16b, v2.16b", &[0x20, 0x1c, 0x62, 0x4e]),
    ("bsl v0.16b, v1.16b, v2.16b", &[0x20, 0x1c, 0x62, 0x6e]),
    ("not v0.16b, v1.16b", &[0x20, 0x58, 0x20, 0x6e]),
    ("cmeq v0.4s, v1.4s, v2.4s", &[0x20, 0x8c, 0xa2, 0x6e]),
    ("cmgt v0.8h, v1.8h, v2.8h", &[0x20, 0x34, 0x62, 0x4e]),
    ("cmhi v0.16b, v1.16b, v2.16b", &[0x20, 0x34, 0x22, 0x6e]),
    ("cmge v0.2d, v1.2d, v2.2d", &[0x20, 0x3c, 0xe2, 0x4e]),
    ("cmeq v0.4s, v1.4s, #0", &[0x20, 0x98, 0xa0, 0x4e]),
    ("cmtst v0.8h, v1.8h, v2.8h", &[0x20, 0x8c, 0x62, 0x4e]),
    ("uzp1 v0.4s, v1.4s, v2.4s", &[0x20, 0x18, 0x82, 0x4e]),
    ("uzp2 v0.8h, v1.8h, v2.8h", &[0x20, 0x58, 0x42, 0x4e]),
    ("zip1 v0.8h, v1.8h, v2.8h", &[0x20, 0x38, 0x42, 0x4e]),
    ("zip2 v0.4s, v1.4s, v2.4s", &[0x20, 0x78, 0x82, 0x4e]),
    ("trn1 v0.16b, v1.16b, v2.16b", &[0x20, 0x28, 0x02, 0x4e]),
    ("ext v0.16b, v1.16b, v2.16b, #5", &[0x20, 0x28, 0x02, 0x6e]),
    ("tbl v0.16b, {v1.16b}, v2.16b", &[0x20, 0x00, 0x02, 0x4e]),
    ("dup v0.4s, w1", &[0x20, 0x0c, 0x04, 0x4e]),
    ("dup v0.8h, v1.h[3]", &[0x20, 0x04, 0x0e, 0x4e]),
    ("ins v0.s[1], w1", &[0x20, 0x1c, 0x0c, 0x4e]),
    ("umov w0, v1.h[5]", &[0x20, 0x3c, 0x16, 0x0e]),
    ("smov x0, v1.b[7]", &[0x20, 0x2c, 0x0f, 0x4e]),
    ("addv s0, v1.4s", &[0x20, 0xb8, 0xb1, 0x4e]),
    ("umaxv b0, v1.16b", &[0x20, 0xa8, 0x30, 0x6e]),
    ("sminv h0, v1.8h", &[0x20, 0xa8, 0x71, 0x4e]),
    ("uaddlv h0, v1.16b", &[0x20, 0x38, 0x30, 0x6e]),
    ("addp v0.4s, v1.4s, v2.4s", &[0x20, 0xbc, 0xa2, 0x4e]),
    ("umaxp v0.4s, v1.4s, v2.4s", &[0x20, 0xa4, 0xa2, 0x6e]),
    ("sminp v0.8h, v1.8h, v2.8h", &[0x20, 0xac, 0x62, 0x4e]),
    ("shl v0.4s, v1.4s, #5", &[0x20, 0x54, 0x25, 0x4f]),
    ("ushr v0.2d, v1.2d, #7", &[0x20, 0x04, 0x79, 0x6f]),
    ("sshr v0.8h, v1.8h, #3", &[0x20, 0x04, 0x1d, 0x4f]),
    ("sshl v0.4s, v1.4s, v2.4s", &[0x20, 0x44, 0xa2, 0x4e]),
    ("ushl v0.2d, v1.2d, v2.2d", &[0x20, 0x44, 0xe2, 0x6e]),
    ("urshr v0.4s, v1.4s, #3", &[0x20, 0x24, 0x3d, 0x6f]),
    ("sqadd v0.8h, v1.8h, v2.8h", &[0x20, 0x0c, 0x62, 0x4e]),
    ("uqsub v0.16b, v1.16b, v2.16b", &[0x20, 0x2c, 0x22, 0x6e]),
    ("sqxtn v0.8b, v1.8h", &[0x20, 0x48, 0x21, 0x0e]),
    ("uqxtn v0.4h, v1.4s", &[0x20, 0x48, 0x61, 0x2e]),
    ("xtn v0.2s, v1.2d", &[0x20, 0x28, 0xa1, 0x0e]),
    ("uxtl v0.8h, v1.8b", &[0x20, 0xa4, 0x08, 0x2f]),
    ("sxtl v0.4s, v1.4h", &[0x20, 0xa4, 0x10, 0x0f]),
    ("smull v0.4s, v1.4h, v2.4h", &[0x20, 0xc0, 0x62, 0x0e]),
    ("umull2 v0.2d, v1.4s, v2.4s", &[0x20, 0xc0, 0xa2, 0x6e]),
    ("abs v0.4s, v1.4s", &[0x20, 0xb8, 0xa0, 0x4e]),
    ("neg v0.2d, v1.2d", &[0x20, 0xb8, 0xe0, 0x6e]),
    ("cnt v0.16b, v1.16b", &[0x20, 0x58, 0x20, 0x4e]),
    ("rev64 v0.4s, v1.4s", &[0x20, 0x08, 0xa0, 0x4e]),
    ("movi v0.4s, #0x12", &[0x40, 0x06, 0x00, 0x4f]),
    ("mvni v0.8h, #0x34", &[0x80, 0x86, 0x01, 0x6f]),
    ("uabd v0.16b, v1.16b, v2.16b", &[0x20, 0x74, 0x22, 0x6e]),
    ("saba v0.4s, v1.4s, v2.4s", &[0x20, 0x7c, 0xa2, 0x4e]),
    ("addhn v0.4h, v1.4s, v2.4s", &[0x20, 0x40, 0x62, 0x0e]),
    ("rshrn v0.8b, v1.8h, #3", &[0x20, 0x8c, 0x0d, 0x0f]),
    ("sqrdmulh v0.8h, v1.8h, v2.8h", &[0x20, 0xb4, 0x62, 0x6e]),
    ("ld1 {v0.16b}, [x1]", &[0x20, 0x70, 0x40, 0x4c]),
    ("st1 {v0.4s}, [x1]", &[0x20, 0x78, 0x00, 0x4c]),
    ("ld1r {v0.4s}, [x1]", &[0x20, 0xc8, 0x40, 0x4d]),
    ("ld2 {v0.4s, v1.4s}, [x1]", &[0x20, 0x88, 0x40, 0x4c]),
    ("st2 {v0.8h, v1.8h}, [x1]", &[0x20, 0x84, 0x00, 0x4c]),
    ("ld1 {v0.s}[2], [x1]", &[0x20, 0x80, 0x40, 0x4d]),
    // Vector/phrase fixes #1793, #1796, #1797, #1798, #1799, #1800, #1871.
    ("bif v12.8b, v19.8b, v12.8b", &[0x6c, 0x1e, 0xec, 0x2e]),
    ("bit v7.8b, v24.8b, v2.8b", &[0x07, 0x1f, 0xa2, 0x2e]),
    ("bsl v17.8b, v17.8b, v15.8b", &[0x31, 0x1e, 0x6f, 0x2e]),
    ("sabd v28.4s, v29.4s, v20.4s", &[0xbc, 0x77, 0xb4, 0x4e]),
    ("bfcvt h23, s11", &[0x77, 0x41, 0x63, 0x1e]),
    ("bfcvtn v26.4h, v23.4s", &[0xfa, 0x6a, 0xa1, 0x0e]),
    ("bfcvtn2 v25.8h, v6.4s", &[0xd9, 0x68, 0xa1, 0x4e]),
    ("fcvtxn s7, d1", &[0x27, 0x68, 0x61, 0x7e]),
    ("fcvtxn2 v9.4s, v16.2d", &[0x09, 0x6a, 0x61, 0x6e]),
    ("fjcvtzs w8, d21", &[0xa8, 0x02, 0x7e, 0x1e]),
    ("ucvtf h30, x22, #46", &[0xde, 0x4a, 0xc3, 0x9e]),
    ("fmov v27.4h, #0.2265625", &[0xbb, 0xfd, 0x02, 0x0f]),
    ("fmov w0, h1", &[0x20, 0x00, 0xe6, 0x1e]),
    ("fmov x0, h1", &[0x20, 0x00, 0xe6, 0x9e]),
    ("fmov h0, w1", &[0x20, 0x00, 0xe7, 0x1e]),
    ("fmov h0, x1", &[0x20, 0x00, 0xe7, 0x9e]),
    ("rmif x24, #45, #1", &[0x01, 0x87, 0x16, 0xba]),
];

fn curated() -> Vec<Curated> {
    CURATED
        .iter()
        .map(|(name, bytes)| Curated {
            name: (*name).to_string(),
            bytes: bytes.to_vec(),
        })
        .collect()
}

fn buffer_pointer(rng: &mut Rng, align: u64) -> u64 {
    let off = BUF_LEN as u64 / 4 + rng.below(BUF_LEN as u64 / 2);
    (buf_addr() + off) & !(align - 1)
}

fn state(rng: &mut Rng, curated: Option<&str>) -> CpuState {
    let mut s = CpuState::zeroed();
    for i in 0..31 {
        s.gpr[i] = if rng.chance(30) {
            buffer_pointer(rng, 1)
        } else {
            int_value(rng)
        };
    }
    if ISA.ignored_gprs & (1 << 18) != 0 {
        s.gpr[18] = 0;
    }
    // SP must stay 16-byte aligned to be used as a base (Arm ARM D1.8.2).
    s.gpr[SP] = buffer_pointer(rng, 16);
    for f in 0..4 {
        s.flags[f] = rng.below(2) as u8;
    }
    for v in 0..32 {
        s.vec[v] = vec_value(rng);
    }
    rng.fill(&mut s.buf);
    if let Some(name) = curated {
        s.gpr[X1] = buffer_pointer(rng, 16);
        // A compare-and-swap only stores when the comparison holds, which random
        // registers almost never do: make them match memory half the time.
        if name.starts_with("cas") && rng.chance(50) {
            let off = (s.gpr[X1] - buf_addr()) as usize;
            let word = |at: usize, n: usize| {
                let mut b = [0u8; 8];
                b[..n].copy_from_slice(&s.buf[off + at..off + at + n]);
                u64::from_le_bytes(b)
            };
            let size = match name {
                n if n.starts_with("casp x") => 8,
                n if n.starts_with("casb") => 1,
                n if n.starts_with("cash") => 2,
                _ => 4,
            };
            let first = word(0, size);
            let second = name.starts_with("casp").then(|| word(size, size));
            if name.starts_with("casp x30, xzr") || name.starts_with("casp w30, wzr") {
                // The compare pair is (x30, XZR) / (w30, WZR). Half the matches also zero the
                // second element (compare succeeds, pair stored); the rest leave it random so
                // the second compare fails and memory must stay unchanged.
                s.gpr[30] = first;
                if rng.chance(50) {
                    s.buf[off + size..off + 2 * size].fill(0);
                }
            } else {
                s.gpr[2] = first;
                if let Some(second) = second {
                    s.gpr[3] = second;
                }
            }
        }
        // FPProcessNaNs3 takes a signalling NaN in a source before a quiet NaN
        // addend, which random lanes almost never line up: do it now and then.
        if [
            "fmadd", "fmsub", "fnmadd", "fnmsub", "fmlal", "fmlsl", "fmla ", "fmls ",
        ]
        .iter()
        .any(|m| name.starts_with(m))
            && rng.chance(25)
        {
            signalling_nan_after_quiet_addend(&mut s, name);
        }
        // Rounding instructions get a halfway input half the time: ties are
        // where the rounding modes differ, and a random float is almost never one.
        // Saturating multiplies overflow only for INT_MIN * INT_MIN, and SQNEG
        // only for INT_MIN: fill both sources with INT_MIN lanes now and then.
        if (name.starts_with("sqd") || name.starts_with("sqneg")) && rng.chance(30) {
            let width = rng.pick(&[2usize, 4, 8]);
            for v in [1, 2] {
                for lane in s.vec[v].chunks_mut(width) {
                    lane.fill(0);
                    lane[width - 1] = 0x80;
                }
            }
        }
        if (name.starts_with("frint") || name.starts_with("fcvt")) && rng.chance(50) {
            let tie = (rng.below(16) as f64 + 0.5) * if rng.chance(50) { -1.0 } else { 1.0 };
            if name.contains("s1") {
                s.vec[1][..4].copy_from_slice(&(tie as f32).to_bits().to_le_bytes());
            } else {
                s.vec[1][..8].copy_from_slice(&tie.to_bits().to_le_bytes());
            }
        }
    }
    s
}

/// A quiet NaN addend and a signalling NaN second source in every lane of a
/// curated multiply-add: scalar `d0, d1, d2, d3` forms add v3 to v1 * v2,
/// the widening `fmlal`/`fmlsl` forms add v0 to v1 * v2 (half-precision sources).
fn signalling_nan_after_quiet_addend(s: &mut CpuState, name: &str) {
    let widening = name.starts_with("fmlal") || name.starts_with("fmlsl");
    let dst_accumulates = widening || name.starts_with("fmla ") || name.starts_with("fmls ");
    let addend = if dst_accumulates { 0 } else { 3 };
    let (quiet, signalling): (&[u8], &[u8]) = if widening {
        (&[0x01, 0x00, 0xc0, 0x7f], &[0x01, 0x7d])
    } else if name.contains(" d0") || name.contains(".2d") {
        (
            &[1, 0, 0, 0, 0, 0, 0xf8, 0x7f],
            &[2, 0, 0, 0, 0, 0, 0xf4, 0x7f],
        )
    } else if name.contains(".4h") || name.contains(".8h") || name.contains(" h0") {
        (&[0x01, 0x7e], &[0x01, 0x7d])
    } else {
        (&[0x01, 0x00, 0xc0, 0x7f], &[0x02, 0x00, 0xa0, 0x7f])
    };
    for lane in s.vec[addend].chunks_mut(quiet.len()) {
        lane.copy_from_slice(quiet);
    }
    for lane in s.vec[2].chunks_mut(signalling.len()) {
        lane.copy_from_slice(signalling);
    }
}

fn random_insn(rng: &mut Rng) -> Vec<u8> {
    (rng.next_u64() as u32).to_le_bytes().to_vec()
}

fn skip(_bytes: &[u8], lifted: &Lifted, fission: &FissionMachine) -> Option<String> {
    let rs = fission.register_space;
    // System registers, except NZCV, FPCR and FPSR (0x1030..0x1048):
    // TPIDR_EL0 is the host's thread pointer, the counters are time, and the
    // rest trap at EL0.
    if touches_registers(&lifted.ops, rs, 0x1000, 0x1030, false)
        || touches_registers(&lifted.ops, rs, 0x1048, 0x3000, false)
    {
        return Some("system register".into());
    }
    // SVE: anything that reads a Z register beyond its low 128 bits, writes
    // there with anything but a zero-extension, or touches a predicate. The
    // spec writes every scalar and NEON result and then zeroes the rest of Zd
    // (zext or COPY 0, as the architecture does), which is not SVE and is compared;
    // treating any upper-Z access as SVE once skipped every FRINT and FCVT.
    let upper_z = |v: &fission_pcode_ir::ir::Varnode| {
        !v.is_constant
            && v.space_id == rs
            && (0x5000..0x5400).contains(&v.offset)
            && (v.offset - 0x5000) % 32 + u64::from(v.size) > 16
    };
    for op in &lifted.ops {
        let zero_extends = op.opcode == fission_pcode_ir::ir::PcodeOpcode::IntZExt
            || (op.opcode == fission_pcode_ir::ir::PcodeOpcode::Copy
                && op
                    .inputs
                    .first()
                    .is_some_and(|v| v.is_constant && v.constant_val == 0));
        if op.inputs.iter().any(upper_z)
            || (op.output.as_ref().is_some_and(upper_z) && !zero_extends)
        {
            return Some("sve".into());
        }
    }
    if touches_registers(&lifted.ops, rs, 0x6000, 0x7000, false) {
        return Some("sve".into());
    }
    let mn = lifted.mnemonic.as_str();
    // Pointer authentication: PAC*/AUT* and LDRAA/LDRAB compute with the
    // process's APxxKey registers, which EL0 cannot read and the kernel
    // chooses (zero on a host that leaves PAC off, so those agree by
    // accident). XPAC* strips without a key and stays compared.
    if mn.starts_with("PAC") || mn.starts_with("AUT") || mn.starts_with("LDRA") {
        return Some("pac key".into());
    }
    // Exclusive monitors can fail spuriously on hardware (Arm ARM B2.9).
    if ["LDX", "STX", "LDAX", "STLX"]
        .iter()
        .any(|p| mn.starts_with(p))
    {
        return Some(format!("denied:{mn}"));
    }
    None
}

fn repeats(_bytes: &[u8], _lifted: &Lifted) -> bool {
    false
}

fn mask(_bytes: &[u8], _lifted: &Lifted, _input: &CpuState) -> Mask {
    Mask::default()
}

fn extra() -> Vec<(&'static str, u64)> {
    Vec::new()
}
