//! ARM/AArch64 lifts whose p-code is run against what the Arm Architecture Reference
//! Manual says the instruction leaves behind (the architecture, not the spec, is the
//! oracle: ADR 0017). Each test fails with the upstream Ghidra 12.2 `.sla`.
//!
//! Neither Thumb/A32 nor SVE can run natively on the aarch64 Apple host the native
//! differential uses, so the expected values below are derived from the pseudocode
//! cited at each test. The AArch64 `CASP` pair with XZR is also a native case.

use std::collections::HashMap;

use fission_pcode_ir::space::{is_register_space_id, is_unique_space_id};

use super::*;
use crate::compiler::{load_construct_templates_from_sla, sla_for_language};

/// One user-op call: its id, the register name of each input that is one, and the values.
struct Call {
    args: Vec<u64>,
    arg_regs: Vec<Option<String>>,
    output_is_unique: bool,
}

struct Lifted {
    ops: Vec<PcodeOp>,
    len: u64,
    names: HashMap<(u64, u32), String>,
    by_name: HashMap<String, (u64, u32)>,
}

impl Lifted {
    fn reg_name(&self, vn: &Varnode) -> Option<String> {
        (!vn.is_constant && is_register_space_id(vn.space_id))
            .then(|| self.names.get(&(vn.offset, vn.size)).cloned())
            .flatten()
    }

    /// Every register name any op reads or writes.
    fn touched(&self) -> Vec<String> {
        let mut out = Vec::new();
        for op in &self.ops {
            for vn in op.inputs.iter().chain(op.output.iter()) {
                out.extend(self.reg_name(vn));
            }
        }
        out
    }

    fn calls(&self) -> Vec<(&PcodeOp, Vec<Option<String>>)> {
        self.ops
            .iter()
            .filter(|op| op.opcode == PcodeOpcode::CallOther)
            .map(|op| {
                let regs = op.inputs[1..].iter().map(|v| self.reg_name(v)).collect();
                (op, regs)
            })
            .collect()
    }
}

fn lift(language: &str, code: &[u8], thumb: bool) -> Result<Lifted, String> {
    let frontend = RuntimeSleighFrontend::new_for_language(language).expect("runtime");
    let address = frontend.normalize_low_bit_code_address(if thumb { 0x100001 } else { 0x100000 });
    let (ops, len, _) = frontend
        .decode_and_lift_with_context_override(code, address.address, address.context_override)
        .map_err(|e| format!("{e:#}"))?;
    let dir = if language.starts_with("AARCH64") {
        "AARCH64"
    } else {
        "ARM"
    };
    let sla = sla_for_language(dir, language).expect(".sla");
    let by_name: HashMap<String, (u64, u32)> = load_construct_templates_from_sla(&sla)
        .expect(".sla")
        .register_map
        .into_iter()
        .map(|(n, v)| (n, (v.offset, v.size)))
        .collect();
    let names = by_name.iter().map(|(n, k)| (*k, n.clone())).collect();
    Ok(Lifted {
        ops,
        len,
        names,
        by_name,
    })
}

struct Run {
    registers: HashMap<(u64, u32), u64>,
    memory: HashMap<u64, u8>,
    calls: Vec<Call>,
    unset_reads: Vec<String>,
}

/// Run `lifted` from `init`. A user op returns `callother(call)`, 0 when it yields nothing.
fn run(
    lifted: &Lifted,
    init: &[(&str, u64)],
    mem: &[(u64, u64)],
    callother: &dyn Fn(&Call) -> u64,
) -> Run {
    let mut r = Run {
        registers: init.iter().map(|(n, v)| (lifted.by_name[*n], *v)).collect(),
        memory: HashMap::new(),
        calls: Vec::new(),
        unset_reads: Vec::new(),
    };
    for (addr, value) in mem {
        for i in 0..8 {
            r.memory.insert(addr + i, (value >> (8 * i)) as u8);
        }
    }
    let mut unique: HashMap<(u64, u32), u64> = HashMap::new();
    let mask = |size: u32| u64::MAX >> (64 - 8 * size.min(8));
    let signed = |v: u64, size: u32| {
        let bits = 64 - 8 * size.min(8);
        ((v << bits) as i64) >> bits
    };
    let float = |v: u64, size: u32| -> f64 {
        if size == 4 {
            f64::from(f32::from_bits(v as u32))
        } else {
            f64::from_bits(v)
        }
    };
    let to_float = |f: f64, size: u32| -> u64 {
        if size == 4 {
            u64::from((f as f32).to_bits())
        } else {
            f.to_bits()
        }
    };
    let mut pc = 0usize;
    while pc < lifted.ops.len() {
        let op = &lifted.ops[pc];
        pc += 1;
        let read = |vn: &Varnode, unique: &HashMap<(u64, u32), u64>, r: &mut Run| -> u64 {
            if vn.is_constant {
                vn.offset & mask(vn.size)
            } else if is_unique_space_id(vn.space_id) {
                // a narrower read of a wider unique is its low bytes (little endian)
                unique
                    .get(&(vn.offset, vn.size))
                    .copied()
                    .or_else(|| {
                        unique
                            .iter()
                            .find(|((o, sz), _)| *o == vn.offset && *sz > vn.size)
                            .map(|(_, v)| v & mask(vn.size))
                    })
                    .unwrap_or_else(|| panic!("read of unwritten unique {vn:?}"))
            } else {
                assert!(is_register_space_id(vn.space_id), "{vn:?}");
                match r.registers.get(&(vn.offset, vn.size)) {
                    Some(v) => *v,
                    None => {
                        r.unset_reads
                            .push(lifted.reg_name(vn).unwrap_or_else(|| format!("{vn:?}")));
                        0
                    }
                }
            }
        };
        let n = op.inputs.len();
        let ins: Vec<u64> = op.inputs.iter().map(|v| read(v, &unique, &mut r)).collect();
        let sz = |i: usize| op.inputs[i].size;
        let osz = op.output.as_ref().map(|o| o.size).unwrap_or(0);
        let value = match op.opcode {
            PcodeOpcode::Store => {
                for i in 0..u64::from(sz(2)) {
                    r.memory.insert(ins[1] + i, (ins[2] >> (8 * i)) as u8);
                }
                continue;
            }
            PcodeOpcode::Load => (0..u64::from(osz)).fold(0, |v, i| {
                v | u64::from(r.memory.get(&(ins[1] + i)).copied().unwrap_or(0xaa)) << (8 * i)
            }),
            PcodeOpcode::Branch => {
                pc = (pc as i64 - 1 + signed(ins[0], sz(0))) as usize;
                continue;
            }
            PcodeOpcode::CBranch => {
                if ins[1] != 0 {
                    pc = (pc as i64 - 1 + signed(ins[0], sz(0))) as usize;
                }
                continue;
            }
            PcodeOpcode::Return | PcodeOpcode::BranchInd => break,
            PcodeOpcode::CallOther => {
                let call = Call {
                    args: ins[1..].to_vec(),
                    arg_regs: op.inputs[1..].iter().map(|v| lifted.reg_name(v)).collect(),
                    output_is_unique: op
                        .output
                        .as_ref()
                        .is_some_and(|o| is_unique_space_id(o.space_id)),
                };
                let v = callother(&call);
                r.calls.push(call);
                if op.output.is_none() {
                    continue;
                }
                v
            }
            PcodeOpcode::Copy | PcodeOpcode::IntZExt => ins[0],
            PcodeOpcode::IntSExt => signed(ins[0], sz(0)) as u64,
            PcodeOpcode::IntAdd => ins[0].wrapping_add(ins[1]),
            PcodeOpcode::IntSub => ins[0].wrapping_sub(ins[1]),
            PcodeOpcode::IntMult => ins[0].wrapping_mul(ins[1]),
            PcodeOpcode::IntAnd | PcodeOpcode::BoolAnd => ins[0] & ins[1],
            PcodeOpcode::IntOr | PcodeOpcode::BoolOr => ins[0] | ins[1],
            PcodeOpcode::IntXor | PcodeOpcode::BoolXor => ins[0] ^ ins[1],
            PcodeOpcode::IntNegate => !ins[0],
            PcodeOpcode::BoolNegate => u64::from(ins[0] == 0),
            PcodeOpcode::IntLeft => ins[0].checked_shl(ins[1] as u32).unwrap_or(0),
            PcodeOpcode::IntRight => ins[0].checked_shr(ins[1] as u32).unwrap_or(0),
            PcodeOpcode::SubPiece => ins[0] >> (8 * ins[1]),
            PcodeOpcode::IntEqual => u64::from(ins[0] == ins[1]),
            PcodeOpcode::IntNotEqual => u64::from(ins[0] != ins[1]),
            PcodeOpcode::IntLess => u64::from(ins[0] < ins[1]),
            PcodeOpcode::IntLessEqual => u64::from(ins[0] <= ins[1]),
            PcodeOpcode::IntSLess => u64::from(signed(ins[0], sz(0)) < signed(ins[1], sz(1))),
            PcodeOpcode::IntSLessEqual => u64::from(signed(ins[0], sz(0)) <= signed(ins[1], sz(1))),
            PcodeOpcode::FloatLess => u64::from(float(ins[0], sz(0)) < float(ins[1], sz(1))),
            PcodeOpcode::FloatEqual => u64::from(float(ins[0], sz(0)) == float(ins[1], sz(1))),
            PcodeOpcode::FloatLessEqual => u64::from(float(ins[0], sz(0)) <= float(ins[1], sz(1))),
            PcodeOpcode::FloatNan => u64::from(float(ins[0], sz(0)).is_nan()),
            PcodeOpcode::FloatInt2Float => to_float(signed(ins[0], sz(0)) as f64, osz),
            other => panic!("evaluator has no {other:?} ({n} inputs)"),
        };
        let out = op.output.as_ref().expect("value op has an output");
        let value = value & mask(out.size);
        if is_unique_space_id(out.space_id) {
            unique.insert((out.offset, out.size), value);
        } else {
            r.registers.insert((out.offset, out.size), value);
        }
    }
    r
}

impl Run {
    fn reg(&self, l: &Lifted, name: &str) -> u64 {
        *self
            .registers
            .get(&l.by_name[name])
            .unwrap_or_else(|| panic!("{name} was never set"))
    }
    fn word(&self, addr: u64) -> u64 {
        (0..8).fold(0, |v, i| {
            v | u64::from(self.memory.get(&(addr + i)).copied().unwrap_or(0)) << (8 * i)
        })
    }
}

fn no_callother(_: &Call) -> u64 {
    0
}

// ---------------------------------------------------------------------------------------
// ARM: VCMP carry
// ---------------------------------------------------------------------------------------

#[test]
fn vcmp_sets_carry_for_unordered_and_the_flags_the_architecture_gives() {
    // Arm ARM VCMP/VCMPE: `FPSCR<31:28> = FPCompare(...)`, FPCompare: unordered NZCV=0011,
    // equal 0110, less 1000, greater 0010. Upstream computed C as `op2 f<= op1`, false for a
    // NaN, so unordered gave 0001 and hi/ls/cs/cc after `vmrs APSR_nzcv` read it backwards.
    let nan = f64::NAN.to_bits();
    let cases: [(f64, f64, u64); 5] = [
        (f64::from_bits(nan), 1.0, 0b0011),
        (1.0, f64::from_bits(nan), 0b0011),
        (2.0, 2.0, 0b0110),
        (1.0, 2.0, 0b1000),
        (3.0, 2.0, 0b0010),
    ];
    // vcmp.f64 d0, d1: A32 eeb40b41, Thumb-2 eeb4 0b41.
    for (language, code, thumb) in [
        ("ARM8_le", [0x41u8, 0x0b, 0xb4, 0xee], false),
        ("ARM8_le", [0xb4, 0xee, 0x41, 0x0b], true),
    ] {
        let l = lift(language, &code, thumb).unwrap();
        for (a, b, nzcv) in cases {
            let r = run(
                &l,
                &[("d0", a.to_bits()), ("d1", b.to_bits()), ("fpscr", 0)],
                &[],
                &no_callother,
            );
            assert_eq!(
                r.reg(&l, "fpscr") >> 28,
                nzcv,
                "{language} thumb={thumb} vcmp.f64 {a}, {b}"
            );
        }
    }
}

// ---------------------------------------------------------------------------------------
// ARM: integer to float VCVT
// ---------------------------------------------------------------------------------------

#[test]
fn vcvt_integer_to_float_converts_instead_of_calling_a_user_op() {
    // Arm ARM VCVT (between floating-point and integer): `S[d] = FPConvert-from-fixed(...)`
    // of the 32-bit signed or unsigned integer, rounded to nearest by default. Upstream
    // lifted the user ops VectorSignedToFloat/VectorUnsignedToFloat (nothing can evaluate
    // them, and the decompiler printed a call).
    // vcvt.f32.s32 s0,s0 eeb80ac0 | vcvt.f32.u32 s0,s0 eeb80a40
    // vcvt.f64.s32 d0,s0 eeb80bc0 | vcvt.f64.u32 d0,s0 eeb80b40
    let f32s = |v: f32| u64::from(v.to_bits());
    let cases: [([u8; 4], u64, &str, u64); 6] = [
        (
            [0xc0, 0x0a, 0xb8, 0xee],
            (-5i32) as u32 as u64,
            "s0",
            f32s(-5.0),
        ),
        (
            [0x40, 0x0a, 0xb8, 0xee],
            0xffff_ff00,
            "s0",
            f32s(4294967040.0),
        ),
        (
            [0xc0, 0x0b, 0xb8, 0xee],
            (-5i32) as u32 as u64,
            "d0",
            (-5.0f64).to_bits(),
        ),
        (
            [0x40, 0x0b, 0xb8, 0xee],
            0xffff_ffff,
            "d0",
            4294967295.0f64.to_bits(),
        ),
        (
            [0xc0, 0x0a, 0xb8, 0xee],
            0x0100_0001,
            "s0",
            f32s(16777216.0),
        ), // ties to even
        (
            [0xc0, 0x0a, 0xb8, 0xee],
            0x8000_0000,
            "s0",
            f32s(-2147483648.0),
        ),
    ];
    for (code, input, dest, expect) in cases {
        let l = lift("ARM8_le", &code, false).unwrap();
        assert!(
            l.ops.iter().all(|op| op.opcode != PcodeOpcode::CallOther),
            "{code:02x?} must not call a user op"
        );
        let r = run(&l, &[("s0", input)], &[], &no_callother);
        assert_eq!(r.reg(&l, dest), expect, "{code:02x?} on {input:#x}");
    }
}

// ---------------------------------------------------------------------------------------
// ARM: generic coprocessor transfers
// ---------------------------------------------------------------------------------------

#[test]
fn mcr_and_mrc_pass_the_encoded_register_selectors() {
    // Arm ARM MCR/MRC: `Coproc ... CRn, CRm` are the 4-bit selectors of the encoding.
    // Upstream passed the attached `cr0`..`cr15` pseudo-registers, which nothing writes.
    // mcr p14,#0,r0,c1,c2,#3 = ee010e72 ; mrc p14,#0,r0,c1,c2,#3 = ee110e72
    for (language, code, thumb, is_mcr) in [
        ("ARM8_le", vec![0x72u8, 0x0e, 0x01, 0xee], false, true),
        ("ARM8_le", vec![0x72, 0x0e, 0x11, 0xee], false, false),
        ("ARM8_le", vec![0x01, 0xee, 0x72, 0x0e], true, true),
        ("ARM8_le", vec![0x11, 0xee, 0x72, 0x0e], true, false),
    ] {
        let l = lift(language, &code, thumb).unwrap();
        let r = run(&l, &[("r0", 0x1234)], &[], &no_callother);
        let [call] = &r.calls[..] else {
            panic!("one user op in {code:02x?}")
        };
        // (cpn, op1, op2, Rt, CRn, CRm) for the move to a coprocessor, without Rt for a read.
        let expect: Vec<u64> = if is_mcr {
            vec![14, 0, 3, 0x1234, 1, 2]
        } else {
            vec![14, 0, 3, 1, 2]
        };
        assert_eq!(call.args, expect, "{code:02x?} thumb={thumb}");
        assert!(
            call.arg_regs.iter().flatten().all(|n| !n.starts_with("cr")),
            "{code:02x?}: a cr pseudo-register is an argument: {:?}",
            call.arg_regs
        );
    }
}

#[test]
fn thumb_mrrc_and_mcrr_decode_on_v8m() {
    // Arm ARM (ARMv8-M) MRRC/MCRR: the 64-bit coprocessor transfers are encodings of their
    // own; CDE (CX1/CX2/CX3) takes coprocessor field 0b1110 where MCR/MRC and CDP are, not
    // 0b1100. Upstream's `@ifndef CDE` left Cortex-M33 (ARM8m) unable to decode them.
    // mrrc2 p4,#0,r0,r1,c8 = fc51 0408 ; mcrr p4,#0,r0,r1,c8 = ec41 0408
    for (code, name) in [
        ([0x51u8, 0xfc, 0x08, 0x04], "mrrc2"),
        ([0x41, 0xec, 0x08, 0x04], "mcrr"),
    ] {
        let l = lift("ARM8m_le", &code, true)
            .unwrap_or_else(|e| panic!("{name} {code:02x?} on ARM8m_le: {e}"));
        assert_eq!(l.len, 4, "{name}");
        assert!(
            l.ops.iter().any(|op| op.opcode == PcodeOpcode::CallOther),
            "{name}"
        );
    }
}

// ---------------------------------------------------------------------------------------
// ARM: MRS (Banked register)
// ---------------------------------------------------------------------------------------

#[test]
fn mrs_banked_register_decodes_with_its_sysm() {
    // Arm ARM MRS (Banked register) A1: `cond 00010 R 00 M1 Rd 001 M 0000 0000`,
    // SYSm = M:M1 selects the banked register (B9.2.3): SYSm 01001 is r9_fiq, 11111 sp_hyp.
    // mrs r0,r9_fiq = e1090200 ; mrs r0,sp_hyp = e10f0300
    let echo = |c: &Call| c.args[0];
    for (code, sysm) in [
        ([0x00u8, 0x02, 0x09, 0xe1], 9u64),
        ([0x00, 0x03, 0x0f, 0xe1], 31),
    ] {
        let l =
            lift("ARM8_le", &code, false).unwrap_or_else(|e| panic!("mrs banked {code:02x?}: {e}"));
        let r = run(&l, &[], &[], &echo);
        assert_eq!(r.reg(&l, "r0"), sysm, "{code:02x?}");
    }
}

// ---------------------------------------------------------------------------------------
// ARM: single-register POP is a return
// ---------------------------------------------------------------------------------------

#[test]
fn a32_single_register_pop_is_a_return() {
    // Arm ARM POP (A2) = LDR PC,[SP],#4: `LoadWritePC(MemA[SP])` then SP += 4, the return of
    // a function that saved only LR. Upstream lifted `goto [pc]`, shown as a call through the
    // never-assigned LR. ldr pc,[sp],#4 = e49df004
    let l = lift("ARM8_le", &[0x04, 0xf0, 0x9d, 0xe4], false).unwrap();
    assert_eq!(l.ops.last().map(|op| op.opcode), Some(PcodeOpcode::Return));
    assert!(l.ops.iter().all(|op| op.opcode != PcodeOpcode::BranchInd));
    let r = run(
        &l,
        &[("sp", 0x1000), ("r0", 7)],
        &[(0x1000, 0x2001)],
        &no_callother,
    );
    assert_eq!(r.reg(&l, "sp"), 0x1004);
    assert_eq!(
        r.reg(&l, "pc"),
        0x2000,
        "BXWritePC drops bit 0 of the target"
    );
}

// ---------------------------------------------------------------------------------------
// ARM: CPSR GE and flags
// ---------------------------------------------------------------------------------------

#[test]
fn mrs_cpsr_returns_ge_and_the_control_bits() {
    // Arm ARM MRS: `R[d] = CPSR`: N Z C V Q in 31:27, GE<3:0> in 19:16 (ARMv6+), the mode,
    // interrupt-mask and T bits below. Upstream returned NZCVQ only. mrs r0,cpsr = e10f0000
    let l = lift("ARM8_le", &[0x00, 0x00, 0x0f, 0xe1], false).unwrap();
    let init = [
        ("NG", 1),
        ("ZR", 0),
        ("CY", 1),
        ("OV", 0),
        ("Q", 0),
        ("GE1", 1),
        ("GE2", 0),
        ("GE3", 1),
        ("GE4", 0),
    ];
    // The control bits are a user op; give it ones in every bit it must not own.
    let r = run(&l, &init, &[], &|_| 0xffff_ffff);
    let value = r.reg(&l, "r0");
    assert_eq!(value >> 27, 0b10100, "N and C");
    assert_eq!((value >> 16) & 0xf, 0b0101, "GE<3:0>");
    assert_eq!(value & 0xffff, 0xffff, "control bits come from the user op");
}

#[test]
fn msr_cpsr_writes_ge_and_the_flags_it_selects() {
    // Arm ARM MSR (register/immediate): the fields selected by the mask are written: `s`
    // (bits 23:16) holds GE<3:0>, `f` (31:24) holds N Z C V Q. Upstream dropped GE, and the
    // immediate form did not update the flag bytes at all.
    // msr cpsr_s, r0 = e124f000 ; msr cpsr_f, #0xf0000000 = e328f20f
    let l = lift("ARM8_le", &[0x00, 0xf0, 0x24, 0xe1], false).unwrap();
    let r = run(
        &l,
        &[
            ("r0", 0x000a_0000),
            ("cpsr", 0),
            ("NG", 1),
            ("GE1", 1),
            ("GE2", 0),
            ("GE3", 1),
            ("GE4", 0),
        ],
        &[],
        &no_callother,
    );
    let ge: Vec<u64> = ["GE1", "GE2", "GE3", "GE4"]
        .iter()
        .map(|n| r.reg(&l, n))
        .collect();
    assert_eq!(ge, [0, 1, 0, 1], "cpsr_s writes GE from bits 19:16 of r0");
    assert_eq!(
        r.registers.get(&l.by_name["NG"]),
        Some(&1),
        "the f field is not selected"
    );

    let l = lift("ARM8_le", &[0x0f, 0xf2, 0x28, 0xe3], false).unwrap();
    let r = run(&l, &[("cpsr", 0)], &[], &no_callother);
    let flags: Vec<u64> = ["NG", "ZR", "CY", "OV", "Q"]
        .iter()
        .map(|n| r.reg(&l, n))
        .collect();
    assert_eq!(flags, [1, 1, 1, 1, 0], "#0xf0000000 sets N Z C V, clears Q");
}

// ---------------------------------------------------------------------------------------
// AArch64: SVE
// ---------------------------------------------------------------------------------------

/// `SVE_cntb(ALL, 1)` (a unique-space output) is the vector length in bytes.
fn vl_bytes(bytes: u64) -> impl Fn(&Call) -> u64 {
    move |c: &Call| if c.output_is_unique { bytes } else { 0 }
}

#[test]
fn sve_while_sets_nzcv_from_the_active_prefix() {
    // Arm ARM WHILELO/WHILELS/WHILELT/WHILELE: element e is active while every earlier one is
    // and `first + e` compares true with `limit` (`operand1 + 1` wraps at the scalar width,
    // see the max-limit test below); then
    // `NZCV = PredTest(...)`: N = first element active, Z = none active, C = NOT last element
    // active, V = 0. Upstream lifted the predicate only and left NZCV as it was.
    const LANES: u64 = 8; // 32-byte vector, 32-bit elements
    const N: u64 = 0b1000;
    const Z: u64 = 0b0100;
    const C: u64 = 0b0010;
    let neg = |v: i64| v as u64;
    // (name, bytes, first, limit, expected NZCV)
    let cases: [(&str, [u8; 4], u64, u64, u64); 12] = [
        ("whilelo x", [0x00, 0x1c, 0xa1, 0x25], 0, 3, N | C),
        ("whilelo x", [0x00, 0x1c, 0xa1, 0x25], 0, LANES, N),
        ("whilelo x", [0x00, 0x1c, 0xa1, 0x25], 5, 5, Z | C),
        ("whilelo x", [0x00, 0x1c, 0xa1, 0x25], 7, 3, Z | C),
        (
            "whilelo x",
            [0x00, 0x1c, 0xa1, 0x25],
            u64::MAX - 1,
            u64::MAX,
            N | C,
        ),
        (
            "whilelo w",
            [0x00, 0x0c, 0xa1, 0x25],
            0xffff_fffe,
            0xffff_ffff,
            N | C,
        ),
        ("whilelt x", [0x00, 0x14, 0xa1, 0x25], neg(-2), 0, N | C),
        ("whilelt x", [0x00, 0x14, 0xa1, 0x25], neg(-2), 100, N),
        ("whilelt x", [0x00, 0x14, 0xa1, 0x25], 5, neg(-5), Z | C),
        ("whilels x", [0x10, 0x1c, 0xa1, 0x25], 0, LANES - 1, N),
        ("whilele x", [0x10, 0x14, 0xa1, 0x25], 0, LANES - 2, N | C),
        (
            "whilele x",
            [0x10, 0x14, 0xa1, 0x25],
            neg(-3),
            neg(-4),
            Z | C,
        ),
    ];
    for (name, code, first, limit, nzcv) in cases {
        let l = lift("AARCH64", &code, false).unwrap();
        let r = run(
            &l,
            &[("x0", first), ("x1", limit), ("w0", first), ("w1", limit)],
            &[],
            &vl_bytes(LANES * 4),
        );
        let got = (r.reg(&l, "NG") << 3)
            | (r.reg(&l, "ZR") << 2)
            | (r.reg(&l, "CY") << 1)
            | r.reg(&l, "OV");
        assert_eq!(got, nzcv, "{name} first={first:#x} limit={limit:#x}");
    }
}

#[test]
fn sve_whilels_and_whilele_at_the_maximum_limit_activate_every_lane() {
    // Arm ARM WHILELS/WHILELE: `operand1` is bits(rsize) and `operand1 = operand1 + 1`
    // wraps, so with limit = UINT_MAX (LS) or INT_MAX (LE) every compare stays true: all
    // lanes are active and NZCV = 1000 (N set, C clear because the last lane is active).
    const N: u64 = 0b1000;
    let imax = i64::MAX as u64;
    let cases: [(&str, [u8; 4], u64, u64); 9] = [
        (
            "whilels x",
            [0x10, 0x1c, 0xa1, 0x25],
            u64::MAX - 1,
            u64::MAX,
        ),
        ("whilels x", [0x10, 0x1c, 0xa1, 0x25], 0, u64::MAX),
        ("whilels x", [0x10, 0x1c, 0xa1, 0x25], u64::MAX, u64::MAX),
        (
            "whilels w",
            [0x10, 0x0c, 0xa1, 0x25],
            0xffff_fffe,
            0xffff_ffff,
        ),
        ("whilels w", [0x10, 0x0c, 0xa1, 0x25], 0, 0xffff_ffff),
        ("whilele x", [0x10, 0x14, 0xa1, 0x25], imax - 1, imax),
        ("whilele x", [0x10, 0x14, 0xa1, 0x25], i64::MIN as u64, imax),
        (
            "whilele w",
            [0x10, 0x04, 0xa1, 0x25],
            0x7fff_fffe,
            0x7fff_ffff,
        ),
        (
            "whilele w",
            [0x10, 0x04, 0xa1, 0x25],
            0x8000_0000,
            0x7fff_ffff,
        ),
    ];
    for (name, code, first, limit) in cases {
        let l = lift("AARCH64", &code, false).unwrap();
        let r = run(
            &l,
            &[("x0", first), ("x1", limit), ("w0", first), ("w1", limit)],
            &[],
            &vl_bytes(32),
        );
        let got = (r.reg(&l, "NG") << 3)
            | (r.reg(&l, "ZR") << 2)
            | (r.reg(&l, "CY") << 1)
            | r.reg(&l, "OV");
        assert_eq!(got, N, "{name} first={first:#x} limit={limit:#x}");
    }
}

#[test]
fn sve_count_and_zeroing_ops_do_not_read_their_destination() {
    // Arm ARM CNTB/CNTH/CNTW/CNTD: `X[d] = count * imm`. LD1W with Pg/Z loads or zeroes every
    // element, and DUP (scalar) broadcasts: none keeps a bit of the old destination. Upstream's
    // user ops took the old register as their first argument, so a function that only queried
    // the vector length (`cntb x0; ret`) gained a register argument.
    // cntb x0 = 0420e3e0 ; cntd x0 = 04e0e3e0 ; ld1w {z0.s},p0/z,[x0] = a540a000 ;
    // ld1w {z0.s},p0/z,[x0,x1,lsl #2] = a5614000 ; dup z0.s,w1 = 05a03820
    for (code, dest) in [
        ([0xe0u8, 0xe3, 0x20, 0x04], "x0"),
        ([0xe0, 0xe3, 0xe0, 0x04], "x0"),
        ([0x00, 0xa0, 0x40, 0xa5], "z0"),
        ([0x00, 0x40, 0x41, 0xa5], "z0"),
        ([0x20, 0x38, 0xa0, 0x05], "z0"),
    ] {
        let l = lift("AARCH64", &code, false).unwrap();
        for (op, regs) in l.calls() {
            assert!(
                !regs.iter().flatten().any(|n| n == dest),
                "{code:02x?}: the user op reads {dest}: {:?} ({:?})",
                regs,
                op.inputs
            );
        }
    }
}

#[test]
fn sve2_eor3_decodes_and_xors_three_vectors() {
    // Arm ARM EOR3 (SVE2, unpredicated): `Zdn = Zdn EOR Zm EOR Zk`. Upstream 12.2 has no SVE2,
    // so the word was undecodable. eor3 z0.d,z0.d,z1.d,z2.d = 04213840 (Zm = z1, Zk = z2).
    let l = lift("AARCH64", &[0x40, 0x38, 0x21, 0x04], false).unwrap();
    assert_eq!(l.len, 4);
    let xors: Vec<_> = l
        .ops
        .iter()
        .filter(|o| o.opcode == PcodeOpcode::IntXor)
        .collect();
    assert_eq!(xors.len(), 2);
    let operands: std::collections::BTreeSet<String> = xors
        .iter()
        .flat_map(|o| o.inputs.iter())
        .filter_map(|v| l.reg_name(v))
        .collect();
    assert_eq!(operands, ["z0", "z1", "z2"].map(String::from).into());
    assert_eq!(
        l.reg_name(l.ops.last().unwrap().output.as_ref().unwrap())
            .as_deref(),
        Some("z0")
    );
    // bit 23 set (opc=10, o2=0) is unallocated in the SVE2 ternary bitwise table
    assert!(lift("AARCH64", &[0x40, 0x38, 0xa1, 0x04], false).is_err());
}

// ---------------------------------------------------------------------------------------
// AArch64: CASP with an XZR pair
// ---------------------------------------------------------------------------------------

#[test]
fn casp_pair_ending_in_xzr_reads_zero_and_drops_the_writeback() {
    // Arm ARM CASP: the compare pair is X[s], X[s+1] and the new-value pair X[t], X[t+1];
    // X[31] is XZR, so Rs = 30 compares the second doubleword with zero and discards the
    // writeback. casp x30, xzr, x2, x3, [x1] = 483e7c22. (An Apple M4 stores x2, x3 here.)
    let l = lift("AARCH64", &[0x22, 0x7c, 0x3e, 0x48], false).unwrap();
    assert!(
        !l.touched().iter().any(|n| n == "xzr"),
        "XZR is not a register: {:?}",
        l.touched()
    );
    let (a, b) = (0x1111_2222_3333_4444, 0);
    let r = run(
        &l,
        &[("x1", 0x1000), ("x2", 0xaaaa), ("x3", 0xbbbb), ("x30", a)],
        &[(0x1000, a), (0x1008, b)],
        &no_callother,
    );
    assert_eq!(
        (r.word(0x1000), r.word(0x1008)),
        (0xaaaa, 0xbbbb),
        "pair stored"
    );
    assert_eq!(r.reg(&l, "x30"), a);
    assert!(r.unset_reads.is_empty(), "{:?}", r.unset_reads);
    // second doubleword differs from zero: no store
    let r = run(
        &l,
        &[("x1", 0x1000), ("x2", 0xaaaa), ("x3", 0xbbbb), ("x30", a)],
        &[(0x1000, a), (0x1008, 5)],
        &no_callother,
    );
    assert_eq!(
        (r.word(0x1000), r.word(0x1008)),
        (a, 5),
        "no store when memory[8] != 0"
    );
}

// ---------------------------------------------------------------------------------------
// AArch64: hidden pointer-authentication instructions
// ---------------------------------------------------------------------------------------

#[test]
fn hidden_pac_instructions_still_define_their_register() {
    // Arm ARM PACIA/PACIZA/XPACI/AUTIA1716...: each writes its destination (`X[d] = AddPAC(
    // X[d], ...)`), so a function whose only write to x0 is one still returns x0. With
    // ShowPAC=0 upstream lifted no p-code, and `paciza x0; ret` decompiled as `void f(void)`.
    // The hidden form models a signed pointer as the pointer: the register is copied onto
    // itself. paciza x0 = dac123e0 ; pacia x0,x1 = dac10020 ; xpaci x0 = dac143e0 ;
    // pacia1716 = d503211f ; autia1716 = d503219f
    for (code, dest) in [
        ([0xe0u8, 0x23, 0xc1, 0xda], "x0"),
        ([0x20, 0x00, 0xc1, 0xda], "x0"),
        ([0xe0, 0x43, 0xc1, 0xda], "x0"),
        ([0x1f, 0x21, 0x03, 0xd5], "x17"),
        ([0x9f, 0x21, 0x03, 0xd5], "x17"),
    ] {
        let l = lift("AARCH64", &code, false).unwrap();
        assert!(
            l.ops
                .iter()
                .any(|op| op.output.as_ref().and_then(|o| l.reg_name(o)).as_deref() == Some(dest)),
            "{code:02x?} must write {dest}"
        );
    }
}

#[test]
fn casp_w_pair_ending_in_wzr_reads_zero_and_drops_the_writeback() {
    // As the 64-bit form: Rs = 30 pairs w30 with WZR (zero) and X[31] takes no writeback.
    // casp w30, wzr, w2, w3, [x1] = 083e7c22. (An Apple M4 stores w2, w3 when the pair matches.)
    let l = lift("AARCH64", &[0x22, 0x7c, 0x3e, 0x08], false).unwrap();
    assert!(
        !l.touched().iter().any(|n| n == "xzr" || n == "wzr"),
        "{:?}",
        l.touched()
    );
    let w = 0x1357_9bdf_u64;
    let run_with = |second: u64| {
        run(
            &l,
            &[
                ("x1", 0x1000),
                ("w2", 0xaaaa),
                ("w3", 0xbbbb),
                ("w30", w),
                ("x30", w),
            ],
            &[(0x1000, w | second << 32)],
            &no_callother,
        )
    };
    let r = run_with(0);
    assert_eq!(r.word(0x1000), 0xaaaa | 0xbbbb << 32, "pair stored");
    assert_eq!(r.reg(&l, "x30"), w);
    assert!(r.unset_reads.is_empty(), "{:?}", r.unset_reads);
    let r = run_with(5);
    assert_eq!(
        r.word(0x1000),
        w | 5 << 32,
        "no store: second word is not zero"
    );
}

// ---------------------------------------------------------------------------------------
// AArch64: MSR NZCV, Xt and MRS Xt, NZCV (#1794)
// ---------------------------------------------------------------------------------------

#[test]
fn aarch64_msr_nzcv_writes_condition_flags_from_bits_31_to_28() {
    // Arm ARM C5.2 NZCV: MSR NZCV, Xt sets PSTATE.{N,Z,C,V} from Xt<31:28>
    // (N=bit31, Z=bit30, C=bit29, V=bit28); bits 63:32 and 27:0 are ignored.
    // Upstream routed nzcv through CopReg and copied into an unused `nzcv` pseudo-register.
    // msr nzcv, x12 = 0xd51b420c (bytes 0c 42 1b d5).
    let l = lift("AARCH64", &[0x0c, 0x42, 0x1b, 0xd5], false).unwrap();
    assert!(
        !l.touched().iter().any(|n| n == "nzcv"),
        "msr nzcv must write NG/ZR/CY/OV, not the isolated nzcv pseudo-register: {:?}",
        l.touched()
    );

    // Every 4-bit NZCV pattern, with noisy bits outside 31:28 and inverted starting flags.
    for bits in 0u64..16 {
        let n = (bits >> 3) & 1;
        let z = (bits >> 2) & 1;
        let c = (bits >> 1) & 1;
        let v = bits & 1;
        let x12 = 0xffff_ffff_0fff_ffff_u64 | (bits << 28);
        let r = run(
            &l,
            &[
                ("x12", x12),
                ("NG", n ^ 1),
                ("ZR", z ^ 1),
                ("CY", c ^ 1),
                ("OV", v ^ 1),
            ],
            &[],
            &no_callother,
        );
        assert!(r.unset_reads.is_empty(), "{:?}", r.unset_reads);
        assert_eq!(
            (
                r.reg(&l, "NG"),
                r.reg(&l, "ZR"),
                r.reg(&l, "CY"),
                r.reg(&l, "OV")
            ),
            (n, z, c, v),
            "msr nzcv, x12 with x12={x12:#x}"
        );
    }

    // Exact #1794 reproducer state: x12=0x4d90cfd7d5113f4e -> bits 31:28 = 0xd (N=1,Z=1,C=0,V=1).
    let r = run(
        &l,
        &[
            ("x12", 0x4d90_cfd7_d511_3f4e),
            ("NG", 0),
            ("ZR", 1),
            ("CY", 1),
            ("OV", 0),
        ],
        &[],
        &no_callother,
    );
    assert_eq!(
        (
            r.reg(&l, "NG"),
            r.reg(&l, "ZR"),
            r.reg(&l, "CY"),
            r.reg(&l, "OV")
        ),
        (1, 1, 0, 1)
    );

    // msr nzcv, xzr = 0xd51b421f clears all four flags without touching xzr.
    let l_xzr = lift("AARCH64", &[0x1f, 0x42, 0x1b, 0xd5], false).unwrap();
    assert!(
        !l_xzr.touched().iter().any(|n| n == "xzr" || n == "nzcv"),
        "{:?}",
        l_xzr.touched()
    );
    let r_xzr = run(
        &l_xzr,
        &[("NG", 1), ("ZR", 1), ("CY", 1), ("OV", 1)],
        &[],
        &no_callother,
    );
    assert_eq!(
        (
            r_xzr.reg(&l_xzr, "NG"),
            r_xzr.reg(&l_xzr, "ZR"),
            r_xzr.reg(&l_xzr, "CY"),
            r_xzr.reg(&l_xzr, "OV")
        ),
        (0, 0, 0, 0)
    );

    // Control: other CopReg system registers stay on the generic MSR constructor.
    // msr fpcr, x12 = 0xd51b440c.
    let l_fpcr = lift("AARCH64", &[0x0c, 0x44, 0x1b, 0xd5], false).unwrap();
    let r_fpcr = run(
        &l_fpcr,
        &[("x12", 0x0123_4567), ("fpcr", 0), ("NG", 1)],
        &[],
        &no_callother,
    );
    assert_eq!(r_fpcr.reg(&l_fpcr, "fpcr"), 0x0123_4567);
    assert_eq!(r_fpcr.reg(&l_fpcr, "NG"), 1);
}

#[test]
fn aarch64_mrs_nzcv_reads_condition_flags_into_bits_31_to_28() {
    // Arm ARM C5.2 NZCV: MRS Xt, NZCV reads PSTATE.{N,Z,C,V} into Xt<31:28> with
    // all other bits zero. Upstream read the isolated `nzcv` pseudo-register instead.
    // mrs x12, nzcv = 0xd53b420c (bytes 0c 42 3b d5).
    let l = lift("AARCH64", &[0x0c, 0x42, 0x3b, 0xd5], false).unwrap();
    assert!(
        !l.touched().iter().any(|n| n == "nzcv"),
        "mrs x12, nzcv must read NG/ZR/CY/OV, not the isolated nzcv pseudo-register: {:?}",
        l.touched()
    );

    for bits in 0u64..16 {
        let n = (bits >> 3) & 1;
        let z = (bits >> 2) & 1;
        let c = (bits >> 1) & 1;
        let v = bits & 1;
        let r = run(
            &l,
            &[
                ("x12", u64::MAX),
                ("nzcv", 0xdead_beef_cafe_babe),
                ("NG", n),
                ("ZR", z),
                ("CY", c),
                ("OV", v),
            ],
            &[],
            &no_callother,
        );
        assert!(r.unset_reads.is_empty(), "{:?}", r.unset_reads);
        assert_eq!(
            r.reg(&l, "x12"),
            bits << 28,
            "mrs x12, nzcv with NG={n} ZR={z} CY={c} OV={v}"
        );
    }

    // mrs xzr, nzcv = 0xd53b421f discards the write without touching xzr.
    let l_xzr = lift("AARCH64", &[0x1f, 0x42, 0x3b, 0xd5], false).unwrap();
    assert!(
        !l_xzr.touched().iter().any(|n| n == "xzr" || n == "nzcv"),
        "{:?}",
        l_xzr.touched()
    );

    // Control: other CopReg system registers stay on the generic MRS constructor.
    // mrs x12, fpcr = 0xd53b440c.
    let l_fpcr = lift("AARCH64", &[0x0c, 0x44, 0x3b, 0xd5], false).unwrap();
    let r_fpcr = run(
        &l_fpcr,
        &[("x12", 0), ("fpcr", 0x0300_0000)],
        &[],
        &no_callother,
    );
    assert_eq!(r_fpcr.reg(&l_fpcr, "x12"), 0x0300_0000);
}
