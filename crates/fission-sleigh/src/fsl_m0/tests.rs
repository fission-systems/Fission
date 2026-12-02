//! Tests for FSL M0.
//!
//! * `typing`: the static rules, case by case, with exact spans.
//! * `toy`: the T8 toy ISA against an independent model, by evaluator and
//!   by projection, exhaustively over its 8-bit state.
//! * `x86`: an x86-64 ALU subset, four ways: the evaluator, the projection,
//!   the existing SLEIGH lift, and the instruction executed natively.
//!
//! p-code is run by the small executor below, written for these tests: its
//! arithmetic is `u128`/`i128` with explicit reduction, shared with neither
//! the evaluator nor the projection.

use super::check::{load, Isa, Storage};
use super::eval::{self, Binding, Machine, Outcome};
use super::lower::{self, LowerConfig};
use fission_pcode_ir::{PcodeOp, PcodeOpcode, Varnode};
use std::collections::HashMap;

mod operators;
mod toy;
mod typing;
mod x86;

pub(super) const T8: &str = include_str!("specs/t8.fsl");
pub(super) const X86_ALU: &str = include_str!("specs/x86_alu.fsl");

pub(super) fn isa(source: &str) -> Isa {
    load(source).unwrap_or_else(|d| panic!("spec does not check: {d:?}"))
}

pub(super) struct Rng(pub(super) u64);

impl Rng {
    pub(super) fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

// ---------------------------------------------------------------- executor

/// Byte storage for the spaces p-code names, little-endian.
#[derive(Default, Clone)]
pub(super) struct Bytes {
    cells: HashMap<(u64, u64), u8>,
}

impl Bytes {
    pub(super) fn read(&self, v: &Varnode) -> u64 {
        if v.is_constant {
            let raw = v.constant_val as u64;
            return if v.size >= 8 {
                raw
            } else {
                raw & ((1u64 << (8 * v.size)) - 1)
            };
        }
        (0..u64::from(v.size)).fold(0u64, |acc, i| {
            let byte = self
                .cells
                .get(&(v.space_id, v.offset + i))
                .copied()
                .unwrap_or(0xa5);
            acc | (u64::from(byte) << (8 * i))
        })
    }

    pub(super) fn write(&mut self, v: &Varnode, value: u64) {
        for i in 0..u64::from(v.size) {
            self.cells
                .insert((v.space_id, v.offset + i), (value >> (8 * i)) as u8);
        }
    }
}

fn modulus(size: u32) -> u128 {
    1u128 << (8 * size)
}

fn as_signed(value: u64, size: u32) -> i128 {
    let v = i128::from(value);
    if v >= (modulus(size) / 2) as i128 {
        v - modulus(size) as i128
    } else {
        v
    }
}

fn wrap(value: i128, size: u32) -> u64 {
    value.rem_euclid(modulus(size) as i128) as u64
}

/// How a p-code run ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Ended {
    Completed,
    CallOther(i64),
}

/// Run one instruction's ops. Relative branches are followed; a
/// `CALLOTHER` ends the run (faults do not return).
pub(super) fn run(ops: &[PcodeOp], state: &mut Bytes) -> Result<Ended, String> {
    let mut k = 0usize;
    let mut steps = 0;
    while k < ops.len() {
        steps += 1;
        if steps > 10_000 {
            return Err("runaway".to_string());
        }
        let o = &ops[k];
        let r = |i: usize| state.read(&o.inputs[i]);
        let size = |i: usize| o.inputs[i].size;
        let out_size = o.output.as_ref().map_or(0, |v| v.size);
        use PcodeOpcode::*;
        let value: Option<u64> = match o.opcode {
            Copy => Some(r(0)),
            IntZExt => Some(r(0)),
            IntSExt => Some(wrap(as_signed(r(0), size(0)), out_size)),
            IntAdd => Some(wrap(i128::from(r(0)) + i128::from(r(1)), out_size)),
            IntSub => Some(wrap(i128::from(r(0)) - i128::from(r(1)), out_size)),
            IntMult => Some(((u128::from(r(0)) * u128::from(r(1))) % modulus(out_size)) as u64),
            IntAnd => Some(r(0) & r(1)),
            IntOr => Some(r(0) | r(1)),
            IntXor => Some(r(0) ^ r(1)),
            IntNegate => Some(wrap(-i128::from(r(0)) - 1, out_size)),
            Int2Comp => Some(wrap(-i128::from(r(0)), out_size)),
            IntLeft | IntRight | IntSRight => {
                let amount = r(1);
                let bits = u64::from(8 * size(0));
                Some(match o.opcode {
                    IntLeft if amount >= bits => 0,
                    IntLeft => wrap(i128::from(r(0)) << amount, out_size),
                    IntRight if amount >= bits => 0,
                    IntRight => r(0) >> amount,
                    _ => wrap(as_signed(r(0), size(0)) >> amount.min(127), out_size),
                })
            }
            IntEqual => Some(u64::from(r(0) == r(1))),
            IntNotEqual => Some(u64::from(r(0) != r(1))),
            IntLess => Some(u64::from(r(0) < r(1))),
            IntLessEqual => Some(u64::from(r(0) <= r(1))),
            IntSLess => Some(u64::from(
                as_signed(r(0), size(0)) < as_signed(r(1), size(1)),
            )),
            IntSLessEqual => Some(u64::from(
                as_signed(r(0), size(0)) <= as_signed(r(1), size(1)),
            )),
            IntCarry => Some(u64::from(
                u128::from(r(0)) + u128::from(r(1)) >= modulus(size(0)),
            )),
            IntSCarry | IntSBorrow => {
                let half = (modulus(size(0)) / 2) as i128;
                let (a, b) = (as_signed(r(0), size(0)), as_signed(r(1), size(1)));
                let v = if o.opcode == IntSCarry { a + b } else { a - b };
                Some(u64::from(v < -half || v >= half))
            }
            BoolNegate => Some(r(0) ^ 1),
            BoolAnd => Some(r(0) & r(1)),
            BoolOr => Some(r(0) | r(1)),
            BoolXor => Some(r(0) ^ r(1)),
            SubPiece => Some(if r(1) >= 8 {
                0
            } else {
                wrap(i128::from(r(0)) >> (8 * r(1)), out_size)
            }),
            Piece => Some(((u128::from(r(0)) << (8 * size(1))) | u128::from(r(1))) as u64),
            PopCount => Some(u64::from(r(0).count_ones())),
            CBranch | Branch => {
                let taken = o.opcode == Branch || r(1) != 0;
                if !o.inputs[0].is_constant {
                    return Err("branch out of the instruction".to_string());
                }
                if taken {
                    k = (k as i64 + o.inputs[0].constant_val) as usize;
                    continue;
                }
                None
            }
            CallOther => return Ok(Ended::CallOther(o.inputs[0].constant_val)),
            other => return Err(format!("executor does not model {other:?}")),
        };
        if let (Some(v), Some(out)) = (value, o.output.as_ref()) {
            state.write(out, v);
        }
        k += 1;
    }
    Ok(Ended::Completed)
}

/// The evaluator's registers as p-code register bytes.
pub(super) fn to_bytes(isa: &Isa, machine: &Machine) -> Bytes {
    let mut bytes = Bytes::default();
    for (i, _) in isa.registers.iter().enumerate() {
        let v = lower::storage_varnode(isa, Storage::Register(i)).expect("byte-sized registers");
        bytes.write(&v, machine.registers[i]);
    }
    bytes
}

/// p-code register bytes as the evaluator's registers.
pub(super) fn from_bytes(isa: &Isa, bytes: &Bytes) -> Vec<u64> {
    (0..isa.registers.len())
        .map(|i| {
            let v =
                lower::storage_varnode(isa, Storage::Register(i)).expect("byte-sized registers");
            bytes.read(&v)
        })
        .collect()
}

/// Run an instance by projection and report it in the evaluator's terms.
pub(super) fn run_projection(
    isa: &Isa,
    op: usize,
    width: Option<u32>,
    bindings: &[Binding],
    machine: &Machine,
) -> Result<(Vec<u64>, Outcome), String> {
    let projection = lower::lower(isa, op, width, bindings, 0x1000, LowerConfig::default())
        .map_err(|r| format!("refused: {r:?}"))?;
    let mut bytes = to_bytes(isa, machine);
    let ended = run(&projection.ops, &mut bytes)?;
    let outcome = match ended {
        Ended::Completed => Outcome::Completed,
        Ended::CallOther(id) => {
            let index = (id - LowerConfig::default().fault_userop_base) as usize;
            Outcome::Fault(projection.faults[index].clone())
        }
    };
    Ok((from_bytes(isa, &bytes), outcome))
}

/// Evaluate and return the registers and outcome.
pub(super) fn run_eval(
    isa: &Isa,
    op: usize,
    width: Option<u32>,
    bindings: &[Binding],
    machine: &Machine,
) -> (Machine, Outcome) {
    let mut m = machine.clone();
    let outcome = eval::execute(isa, op, width, bindings, &mut m).expect("valid bindings");
    (m, outcome)
}
