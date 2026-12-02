//! Operational semantics: a deliberately small reference evaluator.
//!
//! An instruction is an op instance applied to bindings (storage or
//! immediates). Statements run in order and every assignment updates
//! storage at once, so a later statement reads what an earlier one wrote.
//! Operands bound to storage are read through at each use, not copied on
//! entry: `ADD<32>(EAX, EAX)` reads the updated `EAX` after `dst :=`. A
//! `fault` whose condition holds ends the instruction there; writes before
//! it remain (faults are not transactional in M0, so a precise-fault ISA
//! checks before it writes). `:= undefined` leaves the value unchanged and
//! records the storage as unspecified.

use super::check::{
    Encoding, EncodingArg, Field, Instance, Isa, Storage, TExpr, TExprKind, TStmt, Target,
};
use super::syntax::{BinOp, Builtin, CastKind, CmpOp, Endian, UnOp};
use std::collections::BTreeSet;

/// What an operand is bound to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Binding {
    Storage(Storage),
    Immediate(u64),
}

/// Register contents, by register index, plus what became unspecified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Machine {
    pub registers: Vec<u64>,
    pub undefined: BTreeSet<Storage>,
}

impl Machine {
    pub fn new(isa: &Isa) -> Self {
        Self {
            registers: vec![0; isa.registers.len()],
            undefined: BTreeSet::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Completed,
    Fault(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvalError {
    NoInstance,
    Arity {
        expected: usize,
        found: usize,
    },
    /// Operand `index` is bound to storage of another width.
    Width {
        index: usize,
    },
    /// An `out`/`inout` operand bound to an immediate.
    ImmediateOutput {
        index: usize,
    },
    /// An immediate that does not fit its operand.
    ImmediateTooWide {
        index: usize,
    },
}

pub fn mask(width: u32) -> u64 {
    if width >= 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    }
}

fn signed(value: u64, width: u32) -> i64 {
    let shift = 64 - width;
    ((value << shift) as i64) >> shift
}

pub fn read(isa: &Isa, machine: &Machine, storage: Storage) -> u64 {
    match storage {
        Storage::Register(i) => machine.registers[i] & mask(isa.registers[i].width),
        Storage::Alias(i) => {
            let alias = &isa.aliases[i];
            (machine.registers[alias.base] >> alias.lo) & mask(alias.width())
        }
    }
}

pub fn write(isa: &Isa, machine: &mut Machine, storage: Storage, value: u64) {
    match storage {
        Storage::Register(i) => machine.registers[i] = value & mask(isa.registers[i].width),
        Storage::Alias(i) => {
            let alias = &isa.aliases[i];
            let value = value & mask(alias.width());
            let base = &mut machine.registers[alias.base];
            if alias.zero_extend {
                *base = value;
            } else {
                let field = mask(alias.width()) << alias.lo;
                *base = (*base & !field) | (value << alias.lo);
            }
        }
    }
}

/// Check bindings against an instance.
pub fn check_bindings(
    isa: &Isa,
    instance: &Instance,
    bindings: &[Binding],
) -> Result<(), EvalError> {
    if bindings.len() != instance.operands.len() {
        return Err(EvalError::Arity {
            expected: instance.operands.len(),
            found: bindings.len(),
        });
    }
    for (index, (binding, operand)) in bindings.iter().zip(&instance.operands).enumerate() {
        match binding {
            Binding::Storage(s) => {
                if isa.storage_width(*s) != operand.width {
                    return Err(EvalError::Width { index });
                }
            }
            Binding::Immediate(value) => {
                if operand.direction != super::syntax::Direction::In {
                    return Err(EvalError::ImmediateOutput { index });
                }
                if value & !mask(operand.width) != 0 {
                    return Err(EvalError::ImmediateTooWide { index });
                }
            }
        }
    }
    Ok(())
}

struct Frame<'a> {
    isa: &'a Isa,
    bindings: &'a [Binding],
    locals: Vec<u64>,
}

impl Frame<'_> {
    fn eval(&self, machine: &Machine, e: &TExpr) -> u64 {
        let w = e.width;
        let m = mask(w);
        match &e.kind {
            TExprKind::Const(v) => *v,
            TExprKind::Local(slot) => self.locals[*slot],
            TExprKind::Operand(i) => match self.bindings[*i] {
                Binding::Storage(s) => read(self.isa, machine, s),
                Binding::Immediate(v) => v,
            },
            TExprKind::Storage(s) => read(self.isa, machine, *s),
            TExprKind::Unary(op, inner) => {
                let v = self.eval(machine, inner);
                match op {
                    UnOp::Not => !v & m,
                    UnOp::Neg => v.wrapping_neg() & m,
                }
            }
            TExprKind::Binary(op, a, b) => {
                let x = self.eval(machine, a);
                let y = self.eval(machine, b);
                match op {
                    BinOp::Add => x.wrapping_add(y) & m,
                    BinOp::Sub => x.wrapping_sub(y) & m,
                    BinOp::Mul => x.wrapping_mul(y) & m,
                    BinOp::And => x & y,
                    BinOp::Or => x | y,
                    BinOp::Xor => x ^ y,
                    // A shift by the width or more empties the value (or
                    // fills it with the sign), as in p-code.
                    BinOp::Shl => {
                        if y >= u64::from(w) {
                            0
                        } else {
                            (x << y) & m
                        }
                    }
                    BinOp::Lshr => {
                        if y >= u64::from(w) {
                            0
                        } else {
                            x >> y
                        }
                    }
                    BinOp::Ashr => {
                        let s = signed(x, w);
                        let shift = y.min(63) as u32;
                        ((s >> shift) as u64) & m
                    }
                    BinOp::Concat => (x << b.width) | y,
                }
            }
            TExprKind::Compare(op, a, b) => {
                let x = self.eval(machine, a);
                let y = self.eval(machine, b);
                let (sx, sy) = (signed(x, a.width), signed(y, a.width));
                u64::from(match op {
                    CmpOp::Eq => x == y,
                    CmpOp::Ne => x != y,
                    CmpOp::LtU => x < y,
                    CmpOp::LtS => sx < sy,
                    CmpOp::LeU => x <= y,
                    CmpOp::LeS => sx <= sy,
                })
            }
            TExprKind::Extract(inner, lo) => (self.eval(machine, inner) >> lo) & m,
            TExprKind::Cast(kind, inner) => {
                let v = self.eval(machine, inner);
                match kind {
                    CastKind::Zext => v,
                    CastKind::Sext => (signed(v, inner.width) as u64) & m,
                    CastKind::Trunc => v & m,
                }
            }
            TExprKind::Builtin(builtin, a, b) => {
                let n = a.width;
                let x = self.eval(machine, a);
                let y = self.eval(machine, b);
                let (sx, sy) = (i128::from(signed(x, n)), i128::from(signed(y, n)));
                let (min, max) = (-(1i128 << (n - 1)), (1i128 << (n - 1)) - 1);
                u64::from(match builtin {
                    Builtin::Carry => u128::from(x) + u128::from(y) > u128::from(mask(n)),
                    Builtin::SCarry => !(min..=max).contains(&(sx + sy)),
                    Builtin::SBorrow => !(min..=max).contains(&(sx - sy)),
                })
            }
        }
    }
}

/// Run `op` at `width` on `bindings`.
pub fn execute(
    isa: &Isa,
    op: usize,
    width: Option<u32>,
    bindings: &[Binding],
    machine: &mut Machine,
) -> Result<Outcome, EvalError> {
    let instance = isa.ops[op]
        .instances
        .get(&width)
        .ok_or(EvalError::NoInstance)?;
    check_bindings(isa, instance, bindings)?;
    let mut frame = Frame {
        isa,
        bindings,
        locals: vec![0; instance.locals.len()],
    };
    let storage_of = |target: &Target| match target {
        Target::Storage(s) => *s,
        Target::Operand(i) => match bindings[*i] {
            Binding::Storage(s) => s,
            Binding::Immediate(_) => unreachable!("checked: outputs bind storage"),
        },
    };
    for stmt in &instance.body {
        match stmt {
            TStmt::Let { slot, value } => {
                let v = frame.eval(machine, value);
                frame.locals[*slot] = v;
            }
            TStmt::Assign { target, value } => {
                let v = frame.eval(machine, value);
                let s = storage_of(target);
                write(isa, machine, s, v);
                machine.undefined.remove(&s);
            }
            TStmt::Undefined { target } => {
                machine.undefined.insert(storage_of(target));
            }
            TStmt::Fault { name, cond } => {
                if frame.eval(machine, cond) != 0 {
                    return Ok(Outcome::Fault(name.clone()));
                }
            }
        }
    }
    Ok(Outcome::Completed)
}

/// A decoded instruction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decoded {
    pub op: usize,
    pub width: Option<u32>,
    pub bindings: Vec<Binding>,
    pub length: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeError {
    /// No encoding starts with these bytes.
    Undefined,
    /// The bytes end inside an encoding.
    Truncated,
}

/// Decode one instruction from the start of `bytes`.
pub fn decode(isa: &Isa, bytes: &[u8]) -> Result<Decoded, DecodeError> {
    let mut best: Option<&Encoding> = None;
    let mut truncated = false;
    'encodings: for encoding in &isa.encodings {
        let mut at = 0;
        for field in &encoding.pattern {
            match field {
                Field::Byte(b) => {
                    match bytes.get(at) {
                        Some(x) if x == b => {}
                        Some(_) => continue 'encodings,
                        None => {
                            truncated = true;
                            continue 'encodings;
                        }
                    }
                    at += 1;
                }
                Field::Immediate { bytes: n, .. } => at += *n as usize,
            }
        }
        if at > bytes.len() {
            truncated = true;
            continue;
        }
        // The checker refused encodings whose fixed bytes prefix each
        // other, so at most one matches.
        best = Some(encoding);
        break;
    }
    let Some(encoding) = best else {
        return Err(if truncated {
            DecodeError::Truncated
        } else {
            DecodeError::Undefined
        });
    };
    let mut at = 0;
    let mut immediates = Vec::new();
    for field in &encoding.pattern {
        match field {
            Field::Byte(_) => at += 1,
            Field::Immediate { bytes: n, .. } => {
                let chunk = &bytes[at..at + *n as usize];
                let value = match isa.endian {
                    Endian::Little => chunk
                        .iter()
                        .rev()
                        .fold(0u64, |v, b| (v << 8) | u64::from(*b)),
                    Endian::Big => chunk.iter().fold(0u64, |v, b| (v << 8) | u64::from(*b)),
                };
                immediates.push(value);
                at += *n as usize;
            }
        }
    }
    Ok(Decoded {
        op: encoding.op,
        width: encoding.width,
        bindings: encoding
            .args
            .iter()
            .map(|arg| match arg {
                EncodingArg::Storage(s) => Binding::Storage(*s),
                EncodingArg::Field(i) => Binding::Immediate(immediates[*i]),
            })
            .collect(),
        length: at,
    })
}
