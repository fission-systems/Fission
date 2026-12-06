//! The bit-vector expressions an obligation states, and their lift from
//! straight-line P-code.
//!
//! This module owns its own expression type so that the formal prototype
//! does not extend the retired DIR product contract (ADR 0021, "DIR is an
//! internal verification tool"): it reads `fission-pcode-ir` and nothing of
//! `product` or `native`.
//!
//! The fragment is fixed-width integer P-code with no memory, no control
//! flow and no floating point. [`lift`] follows the P-code interpreter in
//! `fission-emulator` op for op; the tests check every opcode it admits
//! against that interpreter, which ADR 0021 names as the oracle, and against
//! the Lean library's meaning.

use fission_pcode_ir::{PcodeOp, PcodeOpcode, Varnode};
use std::collections::BTreeMap;

/// A binary operation of the semantics library.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BinaryOp {
    Add,
    Sub,
    Mul,
    And,
    Or,
    Xor,
    Equal,
    NotEqual,
    Less,
    LessEqual,
    SignedLess,
    SignedLessEqual,
    /// P-code's `INT_LEFT`: 0 once the count reaches the width.
    ShiftLeft,
    /// P-code's `INT_RIGHT`: 0 once the count reaches the width.
    ShiftRight,
}

impl BinaryOp {
    /// Its name in `formal/FissionFormal/PCode.lean`.
    pub fn lean_name(self) -> &'static str {
        match self {
            BinaryOp::Add => "add",
            BinaryOp::Sub => "sub",
            BinaryOp::Mul => "mul",
            BinaryOp::And => "band",
            BinaryOp::Or => "bor",
            BinaryOp::Xor => "bxor",
            BinaryOp::Equal => "eq",
            BinaryOp::NotEqual => "ne",
            BinaryOp::Less => "ult",
            BinaryOp::LessEqual => "ule",
            BinaryOp::SignedLess => "slt",
            BinaryOp::SignedLessEqual => "sle",
            BinaryOp::ShiftLeft => "shl",
            BinaryOp::ShiftRight => "lshr",
        }
    }
}

/// A change of width.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConvertOp {
    ZeroExtend,
    SignExtend,
    /// Bits `lsb_bits..` of the operand, P-code's `SUBPIECE`.
    Truncate {
        lsb_bits: u32,
    },
}

/// A fixed-width bit-vector expression. Every node carries its width.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum BitExpr {
    Input {
        index: usize,
        bits: u32,
    },
    Constant {
        value: u64,
        bits: u32,
    },
    Binary {
        op: BinaryOp,
        left: Box<BitExpr>,
        right: Box<BitExpr>,
        bits: u32,
    },
    Convert {
        op: ConvertOp,
        value: Box<BitExpr>,
        bits: u32,
    },
}

impl BitExpr {
    pub fn bits(&self) -> u32 {
        match self {
            BitExpr::Input { bits, .. }
            | BitExpr::Constant { bits, .. }
            | BitExpr::Binary { bits, .. }
            | BitExpr::Convert { bits, .. } => *bits,
        }
    }

    pub fn binary(op: BinaryOp, left: BitExpr, right: BitExpr, bits: u32) -> Self {
        BitExpr::Binary {
            op,
            left: Box::new(left),
            right: Box::new(right),
            bits,
        }
    }

    pub fn convert(op: ConvertOp, value: BitExpr, bits: u32) -> Self {
        BitExpr::Convert {
            op,
            value: Box::new(value),
            bits,
        }
    }

    /// The same expression with input `i` renamed to `map[i]`.
    pub fn renumber(&self, map: &[usize]) -> Self {
        match self {
            BitExpr::Input { index, bits } => BitExpr::Input {
                index: map[*index],
                bits: *bits,
            },
            BitExpr::Constant { .. } => self.clone(),
            BitExpr::Binary {
                op,
                left,
                right,
                bits,
            } => BitExpr::binary(*op, left.renumber(map), right.renumber(map), *bits),
            BitExpr::Convert { op, value, bits } => {
                BitExpr::convert(*op, value.renumber(map), *bits)
            }
        }
    }
}

/// A register-like location: a space, an offset and a size in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Location {
    pub space_id: u64,
    pub offset: u64,
    pub size: u32,
}

impl Location {
    pub fn of(varnode: &Varnode) -> Self {
        Self {
            space_id: varnode.space_id,
            offset: varnode.offset,
            size: varnode.size,
        }
    }

    fn end(&self) -> u64 {
        self.offset.saturating_add(u64::from(self.size))
    }
}

/// The value straight-line P-code leaves in one location, as an expression
/// over the locations it reads before writing them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lifted {
    /// Input `i` of the expression is `inputs[i]`.
    pub inputs: Vec<Location>,
    pub output: Location,
    pub expr: BitExpr,
}

/// Why P-code is outside the fragment.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LiftError {
    #[error("op {index}: {opcode:?} is not in the fragment")]
    Unsupported { index: usize, opcode: PcodeOpcode },
    #[error("op {index}: {reason}")]
    Malformed { index: usize, reason: &'static str },
    #[error("op {index}: space {space_id} is not a value space")]
    Space { index: usize, space_id: u64 },
    #[error("op {index}: a {size}-byte varnode is outside 1..=8 bytes")]
    Width { index: usize, size: u32 },
    #[error("space {space_id}: [{a_offset:#x}, +{a_size}) and [{b_offset:#x}, +{b_size}) overlap")]
    Overlap {
        space_id: u64,
        a_offset: u64,
        a_size: u32,
        b_offset: u64,
        b_size: u32,
    },
    #[error("no op writes the output")]
    NoOutput,
}

fn mask(bits: u32) -> u64 {
    if bits >= 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    }
}

/// Every distinct location the ops touch must be disjoint from every other.
/// Sub-register views (`EAX` inside `RAX`) are refused rather than modelled:
/// the fragment has no byte-level register file.
fn reject_overlaps(ops: &[PcodeOp], output: Location) -> Result<(), LiftError> {
    let mut locations = vec![output];
    for op in ops {
        locations.extend(
            op.output
                .iter()
                .chain(&op.inputs)
                .filter(|v| !v.is_constant)
                .map(Location::of),
        );
    }
    locations.sort();
    locations.dedup();
    for (i, a) in locations.iter().enumerate() {
        for b in &locations[i + 1..] {
            if b.space_id != a.space_id {
                break;
            }
            if b.offset < a.end() {
                return Err(LiftError::Overlap {
                    space_id: a.space_id,
                    a_offset: a.offset,
                    a_size: a.size,
                    b_offset: b.offset,
                    b_size: b.size,
                });
            }
        }
    }
    Ok(())
}

struct Lifter<'a> {
    value_spaces: &'a [u64],
    defined: BTreeMap<Location, BitExpr>,
    inputs: Vec<Location>,
}

impl Lifter<'_> {
    fn read(&mut self, index: usize, varnode: &Varnode) -> Result<BitExpr, LiftError> {
        if !(1..=8).contains(&varnode.size) {
            return Err(LiftError::Width {
                index,
                size: varnode.size,
            });
        }
        let bits = varnode.size * 8;
        if varnode.is_constant {
            return Ok(BitExpr::Constant {
                value: (varnode.constant_val as u64) & mask(bits),
                bits,
            });
        }
        if !self.value_spaces.contains(&varnode.space_id) {
            return Err(LiftError::Space {
                index,
                space_id: varnode.space_id,
            });
        }
        let location = Location::of(varnode);
        if let Some(expr) = self.defined.get(&location) {
            return Ok(expr.clone());
        }
        let input = match self.inputs.iter().position(|l| *l == location) {
            Some(i) => i,
            None => {
                self.inputs.push(location);
                self.inputs.len() - 1
            }
        };
        Ok(BitExpr::Input { index: input, bits })
    }

    fn op(&mut self, index: usize, op: &PcodeOp) -> Result<(), LiftError> {
        use BinaryOp as B;
        let malformed = |reason| LiftError::Malformed { index, reason };
        let output = op.output.as_ref().ok_or(malformed("no output"))?;
        if output.is_constant || !self.value_spaces.contains(&output.space_id) {
            return Err(LiftError::Space {
                index,
                space_id: output.space_id,
            });
        }
        if !(1..=8).contains(&output.size) {
            return Err(LiftError::Width {
                index,
                size: output.size,
            });
        }
        let bits = output.size * 8;
        let arity = |n: usize| {
            if op.inputs.len() == n {
                Ok(())
            } else {
                Err(malformed("wrong number of inputs"))
            }
        };
        let same = |a: &Varnode, b: &Varnode| {
            if a.size == b.size {
                Ok(())
            } else {
                Err(malformed("operand sizes differ"))
            }
        };
        let zero = |bits| BitExpr::Constant { value: 0, bits };
        let truth = |e: BitExpr, bits| {
            let w = e.bits();
            BitExpr::binary(B::NotEqual, e, zero(w), bits)
        };
        let expr = match op.opcode {
            PcodeOpcode::Copy => {
                arity(1)?;
                same(&op.inputs[0], output)?;
                self.read(index, &op.inputs[0])?
            }
            PcodeOpcode::IntAdd
            | PcodeOpcode::IntSub
            | PcodeOpcode::IntMult
            | PcodeOpcode::IntAnd
            | PcodeOpcode::IntOr
            | PcodeOpcode::IntXor => {
                arity(2)?;
                same(&op.inputs[0], output)?;
                same(&op.inputs[1], output)?;
                let a = self.read(index, &op.inputs[0])?;
                let b = self.read(index, &op.inputs[1])?;
                let o = match op.opcode {
                    PcodeOpcode::IntAdd => B::Add,
                    PcodeOpcode::IntSub => B::Sub,
                    PcodeOpcode::IntMult => B::Mul,
                    PcodeOpcode::IntAnd => B::And,
                    PcodeOpcode::IntOr => B::Or,
                    _ => B::Xor,
                };
                BitExpr::binary(o, a, b, bits)
            }
            PcodeOpcode::IntEqual
            | PcodeOpcode::IntNotEqual
            | PcodeOpcode::IntLess
            | PcodeOpcode::IntLessEqual
            | PcodeOpcode::IntSLess
            | PcodeOpcode::IntSLessEqual => {
                arity(2)?;
                same(&op.inputs[0], &op.inputs[1])?;
                let a = self.read(index, &op.inputs[0])?;
                let b = self.read(index, &op.inputs[1])?;
                let o = match op.opcode {
                    PcodeOpcode::IntEqual => B::Equal,
                    PcodeOpcode::IntNotEqual => B::NotEqual,
                    PcodeOpcode::IntLess => B::Less,
                    PcodeOpcode::IntLessEqual => B::LessEqual,
                    PcodeOpcode::IntSLess => B::SignedLess,
                    _ => B::SignedLessEqual,
                };
                BitExpr::binary(o, a, b, bits)
            }
            PcodeOpcode::IntLeft | PcodeOpcode::IntRight => {
                arity(2)?;
                same(&op.inputs[0], output)?;
                let a = self.read(index, &op.inputs[0])?;
                // The count keeps its own width: the library compares it
                // with the operand's width before shifting.
                let n = self.read(index, &op.inputs[1])?;
                let o = if op.opcode == PcodeOpcode::IntLeft {
                    B::ShiftLeft
                } else {
                    B::ShiftRight
                };
                BitExpr::binary(o, a, n, bits)
            }
            PcodeOpcode::IntZExt | PcodeOpcode::IntSExt => {
                arity(1)?;
                if op.inputs[0].size > output.size {
                    return Err(malformed("extension narrows"));
                }
                let a = self.read(index, &op.inputs[0])?;
                let o = if op.opcode == PcodeOpcode::IntZExt {
                    ConvertOp::ZeroExtend
                } else {
                    ConvertOp::SignExtend
                };
                BitExpr::convert(o, a, bits)
            }
            PcodeOpcode::SubPiece => {
                arity(2)?;
                let offset = &op.inputs[1];
                if !offset.is_constant || offset.constant_val < 0 {
                    return Err(malformed("SUBPIECE offset is not a constant"));
                }
                let lsb_bits = u32::try_from(offset.constant_val)
                    .ok()
                    .and_then(|bytes| bytes.checked_mul(8))
                    .ok_or(malformed("SUBPIECE offset is too large"))?;
                let a = self.read(index, &op.inputs[0])?;
                BitExpr::convert(ConvertOp::Truncate { lsb_bits }, a, bits)
            }
            PcodeOpcode::IntNegate => {
                arity(1)?;
                same(&op.inputs[0], output)?;
                let a = self.read(index, &op.inputs[0])?;
                let ones = BitExpr::Constant {
                    value: mask(bits),
                    bits,
                };
                BitExpr::binary(B::Xor, a, ones, bits)
            }
            PcodeOpcode::Int2Comp => {
                arity(1)?;
                same(&op.inputs[0], output)?;
                let a = self.read(index, &op.inputs[0])?;
                BitExpr::binary(B::Sub, zero(bits), a, bits)
            }
            PcodeOpcode::BoolNegate => {
                arity(1)?;
                let a = self.read(index, &op.inputs[0])?;
                let w = a.bits();
                BitExpr::binary(B::Equal, a, zero(w), bits)
            }
            PcodeOpcode::BoolAnd | PcodeOpcode::BoolOr | PcodeOpcode::BoolXor => {
                arity(2)?;
                let a = self.read(index, &op.inputs[0])?;
                let b = self.read(index, &op.inputs[1])?;
                let o = match op.opcode {
                    PcodeOpcode::BoolAnd => B::And,
                    PcodeOpcode::BoolOr => B::Or,
                    _ => B::Xor,
                };
                BitExpr::binary(o, truth(a, bits), truth(b, bits), bits)
            }
            PcodeOpcode::IntCarry | PcodeOpcode::IntSCarry | PcodeOpcode::IntSBorrow => {
                arity(2)?;
                same(&op.inputs[0], &op.inputs[1])?;
                let a = self.read(index, &op.inputs[0])?;
                let b = self.read(index, &op.inputs[1])?;
                let w = a.bits();
                match op.opcode {
                    // Unsigned add overflows exactly when the sum wraps
                    // below an operand.
                    PcodeOpcode::IntCarry => {
                        BitExpr::binary(B::Less, BitExpr::binary(B::Add, a.clone(), b, w), a, bits)
                    }
                    // Signed add overflows iff `(a + b) <s a` disagrees
                    // with `b <s 0`.
                    PcodeOpcode::IntSCarry => BitExpr::binary(
                        B::NotEqual,
                        BitExpr::binary(
                            B::SignedLess,
                            BitExpr::binary(B::Add, a.clone(), b.clone(), w),
                            a,
                            bits,
                        ),
                        BitExpr::binary(B::SignedLess, b, zero(w), bits),
                        bits,
                    ),
                    // Signed subtract overflows iff `a <s b` disagrees with
                    // `(a - b) <s 0`.
                    _ => BitExpr::binary(
                        B::NotEqual,
                        BitExpr::binary(B::SignedLess, a.clone(), b.clone(), bits),
                        BitExpr::binary(
                            B::SignedLess,
                            BitExpr::binary(B::Sub, a, b, w),
                            zero(w),
                            bits,
                        ),
                        bits,
                    ),
                }
            }
            opcode => return Err(LiftError::Unsupported { index, opcode }),
        };
        self.defined.insert(Location::of(output), expr);
        Ok(())
    }
}

/// The value `ops`, run in order, leave in `output`, over the locations they
/// read before writing. Only locations in `value_spaces` (registers,
/// temporaries) are admitted; memory, control flow and floating point are
/// refused.
pub fn lift(ops: &[PcodeOp], value_spaces: &[u64], output: Location) -> Result<Lifted, LiftError> {
    reject_overlaps(ops, output)?;
    let mut lifter = Lifter {
        value_spaces,
        defined: BTreeMap::new(),
        inputs: Vec::new(),
    };
    for (index, op) in ops.iter().enumerate() {
        lifter.op(index, op)?;
    }
    let expr = lifter.defined.remove(&output).ok_or(LiftError::NoOutput)?;
    Ok(Lifted {
        inputs: lifter.inputs,
        output,
        expr,
    })
}
