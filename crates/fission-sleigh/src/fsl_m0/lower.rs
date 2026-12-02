//! Conservative projection of an instance to existing p-code.
//!
//! "Conservative" means every op produced computes exactly what the
//! evaluator computes, and anything that cannot be said that way is
//! refused, never approximated:
//!
//! * p-code storage is bytes. A value of width 1 is a byte holding 0 or 1
//!   (as p-code's booleans are); any other width must be a whole number of
//!   bytes. Other widths are refused.
//! * An alias projects to a sub-register varnode, so it must start and end
//!   on byte boundaries.
//! * On 1-bit values, `+`/`-` become XOR and `*` becomes AND (arithmetic
//!   modulo 2); shifts, signed comparisons and the overflow builtins are
//!   refused, because p-code would evaluate them on the whole byte.
//! * A `fault` becomes a relative `CBRANCH` around a `CALLOTHER` that the
//!   consumer must treat as not returning. p-code cannot say that, so the
//!   projection returns the fault table and the contract is the caller's.
//! * `:= undefined` produces nothing: keeping the old value is one of the
//!   values it allows.

use super::check::{Instance, Isa, Storage, TExpr, TExprKind, TStmt, Target};
use super::eval::{check_bindings, Binding, EvalError};
use super::syntax::{BinOp, Builtin, CastKind, CmpOp, Endian, UnOp};
use fission_pcode_ir::space::{RUST_SLEIGH_REGISTER_SPACE_ID, RUST_SLEIGH_UNIQUE_SPACE_ID};
use fission_pcode_ir::{PcodeOp, PcodeOpcode, Varnode};

/// Why an instance was not projected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    Binding(EvalError),
    NoInstance,
    /// A value whose width is neither 1 nor a whole number of bytes.
    Width {
        width: u32,
    },
    /// An alias that does not start and end on a byte boundary.
    UnalignedAlias {
        name: String,
    },
    /// An operation p-code would evaluate on the whole byte of a 1-bit value.
    OneBit {
        what: &'static str,
    },
}

/// The projected ops, and the names behind each `CALLOTHER` index they use
/// for faults.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Projection {
    pub ops: Vec<PcodeOp>,
    pub faults: Vec<String>,
}

/// Where temporaries go; the first fault's `CALLOTHER` index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LowerConfig {
    pub unique_base: u64,
    pub fault_userop_base: i64,
}

impl Default for LowerConfig {
    fn default() -> Self {
        Self {
            unique_base: 0x10_0000,
            fault_userop_base: 0x7000,
        }
    }
}

fn bytes(width: u32) -> Result<u32, Refusal> {
    match width {
        1 => Ok(1),
        w if w % 8 == 0 => Ok(w / 8),
        w => Err(Refusal::Width { width: w }),
    }
}

fn register(offset: u64, size: u32) -> Varnode {
    Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

fn constant(value: u64, size: u32) -> Varnode {
    Varnode::constant(value as i64, size)
}

/// The varnode that holds `storage`.
pub fn storage_varnode(isa: &Isa, storage: Storage) -> Result<Varnode, Refusal> {
    match storage {
        Storage::Register(i) => {
            let r = &isa.registers[i];
            Ok(register(r.offset, bytes(r.width)?))
        }
        Storage::Alias(i) => {
            let a = &isa.aliases[i];
            let base = &isa.registers[a.base];
            if a.lo % 8 != 0 || a.width() % 8 != 0 {
                return Err(Refusal::UnalignedAlias {
                    name: a.name.clone(),
                });
            }
            let base_bytes = bytes(base.width)?;
            let size = a.width() / 8;
            let offset = match isa.endian {
                Endian::Little => base.offset + u64::from(a.lo / 8),
                Endian::Big => base.offset + u64::from(base_bytes - (a.hi + 1) / 8),
            };
            Ok(register(offset, size))
        }
    }
}

struct Lowerer<'a> {
    isa: &'a Isa,
    bindings: &'a [Binding],
    address: u64,
    ops: Vec<PcodeOp>,
    next_unique: u64,
    locals: Vec<Varnode>,
    faults: Vec<String>,
    config: LowerConfig,
}

impl Lowerer<'_> {
    fn emit(&mut self, opcode: PcodeOpcode, output: Option<Varnode>, inputs: Vec<Varnode>) {
        self.ops.push(PcodeOp {
            seq_num: self.ops.len() as u32,
            opcode,
            address: self.address,
            output,
            inputs,
            asm_mnemonic: None,
        });
    }

    fn temp(&mut self, width: u32) -> Result<Varnode, Refusal> {
        let size = bytes(width)?;
        let offset = self.config.unique_base + self.next_unique;
        self.next_unique += 0x10;
        Ok(Varnode {
            space_id: RUST_SLEIGH_UNIQUE_SPACE_ID,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        })
    }

    fn apply(
        &mut self,
        opcode: PcodeOpcode,
        width: u32,
        inputs: Vec<Varnode>,
    ) -> Result<Varnode, Refusal> {
        let out = self.temp(width)?;
        self.emit(opcode, Some(out.clone()), inputs);
        Ok(out)
    }

    fn operand(&self, index: usize) -> Result<Varnode, Refusal> {
        match self.bindings[index] {
            Binding::Storage(s) => storage_varnode(self.isa, s),
            Binding::Immediate(v) => {
                // Width checked against the operand by `check_bindings`.
                Ok(constant(v, 8))
            }
        }
    }

    fn expr(&mut self, e: &TExpr) -> Result<Varnode, Refusal> {
        let w = e.width;
        bytes(w)?;
        match &e.kind {
            TExprKind::Const(v) => Ok(constant(*v, bytes(w)?)),
            TExprKind::Local(slot) => Ok(self.locals[*slot].clone()),
            TExprKind::Operand(i) => {
                let v = self.operand(*i)?;
                Ok(if v.is_constant {
                    constant(v.constant_val as u64, bytes(w)?)
                } else {
                    v
                })
            }
            TExprKind::Storage(s) => storage_varnode(self.isa, *s),
            TExprKind::Unary(op, inner) => {
                let x = self.expr(inner)?;
                match (op, w) {
                    (UnOp::Not, 1) => self.apply(PcodeOpcode::BoolNegate, 1, vec![x]),
                    (UnOp::Not, _) => self.apply(PcodeOpcode::IntNegate, w, vec![x]),
                    // -x = x modulo 2.
                    (UnOp::Neg, 1) => Ok(x),
                    (UnOp::Neg, _) => self.apply(PcodeOpcode::Int2Comp, w, vec![x]),
                }
            }
            TExprKind::Binary(op, a, b) => {
                let x = self.expr(a)?;
                let y = self.expr(b)?;
                let one_bit = w == 1;
                let opcode = match op {
                    BinOp::Add | BinOp::Sub if one_bit => PcodeOpcode::IntXor,
                    BinOp::Mul if one_bit => PcodeOpcode::IntAnd,
                    BinOp::Add => PcodeOpcode::IntAdd,
                    BinOp::Sub => PcodeOpcode::IntSub,
                    BinOp::Mul => PcodeOpcode::IntMult,
                    BinOp::And => PcodeOpcode::IntAnd,
                    BinOp::Or => PcodeOpcode::IntOr,
                    BinOp::Xor => PcodeOpcode::IntXor,
                    BinOp::Shl | BinOp::Lshr | BinOp::Ashr if one_bit => {
                        return Err(Refusal::OneBit { what: "a shift" });
                    }
                    BinOp::Shl => PcodeOpcode::IntLeft,
                    BinOp::Lshr => PcodeOpcode::IntRight,
                    BinOp::Ashr => PcodeOpcode::IntSRight,
                    BinOp::Concat => {
                        if a.width == 1 || b.width == 1 {
                            return Err(Refusal::OneBit {
                                what: "a concatenation",
                            });
                        }
                        PcodeOpcode::Piece
                    }
                };
                self.apply(opcode, w, vec![x, y])
            }
            TExprKind::Compare(op, a, b) => {
                if a.width == 1 && matches!(op, CmpOp::LtS | CmpOp::LeS) {
                    return Err(Refusal::OneBit {
                        what: "a signed comparison",
                    });
                }
                let x = self.expr(a)?;
                let y = self.expr(b)?;
                let opcode = match op {
                    CmpOp::Eq => PcodeOpcode::IntEqual,
                    CmpOp::Ne => PcodeOpcode::IntNotEqual,
                    CmpOp::LtU => PcodeOpcode::IntLess,
                    CmpOp::LtS => PcodeOpcode::IntSLess,
                    CmpOp::LeU => PcodeOpcode::IntLessEqual,
                    CmpOp::LeS => PcodeOpcode::IntSLessEqual,
                };
                self.apply(opcode, 1, vec![x, y])
            }
            TExprKind::Extract(inner, lo) => {
                let x = self.expr(inner)?;
                let lo = *lo;
                if inner.width == w {
                    return Ok(x);
                }
                if w == 1 {
                    let shifted = if lo == 0 {
                        x
                    } else {
                        self.apply(
                            PcodeOpcode::IntRight,
                            inner.width,
                            vec![x, constant(u64::from(lo), 4)],
                        )?
                    };
                    let low = if inner.width == 1 {
                        shifted
                    } else {
                        self.apply(PcodeOpcode::SubPiece, 8, vec![shifted, constant(0, 4)])?
                    };
                    return self.apply(PcodeOpcode::IntAnd, 1, vec![low, constant(1, 1)]);
                }
                if lo % 8 == 0 {
                    return self.apply(
                        PcodeOpcode::SubPiece,
                        w,
                        vec![x, constant(u64::from(lo / 8), 4)],
                    );
                }
                let shifted = self.apply(
                    PcodeOpcode::IntRight,
                    inner.width,
                    vec![x, constant(u64::from(lo), 4)],
                )?;
                self.apply(PcodeOpcode::SubPiece, w, vec![shifted, constant(0, 4)])
            }
            TExprKind::Cast(kind, inner) => {
                let x = self.expr(inner)?;
                if inner.width == w {
                    return Ok(x);
                }
                match kind {
                    CastKind::Zext => self.apply(PcodeOpcode::IntZExt, w, vec![x]),
                    CastKind::Sext if inner.width == 1 => {
                        // 0 -> 0, 1 -> all ones.
                        let wide = self.apply(PcodeOpcode::IntZExt, w, vec![x])?;
                        self.apply(PcodeOpcode::Int2Comp, w, vec![wide])
                    }
                    CastKind::Sext => self.apply(PcodeOpcode::IntSExt, w, vec![x]),
                    CastKind::Trunc if w == 1 => {
                        let low = self.apply(PcodeOpcode::SubPiece, 8, vec![x, constant(0, 4)])?;
                        self.apply(PcodeOpcode::IntAnd, 1, vec![low, constant(1, 1)])
                    }
                    CastKind::Trunc => {
                        self.apply(PcodeOpcode::SubPiece, w, vec![x, constant(0, 4)])
                    }
                }
            }
            TExprKind::Builtin(builtin, a, b) => {
                if a.width == 1 {
                    return Err(Refusal::OneBit {
                        what: "an overflow test",
                    });
                }
                let x = self.expr(a)?;
                let y = self.expr(b)?;
                let opcode = match builtin {
                    Builtin::Carry => PcodeOpcode::IntCarry,
                    Builtin::SCarry => PcodeOpcode::IntSCarry,
                    Builtin::SBorrow => PcodeOpcode::IntSBorrow,
                };
                self.apply(opcode, 1, vec![x, y])
            }
        }
    }

    fn target(&self, target: &Target) -> Storage {
        match target {
            Target::Storage(s) => *s,
            Target::Operand(i) => match self.bindings[*i] {
                Binding::Storage(s) => s,
                Binding::Immediate(_) => unreachable!("checked: outputs bind storage"),
            },
        }
    }

    fn stmt(&mut self, stmt: &TStmt) -> Result<(), Refusal> {
        match stmt {
            TStmt::Let { value, .. } => {
                // A `let` names the value now; storage it reads may change.
                let v = self.expr(value)?;
                let slot = self.temp(value.width)?;
                self.emit(PcodeOpcode::Copy, Some(slot.clone()), vec![v]);
                self.locals.push(slot);
            }
            TStmt::Assign { target, value } => {
                let v = self.expr(value)?;
                let storage = self.target(target);
                let out = storage_varnode(self.isa, storage)?;
                self.emit(PcodeOpcode::Copy, Some(out.clone()), vec![v]);
                if let Storage::Alias(i) = storage {
                    if self.isa.aliases[i].zero_extend {
                        let base =
                            storage_varnode(self.isa, Storage::Register(self.isa.aliases[i].base))?;
                        if base.size > out.size {
                            self.emit(PcodeOpcode::IntZExt, Some(base), vec![out]);
                        }
                    }
                }
            }
            TStmt::Undefined { .. } => {}
            TStmt::Fault { name, cond } => {
                let c = self.expr(cond)?;
                let index = match self.faults.iter().position(|f| f == name) {
                    Some(i) => i,
                    None => {
                        self.faults.push(name.clone());
                        self.faults.len() - 1
                    }
                };
                let clear = self.apply(PcodeOpcode::BoolNegate, 1, vec![c])?;
                // Relative target: skip the `CALLOTHER` when the fault
                // condition is clear.
                self.emit(PcodeOpcode::CBranch, None, vec![constant(2, 4), clear]);
                self.emit(
                    PcodeOpcode::CallOther,
                    None,
                    vec![Varnode::constant(
                        self.config.fault_userop_base + index as i64,
                        4,
                    )],
                );
            }
        }
        Ok(())
    }
}

/// Project `op` at `width` on `bindings` to p-code at `address`.
pub fn lower(
    isa: &Isa,
    op: usize,
    width: Option<u32>,
    bindings: &[Binding],
    address: u64,
    config: LowerConfig,
) -> Result<Projection, Refusal> {
    let instance: &Instance = isa.ops[op]
        .instances
        .get(&width)
        .ok_or(Refusal::NoInstance)?;
    check_bindings(isa, instance, bindings).map_err(Refusal::Binding)?;
    let mut lowerer = Lowerer {
        isa,
        bindings,
        address,
        ops: Vec::new(),
        next_unique: 0,
        locals: Vec::new(),
        faults: Vec::new(),
        config,
    };
    for stmt in &instance.body {
        lowerer.stmt(stmt)?;
    }
    Ok(Projection {
        ops: lowerer.ops,
        faults: lowerer.faults,
    })
}
