//! Direct-threaded VM dispatch discovery for mutated/obfuscated runtimes
//! (e.g. VMProtect 3.x and CodeVirtualizer) that lack a single global
//! `[base + index*8]` handler table.
//!
//! This module performs bounded, read-only structural discovery only: it
//! follows direct `call`/`jmp` hops from the image entry point using
//! Rust-Sleigh p-code lifting and summarizes the indirect-jump (`FF /4`)
//! distribution inside the target executable section without guessing handler
//! semantics or emitting fake control-flow edges.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::{Deserialize, Serialize};

use crate::{PcodeOp, PcodeOpcode, Varnode};
use fission_loader::loader::LoadedBinary;

use super::bytecode::{TransformOp, VmEntryRegSlot, VmExpr};
use super::reg_handler::RegMapIndex;
use fission_loader::loader::packers::VmRecognitionVerdict;

const MAX_SCAN_BYTES: usize = 8 * 1024 * 1024;
const MAX_SAMPLE_SITES: usize = 32;
const MAX_ADD_JMP_SAMPLES: usize = 16;
const MAX_ADD_JMP_PROBES: usize = 64;
const HOP_DECODE_BYTES: usize = 64;
const RAM_SPACE_ID: u64 = 3;

/// Compiled rolling-key delta decoder extracted from the lifted p-code window
/// preceding a verified `add target_reg, delta_reg; jmp target_reg` site.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmThreadedDeltaProgram {
    pub dispatch_site: u64,
    pub handler_reg: String,
    pub delta_reg: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_reg: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vip_reg: Option<String>,
    pub vip_step: i64,
    pub delta_width: u8,
    pub delta_expr: VmExpr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_update_op: Option<TransformOp>,
}

/// One decoded transition from a direct-threaded rolling-key stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecodedThreadedStep {
    pub step_index: usize,
    pub handler_address: u64,
    pub vip_before: u64,
    pub vip_after: u64,
    pub raw_delta: u32,
    pub decoded_delta: i64,
    pub key_before: u64,
    pub key_after: u64,
    pub next_handler: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecodedThreadedStream {
    pub steps: Vec<DecodedThreadedStep>,
    pub stop_reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum DSym {
    Raw,
    Reg(u64),
    StackBase(i64),
    Const(u64),
    Not(u8, Box<DSym>),
    Neg(u8, Box<DSym>),
    ZExt(u8, Box<DSym>),
    SExt(u8, Box<DSym>),
    Slice(u8, u8, Box<DSym>),
    Bin(TransformOp, u8, Box<DSym>, Box<DSym>),
    Unknown,
}

/// Largest expression tree one symbolic value may hold. Values are trees, not
/// shared DAGs, so a window such as repeated `add eax, eax` doubles one on
/// every instruction.
const MAX_SYM_NODES: usize = 1024;

/// Whether `sym` has at most `budget` nodes; stops walking once it does not.
fn d_fits(sym: &DSym, budget: &mut usize) -> bool {
    let Some(rest) = budget.checked_sub(1) else {
        return false;
    };
    *budget = rest;
    match sym {
        DSym::Raw | DSym::Reg(_) | DSym::StackBase(_) | DSym::Const(_) | DSym::Unknown => true,
        DSym::Not(_, a)
        | DSym::Neg(_, a)
        | DSym::ZExt(_, a)
        | DSym::SExt(_, a)
        | DSym::Slice(_, _, a) => d_fits(a, budget),
        DSym::Bin(_, _, a, b) => d_fits(a, budget) && d_fits(b, budget),
    }
}

/// `sym`, or `Unknown` when it is over [`MAX_SYM_NODES`].
fn d_bounded(sym: DSym) -> DSym {
    if d_fits(&sym, &mut { MAX_SYM_NODES }) {
        sym
    } else {
        DSym::Unknown
    }
}

fn dmask(w: u8) -> u64 {
    if w >= 8 {
        u64::MAX
    } else if w == 0 {
        0
    } else {
        (1u64 << (u32::from(w) * 8)) - 1
    }
}

fn dsext(v: u64, w: u8) -> u64 {
    if w == 0 || w >= 8 {
        return v;
    }
    let sh = 64 - u32::from(w) * 8;
    (((v << sh) as i64) >> sh) as u64
}

fn d_bin(op: TransformOp, w: u8, a: DSym, b: DSym) -> DSym {
    match (&a, &b) {
        (DSym::Const(x), DSym::Const(y)) => {
            let m = dmask(w);
            let x = *x & m;
            let y = *y & m;
            let sm = if w >= 8 { 63 } else { 31 };
            let r = match op {
                TransformOp::Add => x.wrapping_add(y),
                TransformOp::Sub => x.wrapping_sub(y),
                TransformOp::Xor => x ^ y,
                TransformOp::And => x & y,
                TransformOp::Or => x | y,
                TransformOp::Mul => x.wrapping_mul(y),
                TransformOp::Shl => x.wrapping_shl((y & sm) as u32),
                TransformOp::Shr => x.wrapping_shr((y & sm) as u32),
                TransformOp::Sar => (dsext(x, w) as i64).wrapping_shr((y & sm) as u32) as u64,
            };
            return DSym::Const(r & m);
        }
        (DSym::StackBase(off), DSym::Const(y)) if op == TransformOp::Add => {
            return DSym::StackBase(off.wrapping_add(*y as i64));
        }
        (DSym::StackBase(off), DSym::Const(y)) if op == TransformOp::Sub => {
            return DSym::StackBase(off.wrapping_sub(*y as i64));
        }
        (DSym::Const(x), DSym::StackBase(off)) if op == TransformOp::Add => {
            return DSym::StackBase(off.wrapping_add(*x as i64));
        }
        _ => {}
    }
    if matches!(a, DSym::Unknown) || matches!(b, DSym::Unknown) {
        return DSym::Unknown;
    }
    DSym::Bin(op, w, Box::new(a), Box::new(b))
}

fn d_slice(x: DSym, byte_off: u8, w: u8) -> DSym {
    if byte_off == 0 && w >= 8 {
        return x;
    }
    match x {
        DSym::Const(v) => {
            let shifted = if byte_off >= 8 {
                0
            } else {
                v >> (u32::from(byte_off) * 8)
            };
            DSym::Const(shifted & dmask(w))
        }
        DSym::ZExt(sw, inner) if byte_off == 0 && w <= sw => *inner,
        DSym::SExt(sw, inner) if byte_off == 0 && w <= sw => *inner,
        DSym::Unknown => DSym::Unknown,
        other => DSym::Slice(byte_off, w, Box::new(other)),
    }
}

fn d_expr_nodes(e: &VmExpr, depth: usize) -> usize {
    if depth > 48 {
        return 0;
    }
    match e {
        VmExpr::Raw | VmExpr::Key | VmExpr::Const { .. } => 1,
        VmExpr::Not { inner, .. }
        | VmExpr::Neg { inner, .. }
        | VmExpr::ZExt { inner, .. }
        | VmExpr::SExt { inner, .. }
        | VmExpr::Slice { inner, .. } => 1 + d_expr_nodes(inner, depth + 1),
        VmExpr::Bin { lhs, rhs, .. } => {
            1 + d_expr_nodes(lhs, depth + 1) + d_expr_nodes(rhs, depth + 1)
        }
    }
}

fn d_unwrap_trivial_slice(e: &VmExpr) -> &VmExpr {
    match e {
        VmExpr::Slice {
            byte_offset: 0,
            width: 4,
            inner,
        } => d_unwrap_trivial_slice(inner),
        other => other,
    }
}

fn d_is_identity(e: &VmExpr) -> bool {
    matches!(d_unwrap_trivial_slice(e), VmExpr::Raw)
}

fn d_contains_raw(s: &DSym, depth: usize) -> bool {
    if depth > 48 {
        return false;
    }
    match s {
        DSym::Raw => true,
        DSym::Not(_, x) | DSym::Neg(_, x) | DSym::ZExt(_, x) | DSym::SExt(_, x) => {
            d_contains_raw(x, depth + 1)
        }
        DSym::Slice(_, _, x) => d_contains_raw(x, depth + 1),
        DSym::Bin(_, _, a, b) => d_contains_raw(a, depth + 1) || d_contains_raw(b, depth + 1),
        _ => false,
    }
}

fn d_first_other_reg(s: &DSym, exclude_off: u64, depth: usize) -> Option<u64> {
    if depth > 48 {
        return None;
    }
    match s {
        DSym::Reg(off) if *off != exclude_off => Some(*off),
        DSym::Not(_, x) | DSym::Neg(_, x) | DSym::ZExt(_, x) | DSym::SExt(_, x) => {
            d_first_other_reg(x, exclude_off, depth + 1)
        }
        DSym::Slice(_, _, x) => d_first_other_reg(x, exclude_off, depth + 1),
        DSym::Bin(_, _, a, b) => d_first_other_reg(a, exclude_off, depth + 1)
            .or_else(|| d_first_other_reg(b, exclude_off, depth + 1)),
        _ => None,
    }
}

fn d_to_vm_expr(s: &DSym, key_off: Option<u64>, depth: usize) -> Option<VmExpr> {
    if depth > 48 {
        return None;
    }
    Some(match s {
        DSym::Raw => VmExpr::Raw,
        DSym::Const(v) => VmExpr::Const { value: *v },
        DSym::Reg(off) if Some(*off) == key_off => VmExpr::Key,
        DSym::Not(w, x) => VmExpr::Not {
            width: *w,
            inner: Box::new(d_to_vm_expr(x, key_off, depth + 1)?),
        },
        DSym::Neg(w, x) => VmExpr::Neg {
            width: *w,
            inner: Box::new(d_to_vm_expr(x, key_off, depth + 1)?),
        },
        DSym::ZExt(sw, x) => VmExpr::ZExt {
            src_width: *sw,
            inner: Box::new(d_to_vm_expr(x, key_off, depth + 1)?),
        },
        DSym::SExt(sw, x) => VmExpr::SExt {
            src_width: *sw,
            inner: Box::new(d_to_vm_expr(x, key_off, depth + 1)?),
        },
        DSym::Slice(bo, w, x) => VmExpr::Slice {
            byte_offset: *bo,
            width: *w,
            inner: Box::new(d_to_vm_expr(x, key_off, depth + 1)?),
        },
        DSym::Bin(op, w, a, b) => VmExpr::Bin {
            kind: *op,
            width: *w,
            lhs: Box::new(d_to_vm_expr(a, key_off, depth + 1)?),
            rhs: Box::new(d_to_vm_expr(b, key_off, depth + 1)?),
        },
        _ => return None,
    })
}

fn d_vip_step(s: &DSym, reg_off: u64) -> Option<i64> {
    match s {
        DSym::Bin(TransformOp::Add, _, a, b) => match (a.as_ref(), b.as_ref()) {
            (DSym::Reg(r), DSym::Const(c)) | (DSym::Const(c), DSym::Reg(r)) if *r == reg_off => {
                let step = *c as i64;
                matches!(step, 1 | 2 | 4 | 8 | -1 | -2 | -4 | -8).then_some(step)
            }
            _ => None,
        },
        DSym::Bin(TransformOp::Sub, _, a, b) => match (a.as_ref(), b.as_ref()) {
            (DSym::Reg(r), DSym::Const(c)) if *r == reg_off => {
                let step = (*c as i64).wrapping_neg();
                matches!(step, 1 | 2 | 4 | 8 | -1 | -2 | -4 | -8).then_some(step)
            }
            _ => None,
        },
        _ => None,
    }
}

fn d_key_update(s: &DSym, reg_off: u64) -> Option<TransformOp> {
    match s {
        // 4-byte stack-slot merge: `(reg & 0xffff_ffff_0000_0000) | zext4(low_update)`.
        DSym::Bin(TransformOp::Or, 8, a, b) => {
            let is_hi_mask = |x: &DSym| {
                matches!(
                    x,
                    DSym::Bin(TransformOp::And, 8, r, m)
                        if matches!(r.as_ref(), DSym::Reg(o) if *o == reg_off)
                            && matches!(m.as_ref(), DSym::Const(0xFFFF_FFFF_0000_0000))
                )
            };
            if is_hi_mask(a) {
                d_key_update(b, reg_off)
            } else if is_hi_mask(b) {
                d_key_update(a, reg_off)
            } else {
                None
            }
        }
        DSym::Bin(op @ (TransformOp::Xor | TransformOp::Add | TransformOp::Sub), _, a, b) => {
            let is_key_ref = |x: &DSym| match x {
                DSym::Reg(r) if *r == reg_off => true,
                DSym::Slice(0, _, inner) => matches!(inner.as_ref(), DSym::Reg(r) if *r == reg_off),
                DSym::ZExt(_, inner) => match inner.as_ref() {
                    DSym::Reg(r) if *r == reg_off => true,
                    DSym::Slice(0, _, s_in) => {
                        matches!(s_in.as_ref(), DSym::Reg(r) if *r == reg_off)
                    }
                    _ => false,
                },
                _ => false,
            };
            if is_key_ref(a) && d_contains_raw(b, 0) {
                Some(*op)
            } else if is_key_ref(b) && *op != TransformOp::Sub && d_contains_raw(a, 0) {
                Some(*op)
            } else {
                None
            }
        }
        DSym::ZExt(_, inner) | DSym::Slice(0, _, inner) => d_key_update(inner, reg_off),
        _ => None,
    }
}

struct DeltaSymEval<'a> {
    index: &'a RegMapIndex,
    regs: HashMap<(u64, u64), DSym>,
    stack: BTreeMap<i64, (u32, DSym)>,
    rsp_key: (u64, u64),
}

impl<'a> DeltaSymEval<'a> {
    fn new(index: &'a RegMapIndex, delta_key: (u64, u64)) -> Option<Self> {
        let rsp_key = index.key("RSP")?;
        let mut regs = HashMap::new();
        regs.insert(rsp_key, DSym::StackBase(0));
        for &(space, off) in index.parent_names.keys() {
            if (space, off) == rsp_key {
                continue;
            }
            if (space, off) == delta_key {
                regs.insert((space, off), DSym::Raw);
            } else {
                regs.insert((space, off), DSym::Reg(off));
            }
        }
        Some(Self {
            index,
            regs,
            stack: BTreeMap::new(),
            rsp_key,
        })
    }

    fn read(&self, vn: &Varnode) -> DSym {
        if vn.is_constant {
            return DSym::Const((vn.constant_val as u64) & dmask(vn.size as u8));
        }
        if let Some((parent, rel)) = self.index.lookup_parent(vn.space_id, vn.offset, vn.size) {
            let base = self
                .regs
                .get(&(parent.space, parent.base_offset))
                .cloned()
                .unwrap_or(DSym::Unknown);
            return d_slice(base, rel as u8, vn.size as u8);
        }
        self.regs
            .get(&(vn.space_id, vn.offset))
            .cloned()
            .unwrap_or(DSym::Unknown)
    }

    fn write(&mut self, vn: &Varnode, val: DSym) {
        if vn.is_constant {
            return;
        }
        let val = d_bounded(val);
        if let Some((parent, rel)) = self.index.lookup_parent(vn.space_id, vn.offset, vn.size) {
            let pkey = (parent.space, parent.base_offset);
            if rel == 0
                && (vn.size == parent.parent_size || (vn.size == 4 && parent.parent_size == 8))
            {
                self.regs.insert(pkey, val);
            } else {
                self.regs.insert(pkey, DSym::Unknown);
            }
            return;
        }
        self.regs.insert((vn.space_id, vn.offset), val);
    }

    fn step(&mut self, op: &PcodeOp) {
        let w = op.output.as_ref().map_or(8, |o| o.size) as u8;
        match op.opcode {
            PcodeOpcode::Copy | PcodeOpcode::Cast => {
                if let (Some(out), Some(src)) = (&op.output, op.inputs.first()) {
                    let v = self.read(src);
                    self.write(out, v);
                }
            }
            PcodeOpcode::IntZExt => {
                if let (Some(out), Some(src)) = (&op.output, op.inputs.first()) {
                    let v = self.read(src);
                    let wrapped = match v {
                        DSym::Const(c) => DSym::Const(c & dmask(src.size as u8)),
                        DSym::Unknown => DSym::Unknown,
                        other => DSym::ZExt(src.size as u8, Box::new(other)),
                    };
                    self.write(out, wrapped);
                }
            }
            PcodeOpcode::IntSExt => {
                if let (Some(out), Some(src)) = (&op.output, op.inputs.first()) {
                    let v = self.read(src);
                    let wrapped = match v {
                        DSym::Const(c) => DSym::Const(dsext(c, src.size as u8)),
                        DSym::Unknown => DSym::Unknown,
                        other => DSym::SExt(src.size as u8, Box::new(other)),
                    };
                    self.write(out, wrapped);
                }
            }
            PcodeOpcode::IntNegate => {
                if let (Some(out), Some(src)) = (&op.output, op.inputs.first()) {
                    let v = self.read(src);
                    let wrapped = match v {
                        DSym::Const(c) => DSym::Const((!c) & dmask(w)),
                        DSym::Not(_, inner) => *inner,
                        DSym::Unknown => DSym::Unknown,
                        other => DSym::Not(w, Box::new(other)),
                    };
                    self.write(out, wrapped);
                }
            }
            PcodeOpcode::Int2Comp => {
                if let (Some(out), Some(src)) = (&op.output, op.inputs.first()) {
                    let v = self.read(src);
                    let wrapped = match v {
                        DSym::Const(c) => DSym::Const(c.wrapping_neg() & dmask(w)),
                        DSym::Neg(_, inner) => *inner,
                        DSym::Unknown => DSym::Unknown,
                        other => DSym::Neg(w, Box::new(other)),
                    };
                    self.write(out, wrapped);
                }
            }
            PcodeOpcode::SubPiece => {
                if let (Some(out), Some(src), Some(off_vn)) =
                    (&op.output, op.inputs.first(), op.inputs.get(1))
                    && off_vn.is_constant
                {
                    let v = d_slice(self.read(src), off_vn.constant_val as u8, w);
                    self.write(out, v);
                }
            }
            PcodeOpcode::IntAdd
            | PcodeOpcode::IntSub
            | PcodeOpcode::IntXor
            | PcodeOpcode::IntAnd
            | PcodeOpcode::IntOr
            | PcodeOpcode::IntMult
            | PcodeOpcode::IntLeft
            | PcodeOpcode::IntRight
            | PcodeOpcode::IntSRight => {
                if let Some(out) = &op.output
                    && op.inputs.len() >= 2
                {
                    let kind = match op.opcode {
                        PcodeOpcode::IntAdd => TransformOp::Add,
                        PcodeOpcode::IntSub => TransformOp::Sub,
                        PcodeOpcode::IntXor => TransformOp::Xor,
                        PcodeOpcode::IntAnd => TransformOp::And,
                        PcodeOpcode::IntOr => TransformOp::Or,
                        PcodeOpcode::IntMult => TransformOp::Mul,
                        PcodeOpcode::IntLeft => TransformOp::Shl,
                        PcodeOpcode::IntRight => TransformOp::Shr,
                        PcodeOpcode::IntSRight => TransformOp::Sar,
                        _ => unreachable!(),
                    };
                    let a = self.read(&op.inputs[0]);
                    let b = self.read(&op.inputs[1]);
                    let res = d_bin(kind, w, a, b);
                    self.write(out, res);
                }
            }
            PcodeOpcode::IntSLess => {
                if let Some(out) = &op.output
                    && op.inputs.len() >= 2
                    && op.inputs[1].is_constant
                    && op.inputs[1].constant_val == 0
                {
                    let sw = op.inputs[0].size as u8;
                    if (1..=8).contains(&sw) {
                        let a = self.read(&op.inputs[0]);
                        let msb =
                            d_bin(TransformOp::Shr, sw, a, DSym::Const(u64::from(sw) * 8 - 1));
                        self.write(out, d_slice(msb, 0, out.size as u8));
                    } else {
                        self.write(out, DSym::Unknown);
                    }
                } else if let Some(out) = &op.output {
                    self.write(out, DSym::Unknown);
                }
            }
            PcodeOpcode::IntNotEqual | PcodeOpcode::IntEqual => {
                if let Some(out) = &op.output
                    && op.inputs.len() >= 2
                {
                    let (lhs, rhs) = (&op.inputs[0], &op.inputs[1]);
                    let non_zero = if rhs.is_constant && rhs.constant_val == 0 {
                        Some(self.read(lhs))
                    } else if lhs.is_constant && lhs.constant_val == 0 {
                        Some(self.read(rhs))
                    } else {
                        None
                    };
                    let bit = match non_zero {
                        Some(DSym::Bin(TransformOp::And, sw, x, mask))
                            if matches!(mask.as_ref(), DSym::Const(1)) =>
                        {
                            let raw_bit = d_bin(TransformOp::And, sw, *x, DSym::Const(1));
                            let b = if op.opcode == PcodeOpcode::IntEqual {
                                d_bin(TransformOp::Xor, sw, raw_bit, DSym::Const(1))
                            } else {
                                raw_bit
                            };
                            d_slice(b, 0, out.size as u8)
                        }
                        _ => DSym::Unknown,
                    };
                    self.write(out, bit);
                }
            }
            PcodeOpcode::Load => {
                if let Some(out) = &op.output
                    && op.inputs.len() >= 2
                {
                    let addr = self.read(&op.inputs[1]);
                    let val = match addr {
                        DSym::StackBase(off) => self
                            .stack
                            .get(&off)
                            .map(|(_, v)| d_slice(v.clone(), 0, out.size as u8))
                            .unwrap_or(DSym::Unknown),
                        _ => DSym::Unknown,
                    };
                    self.write(out, val);
                }
            }
            PcodeOpcode::Store => {
                if op.inputs.len() >= 3 {
                    let addr = self.read(&op.inputs[1]);
                    let sz = op.inputs[2].size;
                    let val = self.read(&op.inputs[2]);
                    if let DSym::StackBase(off) = addr {
                        if sz == 8 {
                            self.stack.insert(off, (8, val));
                        } else if let Some((existing_sz, existing_val)) = self.stack.get(&off)
                            && *existing_sz == 8
                            && sz == 4
                        {
                            let lo = DSym::ZExt(4, Box::new(val));
                            let hi = d_bin(
                                TransformOp::And,
                                8,
                                existing_val.clone(),
                                DSym::Const(0xFFFF_FFFF_0000_0000),
                            );
                            let merged = d_bounded(d_bin(TransformOp::Or, 8, hi, lo));
                            self.stack.insert(off, (8, merged));
                        } else {
                            self.stack.insert(off, (sz, val));
                        }
                    }
                }
            }
            _ => {
                if let Some(out) = &op.output {
                    self.write(out, DSym::Unknown);
                }
            }
        }
        let _ = self.rsp_key;
    }
}

/// Compile the lifted delta-transform chain preceding a verified
/// `add target_reg, delta_reg; jmp target_reg` site into a runnable
/// [`VmThreadedDeltaProgram`]. Returns `None` when the window contains
/// unmodeled flag-dependent ops (e.g. `rcl` with unknown `CF`) or fails to
/// produce a pure `VmExpr` over `(Raw, Key)`.
pub fn extract_threaded_delta_program(
    binary: &LoadedBinary,
    add_va: u64,
    target_reg: &str,
    delta_reg: &str,
) -> Option<VmThreadedDeltaProgram> {
    let load_spec = binary.load_spec()?;
    let reg_map = fission_sleigh::runtime::try_register_map_for_load_spec(load_spec)
        .ok()
        .flatten()?;
    let index = RegMapIndex::from_map(&reg_map);
    let delta_key = index.key(delta_reg)?;
    let target_key = index.key(target_reg)?;

    let mut best: Option<((usize, usize), VmThreadedDeltaProgram)> = None;
    for back in (0x10u64..=0x48).rev() {
        let Some(start) = add_va.checked_sub(back) else {
            continue;
        };
        if !super::is_executable_addr(binary, start) {
            continue;
        }
        let Ok(pcode) = crate::decode_rust_sleigh_pcode(
            binary,
            "vm_delta_compile",
            start,
            (back + 8) as usize,
            384,
            false,
            false,
        ) else {
            continue;
        };
        let Some(mut eval) = DeltaSymEval::new(&index, delta_key) else {
            return None;
        };
        let mut saw_exact_add_va = false;
        let mut reset_after_addr: Option<u64> = None;
        for block in &pcode.blocks {
            for op in &block.ops {
                if op.address == add_va {
                    saw_exact_add_va = true;
                    break;
                }
                if op.address > add_va {
                    break;
                }
                if let Some(prev_addr) = reset_after_addr {
                    if op.address != prev_addr {
                        eval = DeltaSymEval::new(&index, delta_key)?;
                        reset_after_addr = None;
                    } else {
                        continue;
                    }
                }
                if matches!(
                    op.opcode,
                    PcodeOpcode::Branch | PcodeOpcode::BranchInd | PcodeOpcode::Return
                ) {
                    // Treat cross-instruction unconditional branches/returns as a
                    // basic-block boundary so prior-block ops cannot leak into
                    // the delta window.
                    let is_intra_instr = op.opcode == PcodeOpcode::Branch
                        && op
                            .inputs
                            .first()
                            .is_some_and(|t| t.space_id == 0 || t.offset == op.address);
                    if !is_intra_instr {
                        reset_after_addr = Some(op.address);
                        continue;
                    }
                }
                eval.step(op);
            }
            if saw_exact_add_va {
                break;
            }
        }
        if !saw_exact_add_va {
            continue;
        }
        let Some(delta_sym) = eval.regs.get(&delta_key).cloned() else {
            continue;
        };
        if !d_contains_raw(&delta_sym, 0) {
            continue;
        }
        let (delta_width, core_sym) = match &delta_sym {
            DSym::SExt(4, inner) => (4u8, (**inner).clone()),
            _ => (4u8, delta_sym.clone()),
        };
        // Identify the rolling-key register from either a key-update expression
        // (`key ^= delta`) or the sole non-delta register consumed in `delta_sym`.
        let mut key_off: Option<u64> = None;
        let mut key_update_op: Option<TransformOp> = None;
        for (&(sp, off), val) in &eval.regs {
            if (sp, off) == delta_key || (sp, off) == target_key || (sp, off) == eval.rsp_key {
                continue;
            }
            if let Some(op) = d_key_update(val, off) {
                key_off = Some(off);
                key_update_op = Some(op);
                break;
            }
        }
        if key_off.is_none() {
            key_off = d_first_other_reg(&core_sym, target_key.1, 0);
        }
        let Some(delta_expr) = d_to_vm_expr(&core_sym, key_off, 0) else {
            continue;
        };
        if d_is_identity(&delta_expr) {
            continue;
        }
        let key_reg = key_off.and_then(|off| index.parent_names.get(&(delta_key.0, off)).cloned());

        let mut vip_reg = None;
        let mut vip_step = 0i64;
        for (&(sp, off), val) in &eval.regs {
            if (sp, off) == delta_key
                || (sp, off) == target_key
                || (sp, off) == eval.rsp_key
                || Some(off) == key_off
            {
                continue;
            }
            if let Some(step) = d_vip_step(val, off) {
                vip_reg = index.parent_names.get(&(sp, off)).cloned();
                vip_step = step;
                break;
            }
        }

        let nodes = d_expr_nodes(&delta_expr, 0);
        let score = usize::from(key_update_op.is_some()) * 8
            + usize::from(vip_reg.is_some()) * 4
            + usize::from(delta_expr.uses_key()) * 4
            + usize::from(key_reg.is_some()) * 2
            + usize::from(matches!(delta_sym, DSym::SExt(4, _)));
        let prog = VmThreadedDeltaProgram {
            dispatch_site: add_va.wrapping_add(3),
            handler_reg: target_reg.to_string(),
            delta_reg: delta_reg.to_string(),
            key_reg,
            vip_reg,
            vip_step,
            delta_width,
            delta_expr,
            key_update_op,
        };
        let rank = (score, nodes);
        if best.as_ref().is_none_or(|(s, _)| rank > *s) {
            best = Some((rank, prog));
        }
    }
    best.map(|(_, p)| p)
}

/// Coarse semantic classification for one direct-threaded VM handler block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VmThreadedHandlerOp {
    VmExit,
    LoadMem,
    StoreMem,
    Alu,
    BranchDispatch,
    Unknown,
}

/// Concrete initial state recovered from a direct-threaded VM entry stub
/// (`vip_start`, `key_start`, `handler_start`) together with saved native
/// guest register slots pushed before entering the dispatcher.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmThreadedEntryState {
    pub entry_stub: u64,
    pub vip_start: u64,
    pub key_start: u64,
    pub handler_start: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vip_reg: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_reg: Option<String>,
    pub handler_reg: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entry_registers: Vec<VmEntryRegSlot>,
    pub hops: usize,
    pub branches_explored: usize,
    pub returns_followed: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub limitations: Vec<String>,
}

/// Structural effect summary for one direct-threaded VM handler block traced
/// up to its delta-dispatch `add target, delta; jmp target` or `ret`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmThreadedHandlerSummary {
    pub entry: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_site: Option<u64>,
    pub op_kind: VmThreadedHandlerOp,
    pub blocks_traced: usize,
    pub ops_inspected: usize,
    pub mem_loads: usize,
    pub mem_stores: usize,
    pub native_stack_ops: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alu_ops: Vec<String>,
    pub reaches_delta_dispatch: bool,
    pub is_vm_exit: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum EVal {
    Const(u64),
    Stack(i64),
    Saved {
        name: String,
        space_id: u64,
        offset: u64,
        size: u8,
    },
    Unknown,
}

fn read_le_u64(binary: &LoadedBinary, addr: u64, size: u32) -> Option<u64> {
    let sz = size.clamp(1, 8) as usize;
    let bytes = binary.view_bytes_exact(addr, sz)?;
    let mut buf = [0u8; 8];
    buf[..sz].copy_from_slice(bytes);
    Some(u64::from_le_bytes(buf))
}

fn is_readable_addr(binary: &LoadedBinary, addr: u64) -> bool {
    binary.get_bytes(addr, 1).is_some()
}

struct ThreadedEntryEval<'a> {
    binary: &'a LoadedBinary,
    index: &'a RegMapIndex,
    regs: HashMap<(u64, u64), EVal>,
    stack: BTreeMap<i64, EVal>,
    rsp_key: (u64, u64),
}

impl<'a> ThreadedEntryEval<'a> {
    fn new(binary: &'a LoadedBinary, index: &'a RegMapIndex) -> Option<Self> {
        let rsp_key = index.key("RSP")?;
        let rip_key = index.key("RIP");
        let mut regs = HashMap::new();
        for (&(sp, off), name) in &index.parent_names {
            if (sp, off) == rsp_key {
                regs.insert((sp, off), EVal::Stack(0));
            } else if Some((sp, off)) == rip_key {
                continue;
            } else {
                regs.insert(
                    (sp, off),
                    EVal::Saved {
                        name: name.clone(),
                        space_id: sp,
                        offset: off,
                        size: 8,
                    },
                );
            }
        }
        Some(Self {
            binary,
            index,
            regs,
            stack: BTreeMap::new(),
            rsp_key,
        })
    }

    fn read(&self, vn: &Varnode) -> EVal {
        if vn.is_constant {
            return EVal::Const((vn.constant_val as u64) & dmask(vn.size as u8));
        }
        if let Some((parent, rel)) = self.index.lookup_parent(vn.space_id, vn.offset, vn.size) {
            let base = self
                .regs
                .get(&(parent.space, parent.base_offset))
                .cloned()
                .unwrap_or(EVal::Unknown);
            return match base {
                EVal::Const(v) => {
                    let sh = (rel as u32) * 8;
                    EVal::Const(v.wrapping_shr(sh) & dmask(vn.size as u8))
                }
                EVal::Saved {
                    name,
                    space_id,
                    offset,
                    ..
                } if rel == 0 => EVal::Saved {
                    name,
                    space_id,
                    offset,
                    size: vn.size as u8,
                },
                other if rel == 0 && vn.size == parent.parent_size => other,
                _ => EVal::Unknown,
            };
        }
        self.regs
            .get(&(vn.space_id, vn.offset))
            .cloned()
            .unwrap_or(EVal::Unknown)
    }

    fn write(&mut self, vn: &Varnode, val: EVal) {
        if vn.is_constant {
            return;
        }
        if let Some((parent, rel)) = self.index.lookup_parent(vn.space_id, vn.offset, vn.size) {
            let pkey = (parent.space, parent.base_offset);
            if rel == 0
                && (vn.size == parent.parent_size || (vn.size == 4 && parent.parent_size == 8))
            {
                let v = match val {
                    EVal::Const(c) if vn.size == 4 => EVal::Const(c & 0xFFFF_FFFF),
                    other => other,
                };
                self.regs.insert(pkey, v);
            } else {
                self.regs.insert(pkey, EVal::Unknown);
            }
            return;
        }
        self.regs.insert((vn.space_id, vn.offset), val);
    }

    fn step(&mut self, op: &PcodeOp) {
        let w = op.output.as_ref().map_or(8, |o| o.size) as u8;
        match op.opcode {
            PcodeOpcode::Copy | PcodeOpcode::Cast => {
                if let (Some(out), Some(src)) = (&op.output, op.inputs.first()) {
                    let v = self.read(src);
                    self.write(out, v);
                }
            }
            PcodeOpcode::IntZExt => {
                if let (Some(out), Some(src)) = (&op.output, op.inputs.first()) {
                    let v = match self.read(src) {
                        EVal::Const(c) => EVal::Const(c & dmask(src.size as u8)),
                        _ => EVal::Unknown,
                    };
                    self.write(out, v);
                }
            }
            PcodeOpcode::IntSExt => {
                if let (Some(out), Some(src)) = (&op.output, op.inputs.first()) {
                    let v = match self.read(src) {
                        EVal::Const(c) => EVal::Const(dsext(c, src.size as u8)),
                        _ => EVal::Unknown,
                    };
                    self.write(out, v);
                }
            }
            PcodeOpcode::IntNegate => {
                if let (Some(out), Some(src)) = (&op.output, op.inputs.first()) {
                    let v = match self.read(src) {
                        EVal::Const(c) => EVal::Const((!c) & dmask(w)),
                        _ => EVal::Unknown,
                    };
                    self.write(out, v);
                }
            }
            PcodeOpcode::Int2Comp => {
                if let (Some(out), Some(src)) = (&op.output, op.inputs.first()) {
                    let v = match self.read(src) {
                        EVal::Const(c) => EVal::Const(c.wrapping_neg() & dmask(w)),
                        _ => EVal::Unknown,
                    };
                    self.write(out, v);
                }
            }
            PcodeOpcode::SubPiece => {
                if let (Some(out), Some(src), Some(off_vn)) =
                    (&op.output, op.inputs.first(), op.inputs.get(1))
                    && off_vn.is_constant
                {
                    let v = match self.read(src) {
                        EVal::Const(c) => {
                            let sh = (off_vn.constant_val as u32) * 8;
                            EVal::Const(c.wrapping_shr(sh) & dmask(w))
                        }
                        _ => EVal::Unknown,
                    };
                    self.write(out, v);
                }
            }
            PcodeOpcode::IntAdd
            | PcodeOpcode::IntSub
            | PcodeOpcode::IntXor
            | PcodeOpcode::IntAnd
            | PcodeOpcode::IntOr
            | PcodeOpcode::IntMult
            | PcodeOpcode::IntLeft
            | PcodeOpcode::IntRight
            | PcodeOpcode::IntSRight => {
                if let Some(out) = &op.output
                    && op.inputs.len() >= 2
                {
                    let a = self.read(&op.inputs[0]);
                    let b = self.read(&op.inputs[1]);
                    let res = match (&a, &b, op.opcode) {
                        (EVal::Stack(off), EVal::Const(c), PcodeOpcode::IntAdd) => {
                            EVal::Stack(off.wrapping_add(*c as i64))
                        }
                        (EVal::Const(c), EVal::Stack(off), PcodeOpcode::IntAdd) => {
                            EVal::Stack(off.wrapping_add(*c as i64))
                        }
                        (EVal::Stack(off), EVal::Const(c), PcodeOpcode::IntSub) => {
                            EVal::Stack(off.wrapping_sub(*c as i64))
                        }
                        (
                            EVal::Saved {
                                space_id: s1,
                                offset: o1,
                                ..
                            },
                            EVal::Saved {
                                space_id: s2,
                                offset: o2,
                                ..
                            },
                            PcodeOpcode::IntXor | PcodeOpcode::IntSub,
                        ) if s1 == s2 && o1 == o2 => EVal::Const(0),
                        (EVal::Const(x), EVal::Const(y), kind) => {
                            let m = dmask(w);
                            let x = x & m;
                            let y = y & m;
                            let sm = if w >= 8 { 63 } else { 31 };
                            let r = match kind {
                                PcodeOpcode::IntAdd => x.wrapping_add(y),
                                PcodeOpcode::IntSub => x.wrapping_sub(y),
                                PcodeOpcode::IntXor => x ^ y,
                                PcodeOpcode::IntAnd => x & y,
                                PcodeOpcode::IntOr => x | y,
                                PcodeOpcode::IntMult => x.wrapping_mul(y),
                                PcodeOpcode::IntLeft => x.wrapping_shl((y & sm) as u32),
                                PcodeOpcode::IntRight => x.wrapping_shr((y & sm) as u32),
                                PcodeOpcode::IntSRight => {
                                    (dsext(x, w) as i64).wrapping_shr((y & sm) as u32) as u64
                                }
                                _ => unreachable!(),
                            };
                            EVal::Const(r & m)
                        }
                        _ => EVal::Unknown,
                    };
                    self.write(out, res);
                }
            }
            PcodeOpcode::Load => {
                if let Some(out) = &op.output
                    && op.inputs.len() >= 2
                {
                    let val = match self.read(&op.inputs[1]) {
                        EVal::Stack(off) => self.stack.get(&off).cloned().unwrap_or(EVal::Unknown),
                        EVal::Const(addr) => read_le_u64(self.binary, addr, out.size)
                            .map_or(EVal::Unknown, EVal::Const),
                        _ => EVal::Unknown,
                    };
                    self.write(out, val);
                }
            }
            PcodeOpcode::Store => {
                if op.inputs.len() >= 3 {
                    let addr = self.read(&op.inputs[1]);
                    let val = self.read(&op.inputs[2]);
                    if let EVal::Stack(off) = addr {
                        self.stack.insert(off, val);
                    }
                }
            }
            _ => {
                if let Some(out) = &op.output {
                    self.write(out, EVal::Unknown);
                }
            }
        }
    }

    fn concrete_reg(&self, reg_name: &str) -> Option<u64> {
        let key = self.index.key(reg_name)?;
        match self.regs.get(&key) {
            Some(EVal::Const(v)) => Some(*v),
            _ => None,
        }
    }

    fn saved_entry_slots(&self) -> Vec<VmEntryRegSlot> {
        let rsp_off = match self.regs.get(&self.rsp_key) {
            Some(EVal::Stack(o)) => *o,
            _ => return Vec::new(),
        };
        let mut slots = Vec::new();
        for (&slot_off, val) in &self.stack {
            if let EVal::Saved {
                name,
                space_id,
                offset,
                size,
            } = val
            {
                slots.push(VmEntryRegSlot {
                    register: name.clone(),
                    space_id: *space_id,
                    offset: *offset,
                    size: *size,
                    stack_offset: slot_off.wrapping_sub(rsp_off),
                });
            }
        }
        slots
    }
}

#[derive(Debug, Clone)]
struct EntryWorkItem {
    va: u64,
    regs: HashMap<(u64, u64), EVal>,
    stack: BTreeMap<i64, EVal>,
    hops: usize,
    branches_explored: usize,
    returns_followed: usize,
    speculative: bool,
}

/// Evaluate a direct-threaded VM entry stub concretely via Rust-Sleigh lifting
/// with bounded multi-path entry slicing across conditional branches (folding
/// concrete opaque predicates and bounding speculative splits) and concrete
/// `push addr; ret` trampolines. Recovers `(vip_start, key_start, handler_start)`
/// plus saved native guest registers; returns `None` honestly when no path
/// reaches a concrete executable `handler_start` and mapped `vip_start`.
pub fn extract_threaded_vm_entry(
    binary: &LoadedBinary,
    entry_va: u64,
    program: &VmThreadedDeltaProgram,
) -> Option<VmThreadedEntryState> {
    if !super::is_executable_addr(binary, entry_va) {
        return None;
    }
    let load_spec = binary.load_spec()?;
    let reg_map = fission_sleigh::runtime::try_register_map_for_load_spec(load_spec)
        .ok()
        .flatten()?;
    let index = RegMapIndex::from_map(&reg_map);
    let initial = ThreadedEntryEval::new(binary, &index)?;

    const MAX_STATES: usize = 24;
    const MAX_HOPS: usize = 64;
    const MAX_OPS: usize = 1024;

    let mut worklist = std::collections::VecDeque::new();
    worklist.push_back(EntryWorkItem {
        va: entry_va,
        regs: initial.regs,
        stack: initial.stack,
        hops: 0,
        branches_explored: 0,
        returns_followed: 0,
        speculative: false,
    });
    let mut visited = BTreeSet::new();
    let mut states_seen = 0usize;
    let mut ops_seen = 0usize;

    while let Some(item) = worklist.pop_front() {
        if item.hops >= MAX_HOPS || states_seen >= MAX_STATES {
            continue;
        }
        let rsp_depth = match item.regs.get(&initial.rsp_key) {
            Some(EVal::Stack(o)) => *o,
            _ => i64::MIN,
        };
        if !super::is_executable_addr(binary, item.va) || !visited.insert((item.va, rsp_depth)) {
            continue;
        }
        states_seen += 1;

        let mut eval = ThreadedEntryEval {
            binary,
            index: &index,
            regs: item.regs,
            stack: item.stack,
            rsp_key: initial.rsp_key,
        };
        let Ok(pcode) = crate::decode_rust_sleigh_pcode(
            binary,
            "vm_threaded_entry",
            item.va,
            0x80,
            96,
            false,
            false,
        ) else {
            continue;
        };

        let mut enqueued = false;
        let mut aborted = false;
        for (bi, block) in pcode.blocks.iter().enumerate() {
            for op in &block.ops {
                ops_seen += 1;
                if ops_seen > MAX_OPS {
                    aborted = true;
                    break;
                }
                match op.opcode {
                    PcodeOpcode::IntEqual | PcodeOpcode::IntNotEqual => {
                        if let Some(out) = &op.output
                            && op.inputs.len() >= 2
                        {
                            let v = match (eval.read(&op.inputs[0]), eval.read(&op.inputs[1])) {
                                (EVal::Const(a), EVal::Const(b)) => {
                                    let eq = a == b;
                                    let res = if op.opcode == PcodeOpcode::IntEqual {
                                        eq
                                    } else {
                                        !eq
                                    };
                                    EVal::Const(u64::from(res))
                                }
                                _ => EVal::Unknown,
                            };
                            eval.write(out, v);
                        }
                    }
                    PcodeOpcode::Call | PcodeOpcode::Branch => {
                        let Some(target) = op.inputs.first() else {
                            aborted = true;
                            break;
                        };
                        let tgt_va = if target.space_id == RAM_SPACE_ID || target.is_constant {
                            target.offset
                        } else {
                            aborted = true;
                            break;
                        };
                        if tgt_va == op.address {
                            continue;
                        }
                        if op.opcode == PcodeOpcode::Call
                            && let Some(EVal::Stack(off)) = eval.regs.get(&eval.rsp_key).cloned()
                        {
                            let new_off = off.wrapping_sub(8);
                            eval.regs.insert(eval.rsp_key, EVal::Stack(new_off));
                            eval.stack
                                .insert(new_off, EVal::Const(op.address.wrapping_add(5)));
                        }
                        worklist.push_back(EntryWorkItem {
                            va: tgt_va,
                            regs: eval.regs.clone(),
                            stack: eval.stack.clone(),
                            hops: item.hops + 1,
                            branches_explored: item.branches_explored,
                            returns_followed: item.returns_followed,
                            speculative: item.speculative,
                        });
                        enqueued = true;
                        break;
                    }
                    PcodeOpcode::CBranch => {
                        if op.inputs.len() < 2 {
                            aborted = true;
                            break;
                        }
                        let tgt_va =
                            if op.inputs[0].space_id == RAM_SPACE_ID || op.inputs[0].is_constant {
                                op.inputs[0].offset
                            } else {
                                aborted = true;
                                break;
                            };
                        let fallthrough = pcode
                            .blocks
                            .get(bi + 1)
                            .and_then(|b| b.ops.first().map(|o| o.address));
                        match eval.read(&op.inputs[1]) {
                            EVal::Const(c) if c != 0 => {
                                worklist.push_back(EntryWorkItem {
                                    va: tgt_va,
                                    regs: eval.regs.clone(),
                                    stack: eval.stack.clone(),
                                    hops: item.hops + 1,
                                    branches_explored: item.branches_explored + 1,
                                    returns_followed: item.returns_followed,
                                    speculative: item.speculative,
                                });
                                enqueued = true;
                                break;
                            }
                            EVal::Const(_) => {
                                // Concrete false opaque predicate: fall through in the same block.
                                continue;
                            }
                            _ => {
                                if super::is_executable_addr(binary, tgt_va) {
                                    worklist.push_back(EntryWorkItem {
                                        va: tgt_va,
                                        regs: eval.regs.clone(),
                                        stack: eval.stack.clone(),
                                        hops: item.hops + 1,
                                        branches_explored: item.branches_explored + 1,
                                        returns_followed: item.returns_followed,
                                        speculative: true,
                                    });
                                }
                                if let Some(ft) = fallthrough
                                    && super::is_executable_addr(binary, ft)
                                {
                                    worklist.push_back(EntryWorkItem {
                                        va: ft,
                                        regs: eval.regs.clone(),
                                        stack: eval.stack.clone(),
                                        hops: item.hops + 1,
                                        branches_explored: item.branches_explored + 1,
                                        returns_followed: item.returns_followed,
                                        speculative: true,
                                    });
                                }
                                enqueued = true;
                                break;
                            }
                        }
                    }
                    PcodeOpcode::Return => {
                        let ret_va = op
                            .inputs
                            .first()
                            .and_then(|t| match eval.read(t) {
                                EVal::Const(v) => Some(v),
                                _ => None,
                            })
                            .or_else(|| {
                                let EVal::Stack(off) = eval.regs.get(&eval.rsp_key).cloned()?
                                else {
                                    return None;
                                };
                                match eval.stack.get(&off).cloned()? {
                                    EVal::Const(v) => {
                                        eval.regs
                                            .insert(eval.rsp_key, EVal::Stack(off.wrapping_add(8)));
                                        Some(v)
                                    }
                                    _ => None,
                                }
                            });
                        if let Some(ret_va) = ret_va
                            && super::is_executable_addr(binary, ret_va)
                        {
                            worklist.push_back(EntryWorkItem {
                                va: ret_va,
                                regs: eval.regs.clone(),
                                stack: eval.stack.clone(),
                                hops: item.hops + 1,
                                branches_explored: item.branches_explored,
                                returns_followed: item.returns_followed + 1,
                                speculative: item.speculative,
                            });
                            enqueued = true;
                            break;
                        }
                        aborted = true;
                        break;
                    }
                    PcodeOpcode::BranchInd => {
                        let Some(handler_start) = op
                            .inputs
                            .first()
                            .and_then(|t| match eval.read(t) {
                                EVal::Const(v) => Some(v),
                                _ => None,
                            })
                            .or_else(|| eval.concrete_reg(&program.handler_reg))
                        else {
                            aborted = true;
                            break;
                        };
                        if !super::is_executable_addr(binary, handler_start) {
                            aborted = true;
                            break;
                        }
                        let Some(vip_start) = program
                            .vip_reg
                            .as_deref()
                            .and_then(|r| eval.concrete_reg(r))
                            .filter(|&a| is_readable_addr(binary, a))
                        else {
                            aborted = true;
                            break;
                        };
                        let mut limitations = Vec::new();
                        if item.speculative {
                            limitations.push(
                                "explored an unknown conditional branch speculatively during entry slicing".to_string(),
                            );
                        }
                        let key_start = match program
                            .key_reg
                            .as_deref()
                            .and_then(|r| eval.concrete_reg(r))
                        {
                            Some(k) => k,
                            None => {
                                limitations.push(
                                    "key_reg was not concretely initialized at entry; defaulted key_start to vip_start".to_string(),
                                );
                                vip_start
                            }
                        };
                        return Some(VmThreadedEntryState {
                            entry_stub: entry_va,
                            vip_start,
                            key_start,
                            handler_start,
                            vip_reg: program.vip_reg.clone(),
                            key_reg: program.key_reg.clone(),
                            handler_reg: program.handler_reg.clone(),
                            entry_registers: eval.saved_entry_slots(),
                            hops: item.hops,
                            branches_explored: item.branches_explored,
                            returns_followed: item.returns_followed,
                            limitations,
                        });
                    }
                    PcodeOpcode::CallInd => {
                        aborted = true;
                        break;
                    }
                    _ => eval.step(op),
                }
            }
            if enqueued || aborted {
                break;
            }
        }
    }
    None
}

/// Trace one direct-threaded VM handler block starting at `handler_va` through
/// direct `Branch` hops until it reaches either an indirect dispatch jump
/// (marking `reaches_delta_dispatch` when preceded by `add handler_reg, delta_reg`)
/// or a `Return` (`is_vm_exit = true`).
pub fn trace_threaded_handler_block(
    binary: &LoadedBinary,
    handler_va: u64,
    program: &VmThreadedDeltaProgram,
    max_ops: usize,
) -> Option<VmThreadedHandlerSummary> {
    if !super::is_executable_addr(binary, handler_va) {
        return None;
    }
    let load_spec = binary.load_spec()?;
    let reg_map = fission_sleigh::runtime::try_register_map_for_load_spec(load_spec)
        .ok()
        .flatten()?;
    let index = RegMapIndex::from_map(&reg_map);
    let rsp_key = index.key("RSP");
    let handler_key = index.key(&program.handler_reg);
    let delta_key = index.key(&program.delta_reg);

    let max_ops = max_ops.clamp(16, 1024);
    let mut cur = handler_va;
    let mut visited = BTreeSet::new();
    let mut blocks_traced = 0usize;
    let mut ops_inspected = 0usize;
    let mut mem_loads = 0usize;
    let mut mem_stores = 0usize;
    let mut native_stack_ops = 0usize;
    let mut alu_ops = Vec::new();
    let mut alu_seen = BTreeSet::new();
    let mut last_delta_add_dst: Option<(u64, u64)> = None;
    let mut exit_site = None;
    let mut reaches_delta_dispatch = false;
    let mut is_vm_exit = false;

    for _ in 0..8 {
        if !super::is_executable_addr(binary, cur) || !visited.insert(cur) {
            break;
        }
        let pcode = crate::decode_rust_sleigh_pcode(
            binary,
            "vm_threaded_handler",
            cur,
            0xC0,
            128,
            false,
            false,
        )
        .ok()?;
        blocks_traced += 1;
        let mut next_hop = None;
        let mut done = false;
        for block in &pcode.blocks {
            for op in &block.ops {
                ops_inspected += 1;
                if ops_inspected > max_ops {
                    done = true;
                    break;
                }
                let touches_rsp = rsp_key.is_some_and(|rk| {
                    op.output
                        .as_ref()
                        .is_some_and(|o| (o.space_id, o.offset) == rk)
                        || op.inputs.iter().any(|v| (v.space_id, v.offset) == rk)
                });
                match op.opcode {
                    PcodeOpcode::Load => {
                        mem_loads += 1;
                        if touches_rsp {
                            native_stack_ops += 1;
                        }
                    }
                    PcodeOpcode::Store => {
                        mem_stores += 1;
                        if touches_rsp {
                            native_stack_ops += 1;
                        }
                    }
                    PcodeOpcode::IntAdd => {
                        if let (Some(out), Some(hk), Some(dk)) =
                            (&op.output, handler_key, delta_key)
                            && op.inputs.len() >= 2
                        {
                            let ok = (out.space_id, out.offset);
                            let a = (op.inputs[0].space_id, op.inputs[0].offset);
                            let b = (op.inputs[1].space_id, op.inputs[1].offset);
                            if ok == hk && ((a == hk && b == dk) || (b == hk && a == dk)) {
                                last_delta_add_dst = Some(ok);
                            }
                        }
                        if touches_rsp {
                            native_stack_ops += 1;
                        } else if alu_seen.insert("add") {
                            alu_ops.push("add".to_string());
                        }
                    }
                    PcodeOpcode::IntSub => {
                        if touches_rsp {
                            native_stack_ops += 1;
                        } else if alu_seen.insert("sub") {
                            alu_ops.push("sub".to_string());
                        }
                    }
                    PcodeOpcode::IntXor if alu_seen.insert("xor") => {
                        alu_ops.push("xor".to_string())
                    }
                    PcodeOpcode::IntAnd if alu_seen.insert("and") => {
                        alu_ops.push("and".to_string())
                    }
                    PcodeOpcode::IntOr if alu_seen.insert("or") => alu_ops.push("or".to_string()),
                    PcodeOpcode::IntNegate if alu_seen.insert("not") => {
                        alu_ops.push("not".to_string())
                    }
                    PcodeOpcode::Int2Comp if alu_seen.insert("neg") => {
                        alu_ops.push("neg".to_string())
                    }
                    PcodeOpcode::IntLeft if alu_seen.insert("shl") => {
                        alu_ops.push("shl".to_string())
                    }
                    PcodeOpcode::IntRight if alu_seen.insert("shr") => {
                        alu_ops.push("shr".to_string())
                    }
                    PcodeOpcode::IntSRight if alu_seen.insert("sar") => {
                        alu_ops.push("sar".to_string())
                    }
                    PcodeOpcode::IntMult if alu_seen.insert("mul") => {
                        alu_ops.push("mul".to_string())
                    }
                    PcodeOpcode::Branch => {
                        if let Some(target) = op.inputs.first()
                            && (target.space_id == RAM_SPACE_ID || target.is_constant)
                            && target.offset != op.address
                        {
                            next_hop = Some(target.offset);
                            break;
                        }
                    }
                    PcodeOpcode::BranchInd => {
                        exit_site = Some(op.address);
                        if let Some(target) = op.inputs.first()
                            && last_delta_add_dst == Some((target.space_id, target.offset))
                        {
                            reaches_delta_dispatch = true;
                        }
                        done = true;
                        break;
                    }
                    PcodeOpcode::Return => {
                        exit_site = Some(op.address);
                        is_vm_exit = true;
                        done = true;
                        break;
                    }
                    _ => {}
                }
            }
            if done || next_hop.is_some() {
                break;
            }
        }
        if done {
            break;
        }
        match next_hop {
            Some(tgt) => cur = tgt,
            None => break,
        }
    }

    let op_kind = if is_vm_exit {
        VmThreadedHandlerOp::VmExit
    } else if reaches_delta_dispatch {
        if mem_stores > 0 {
            VmThreadedHandlerOp::StoreMem
        } else if mem_loads > 0 {
            VmThreadedHandlerOp::LoadMem
        } else if !alu_ops.is_empty() {
            VmThreadedHandlerOp::Alu
        } else {
            VmThreadedHandlerOp::BranchDispatch
        }
    } else {
        VmThreadedHandlerOp::Unknown
    };

    Some(VmThreadedHandlerSummary {
        entry: handler_va,
        exit_site,
        op_kind,
        blocks_traced,
        ops_inspected,
        mem_loads,
        mem_stores,
        native_stack_ops,
        alu_ops,
        reaches_delta_dispatch,
        is_vm_exit,
    })
}

/// Decode a concrete sequence of direct-threaded relative handler transitions
/// using a compiled [`VmThreadedDeltaProgram`]. Stops honestly when VIP is
/// unmapped, the computed target leaves executable memory, or `max_steps` is
/// reached.
pub fn decode_threaded_delta_stream(
    binary: &LoadedBinary,
    program: &VmThreadedDeltaProgram,
    vip_start: u64,
    key_start: u64,
    handler_start: u64,
    max_steps: usize,
) -> DecodedThreadedStream {
    let mut steps = Vec::new();
    let mut vip = vip_start;
    let mut key = key_start;
    let mut handler = handler_start;
    let step_bytes = if program.vip_step != 0 {
        program.vip_step
    } else {
        i64::from(program.delta_width.max(1))
    };
    let max_steps = max_steps.clamp(1, 1024);

    for idx in 0..max_steps {
        let read_addr = if step_bytes < 0 {
            vip.wrapping_add(step_bytes as u64)
        } else {
            vip
        };
        let Some(raw_bytes) = binary.view_bytes_exact(read_addr, 4) else {
            return DecodedThreadedStream {
                steps,
                stop_reason: "unmapped_vip".to_string(),
            };
        };
        let raw_delta =
            u32::from_le_bytes([raw_bytes[0], raw_bytes[1], raw_bytes[2], raw_bytes[3]]);
        let Some(dec_u64) = program.delta_expr.eval(u64::from(raw_delta), key) else {
            return DecodedThreadedStream {
                steps,
                stop_reason: "eval_error".to_string(),
            };
        };
        let decoded_delta = dsext(dec_u64, program.delta_width) as i64;
        let next_key = match program.key_update_op {
            Some(TransformOp::Xor) => key ^ (dec_u64 & dmask(program.delta_width)),
            Some(TransformOp::Add) => key.wrapping_add(dec_u64 & dmask(program.delta_width)),
            Some(TransformOp::Sub) => key.wrapping_sub(dec_u64 & dmask(program.delta_width)),
            _ => key,
        };
        let next_vip = vip.wrapping_add(step_bytes as u64);
        let next_handler = handler.wrapping_add(decoded_delta as u64);
        steps.push(DecodedThreadedStep {
            step_index: idx,
            handler_address: handler,
            vip_before: vip,
            vip_after: next_vip,
            raw_delta,
            decoded_delta,
            key_before: key,
            key_after: next_key,
            next_handler,
        });
        if !super::is_executable_addr(binary, next_handler) {
            return DecodedThreadedStream {
                steps,
                stop_reason: "non_executable_target".to_string(),
            };
        }
        vip = next_vip;
        key = next_key;
        handler = next_handler;
    }

    DecodedThreadedStream {
        steps,
        stop_reason: "step_cap".to_string(),
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmThreadedDeltaInfo {
    /// True when the delta register is sign-extended from 32 bits (`movslq`).
    pub sign_extended_32: bool,
    /// True when a rolling-key stack/memory slot is updated via `xor`/`add`/`sub`
    /// with the delta value before the jump.
    pub updates_key_slot: bool,
    /// Ordered pure transform opcodes observed feeding `delta_reg` before `add`.
    pub transform_ops: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmThreadedDispatchSite {
    pub site: u64,
    pub target_reg: String,
    pub delta_reg: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delta_info: Option<VmThreadedDeltaInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmEntryHop {
    pub from: u64,
    pub to: u64,
    pub is_call: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmDispatchShapeCounts {
    pub jmp_reg: usize,
    pub jmp_mem_disp: usize,
    pub jmp_sib_scale8: usize,
    pub total_sites: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmThreadedDispatchReport {
    pub entry_point: u64,
    pub entry_chain: Vec<VmEntryHop>,
    pub entry_reached_dispatch_section: bool,
    pub dispatch_section: Option<String>,
    pub counts: VmDispatchShapeCounts,
    pub sample_sites: Vec<u64>,
    /// Verified `add target_reg, delta_reg; jmp target_reg` direct-threaded
    /// dispatch sites confirmed through Rust-Sleigh p-code lifting.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub add_jmp_sites: Vec<VmThreadedDispatchSite>,
    pub add_jmp_count: usize,
    pub has_relative_threaded_dispatch: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub limitations: Vec<String>,
}

fn is_standard_section(name: &str) -> bool {
    let bare = name.trim().trim_start_matches('.').to_ascii_lowercase();
    let stem = bare.split(['$', '.']).next().unwrap_or(&bare);
    matches!(
        stem,
        "text"
            | "rdata"
            | "data"
            | "pdata"
            | "rsrc"
            | "reloc"
            | "bss"
            | "edata"
            | "idata"
            | "tls"
            | "xdata"
            | "crt"
            | "init"
            | "fini"
            | "plt"
            | "got"
            | "rodata"
    )
}

fn pick_dispatch_section(binary: &LoadedBinary) -> Option<(String, u64, u64, u64)> {
    if let Some(report) = binary.vm_protection.as_ref()
        && let Some(range) = report.virtualized_ranges.first()
        && let Some(sec) = binary.sections.iter().find(|s| {
            s.is_executable && s.virtual_address == range.start && s.name == range.section
        })
    {
        return Some((
            sec.name.clone(),
            sec.virtual_address,
            sec.file_offset,
            sec.file_size,
        ));
    }
    binary
        .sections
        .iter()
        .filter(|s| s.is_executable && s.file_size > 0 && !is_standard_section(&s.name))
        .max_by_key(|s| s.file_size)
        .map(|s| {
            (
                s.name.clone(),
                s.virtual_address,
                s.file_offset,
                s.file_size,
            )
        })
}

fn scan_dispatch_shapes(bytes: &[u8], base_va: u64) -> (VmDispatchShapeCounts, Vec<u64>, Vec<u64>) {
    let mut counts = VmDispatchShapeCounts::default();
    let mut samples = Vec::new();
    let mut add_jmp_candidates = Vec::new();
    let mut i = 0usize;
    while i + 1 < bytes.len() {
        if bytes[i] != 0xFF {
            i += 1;
            continue;
        }
        let modrm = bytes[i + 1];
        if modrm & 0x38 != 0x20 {
            i += 1;
            continue;
        }
        let mod_bits = modrm >> 6;
        let rm = modrm & 7;
        let va = base_va.wrapping_add(i as u64);
        if mod_bits == 3 {
            counts.jmp_reg += 1;
            // Prefilter for `add r64, r64; jmp r64` (`48/49/4C/4D 01/03 ModRM`).
            if i >= 3
                && matches!(bytes[i - 3], 0x48 | 0x49 | 0x4C | 0x4D)
                && matches!(bytes[i - 2], 0x01 | 0x03)
                && (bytes[i - 1] & 0xC0) == 0xC0
                && add_jmp_candidates.len() < MAX_ADD_JMP_PROBES
            {
                add_jmp_candidates.push(va.wrapping_sub(3));
            }
        } else if rm == 4 && i + 2 < bytes.len() {
            let sib = bytes[i + 2];
            let index = (sib >> 3) & 7;
            let scale = sib >> 6;
            if index != 4 && scale == 3 {
                counts.jmp_sib_scale8 += 1;
            } else {
                counts.jmp_mem_disp += 1;
            }
        } else {
            counts.jmp_mem_disp += 1;
        }
        counts.total_sites += 1;
        if samples.len() < MAX_SAMPLE_SITES {
            samples.push(va);
        }
        i += 2;
    }
    (counts, samples, add_jmp_candidates)
}

fn is_same_reg_slot(vn: &crate::Varnode, delta_key: (u64, u64)) -> bool {
    !vn.is_constant
        && vn.space_id == delta_key.0
        && vn.offset >= delta_key.1
        && vn.offset.saturating_add(u64::from(vn.size)) <= delta_key.1.saturating_add(8)
}

/// Inspect up to `0x38` bytes preceding a verified `add target, delta; jmp target`
/// site using Rust-Sleigh p-code lifting to report the delta transform chain
/// (sign-extension, pure arithmetic/bitwise/shift ops, and rolling-key update).
/// Scans from aligned sub-windows starting before `add_va` so junk bytes do not
/// prevent finding a clean p-code chain.
fn extract_threaded_delta_info(
    binary: &LoadedBinary,
    add_va: u64,
    delta_key: (u64, u64),
) -> Option<VmThreadedDeltaInfo> {
    let mut best: Option<VmThreadedDeltaInfo> = None;
    for back in [0x38u64, 0x2c, 0x20, 0x18, 0x14, 0x10] {
        let Some(start) = add_va.checked_sub(back) else {
            continue;
        };
        if !super::is_executable_addr(binary, start) {
            continue;
        }
        let window_len = (back + 8) as usize;
        let Ok(pcode) = crate::decode_rust_sleigh_pcode(
            binary,
            "vm_delta_probe",
            start,
            window_len,
            256,
            false,
            false,
        ) else {
            continue;
        };
        let mut transform_ops = Vec::new();
        let mut sign_extended_32 = false;
        let mut updates_key_slot = false;
        // Unique temporaries derived from `delta_key` (e.g. `xor [rsp], r10d`
        // computes `tmp = load([rsp]) ^ r10d; store([rsp], tmp)`).
        let mut store_tainted = std::collections::BTreeSet::new();
        let mut saw_add_va = false;

        for block in &pcode.blocks {
            for op in &block.ops {
                if op.address >= add_va {
                    saw_add_va = true;
                    break;
                }
                let out_is_delta = op
                    .output
                    .as_ref()
                    .is_some_and(|out| is_same_reg_slot(out, delta_key));
                let in_uses_delta = op.inputs.iter().any(|v| is_same_reg_slot(v, delta_key));
                let in_uses_tainted = op
                    .inputs
                    .iter()
                    .any(|v| !v.is_constant && store_tainted.contains(&(v.space_id, v.offset)));

                if out_is_delta {
                    match op.opcode {
                        PcodeOpcode::IntSExt if op.inputs.first().is_some_and(|v| v.size == 4) => {
                            sign_extended_32 = true;
                            transform_ops.push("sext4".to_string());
                        }
                        PcodeOpcode::IntXor => transform_ops.push("xor".to_string()),
                        PcodeOpcode::IntAdd => transform_ops.push("add".to_string()),
                        PcodeOpcode::IntSub => transform_ops.push("sub".to_string()),
                        PcodeOpcode::IntNegate => transform_ops.push("not".to_string()),
                        PcodeOpcode::Int2Comp => transform_ops.push("neg".to_string()),
                        PcodeOpcode::IntLeft => transform_ops.push("shl".to_string()),
                        PcodeOpcode::IntRight => transform_ops.push("shr".to_string()),
                        PcodeOpcode::IntOr => transform_ops.push("or".to_string()),
                        PcodeOpcode::IntAnd => transform_ops.push("and".to_string()),
                        _ => {}
                    }
                    continue;
                }
                if op.opcode == PcodeOpcode::Store && op.inputs.len() >= 3 {
                    let val = &op.inputs[2];
                    if is_same_reg_slot(val, delta_key)
                        || (!val.is_constant && store_tainted.contains(&(val.space_id, val.offset)))
                    {
                        updates_key_slot = true;
                    }
                    continue;
                }
                if let Some(out) = &op.output {
                    if out.space_id == 2 && (in_uses_delta || in_uses_tainted) {
                        if matches!(
                            op.opcode,
                            PcodeOpcode::Copy
                                | PcodeOpcode::Cast
                                | PcodeOpcode::IntZExt
                                | PcodeOpcode::SubPiece
                                | PcodeOpcode::IntXor
                                | PcodeOpcode::IntAdd
                                | PcodeOpcode::IntSub
                        ) {
                            store_tainted.insert((out.space_id, out.offset));
                        }
                    } else if out.space_id == delta_key.0
                        && matches!(
                            op.opcode,
                            PcodeOpcode::IntXor | PcodeOpcode::IntAdd | PcodeOpcode::IntSub
                        )
                        && in_uses_delta
                    {
                        updates_key_slot = true;
                    }
                }
            }
            if saw_add_va {
                break;
            }
        }
        if saw_add_va && (!transform_ops.is_empty() || sign_extended_32 || updates_key_slot) {
            let score = transform_ops.len()
                + usize::from(sign_extended_32) * 4
                + usize::from(updates_key_slot) * 2;
            let best_score = best.as_ref().map_or(0, |b| {
                b.transform_ops.len()
                    + usize::from(b.sign_extended_32) * 4
                    + usize::from(b.updates_key_slot) * 2
            });
            if score > best_score {
                best = Some(VmThreadedDeltaInfo {
                    sign_extended_32,
                    updates_key_slot,
                    transform_ops,
                });
            }
        }
    }
    best
}

fn verify_add_jmp_site(
    binary: &LoadedBinary,
    reg_names: &std::collections::HashMap<(u64, u64), String>,
    add_va: u64,
) -> Option<VmThreadedDispatchSite> {
    let pcode =
        crate::decode_rust_sleigh_pcode(binary, "vm_add_jmp_probe", add_va, 8, 24, false, false)
            .ok()?;
    let mut last_add: Option<((u64, u64), (u64, u64))> = None;
    for block in &pcode.blocks {
        for op in &block.ops {
            match op.opcode {
                PcodeOpcode::IntAdd if op.inputs.len() >= 2 => {
                    if let Some(out) = &op.output {
                        let out_k = (out.space_id, out.offset);
                        let a_k = (op.inputs[0].space_id, op.inputs[0].offset);
                        let b_k = (op.inputs[1].space_id, op.inputs[1].offset);
                        if a_k == out_k && reg_names.contains_key(&b_k) {
                            last_add = Some((out_k, b_k));
                        } else if b_k == out_k && reg_names.contains_key(&a_k) {
                            last_add = Some((out_k, a_k));
                        }
                    }
                }
                PcodeOpcode::BranchInd => {
                    let target = op.inputs.first()?;
                    let t_k = (target.space_id, target.offset);
                    let (add_dst, add_delta) = last_add?;
                    if t_k == add_dst {
                        let target_reg = reg_names.get(&add_dst)?.clone();
                        let delta_reg = reg_names.get(&add_delta)?.clone();
                        let delta_info = extract_threaded_delta_info(binary, add_va, add_delta);
                        return Some(VmThreadedDispatchSite {
                            site: add_va.wrapping_add(3),
                            target_reg,
                            delta_reg,
                            delta_info,
                        });
                    }
                    return None;
                }
                _ => {}
            }
        }
    }
    None
}

fn next_direct_hop(binary: &LoadedBinary, addr: u64) -> Option<(u64, bool)> {
    let pcode = crate::decode_rust_sleigh_pcode(
        binary,
        "vm_entry_hop",
        addr,
        HOP_DECODE_BYTES,
        32,
        false,
        false,
    )
    .ok()?;
    for block in &pcode.blocks {
        for op in &block.ops {
            let is_call = match op.opcode {
                PcodeOpcode::Call => true,
                PcodeOpcode::Branch => false,
                PcodeOpcode::BranchInd | PcodeOpcode::CallInd | PcodeOpcode::Return => {
                    return None;
                }
                _ => continue,
            };
            let target = op.inputs.first()?;
            if target.space_id == RAM_SPACE_ID && !target.is_constant && target.offset != addr {
                return Some((target.offset, is_call));
            }
            if target.is_constant
                && target.offset != addr
                && super::is_executable_addr(binary, target.offset)
            {
                return Some((target.offset, is_call));
            }
        }
    }
    None
}

/// Trace the image entry point into any non-standard/virtualized executable
/// section and summarize its indirect-jump (`FF /4`) dispatch distribution.
/// Returns `Ok(None)` when the image has no VM-protection signal.
pub fn discover_threaded_dispatch(
    binary: &LoadedBinary,
    max_hops: usize,
) -> Option<VmThreadedDispatchReport> {
    let report = binary.vm_protection.as_ref()?;
    if report.verdict == VmRecognitionVerdict::NotProtected {
        return None;
    }
    let processor = binary
        .architecture
        .as_ref()
        .map(|arch| arch.processor.as_str())
        .or_else(|| binary.arch_spec.split(':').next());
    if !processor.is_some_and(|name| name.eq_ignore_ascii_case("x86")) {
        return None;
    }

    let max_hops = max_hops.clamp(1, 32);
    let target_sec = pick_dispatch_section(binary);
    let sec_range = target_sec
        .as_ref()
        .map(|(_, va, _, sz)| (*va, va.saturating_add(*sz)));

    let mut chain = Vec::new();
    let mut visited = BTreeSet::new();
    let mut cur = binary.entry_point;
    visited.insert(cur);
    let mut reached = sec_range.is_some_and(|(s, e)| cur >= s && cur < e);

    for _ in 0..max_hops {
        let Some((next, is_call)) = next_direct_hop(binary, cur) else {
            break;
        };
        if !super::is_executable_addr(binary, next) || !visited.insert(next) {
            break;
        }
        chain.push(VmEntryHop {
            from: cur,
            to: next,
            is_call,
        });
        if sec_range.is_some_and(|(s, e)| next >= s && next < e) {
            reached = true;
        }
        cur = next;
    }

    let mut counts = VmDispatchShapeCounts::default();
    let mut sample_sites = Vec::new();
    let mut add_jmp_candidates = Vec::new();
    let mut dispatch_section = None;
    if let Some((name, va, file_off, file_sz)) = target_sec {
        dispatch_section = Some(name);
        let data = binary.data.as_slice();
        if let Ok(start) = usize::try_from(file_off)
            && start < data.len()
        {
            let len = usize::try_from(file_sz)
                .unwrap_or(usize::MAX)
                .min(MAX_SCAN_BYTES)
                .min(data.len() - start);
            let (c, s, cand) = scan_dispatch_shapes(&data[start..start + len], va);
            counts = c;
            sample_sites = s;
            add_jmp_candidates = cand;
        }
    }

    let mut reg_names = std::collections::HashMap::new();
    if let Some(load_spec) = binary.load_spec()
        && let Ok(Some(map)) = fission_sleigh::runtime::try_register_map_for_load_spec(load_spec)
    {
        for (name, (space, off, size)) in map {
            if size == 8 {
                reg_names
                    .entry((space, off))
                    .or_insert_with(|| name.to_ascii_uppercase());
            }
        }
    }
    let mut add_jmp_sites = Vec::new();
    let mut add_jmp_count = 0usize;
    for cand_va in add_jmp_candidates {
        if let Some(site) = verify_add_jmp_site(binary, &reg_names, cand_va) {
            add_jmp_count += 1;
            if add_jmp_sites.len() < MAX_ADD_JMP_SAMPLES {
                add_jmp_sites.push(site);
            }
        }
    }
    let has_relative_threaded_dispatch = add_jmp_count >= 3;

    let limitations = vec![
        "direct-threaded dispatch discovery verifies `add target, delta; jmp target` sites and reports FF /4 shape counts only; opcode/delta decryption remains future work".to_string(),
        "mutated entry stubs that compute indirect targets or rely on anti-analysis state stop the direct hop trace".to_string(),
    ];

    Some(VmThreadedDispatchReport {
        entry_point: binary.entry_point,
        entry_chain: chain,
        entry_reached_dispatch_section: reached,
        dispatch_section,
        counts,
        sample_sites,
        add_jmp_sites,
        add_jmp_count,
        has_relative_threaded_dispatch,
        limitations,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder, SectionInfo};

    const BASE: u64 = 0x1_0000;

    /// One executable section of six bytes.
    fn short_image() -> LoadedBinary {
        LoadedBinaryBuilder::new(
            "synthetic-short".to_string(),
            DataBuffer::Heap(vec![0xC3; 6]),
        )
        .format("PE64")
        .is_64bit(true)
        .image_base(BASE)
        .entry_point(BASE)
        .arch_spec("x86:LE:64:default")
        .add_sections([SectionInfo {
            name: ".vmp0".to_string(),
            virtual_address: BASE,
            virtual_size: 6,
            file_offset: 0,
            file_size: 6,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        }])
        .build()
        .expect("synthetic image")
    }

    fn nodes(sym: &DSym) -> usize {
        1 + match sym {
            DSym::Raw | DSym::Reg(_) | DSym::StackBase(_) | DSym::Const(_) | DSym::Unknown => 0,
            DSym::Not(_, a)
            | DSym::Neg(_, a)
            | DSym::ZExt(_, a)
            | DSym::SExt(_, a)
            | DSym::Slice(_, _, a) => nodes(a),
            DSym::Bin(_, _, a, b) => nodes(a) + nodes(b),
        }
    }

    #[test]
    fn a_doubling_chain_stays_within_the_value_budget() {
        let map: std::collections::HashMap<String, (u64, u64, u32)> =
            [("RAX", 0), ("RSP", 32), ("RBP", 40)]
                .into_iter()
                .map(|(name, offset)| (name.to_string(), (4, offset, 8)))
                .collect();
        let index = RegMapIndex::from_map(&map);
        let rax = Varnode {
            space_id: 4,
            offset: 0,
            size: 8,
            is_constant: false,
            constant_val: 0,
        };
        let add = PcodeOp {
            seq_num: 0,
            opcode: PcodeOpcode::IntAdd,
            address: 0,
            output: Some(rax.clone()),
            inputs: vec![rax.clone(), rax.clone()],
            asm_mnemonic: None,
        };
        let mut eval = DeltaSymEval::new(&index, (4, 0)).expect("eval");
        for _ in 0..16 {
            eval.step(&add);
        }
        let size = nodes(&eval.read(&rax));
        assert!(size <= 1024, "value grew to {size} nodes");
    }

    #[test]
    fn a_word_cut_by_the_section_end_is_not_read() {
        assert_eq!(read_le_u64(&short_image(), BASE + 4, 4), None);
    }

    #[test]
    fn a_delta_stream_stops_at_a_cut_off_delta() {
        let program = VmThreadedDeltaProgram {
            dispatch_site: BASE,
            handler_reg: "RAX".to_string(),
            delta_reg: "RCX".to_string(),
            key_reg: None,
            vip_reg: None,
            vip_step: 4,
            delta_width: 4,
            delta_expr: VmExpr::Raw,
            key_update_op: None,
        };
        let stream = decode_threaded_delta_stream(&short_image(), &program, BASE + 4, 0, BASE, 4);
        assert_eq!(stream.stop_reason, "unmapped_vip");
        assert!(stream.steps.is_empty());
    }
}
