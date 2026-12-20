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

use super::bytecode::{TransformOp, VmExpr};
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
                            self.stack
                                .insert(off, (8, d_bin(TransformOp::Or, 8, hi, lo)));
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
        let Some(raw_bytes) = binary.get_bytes(read_addr, 4) else {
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
