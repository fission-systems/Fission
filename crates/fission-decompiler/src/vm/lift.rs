//! Symbolic VM stack lifting, branch-target recovery, and multi-block CFG
//! tracing for register-mapped stack VMs.
//!
//! Each decoded basic block is executed over a byte-addressed symbolic stack
//! and virtual-register scratchpad. Pure algebraic simplification folds
//! constants, recognizes `NAND`/`ANDNOT` encodings of `NOT`/`XOR`, and turns
//! branchless stack-select reads (`*(vsp + scaled_cond)`) into `Select` nodes.
//! When a `Jump` handler pops a constant or `Select` of two concrete
//! executable targets, the CFG tracer follows both arms using the handler's
//! extracted `VmJumpSemantics` (including VIP base prefix and rolling-key
//! reset). Unresolvable targets stay explicitly `DynamicJump` instead of
//! guessing.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};

use crate::{PcodeBasicBlock, PcodeFunction, PcodeOp, PcodeOpcode, Varnode};
use fission_loader::loader::LoadedBinary;

use super::bytecode::{
    DecodedVmInstruction, VmEntryState, VmOpcodeFetch, decode_register_vm_bytecode,
};
use super::is_executable_addr;
use super::reg_handler::{
    VmJumpSemantics, VmRegisterAnalysis, VmRegisterHandlerOp, VmRegisterHandlerSemantics,
};

// Rust-SLEIGH p-code space ids (see `fission-pcode-ir::space`):
// unique/temporary 2, RAM 3, register 4.
const UNIQUE_SPACE_ID: u64 = 2;
const RAM_SPACE_ID: u64 = 3;
const REGISTER_SPACE_ID: u64 = 4;
const MAX_SIMPLIFY_DEPTH: usize = 48;
// The bytecode is untrusted and values are trees: "duplicate the top and add"
// doubles one with three virtual instructions. A block over any of these
// limits is truncated. Values are also never deeper than `MAX_LOWER_DEPTH`.
/// Nodes in one symbolic value.
const MAX_SYM_NODES: usize = 1024;
/// Nodes one block may keep, and all blocks of one propagation round together.
const MAX_BLOCK_NODES: usize = 1 << 17;
const MAX_CFG_NODES: usize = 1 << 20;
/// Stack slots, virtual registers, stores and calls one block may hold.
const MAX_STATE_ENTRIES: usize = 4096;
const BUDGET_EXCEEDED: &str = "symbolic_expression_budget";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StackBinOp {
    Add,
    Sub,
    Mul,
    Div,
    Rem,
    SDiv,
    SRem,
    And,
    Or,
    Xor,
    Shl,
    Shr,
    Sar,
}

/// Symbolic value on the lifted VM stack or virtual-register scratchpad.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StackSym {
    Const {
        value: u64,
    },
    /// A value the lifter cannot state: predecessors disagree on it, a slot
    /// was only partly written, memory was read after a store, or the
    /// operation is not modeled. [`lower_lifted_cfg_to_pcode`] refuses to use
    /// it.
    Unknown,
    /// Value present in the VM stack frame on entry to the block.
    EntryStack {
        offset: i64,
        size: u8,
    },
    /// Value present in the VM scratchpad on entry to the block.
    EntryVreg {
        offset: u64,
        size: u8,
    },
    /// Address relative to block-entry VSP.
    VspOff {
        offset: i64,
    },
    /// Opaque CPU flags qword pushed by arithmetic/logic handlers.
    Flags,
    /// CPU flags derived from a lifted arithmetic/bitwise/shift operation.
    /// `ZF` (`0x40`) and `SF` (`0x80`) are exact from `result`/`width`; `CF`
    /// (`0x01`) and `OF` (`0x0800`) are exact for `Add`/`Sub`/`And`/`Or`/`Xor`.
    FlagsOf {
        op: StackBinOp,
        width: u8,
        result: Box<StackSym>,
        lhs: Box<StackSym>,
        rhs: Box<StackSym>,
    },
    Not {
        width: u8,
        inner: Box<StackSym>,
    },
    Neg {
        width: u8,
        inner: Box<StackSym>,
    },
    ZExt {
        src_width: u8,
        inner: Box<StackSym>,
    },
    SExt {
        src_width: u8,
        inner: Box<StackSym>,
    },
    Slice {
        byte_offset: u8,
        width: u8,
        inner: Box<StackSym>,
    },
    Bin {
        op: StackBinOp,
        width: u8,
        lhs: Box<StackSym>,
        rhs: Box<StackSym>,
    },
    Mem {
        addr: Box<StackSym>,
        size: u8,
    },
    /// Branchless two-way select produced by indexing into adjacent stack
    /// slots with a bounded condition expression.
    Select {
        cond: Box<StackSym>,
        when_zero: Box<StackSym>,
        when_nonzero: Box<StackSym>,
    },
}

fn wmask(width: u8) -> u64 {
    if width >= 8 {
        u64::MAX
    } else if width == 0 {
        0
    } else {
        (1u64 << (u32::from(width) * 8)) - 1
    }
}

fn sext_val(value: u64, src_width: u8) -> u64 {
    if src_width == 0 || src_width >= 8 {
        return value;
    }
    let shift = 64 - u32::from(src_width) * 8;
    (((value << shift) as i64) >> shift) as u64
}

fn cval(v: u64, width: u8) -> StackSym {
    StackSym::Const {
        value: v & wmask(width),
    }
}

fn sym_not(x: StackSym, width: u8) -> StackSym {
    match x {
        StackSym::Unknown => StackSym::Unknown,
        StackSym::Const { value } => cval(!value, width),
        StackSym::Not { inner, .. } => *inner,
        StackSym::Select {
            cond,
            when_zero,
            when_nonzero,
        } => StackSym::Select {
            cond,
            when_zero: Box::new(sym_not(*when_zero, width)),
            when_nonzero: Box::new(sym_not(*when_nonzero, width)),
        },
        other => StackSym::Not {
            width,
            inner: Box::new(other),
        },
    }
}

fn sym_zext(x: StackSym, src_width: u8) -> StackSym {
    match x {
        StackSym::Unknown => StackSym::Unknown,
        StackSym::Const { value } => cval(value & wmask(src_width), 8),
        StackSym::Select {
            cond,
            when_zero,
            when_nonzero,
        } => StackSym::Select {
            cond,
            when_zero: Box::new(sym_zext(*when_zero, src_width)),
            when_nonzero: Box::new(sym_zext(*when_nonzero, src_width)),
        },
        other => StackSym::ZExt {
            src_width,
            inner: Box::new(other),
        },
    }
}

fn sym_select(cond: StackSym, when_zero: StackSym, when_nonzero: StackSym) -> StackSym {
    if when_zero == when_nonzero {
        return when_zero;
    }
    if [&cond, &when_zero, &when_nonzero].contains(&&StackSym::Unknown) {
        return StackSym::Unknown;
    }
    StackSym::Select {
        cond: Box::new(cond),
        when_zero: Box::new(when_zero),
        when_nonzero: Box::new(when_nonzero),
    }
}

fn sym_slice(x: StackSym, byte_off: u8, width: u8) -> StackSym {
    if byte_off == 0 && width >= 8 {
        return x;
    }
    match x {
        StackSym::Unknown => StackSym::Unknown,
        StackSym::Const { value } => {
            let shifted = if byte_off >= 8 {
                0
            } else {
                value >> (u32::from(byte_off) * 8)
            };
            cval(shifted, width)
        }
        StackSym::ZExt { src_width, inner } if byte_off == 0 && width >= src_width => *inner,
        StackSym::ZExt { src_width, inner } if byte_off == 0 && width < src_width => {
            sym_slice(*inner, 0, width)
        }
        StackSym::Slice {
            byte_offset: inner_off,
            width: inner_w,
            inner,
        } if byte_off.saturating_add(width) <= inner_w => {
            sym_slice(*inner, inner_off + byte_off, width)
        }
        StackSym::Bin {
            op: StackBinOp::Or,
            lhs,
            rhs,
            ..
        } if byte_off == 0 && width == 4 => {
            // `Slice(ZExt4(x) | (y << 32), 0, 4) == x`.
            let is_hi = |s: &StackSym| {
                matches!(
                    s,
                    StackSym::Bin {
                        op: StackBinOp::Shl,
                        rhs,
                        ..
                    } if matches!(rhs.as_ref(), StackSym::Const { value } if *value >= 32)
                )
            };
            if is_hi(&rhs) {
                return sym_slice(*lhs, 0, 4);
            }
            if is_hi(&lhs) {
                return sym_slice(*rhs, 0, 4);
            }
            StackSym::Slice {
                byte_offset: byte_off,
                width,
                inner: Box::new(StackSym::Bin {
                    op: StackBinOp::Or,
                    width: 8,
                    lhs,
                    rhs,
                }),
            }
        }
        StackSym::Select {
            cond,
            when_zero,
            when_nonzero,
        } => sym_select(
            *cond,
            sym_slice(*when_zero, byte_off, width),
            sym_slice(*when_nonzero, byte_off, width),
        ),
        other => StackSym::Slice {
            byte_offset: byte_off,
            width,
            inner: Box::new(other),
        },
    }
}

fn eval_bin_const(op: StackBinOp, width: u8, a: u64, b: u64) -> Option<u64> {
    let m = wmask(width);
    let a = a & m;
    let b_raw = b;
    let b = b & m;
    let shift_mask = if width >= 8 { 63 } else { 31 };
    let res = match op {
        StackBinOp::Add => a.wrapping_add(b),
        StackBinOp::Sub => a.wrapping_sub(b),
        StackBinOp::Mul => a.wrapping_mul(b),
        StackBinOp::Div => a.checked_div(b)?,
        StackBinOp::Rem => a.checked_rem(b)?,
        StackBinOp::SDiv => {
            let sa = sext_val(a, width) as i64;
            let sb = sext_val(b, width) as i64;
            sa.checked_div(sb)? as u64
        }
        StackBinOp::SRem => {
            let sa = sext_val(a, width) as i64;
            let sb = sext_val(b, width) as i64;
            sa.checked_rem(sb)? as u64
        }
        StackBinOp::And => a & b,
        StackBinOp::Or => a | b,
        StackBinOp::Xor => a ^ b,
        StackBinOp::Shl => a.wrapping_shl((b_raw & shift_mask) as u32),
        StackBinOp::Shr => a.wrapping_shr((b_raw & shift_mask) as u32),
        StackBinOp::Sar => {
            (sext_val(a, width) as i64).wrapping_shr((b_raw & shift_mask) as u32) as u64
        }
    };
    Some(res & m)
}

fn sym_bin(op: StackBinOp, width: u8, a: StackSym, b: StackSym) -> StackSym {
    if a == StackSym::Unknown || b == StackSym::Unknown {
        return StackSym::Unknown;
    }
    if let (StackSym::Const { value: x }, StackSym::Const { value: y }) = (&a, &b)
        && let Some(folded) = eval_bin_const(op, width, *x, *y)
    {
        return cval(folded, width);
    }
    // Distribute binary ops into Select arms when the other operand is a
    // constant or identical expression (resolves obfuscated XOR/ADD branch
    // target decoders automatically).
    match (a, b) {
        (
            StackSym::Select {
                cond,
                when_zero,
                when_nonzero,
            },
            rhs,
        ) if matches!(rhs, StackSym::Const { .. }) => StackSym::Select {
            cond,
            when_zero: Box::new(sym_bin(op, width, *when_zero, rhs.clone())),
            when_nonzero: Box::new(sym_bin(op, width, *when_nonzero, rhs)),
        },
        (
            lhs,
            StackSym::Select {
                cond,
                when_zero,
                when_nonzero,
            },
        ) if matches!(lhs, StackSym::Const { .. }) => StackSym::Select {
            cond,
            when_zero: Box::new(sym_bin(op, width, lhs.clone(), *when_zero)),
            when_nonzero: Box::new(sym_bin(op, width, lhs, *when_nonzero)),
        },
        (
            StackSym::Select {
                cond: c1,
                when_zero: z1,
                when_nonzero: n1,
            },
            StackSym::Select {
                cond: c2,
                when_zero: z2,
                when_nonzero: n2,
            },
        ) if c1 == c2 => StackSym::Select {
            cond: c1,
            when_zero: Box::new(sym_bin(op, width, *z1, *z2)),
            when_nonzero: Box::new(sym_bin(op, width, *n1, *n2)),
        },
        (a, b) => {
            // Algebraic identities common to NAND/ANDNOT-synthesized logic.
            match (op, &a, &b) {
                (StackBinOp::Add, StackSym::Const { value: 0 }, _) => return b,
                (StackBinOp::Add, _, StackSym::Const { value: 0 }) => return a,
                (StackBinOp::Or, StackSym::Const { value: 0 }, _) => return b,
                (StackBinOp::Or, _, StackSym::Const { value: 0 }) => return a,
                (StackBinOp::Xor, StackSym::Const { value: 0 }, _) => return b,
                (StackBinOp::Xor, _, StackSym::Const { value: 0 }) => return a,
                (StackBinOp::And, _, _) if a == b => return a,
                (StackBinOp::Or, _, _) if a == b => return a,
                (StackBinOp::Xor, _, _) if a == b => return cval(0, width),
                (StackBinOp::And, StackSym::Const { value: 0 }, _)
                | (StackBinOp::And, _, StackSym::Const { value: 0 }) => return cval(0, width),
                // `(~x) & (~y)` == `~(x | y)` and `(~x & m) | (x & ~m)` == `x ^ m`
                (
                    StackBinOp::And,
                    StackSym::Not { inner: x, .. },
                    StackSym::Not { inner: y, .. },
                ) if x == y => {
                    return sym_not((**x).clone(), width);
                }
                (
                    StackBinOp::And,
                    StackSym::Not { inner: x, .. },
                    StackSym::Bin {
                        op: StackBinOp::And,
                        lhs: y,
                        rhs: z,
                        ..
                    },
                ) => {
                    if *x == *y {
                        return cval(0, width);
                    }
                    if *x == *z {
                        return cval(0, width);
                    }
                }
                _ => {}
            }
            // Fold `x + VspOff(base)` into `VspOff(base + x)`.
            if op == StackBinOp::Add {
                if let (StackSym::VspOff { offset }, StackSym::Const { value }) = (&a, &b) {
                    return StackSym::VspOff {
                        offset: offset.wrapping_add(*value as i64),
                    };
                }
                if let (StackSym::Const { value }, StackSym::VspOff { offset }) = (&a, &b) {
                    return StackSym::VspOff {
                        offset: offset.wrapping_add(*value as i64),
                    };
                }
            }
            // `~v + c` is `~(v - c)`. VMs subtract from VSP as `~(~vsp + c)`.
            if op == StackBinOp::Add
                && width >= 8
                && let (StackSym::Not { width: 8, inner }, StackSym::Const { value })
                | (StackSym::Const { value }, StackSym::Not { width: 8, inner }) = (&a, &b)
                && let StackSym::VspOff { offset } = inner.as_ref()
            {
                return StackSym::Not {
                    width: 8,
                    inner: Box::new(StackSym::VspOff {
                        offset: offset.wrapping_sub(*value as i64),
                    }),
                };
            }
            StackSym::Bin {
                op,
                width,
                lhs: Box::new(a),
                rhs: Box::new(b),
            }
        }
    }
}

fn eval_flags_const(op: StackBinOp, width: u8, result: u64, lhs: u64, rhs: u64) -> u64 {
    let mask = wmask(width);
    let bits = u32::from(width.clamp(1, 8)) * 8;
    let r = result & mask;
    let a = lhs & mask;
    let b = rhs & mask;
    let sign_bit = if width == 0 { 0 } else { 1u64 << (bits - 1) };
    let mut flags = 0u64;
    if (r as u8).count_ones() % 2 == 0 {
        flags |= 0x04; // PF (even parity of low byte)
    }
    if r == 0 {
        flags |= 0x40; // ZF
    }
    if sign_bit != 0 && (r & sign_bit) != 0 {
        flags |= 0x80; // SF
    }
    match op {
        StackBinOp::Add => {
            if r < a {
                flags |= 0x01; // CF
            }
            if ((a ^ b ^ r) & 0x10) != 0 {
                flags |= 0x10; // AF
            }
            if sign_bit != 0 && ((a ^ r) & (b ^ r) & sign_bit) != 0 {
                flags |= 0x0800; // OF
            }
        }
        StackBinOp::Sub => {
            if a < b {
                flags |= 0x01; // CF
            }
            if ((a ^ b ^ r) & 0x10) != 0 {
                flags |= 0x10; // AF
            }
            if sign_bit != 0 && ((a ^ b) & (a ^ r) & sign_bit) != 0 {
                flags |= 0x0800; // OF
            }
        }
        StackBinOp::And | StackBinOp::Or | StackBinOp::Xor => {
            // CF and OF cleared by bitwise logical operations.
        }
        StackBinOp::Shl => {
            let cnt = (rhs & if width >= 8 { 63 } else { 31 }) as u32;
            if cnt > 0 && cnt <= bits {
                let cf = (a >> (bits - cnt)) & 1;
                if cf != 0 {
                    flags |= 0x01;
                }
                if cnt == 1 && (((r & sign_bit) != 0) ^ (cf != 0)) {
                    flags |= 0x0800;
                }
            }
        }
        StackBinOp::Shr => {
            let cnt = (rhs & if width >= 8 { 63 } else { 31 }) as u32;
            if cnt > 0 && cnt <= bits {
                if ((a >> (cnt - 1)) & 1) != 0 {
                    flags |= 0x01;
                }
                if cnt == 1 && (a & sign_bit) != 0 {
                    flags |= 0x0800;
                }
            }
        }
        StackBinOp::Sar => {
            let cnt = (rhs & if width >= 8 { 63 } else { 31 }) as u32;
            if cnt > 0 {
                let bit_idx = (cnt - 1).min(bits - 1);
                if ((a >> bit_idx) & 1) != 0 {
                    flags |= 0x01;
                }
            }
            // OF is cleared when shift count is 1.
        }
        _ => {}
    }
    flags
}

/// Evaluate an expression assuming a single symbolic leaf takes values in
/// `{0, u64::MAX}` (used to recover both offsets of a branchless stack-select
/// read such as `*(vsp + ((flags & 0x40) >> 6) * 8)`).
fn eval_with_single_leaf(sym: &StackSym, leaf_val: u64, depth: usize) -> Option<u64> {
    if depth > MAX_SIMPLIFY_DEPTH {
        return None;
    }
    Some(match sym {
        StackSym::Const { value } => *value,
        StackSym::Flags | StackSym::EntryStack { .. } | StackSym::EntryVreg { .. } => leaf_val,
        StackSym::FlagsOf {
            op,
            width,
            result,
            lhs,
            rhs,
        } => {
            let r = eval_with_single_leaf(result, leaf_val, depth + 1)?;
            let a = eval_with_single_leaf(lhs, leaf_val, depth + 1)?;
            let b = eval_with_single_leaf(rhs, leaf_val, depth + 1)?;
            eval_flags_const(*op, *width, r, a, b)
        }
        StackSym::Unknown
        | StackSym::VspOff { .. }
        | StackSym::Mem { .. }
        | StackSym::Select { .. } => return None,
        StackSym::Not { width, inner } => {
            (!eval_with_single_leaf(inner, leaf_val, depth + 1)?) & wmask(*width)
        }
        StackSym::Neg { width, inner } => {
            eval_with_single_leaf(inner, leaf_val, depth + 1)?.wrapping_neg() & wmask(*width)
        }
        StackSym::ZExt { src_width, inner } => {
            eval_with_single_leaf(inner, leaf_val, depth + 1)? & wmask(*src_width)
        }
        StackSym::SExt { src_width, inner } => sext_val(
            eval_with_single_leaf(inner, leaf_val, depth + 1)?,
            *src_width,
        ),
        StackSym::Slice {
            byte_offset,
            width,
            inner,
        } => {
            let v = eval_with_single_leaf(inner, leaf_val, depth + 1)?;
            let shifted = if *byte_offset >= 8 {
                0
            } else {
                v >> (u32::from(*byte_offset) * 8)
            };
            shifted & wmask(*width)
        }
        StackSym::Bin {
            op,
            width,
            lhs,
            rhs,
        } => {
            let a = eval_with_single_leaf(lhs, leaf_val, depth + 1)?;
            let b = eval_with_single_leaf(rhs, leaf_val, depth + 1)?;
            eval_bin_const(*op, *width, a, b)?
        }
    })
}

fn children(sym: &StackSym) -> [Option<&StackSym>; 3] {
    match sym {
        StackSym::Const { .. }
        | StackSym::Unknown
        | StackSym::EntryStack { .. }
        | StackSym::EntryVreg { .. }
        | StackSym::VspOff { .. }
        | StackSym::Flags => [None, None, None],
        StackSym::Not { inner, .. }
        | StackSym::Neg { inner, .. }
        | StackSym::ZExt { inner, .. }
        | StackSym::SExt { inner, .. }
        | StackSym::Slice { inner, .. }
        | StackSym::Mem { addr: inner, .. } => [Some(inner), None, None],
        StackSym::Bin { lhs, rhs, .. } => [Some(lhs), Some(rhs), None],
        StackSym::FlagsOf {
            result, lhs, rhs, ..
        } => [Some(result), Some(lhs), Some(rhs)],
        StackSym::Select {
            cond,
            when_zero,
            when_nonzero,
        } => [Some(cond), Some(when_zero), Some(when_nonzero)],
    }
}

/// Whether any node of `sym` satisfies `test`.
fn contains(sym: &StackSym, test: &dyn Fn(&StackSym) -> bool) -> bool {
    test(sym)
        || children(sym)
            .into_iter()
            .flatten()
            .any(|child| contains(child, test))
}

/// Node count of `sym`, unless it is over [`MAX_SYM_NODES`] or deeper than
/// lowering follows.
fn sym_cost(sym: &StackSym) -> Option<usize> {
    fn walk(sym: &StackSym, depth: usize, nodes: &mut usize) -> bool {
        *nodes += 1;
        depth <= MAX_LOWER_DEPTH
            && *nodes <= MAX_SYM_NODES
            && children(sym)
                .into_iter()
                .flatten()
                .all(|child| walk(child, depth + 1, nodes))
    }
    let mut nodes = 0;
    walk(sym, 0, &mut nodes).then_some(nodes)
}

/// Whether `delta` depends on one input and, over probe values of it (zero,
/// all ones, every single bit), only takes `first` or `second`. A mask that
/// selects several bits takes more values and is not a two-way select.
fn selects_between(delta: &StackSym, first: u64, second: u64) -> bool {
    fn inputs<'a>(sym: &'a StackSym, out: &mut Vec<&'a StackSym>) {
        if matches!(
            sym,
            StackSym::Flags | StackSym::EntryStack { .. } | StackSym::EntryVreg { .. }
        ) && !out.contains(&sym)
        {
            out.push(sym);
        }
        for child in children(sym).into_iter().flatten() {
            inputs(child, out);
        }
    }
    let mut found = Vec::new();
    inputs(delta, &mut found);
    found.len() <= 1
        && (0..64).all(|bit| {
            eval_with_single_leaf(delta, 1 << bit, 0)
                .is_some_and(|value| value == first || value == second)
        })
}

fn split_vsp_select(addr: &StackSym) -> Option<(i64, StackSym)> {
    match addr {
        StackSym::Bin {
            op: StackBinOp::Add,
            lhs,
            rhs,
            ..
        } => {
            if let StackSym::VspOff { offset } = lhs.as_ref() {
                return Some((*offset, (**rhs).clone()));
            }
            if let StackSym::VspOff { offset } = rhs.as_ref() {
                return Some((*offset, (**lhs).clone()));
            }
            None
        }
        _ => None,
    }
}

/// Guest memory write effect recorded while lifting a VM block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmMemEffect {
    pub address: StackSym,
    pub size: u8,
    pub value: StackSym,
}

/// Non-flag virtual-register write recorded while lifting a VM block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmVregEffect {
    pub offset: u64,
    pub size: u8,
    pub value: StackSym,
}

/// Native guest register write produced by an `Exit` handler's pops.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmExitRegEffect {
    pub register: String,
    pub space_id: u64,
    pub offset: u64,
    pub size: u8,
    pub value: StackSym,
}

/// Block terminator discovered by symbolic VM stack execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum VmBlockTerminator {
    Exit,
    Jump {
        target: u64,
    },
    CondBranch {
        cond: StackSym,
        when_zero: u64,
        when_nonzero: u64,
    },
    DynamicJump {
        target_expr: StackSym,
    },
    /// Decoding stopped before a terminator (`unresolved_handler`,
    /// `unmapped_opcode_read`, `budget_exhausted`, etc.).
    Truncated {
        reason: String,
    },
}

/// One symbolically lifted VM basic block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmLiftedBlock {
    pub start_vip: u64,
    pub key_start: u64,
    pub instruction_count: usize,
    pub vsp_delta: i64,
    /// Offset from block-0 entry VSP to this block's entry VSP when all
    /// forward predecessors agree (enables `entry_registers` mapping past block 0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_vsp_offset: Option<i64>,
    pub vreg_writes: Vec<VmVregEffect>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exit_writes: Vec<VmExitRegEffect>,
    pub mem_writes: Vec<VmMemEffect>,
    pub calls: Vec<StackSym>,
    pub terminator: VmBlockTerminator,
    /// Executable successor block addresses discovered from `terminator`.
    pub successors: Vec<u64>,
}

/// Multi-block VM CFG recovered from one VM entry state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmLiftedCfg {
    pub entry: VmEntryState,
    pub blocks: Vec<VmLiftedBlock>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub limitations: Vec<String>,
}

#[derive(Default, Debug, Clone, PartialEq, Eq)]
struct BlockState {
    stack: BTreeMap<i64, (u8, StackSym)>,
    vregs: BTreeMap<u64, (u8, StackSym)>,
    /// As in [`StackMachine`]; a successor inherits them.
    unknown_stack_inputs: bool,
    unknown_vreg_inputs: bool,
}

fn rebase_vsp_off(sym: &StackSym, delta: i64, depth: usize) -> StackSym {
    if delta == 0 || depth > MAX_SIMPLIFY_DEPTH {
        return sym.clone();
    }
    match sym {
        // Both offsets are relative to the block's own frame.
        StackSym::VspOff { offset } => StackSym::VspOff {
            offset: offset.saturating_sub(delta),
        },
        StackSym::EntryStack { offset, size } => StackSym::EntryStack {
            offset: offset.saturating_sub(delta),
            size: *size,
        },
        StackSym::Not { width, inner } => StackSym::Not {
            width: *width,
            inner: Box::new(rebase_vsp_off(inner, delta, depth + 1)),
        },
        StackSym::Neg { width, inner } => StackSym::Neg {
            width: *width,
            inner: Box::new(rebase_vsp_off(inner, delta, depth + 1)),
        },
        StackSym::ZExt { src_width, inner } => StackSym::ZExt {
            src_width: *src_width,
            inner: Box::new(rebase_vsp_off(inner, delta, depth + 1)),
        },
        StackSym::SExt { src_width, inner } => StackSym::SExt {
            src_width: *src_width,
            inner: Box::new(rebase_vsp_off(inner, delta, depth + 1)),
        },
        StackSym::Slice {
            byte_offset,
            width,
            inner,
        } => StackSym::Slice {
            byte_offset: *byte_offset,
            width: *width,
            inner: Box::new(rebase_vsp_off(inner, delta, depth + 1)),
        },
        StackSym::Bin {
            op,
            width,
            lhs,
            rhs,
        } => StackSym::Bin {
            op: *op,
            width: *width,
            lhs: Box::new(rebase_vsp_off(lhs, delta, depth + 1)),
            rhs: Box::new(rebase_vsp_off(rhs, delta, depth + 1)),
        },
        StackSym::Mem { addr, size } => StackSym::Mem {
            addr: Box::new(rebase_vsp_off(addr, delta, depth + 1)),
            size: *size,
        },
        StackSym::Select {
            cond,
            when_zero,
            when_nonzero,
        } => StackSym::Select {
            cond: Box::new(rebase_vsp_off(cond, delta, depth + 1)),
            when_zero: Box::new(rebase_vsp_off(when_zero, delta, depth + 1)),
            when_nonzero: Box::new(rebase_vsp_off(when_nonzero, delta, depth + 1)),
        },
        StackSym::FlagsOf {
            op,
            width,
            result,
            lhs,
            rhs,
        } => StackSym::FlagsOf {
            op: *op,
            width: *width,
            result: Box::new(rebase_vsp_off(result, delta, depth + 1)),
            lhs: Box::new(rebase_vsp_off(lhs, delta, depth + 1)),
            rhs: Box::new(rebase_vsp_off(rhs, delta, depth + 1)),
        },
        StackSym::Const { .. }
        | StackSym::Unknown
        | StackSym::EntryVreg { .. }
        | StackSym::Flags => sym.clone(),
    }
}

fn rebase_exit_state(machine: &StackMachine) -> BlockState {
    let delta = machine.vsp;
    // A value loaded before this block's stores or calls cannot be loaded
    // again after them, so it does not survive into a successor.
    let wrote_memory = !machine.mem_writes.is_empty() || !machine.calls.is_empty();
    let carried = |val: &StackSym| {
        if wrote_memory && contains(val, &|node| matches!(node, StackSym::Mem { .. })) {
            StackSym::Unknown
        } else {
            rebase_vsp_off(val, delta, 0)
        }
    };
    let stack = machine
        .stack
        .iter()
        .map(|(&off, (sz, val))| (off.saturating_sub(delta), (*sz, carried(val))))
        .collect();
    let vregs = machine
        .vregs
        .iter()
        .map(|(&off, (sz, val))| (off, (*sz, carried(val))))
        .collect();
    BlockState {
        stack,
        vregs,
        unknown_stack_inputs: machine.unknown_stack_inputs,
        unknown_vreg_inputs: machine.unknown_vreg_inputs,
    }
}

/// Join the slots of all predecessors. A missing slot holds the value it had
/// at function entry; a slot the predecessors disagree on is unknown.
fn meet_slots<K: Copy + Ord>(
    states: &[&BTreeMap<K, (u8, StackSym)>],
    entry_value: impl Fn(K, u8) -> StackSym,
) -> BTreeMap<K, (u8, StackSym)> {
    let keys: BTreeSet<K> = states.iter().flat_map(|s| s.keys().copied()).collect();
    let mut joined = BTreeMap::new();
    for key in keys {
        let first = states.first().and_then(|s| s.get(&key));
        if let Some(first) = first
            && states.iter().all(|s| s.get(&key) == Some(first))
        {
            joined.insert(key, first.clone());
            continue;
        }
        let present = || states.iter().filter_map(|s| s.get(&key));
        if present().all(|(size, value)| *value == entry_value(key, *size)) {
            continue;
        }
        let size = present().map(|(size, _)| *size).max().unwrap_or(8);
        joined.insert(key, (size, StackSym::Unknown));
    }
    joined
}

fn meet_block_states(states: &[BlockState]) -> BlockState {
    let stacks: Vec<_> = states.iter().map(|s| &s.stack).collect();
    let vregs: Vec<_> = states.iter().map(|s| &s.vregs).collect();
    BlockState {
        stack: meet_slots(&stacks, |offset, size| StackSym::EntryStack {
            offset,
            size,
        }),
        vregs: meet_slots(&vregs, |offset, size| StackSym::EntryVreg { offset, size }),
        unknown_stack_inputs: states.iter().any(|s| s.unknown_stack_inputs),
        unknown_vreg_inputs: states.iter().any(|s| s.unknown_vreg_inputs),
    }
}

/// A `width`-byte read of a VM slot file, assembled byte-exactly. `slots` lists,
/// in offset order, every slot that may overlap the read as (offset relative to
/// the read, size, value); bytes no slot covers are `untouched(at, size)`.
fn compose_read<'a>(
    width: u8,
    slots: impl Iterator<Item = (i64, u8, &'a StackSym)>,
    untouched: impl Fn(u8, u8) -> StackSym,
) -> StackSym {
    let end = i64::from(width);
    let mut parts = Vec::new();
    let mut covered = 0i64;
    for (at, size, value) in slots {
        let from = at.max(covered);
        let to = at.saturating_add(i64::from(size)).min(end);
        if to <= from {
            continue;
        }
        if from > covered {
            let gap = untouched(covered as u8, (from - covered) as u8);
            parts.push((covered as u8, (from - covered) as u8, gap));
        }
        let size = (to - from) as u8;
        let piece = sym_slice(value.clone(), (from - at) as u8, size);
        parts.push((from as u8, size, piece));
        covered = to;
    }
    if covered < end {
        let gap = untouched(covered as u8, (end - covered) as u8);
        parts.push((covered as u8, (end - covered) as u8, gap));
    }
    if parts.len() == 1 {
        return parts.pop().map_or(StackSym::Unknown, |(_, _, value)| value);
    }
    parts
        .into_iter()
        .map(|(at, size, value)| {
            let wide = sym_zext(value, size);
            if at == 0 {
                wide
            } else {
                sym_bin(StackBinOp::Shl, 8, wide, cval(u64::from(at) * 8, 8))
            }
        })
        .reduce(|low, high| sym_bin(StackBinOp::Or, width, low, high))
        .unwrap_or(StackSym::Unknown)
}

struct StackMachine {
    vsp: i64,
    stack: BTreeMap<i64, (u8, StackSym)>,
    vregs: BTreeMap<u64, (u8, StackSym)>,
    mem_writes: Vec<VmMemEffect>,
    calls: Vec<StackSym>,
    /// A missing stack slot or virtual register is not its function-entry
    /// value.
    unknown_stack_inputs: bool,
    unknown_vreg_inputs: bool,
    /// Expression nodes this block may still keep.
    budget: usize,
    /// Why the block cannot be lifted any further.
    failure: Option<&'static str>,
}

impl StackMachine {
    fn new() -> Self {
        Self {
            vsp: 0,
            stack: BTreeMap::new(),
            vregs: BTreeMap::new(),
            mem_writes: Vec::new(),
            calls: Vec::new(),
            unknown_stack_inputs: false,
            unknown_vreg_inputs: false,
            budget: MAX_BLOCK_NODES,
            failure: None,
        }
    }

    fn from_state(state: &BlockState) -> Self {
        Self {
            stack: state.stack.clone(),
            vregs: state.vregs.clone(),
            unknown_stack_inputs: state.unknown_stack_inputs,
            unknown_vreg_inputs: state.unknown_vreg_inputs,
            ..Self::new()
        }
    }

    /// Charge the inherited state against the block's budget.
    fn limit_budget(&mut self, budget: usize) {
        self.budget = budget.min(MAX_BLOCK_NODES);
        let inherited = self
            .stack
            .values()
            .chain(self.vregs.values())
            .map(|(_, value)| sym_cost(value).unwrap_or(usize::MAX))
            .fold(0usize, usize::saturating_add);
        match self.budget.checked_sub(inherited) {
            Some(left) => self.budget = left,
            None => {
                self.failure = Some(BUDGET_EXCEEDED);
                self.stack.clear();
                self.vregs.clear();
            }
        }
    }

    /// The entry stack offset of this block is not known, so a value that
    /// names an entry stack slot is not either.
    fn forget_stack_frame(&mut self) {
        self.unknown_stack_inputs = true;
        let entry_stack = |node: &StackSym| matches!(node, StackSym::EntryStack { .. });
        let stack = self.stack.values_mut().map(|(_, value)| value);
        for value in stack.chain(self.vregs.values_mut().map(|(_, value)| value)) {
            if contains(value, &entry_stack) {
                *value = StackSym::Unknown;
            }
        }
    }

    /// Whether the block may keep `value`; fails the block if not.
    fn keep(&mut self, value: &StackSym) -> bool {
        let entries =
            self.stack.len() + self.vregs.len() + self.mem_writes.len() + self.calls.len();
        match sym_cost(value) {
            Some(nodes) if nodes <= self.budget && entries < MAX_STATE_ENTRIES => {
                self.budget -= nodes;
                true
            }
            _ => {
                self.failure = Some(BUDGET_EXCEEDED);
                false
            }
        }
    }

    fn read_stack(&self, offset: i64, width: u8) -> StackSym {
        if let Some((size, value)) = self.stack.get(&offset)
            && *size == width
        {
            return value.clone();
        }
        let reach =
            offset.saturating_sub(i64::from(u8::MAX))..offset.saturating_add(i64::from(width));
        let slots = self
            .stack
            .range(reach)
            .map(|(&at, (size, value))| (at - offset, *size, value));
        compose_read(width, slots, |at, size| {
            if self.unknown_stack_inputs {
                StackSym::Unknown
            } else {
                StackSym::EntryStack {
                    offset: offset.saturating_add(i64::from(at)),
                    size,
                }
            }
        })
    }

    fn write_stack(&mut self, offset: i64, width: u8, value: StackSym) {
        let end = offset.saturating_add(i64::from(width));
        // Preserve untouched upper/lower halves of any wider slot that is
        // partially overwritten (e.g. `StoreReg4` popping the low half of an
        // 8-byte slot, or a 4-byte ALU result writing over `[vsp..vsp+4]`).
        let mut preserved = Vec::new();
        self.stack.retain(|&slot_off, (sz, val)| {
            let slot_end = slot_off.saturating_add(i64::from(*sz));
            if slot_end <= offset || slot_off >= end {
                return true;
            }
            if slot_off < offset {
                let left_w = (offset - slot_off) as u8;
                preserved.push((slot_off, left_w, sym_slice(val.clone(), 0, left_w)));
            }
            if slot_end > end {
                let rel = (end - slot_off) as u8;
                let right_w = (slot_end - end) as u8;
                preserved.push((end, right_w, sym_slice(val.clone(), rel, right_w)));
            }
            false
        });
        for (o, w, v) in preserved {
            if self.keep(&v) {
                self.stack.insert(o, (w, v));
            }
        }
        if self.keep(&value) {
            self.stack.insert(offset, (width, value));
        }
    }

    fn push(&mut self, width: u8, value: StackSym) {
        self.vsp = self.vsp.saturating_sub(i64::from(width));
        self.write_stack(self.vsp, width, value);
    }

    fn pop(&mut self, width: u8) -> StackSym {
        let val = self.read_stack(self.vsp, width);
        self.vsp = self.vsp.saturating_add(i64::from(width));
        val
    }

    fn read_vreg(&self, offset: u64, width: u8) -> StackSym {
        if let Some((size, value)) = self.vregs.get(&offset)
            && *size == width
        {
            return value.clone();
        }
        let reach =
            offset.saturating_sub(u64::from(u8::MAX))..offset.saturating_add(u64::from(width));
        let slots = self
            .vregs
            .range(reach)
            .map(|(&at, (size, value))| (at.wrapping_sub(offset) as i64, *size, value));
        compose_read(width, slots, |at, size| {
            if self.unknown_vreg_inputs {
                StackSym::Unknown
            } else {
                StackSym::EntryVreg {
                    offset: offset.saturating_add(u64::from(at)),
                    size,
                }
            }
        })
    }

    fn write_vreg(&mut self, offset: u64, width: u8, value: StackSym) {
        let end = offset.saturating_add(u64::from(width));
        let mut preserved = Vec::new();
        self.vregs.retain(|&slot_off, (sz, val)| {
            let slot_end = slot_off.saturating_add(u64::from(*sz));
            if slot_end <= offset || slot_off >= end {
                return true;
            }
            if slot_off < offset {
                let left = (offset - slot_off) as u8;
                preserved.push((slot_off, left, sym_slice(val.clone(), 0, left)));
            }
            if slot_end > end {
                let skip = (end - slot_off) as u8;
                let right = (slot_end - end) as u8;
                preserved.push((end, right, sym_slice(val.clone(), skip, right)));
            }
            false
        });
        for (at, size, rest) in preserved {
            if self.keep(&rest) {
                self.vregs.insert(at, (size, rest));
            }
        }
        if self.keep(&value) {
            self.vregs.insert(offset, (width, value));
        }
    }

    fn read_mem(&self, addr: StackSym, width: u8) -> StackSym {
        if let StackSym::VspOff { offset } = &addr {
            return self.read_stack(*offset, width);
        }
        if let Some((base, delta)) = split_vsp_select(&addr)
            && let (Some(d0), Some(d1)) = (
                eval_with_single_leaf(&delta, 0, 0),
                eval_with_single_leaf(&delta, u64::MAX, 0),
            )
            && d0 <= 64
            && d1 <= 64
            && selects_between(&delta, d0, d1)
        {
            if d0 == d1 {
                return self.read_stack(base.saturating_add(d0 as i64), width);
            }
            // Match `when_zero` strictly to the `delta == 0` offset (FlagsOf
            // may map `leaf=0` to `ZF=1`, which yields the nonzero offset).
            let (zero_d, nonzero_d) = if d0 == 0 {
                (d0, d1)
            } else if d1 == 0 {
                (d1, d0)
            } else {
                return StackSym::Mem {
                    addr: Box::new(addr),
                    size: width,
                };
            };
            let v_zero = self.read_stack(base.saturating_add(zero_d as i64), width);
            let v_nonzero = self.read_stack(base.saturating_add(nonzero_d as i64), width);
            if v_zero == v_nonzero {
                return v_zero;
            }
            return sym_select(delta, v_zero, v_nonzero);
        }
        // Lowering reads all memory before the block's stores and calls, and a
        // VM stack address that did not resolve names no guest memory.
        let after_write = !self.mem_writes.is_empty() || !self.calls.is_empty();
        if after_write
            || addr == StackSym::Unknown
            || contains(&addr, &|node| matches!(node, StackSym::VspOff { .. }))
        {
            return StackSym::Unknown;
        }
        StackSym::Mem {
            addr: Box::new(addr),
            size: width,
        }
    }

    fn write_mem(&mut self, address: StackSym, size: u8, value: StackSym) {
        if let StackSym::VspOff { offset } = address {
            self.write_stack(offset, size, value);
            return;
        }
        if address == StackSym::Unknown
            || contains(&address, &|node| matches!(node, StackSym::VspOff { .. }))
        {
            self.failure = Some("unresolved_store_address");
        } else if !self.calls.is_empty() {
            // Stores and calls are recorded apart, so their order would be lost.
            self.failure = Some("store_after_call");
        } else if self.keep(&address) && self.keep(&value) {
            self.mem_writes.push(VmMemEffect {
                address,
                size,
                value,
            });
        }
    }

    fn push_flags_of(
        &mut self,
        op: StackBinOp,
        width: u8,
        result: StackSym,
        lhs: StackSym,
        rhs: StackSym,
    ) {
        if [&result, &lhs, &rhs].contains(&&StackSym::Unknown) {
            self.push(8, StackSym::Unknown);
            return;
        }
        self.push(
            8,
            StackSym::FlagsOf {
                op,
                width,
                result: Box::new(result),
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            },
        );
    }

    fn exec_binary(&mut self, op: StackBinOp, width: u8, pushes_flags: bool) {
        let lhs = self.read_stack(self.vsp, width);
        let rhs = self.read_stack(self.vsp.saturating_add(i64::from(width)), width);
        let res = sym_bin(op, width, lhs.clone(), rhs.clone());
        let dst_off = self.vsp.saturating_add(i64::from(width));
        self.write_stack(dst_off, width, res.clone());
        self.vsp = dst_off;
        if pushes_flags {
            self.push_flags_of(op, width, res, lhs, rhs);
        }
    }

    /// Pop the target of a `Jump` handler, or fail the block if the handler's
    /// effect on the VM stack is not known.
    fn take_jump_target(&mut self, jump: Option<VmJumpSemantics>) -> Option<StackSym> {
        let Some((width, delta)) = jump.and_then(|j| Some((j.target_width, j.vsp_delta?))) else {
            self.failure = Some("unmodeled_jump");
            return None;
        };
        let target = self.read_stack(self.vsp, width);
        self.vsp = self.vsp.saturating_add(delta);
        Some(target)
    }

    fn step(&mut self, ins: &DecodedVmInstruction) {
        match ins.op {
            VmRegisterHandlerOp::PushImm {
                operand_width,
                push_width,
                ..
            } => {
                let raw = ins.operand.unwrap_or(0);
                let val = if push_width > operand_width {
                    cval(sext_val(raw, operand_width), push_width)
                } else {
                    cval(raw, push_width)
                };
                self.push(push_width, val);
            }
            VmRegisterHandlerOp::LoadReg {
                width, push_width, ..
            } => {
                let offset = ins.operand.unwrap_or(0);
                let val = self.read_vreg(offset, width);
                let pushed = if push_width > width && val != StackSym::Unknown {
                    StackSym::ZExt {
                        src_width: width,
                        inner: Box::new(val),
                    }
                } else {
                    val
                };
                self.push(push_width, pushed);
            }
            VmRegisterHandlerOp::StoreReg {
                width, pop_width, ..
            } => {
                let offset = ins.operand.unwrap_or(0);
                let val = self.pop(pop_width);
                let stored = if pop_width > width {
                    sym_slice(val, 0, width)
                } else {
                    val
                };
                self.write_vreg(offset, width, stored);
            }
            VmRegisterHandlerOp::PushVsp { width } => {
                let cur = StackSym::VspOff { offset: self.vsp };
                self.push(width, cur);
            }
            VmRegisterHandlerOp::PopVsp { width } => {
                let target = self.pop(width);
                if let StackSym::VspOff { offset } = target {
                    self.vsp = offset;
                } else {
                    self.failure = Some("unresolved_vsp");
                }
            }
            VmRegisterHandlerOp::Add {
                width,
                pushes_flags,
            } => self.exec_binary(StackBinOp::Add, width, pushes_flags),
            VmRegisterHandlerOp::Sub {
                width,
                pushes_flags,
            } => self.exec_binary(StackBinOp::Sub, width, pushes_flags),
            VmRegisterHandlerOp::Mul {
                width,
                pushes_flags,
            }
            | VmRegisterHandlerOp::Imul {
                width,
                pushes_flags,
            } => {
                let signed = matches!(ins.op, VmRegisterHandlerOp::Imul { .. });
                let a = self.read_stack(self.vsp, width);
                let b = self.read_stack(self.vsp.saturating_add(i64::from(width)), width);
                let lo = sym_bin(StackBinOp::Mul, width, a.clone(), b.clone());
                let hi = sym_mul_high(signed, width, a, b);
                self.write_stack(self.vsp.saturating_add(i64::from(width)), width, lo);
                self.write_stack(self.vsp, width, hi);
                if pushes_flags {
                    // CF and OF depend on the high half; not modeled.
                    self.push(8, StackSym::Unknown);
                }
            }
            // The dividend of x86 `div` is twice the operand width, held in
            // three VM stack operands; not modeled.
            VmRegisterHandlerOp::Div { .. } | VmRegisterHandlerOp::Idiv { .. } => {
                self.failure = Some("unmodeled_divide");
            }
            VmRegisterHandlerOp::And {
                width,
                pushes_flags,
            } => self.exec_binary(StackBinOp::And, width, pushes_flags),
            VmRegisterHandlerOp::Or {
                width,
                pushes_flags,
            } => self.exec_binary(StackBinOp::Or, width, pushes_flags),
            VmRegisterHandlerOp::Xor {
                width,
                pushes_flags,
            } => self.exec_binary(StackBinOp::Xor, width, pushes_flags),
            VmRegisterHandlerOp::Nand {
                width,
                pushes_flags,
            } => {
                let lhs = self.read_stack(self.vsp, width);
                let rhs = self.read_stack(self.vsp.saturating_add(i64::from(width)), width);
                let na = sym_not(lhs, width);
                let nb = sym_not(rhs, width);
                let res = if na == nb {
                    na.clone()
                } else {
                    sym_bin(StackBinOp::And, width, na.clone(), nb.clone())
                };
                let dst_off = self.vsp.saturating_add(i64::from(width));
                self.write_stack(dst_off, width, res.clone());
                self.vsp = dst_off;
                if pushes_flags {
                    self.push_flags_of(StackBinOp::And, width, res, na, nb);
                }
            }
            VmRegisterHandlerOp::AndNot {
                width,
                pushes_flags,
            } => {
                let lhs = self.read_stack(self.vsp, width);
                let rhs = self.read_stack(self.vsp.saturating_add(i64::from(width)), width);
                let na = sym_not(lhs, width);
                let res = sym_bin(StackBinOp::And, width, na.clone(), rhs.clone());
                let dst_off = self.vsp.saturating_add(i64::from(width));
                self.write_stack(dst_off, width, res.clone());
                self.vsp = dst_off;
                if pushes_flags {
                    self.push_flags_of(StackBinOp::And, width, res, na, rhs);
                }
            }
            VmRegisterHandlerOp::Nor {
                width,
                pushes_flags,
            } => {
                let lhs = self.read_stack(self.vsp, width);
                let rhs = self.read_stack(self.vsp.saturating_add(i64::from(width)), width);
                let na = sym_not(lhs, width);
                let nb = sym_not(rhs, width);
                let res = if na == nb {
                    na.clone()
                } else {
                    sym_bin(StackBinOp::Or, width, na.clone(), nb.clone())
                };
                let dst_off = self.vsp.saturating_add(i64::from(width));
                self.write_stack(dst_off, width, res.clone());
                self.vsp = dst_off;
                if pushes_flags {
                    self.push_flags_of(StackBinOp::Or, width, res, na, nb);
                }
            }
            VmRegisterHandlerOp::Shl {
                width,
                pushes_flags,
            }
            | VmRegisterHandlerOp::Shr {
                width,
                pushes_flags,
            }
            | VmRegisterHandlerOp::Sar {
                width,
                pushes_flags,
            } => {
                let bin_op = match ins.op {
                    VmRegisterHandlerOp::Shl { .. } => StackBinOp::Shl,
                    VmRegisterHandlerOp::Shr { .. } => StackBinOp::Shr,
                    VmRegisterHandlerOp::Sar { .. } => StackBinOp::Sar,
                    _ => unreachable!(),
                };
                let lhs = self.read_stack(self.vsp, width);
                let cnt = self.read_stack(self.vsp.saturating_add(i64::from(width)), 2);
                // x86 masks the count; a p-code shift does not.
                let count_mask = if width >= 8 { 63 } else { 31 };
                let cnt = sym_bin(StackBinOp::And, 2, cnt, cval(count_mask, 2));
                let res = sym_bin(bin_op, width, lhs.clone(), cnt.clone());
                let dst_off = self.vsp.saturating_add(2);
                self.write_stack(dst_off, width, res.clone());
                self.vsp = dst_off;
                if pushes_flags {
                    self.push_flags_of(bin_op, width, res, lhs, cnt);
                }
            }
            VmRegisterHandlerOp::Shld { .. } | VmRegisterHandlerOp::Shrd { .. } => {
                self.failure = Some("unmodeled_double_shift");
            }
            VmRegisterHandlerOp::Read { width } => {
                let addr = self.pop(8);
                let val = self.read_mem(addr, width);
                self.push(width, val);
            }
            VmRegisterHandlerOp::Write { width } => {
                let addr = self.pop(8);
                let val = self.pop(width);
                self.write_mem(addr, width, val);
            }
            VmRegisterHandlerOp::LoadFlags => {
                let _ = self.pop(8);
            }
            VmRegisterHandlerOp::Call => {
                let target = self.pop(8);
                if self.keep(&target) {
                    self.calls.push(target);
                }
            }
            VmRegisterHandlerOp::Jump | VmRegisterHandlerOp::Exit => {}
        }
    }
}

/// High half of the double-width product.
fn sym_mul_high(signed: bool, width: u8, a: StackSym, b: StackSym) -> StackSym {
    let bits = u32::from(width.clamp(1, 8)) * 8;
    if let (StackSym::Const { value: x }, StackSym::Const { value: y }) = (&a, &b) {
        let widen = |value: u64| {
            if signed {
                sext_val(value & wmask(width), width) as i64 as i128 as u128
            } else {
                u128::from(value & wmask(width))
            }
        };
        return cval((widen(*x).wrapping_mul(widen(*y)) >> bits) as u64, width);
    }
    if width >= 8 || a == StackSym::Unknown || b == StackSym::Unknown {
        return StackSym::Unknown;
    }
    let extend = |value: StackSym| match value {
        StackSym::Const { value } if signed => cval(sext_val(value, width), 8),
        value if signed => StackSym::SExt {
            src_width: width,
            inner: Box::new(value),
        },
        value => value,
    };
    let product = sym_bin(StackBinOp::Mul, 8, extend(a), extend(b));
    sym_slice(product, width, width)
}

fn resolve_jump_terminator(
    binary: &LoadedBinary,
    target_expr: StackSym,
    jump_sem: Option<VmJumpSemantics>,
) -> (VmBlockTerminator, Vec<u64>) {
    let base = jump_sem.map_or(0, |s| s.vip_base);
    let width = jump_sem.map_or(8, |s| s.target_width);
    let full = if base != 0 {
        sym_bin(
            StackBinOp::Add,
            8,
            cval(base, 8),
            sym_slice(target_expr, 0, width),
        )
    } else {
        target_expr
    };
    match full {
        StackSym::Const { value } if is_executable_addr(binary, value) => {
            (VmBlockTerminator::Jump { target: value }, vec![value])
        }
        StackSym::Select {
            cond,
            when_zero,
            when_nonzero,
        } => {
            if let (StackSym::Const { value: t0 }, StackSym::Const { value: t1 }) =
                (when_zero.as_ref(), when_nonzero.as_ref())
            {
                let mut succs = Vec::new();
                if is_executable_addr(binary, *t0) {
                    succs.push(*t0);
                }
                if *t1 != *t0 && is_executable_addr(binary, *t1) {
                    succs.push(*t1);
                }
                if succs.len() == 2 {
                    return (
                        VmBlockTerminator::CondBranch {
                            cond: *cond,
                            when_zero: *t0,
                            when_nonzero: *t1,
                        },
                        succs,
                    );
                }
                // An arm that is not executable means the recovery is wrong
                // or the block can fault; it is not an unconditional jump.
                if succs.len() == 1 && t0 == t1 {
                    return (VmBlockTerminator::Jump { target: succs[0] }, succs);
                }
            }
            (
                VmBlockTerminator::DynamicJump {
                    target_expr: StackSym::Select {
                        cond,
                        when_zero,
                        when_nonzero,
                    },
                },
                Vec::new(),
            )
        }
        other => (
            VmBlockTerminator::DynamicJump { target_expr: other },
            Vec::new(),
        ),
    }
}

/// Trace and symbolically lift all reachable VM basic blocks starting from
/// `entry` using a bounded worklist, then propagate outgoing VM stack and
/// virtual-register states forward across non-loop CFG edges (using exact
/// intersection/meet at multi-predecessor joins).
pub fn trace_register_vm_cfg(
    binary: &LoadedBinary,
    analysis: &VmRegisterAnalysis,
    opcode_fetch: &VmOpcodeFetch,
    entry: &VmEntryState,
    max_blocks: usize,
    max_steps_per_block: usize,
) -> VmLiftedCfg {
    let by_addr: BTreeMap<u64, &VmRegisterHandlerSemantics> = analysis
        .unique_handlers
        .iter()
        .map(|h| (h.entry, h))
        .collect();
    let max_blocks = max_blocks.clamp(1, 128);
    let max_steps = max_steps_per_block.clamp(1, 1024);

    let mut queue = VecDeque::new();
    let mut seen = BTreeSet::new();
    queue.push_back((entry.vip_start, entry.key_start));
    seen.insert(entry.vip_start);

    // Pass 1: discover reachable blocks and record their raw outgoing states.
    struct RawBlock {
        vip_start: u64,
        key_start: u64,
        stream: super::bytecode::DecodedVmStream,
        successors: Vec<u64>,
    }

    let mut raw_blocks = Vec::new();
    let mut limitations = vec![
        "branchless stack-select recovery handles single-leaf conditional expressions only"
            .to_string(),
        "loop headers are not seeded from predecessor or back-edge VM stack/vreg state".to_string(),
    ];

    while let Some((vip_start, key_start)) = queue.pop_front() {
        if raw_blocks.len() >= max_blocks {
            limitations.push(format!("block cap ({max_blocks}) reached; CFG truncated"));
            break;
        }
        let block_entry = VmEntryState {
            entry_stub: entry.entry_stub,
            vip_start,
            key_start,
            table_base: entry.table_base,
            fetch_tail: entry.fetch_tail,
            blocks_traced: entry.blocks_traced,
            ops_inspected: entry.ops_inspected,
            return_slot: entry.return_slot,
            entry_registers: Vec::new(),
        };
        let stream =
            decode_register_vm_bytecode(binary, analysis, opcode_fetch, &block_entry, max_steps);
        let mut machine = StackMachine::new();
        let mut successors = Vec::new();
        let mut resets_key = false;

        for ins in &stream.instructions {
            match ins.op {
                VmRegisterHandlerOp::Exit => break,
                VmRegisterHandlerOp::Jump => {
                    let jsem = by_addr.get(&ins.handler).and_then(|h| h.jump_semantics);
                    resets_key = jsem.is_some_and(|s| s.resets_key_to_vip);
                    if let Some(target_expr) = machine.take_jump_target(jsem) {
                        successors = resolve_jump_terminator(binary, target_expr, jsem).1;
                    }
                    break;
                }
                _ => machine.step(ins),
            }
            if machine.failure.is_some() {
                break;
            }
        }

        let fallback_key = stream
            .instructions
            .last()
            .map_or(key_start, |ins| ins.key_after);
        for &succ in &successors {
            if seen.insert(succ) {
                let next_key = if resets_key { succ } else { fallback_key };
                queue.push_back((succ, next_key));
            }
        }

        raw_blocks.push(RawBlock {
            vip_start,
            key_start,
            stream,
            successors,
        });
    }

    // Build full predecessor lists (forward + back-edge) using BFS discovery rank.
    let rank_by_vip: BTreeMap<u64, usize> = raw_blocks
        .iter()
        .enumerate()
        .map(|(i, b)| (b.vip_start, i))
        .collect();
    let mut all_preds: Vec<Vec<usize>> = vec![Vec::new(); raw_blocks.len()];
    let mut fwd_preds: Vec<Vec<usize>> = vec![Vec::new(); raw_blocks.len()];
    let mut is_loop_header: Vec<bool> = vec![false; raw_blocks.len()];
    for (bi, raw) in raw_blocks.iter().enumerate() {
        for &succ in &raw.successors {
            if let Some(&si) = rank_by_vip.get(&succ) {
                all_preds[si].push(bi);
                if bi >= si {
                    is_loop_header[si] = true;
                } else {
                    fwd_preds[si].push(bi);
                }
            }
        }
    }

    // Pass 2: bounded fixed-point propagation over `(vregs, rebased stack, vsp_offset)`.
    // Loop headers start from forward predecessors on round 0, then narrow by
    // intersecting with back-edge exit states until convergence (up to 4 rounds).
    const MAX_PROP_ROUNDS: usize = 4;
    let mut exit_states: Vec<Option<BlockState>> = vec![None; raw_blocks.len()];
    let mut exit_vsp_offsets: Vec<Option<i64>> = vec![None; raw_blocks.len()];
    let mut has_loop_header = false;
    let mut blocks: Vec<VmLiftedBlock> = Vec::with_capacity(raw_blocks.len());

    let mut converged = false;
    for round in 0..MAX_PROP_ROUNDS {
        let mut changed = false;
        let mut round_budget = MAX_CFG_NODES;
        blocks.clear();
        for (bi, raw) in raw_blocks.iter().enumerate() {
            let preds = if !is_loop_header[bi] {
                &fwd_preds[bi]
            } else if round == 0 {
                has_loop_header = true;
                &fwd_preds[bi]
            } else {
                &all_preds[bi]
            };
            // Block 0 is also reached from the function entry, offset 0.
            let entry_vsp_offset = {
                let mut offsets = preds.iter().map(|&pi| exit_vsp_offsets[pi]);
                let first = if bi == 0 {
                    Some(0)
                } else {
                    offsets.next().flatten()
                };
                first.filter(|first| offsets.all(|offset| offset == Some(*first)))
            };
            let mut incoming: Vec<BlockState> = preds
                .iter()
                .filter_map(|&pi| exit_states[pi].clone())
                .collect();
            let mut machine = if preds.is_empty() {
                StackMachine::new()
            } else if incoming.len() == preds.len() {
                if bi == 0 {
                    incoming.push(BlockState::default());
                }
                StackMachine::from_state(&meet_block_states(&incoming))
            } else {
                // A predecessor was not lifted to its end.
                StackMachine {
                    unknown_stack_inputs: true,
                    unknown_vreg_inputs: true,
                    ..StackMachine::new()
                }
            };
            if entry_vsp_offset.is_none() {
                machine.forget_stack_frame();
            }
            let budget = round_budget.min(MAX_BLOCK_NODES);
            machine.limit_budget(budget);

            let mut terminator = VmBlockTerminator::Truncated {
                reason: raw.stream.stop_reason.clone(),
            };
            let mut successors = raw.successors.clone();
            let mut exit_writes = Vec::new();

            for ins in &raw.stream.instructions {
                if machine.failure.is_some() {
                    break;
                }
                match ins.op {
                    VmRegisterHandlerOp::Exit => {
                        if let Some(handler) = by_addr.get(&ins.handler) {
                            for slot in &handler.exit_registers {
                                let value = machine.read_stack(
                                    machine.vsp.saturating_add(slot.stack_offset),
                                    slot.size,
                                );
                                exit_writes.push(VmExitRegEffect {
                                    register: slot.register.clone(),
                                    space_id: slot.space_id,
                                    offset: slot.offset,
                                    size: slot.size,
                                    value,
                                });
                            }
                        }
                        // A VM also exits to run an instruction natively and
                        // then re-enters. Only a `ret` that takes the caller's
                        // untouched return address is the function's return.
                        let returns = by_addr
                            .get(&ins.handler)
                            .and_then(|handler| handler.return_offset)
                            .is_some_and(|offset| {
                                let at = machine.vsp.saturating_add(offset);
                                let from_entry =
                                    entry_vsp_offset.map(|base| base.saturating_add(at));
                                let size = if binary.is_64bit { 8 } else { 4 };
                                from_entry.is_some()
                                    && from_entry == entry.return_slot
                                    && machine.read_stack(at, size)
                                        == StackSym::EntryStack { offset: at, size }
                            });
                        if !returns {
                            machine.failure = Some("vm_exit_is_not_a_return");
                        }
                        terminator = VmBlockTerminator::Exit;
                        break;
                    }
                    VmRegisterHandlerOp::Jump => {
                        let jsem = by_addr.get(&ins.handler).and_then(|h| h.jump_semantics);
                        if let Some(target_expr) = machine.take_jump_target(jsem) {
                            (terminator, successors) =
                                resolve_jump_terminator(binary, target_expr, jsem);
                        }
                        break;
                    }
                    _ => machine.step(ins),
                }
            }

            if let Some(reason) = machine.failure {
                terminator = VmBlockTerminator::Truncated {
                    reason: reason.to_string(),
                };
                successors.clear();
                exit_writes.clear();
            }
            round_budget = round_budget.saturating_sub(budget - machine.budget);

            if matches!(
                terminator,
                VmBlockTerminator::Exit | VmBlockTerminator::Truncated { .. }
            ) {
                changed |= exit_states[bi].take().is_some();
                exit_vsp_offsets[bi] = None;
            } else {
                let next_state = Some(rebase_exit_state(&machine));
                let next_vsp = entry_vsp_offset.map(|base| base.saturating_add(machine.vsp));
                if next_state != exit_states[bi] || next_vsp != exit_vsp_offsets[bi] {
                    changed = true;
                }
                exit_states[bi] = next_state;
                exit_vsp_offsets[bi] = next_vsp;
            }

            let vreg_writes = machine
                .vregs
                .into_iter()
                .filter(|(offset, (size, val))| {
                    !matches!(val, StackSym::Flags | StackSym::FlagsOf { .. })
                        && !matches!(
                            val,
                            StackSym::EntryVreg {
                                offset: src_off,
                                size: src_sz,
                            } if src_off == offset && src_sz == size
                        )
                })
                .map(|(offset, (size, value))| VmVregEffect {
                    offset,
                    size,
                    value,
                })
                .collect();

            blocks.push(VmLiftedBlock {
                start_vip: raw.vip_start,
                key_start: raw.key_start,
                instruction_count: raw.stream.instructions.len(),
                vsp_delta: machine.vsp,
                entry_vsp_offset,
                vreg_writes,
                exit_writes,
                mem_writes: machine.mem_writes,
                calls: machine.calls,
                terminator,
                successors,
            });
        }
        // The first round joins loop headers over forward edges only.
        if !has_loop_header || (round > 0 && !changed) {
            converged = true;
            break;
        }
    }
    if has_loop_header {
        limitations.retain(|msg| !msg.contains("loop headers are not seeded"));
    }
    if !converged {
        // The loop states never stopped changing, so none of them holds.
        for (block, _) in blocks
            .iter_mut()
            .zip(&is_loop_header)
            .filter(|(_, header)| **header)
        {
            block.terminator = VmBlockTerminator::Truncated {
                reason: "loop_state_not_converged".to_string(),
            };
            block.successors.clear();
        }
    }

    VmLiftedCfg {
        entry: entry.clone(),
        blocks,
        limitations,
    }
}

fn make_vn(space_id: u64, offset: u64, size: u32) -> Varnode {
    Varnode {
        space_id,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

const MAX_LOWER_DEPTH: usize = 48;

/// Whether two register varnodes share a byte.
fn overlaps(a: &Varnode, b: &Varnode) -> bool {
    !a.is_constant
        && a.space_id == b.space_id
        && a.offset < b.offset.saturating_add(u64::from(b.size))
        && b.offset < a.offset.saturating_add(u64::from(a.size))
}
// Placed above real architecture register-file offsets (x86-64 occupies < 0x10_000)
// so live-in VM state slots never collide with native guest registers in `exit_writes`.
const FLAGS_SLOT_OFF: u64 = 0x08_0000;
const VREG_SLOT_BASE: u64 = 0x10_0000;
const STACK_SLOT_BASE: u64 = 0x20_0000;
const VSPOFF_SLOT_BASE: u64 = 0x30_0000;
const TEMP_SLOT_BASE: u64 = 0x40_0000;

struct CfgPcodeLowerer<'a> {
    ops: Vec<PcodeOp>,
    op_addr: u64,
    seq: u32,
    next_temp: u64,
    entry_regs: &'a BTreeMap<i64, (u64, u64, u32)>,
    entry_vsp_offset: Option<i64>,
}

impl CfgPcodeLowerer<'_> {
    fn new<'a>(
        start_addr: u64,
        seq: u32,
        next_temp: u64,
        entry_regs: &'a BTreeMap<i64, (u64, u64, u32)>,
        entry_vsp_offset: Option<i64>,
    ) -> CfgPcodeLowerer<'a> {
        CfgPcodeLowerer {
            ops: Vec::new(),
            op_addr: start_addr,
            seq,
            next_temp,
            entry_regs,
            entry_vsp_offset,
        }
    }

    fn alloc_temp(&mut self, size: u32) -> Varnode {
        let off = self.next_temp;
        self.next_temp = self.next_temp.saturating_add(0x10);
        make_vn(UNIQUE_SPACE_ID, off, size.max(1))
    }

    fn emit(&mut self, opcode: PcodeOpcode, inputs: Vec<Varnode>, output: Option<Varnode>) {
        self.ops.push(PcodeOp {
            seq_num: self.seq,
            opcode,
            address: self.op_addr,
            output,
            inputs,
            asm_mnemonic: None,
        });
        self.seq = self.seq.saturating_add(1);
    }

    fn coerce_size(&mut self, vn: Varnode, target_size: u32) -> Varnode {
        let target_size = target_size.max(1);
        if vn.size == target_size {
            return vn;
        }
        if vn.is_constant {
            return Varnode::constant(vn.constant_val, target_size);
        }
        let out = self.alloc_temp(target_size);
        if vn.size < target_size {
            self.emit(PcodeOpcode::IntZExt, vec![vn], Some(out.clone()));
        } else {
            self.emit(
                PcodeOpcode::SubPiece,
                vec![vn, Varnode::constant(0, 4)],
                Some(out.clone()),
            );
        }
        out
    }

    /// A copy of `value` in a temporary, if it is a register that is
    /// overwritten before it is used.
    fn pin(&mut self, value: Varnode, clobbered: bool) -> Varnode {
        if !clobbered || value.is_constant || value.space_id != REGISTER_SPACE_ID {
            return value;
        }
        let out = self.alloc_temp(value.size);
        self.emit(PcodeOpcode::Copy, vec![value], Some(out.clone()));
        out
    }

    fn vreg_vn(offset: u64, size: u8) -> Varnode {
        make_vn(
            UNIQUE_SPACE_ID,
            VREG_SLOT_BASE.saturating_add(offset),
            u32::from(size.max(1)),
        )
    }

    fn entry_vreg_vn(offset: u64, size: u8) -> Varnode {
        make_vn(
            REGISTER_SPACE_ID,
            VREG_SLOT_BASE.saturating_add(offset),
            u32::from(size.max(1)),
        )
    }

    fn stack_vn(offset: i64, size: u8) -> Varnode {
        let bias = offset.wrapping_add(0x10000) as u64;
        make_vn(
            REGISTER_SPACE_ID,
            STACK_SLOT_BASE.saturating_add(bias & 0xF_FFFF),
            u32::from(size.max(1)),
        )
    }

    fn vspoff_vn(offset: i64) -> Varnode {
        let bias = offset.wrapping_add(0x10000) as u64;
        make_vn(
            REGISTER_SPACE_ID,
            VSPOFF_SLOT_BASE.saturating_add(bias & 0xF_FFFF),
            8,
        )
    }

    fn flags_vn() -> Varnode {
        make_vn(REGISTER_SPACE_ID, FLAGS_SLOT_OFF, 8)
    }

    fn emit_parity_flag(&mut self, r: &Varnode) -> Varnode {
        // PF (bit 2, 0x04): even parity of the low byte of `r`.
        let low = self.alloc_temp(1);
        self.emit(
            PcodeOpcode::SubPiece,
            vec![r.clone(), Varnode::constant(0, 4)],
            Some(low.clone()),
        );
        let pcount = self.alloc_temp(1);
        self.emit(PcodeOpcode::PopCount, vec![low], Some(pcount.clone()));
        let odd = self.alloc_temp(1);
        self.emit(
            PcodeOpcode::IntAnd,
            vec![pcount, Varnode::constant(1, 1)],
            Some(odd.clone()),
        );
        let even = self.alloc_temp(1);
        self.emit(
            PcodeOpcode::IntEqual,
            vec![odd, Varnode::constant(0, 1)],
            Some(even.clone()),
        );
        even
    }

    fn emit_aux_flag(&mut self, a: &Varnode, b: &Varnode, r: &Varnode, w: u32) -> Varnode {
        // AF (bit 4, 0x10): `((a ^ b ^ r) & 0x10) != 0`.
        let ab = self.alloc_temp(w);
        self.emit(
            PcodeOpcode::IntXor,
            vec![a.clone(), b.clone()],
            Some(ab.clone()),
        );
        let abr = self.alloc_temp(w);
        self.emit(PcodeOpcode::IntXor, vec![ab, r.clone()], Some(abr.clone()));
        let masked = self.alloc_temp(w);
        self.emit(
            PcodeOpcode::IntAnd,
            vec![abr, Varnode::constant(0x10, w)],
            Some(masked.clone()),
        );
        let af = self.alloc_temp(1);
        self.emit(
            PcodeOpcode::IntNotEqual,
            vec![masked, Varnode::constant(0, w)],
            Some(af.clone()),
        );
        af
    }

    fn lower_flags_of(
        &mut self,
        op: StackBinOp,
        width: u8,
        result: &StackSym,
        lhs: &StackSym,
        rhs: &StackSym,
        depth: usize,
    ) -> Varnode {
        let w = u32::from(width.max(1));
        let bits = w * 8;
        let r = self.lower_sym(result, w, depth);
        let r = self.coerce_size(r, w);
        let zf = self.alloc_temp(1);
        self.emit(
            PcodeOpcode::IntEqual,
            vec![r.clone(), Varnode::constant(0, w)],
            Some(zf.clone()),
        );
        let zf_q = self.alloc_temp(8);
        self.emit(PcodeOpcode::IntZExt, vec![zf], Some(zf_q.clone()));
        let zf_bit = self.alloc_temp(8);
        self.emit(
            PcodeOpcode::IntLeft,
            vec![zf_q, Varnode::constant(6, 4)],
            Some(zf_bit.clone()),
        );

        let sf = self.alloc_temp(1);
        self.emit(
            PcodeOpcode::IntSLess,
            vec![r.clone(), Varnode::constant(0, w)],
            Some(sf.clone()),
        );
        let sf_q = self.alloc_temp(8);
        self.emit(PcodeOpcode::IntZExt, vec![sf], Some(sf_q.clone()));
        let sf_bit = self.alloc_temp(8);
        self.emit(
            PcodeOpcode::IntLeft,
            vec![sf_q, Varnode::constant(7, 4)],
            Some(sf_bit.clone()),
        );

        let pf = self.emit_parity_flag(&r);
        let pf_q = self.alloc_temp(8);
        self.emit(PcodeOpcode::IntZExt, vec![pf], Some(pf_q.clone()));
        let pf_bit = self.alloc_temp(8);
        self.emit(
            PcodeOpcode::IntLeft,
            vec![pf_q, Varnode::constant(2, 4)],
            Some(pf_bit.clone()),
        );

        let zf_sf = self.alloc_temp(8);
        self.emit(
            PcodeOpcode::IntOr,
            vec![zf_bit, sf_bit],
            Some(zf_sf.clone()),
        );
        let mut flags = self.alloc_temp(8);
        self.emit(PcodeOpcode::IntOr, vec![zf_sf, pf_bit], Some(flags.clone()));

        if matches!(op, StackBinOp::Add | StackBinOp::Sub) {
            let a = self.lower_sym(lhs, w, depth);
            let a = self.coerce_size(a, w);
            let b = self.lower_sym(rhs, w, depth);
            let b = self.coerce_size(b, w);
            let cf = self.alloc_temp(1);
            let (cf_lhs, cf_rhs) = if op == StackBinOp::Add {
                (r.clone(), a.clone())
            } else {
                (a.clone(), b.clone())
            };
            self.emit(PcodeOpcode::IntLess, vec![cf_lhs, cf_rhs], Some(cf.clone()));
            let cf_q = self.alloc_temp(8);
            self.emit(PcodeOpcode::IntZExt, vec![cf], Some(cf_q.clone()));
            let with_cf = self.alloc_temp(8);
            self.emit(PcodeOpcode::IntOr, vec![flags, cf_q], Some(with_cf.clone()));
            flags = with_cf;

            let af = self.emit_aux_flag(&a, &b, &r, w);
            let af_q = self.alloc_temp(8);
            self.emit(PcodeOpcode::IntZExt, vec![af], Some(af_q.clone()));
            let af_bit = self.alloc_temp(8);
            self.emit(
                PcodeOpcode::IntLeft,
                vec![af_q, Varnode::constant(4, 4)],
                Some(af_bit.clone()),
            );
            let with_af = self.alloc_temp(8);
            self.emit(
                PcodeOpcode::IntOr,
                vec![flags, af_bit],
                Some(with_af.clone()),
            );
            flags = with_af;

            // OF: Add => ((a^r)&(b^r)) <s 0; Sub => ((a^b)&(a^r)) <s 0.
            let x1 = self.alloc_temp(w);
            let x2 = self.alloc_temp(w);
            if op == StackBinOp::Add {
                self.emit(PcodeOpcode::IntXor, vec![a, r.clone()], Some(x1.clone()));
                self.emit(PcodeOpcode::IntXor, vec![b, r], Some(x2.clone()));
            } else {
                self.emit(PcodeOpcode::IntXor, vec![a.clone(), b], Some(x1.clone()));
                self.emit(PcodeOpcode::IntXor, vec![a, r], Some(x2.clone()));
            }
            let of_mask = self.alloc_temp(w);
            self.emit(PcodeOpcode::IntAnd, vec![x1, x2], Some(of_mask.clone()));
            let of = self.alloc_temp(1);
            self.emit(
                PcodeOpcode::IntSLess,
                vec![of_mask, Varnode::constant(0, w)],
                Some(of.clone()),
            );
            let of_q = self.alloc_temp(8);
            self.emit(PcodeOpcode::IntZExt, vec![of], Some(of_q.clone()));
            let of_bit = self.alloc_temp(8);
            self.emit(
                PcodeOpcode::IntLeft,
                vec![of_q, Varnode::constant(11, 4)],
                Some(of_bit.clone()),
            );
            let with_of = self.alloc_temp(8);
            self.emit(
                PcodeOpcode::IntOr,
                vec![flags, of_bit],
                Some(with_of.clone()),
            );
            flags = with_of;
        } else if matches!(op, StackBinOp::Shl | StackBinOp::Shr | StackBinOp::Sar) {
            let a = self.lower_sym(lhs, w, depth);
            let a = self.coerce_size(a, w);
            let b = self.lower_sym(rhs, w, depth);
            let b = self.coerce_size(b, w);
            let cnt_mask = if w >= 8 { 63 } else { 31 };
            let cnt = self.alloc_temp(w);
            self.emit(
                PcodeOpcode::IntAnd,
                vec![b, Varnode::constant(cnt_mask, w)],
                Some(cnt.clone()),
            );
            let cnt_nz = self.alloc_temp(1);
            self.emit(
                PcodeOpcode::IntNotEqual,
                vec![cnt.clone(), Varnode::constant(0, w)],
                Some(cnt_nz.clone()),
            );
            let shift_amt = self.alloc_temp(w);
            if op == StackBinOp::Shl {
                self.emit(
                    PcodeOpcode::IntSub,
                    vec![Varnode::constant(i64::from(bits), w), cnt.clone()],
                    Some(shift_amt.clone()),
                );
            } else {
                self.emit(
                    PcodeOpcode::IntSub,
                    vec![cnt.clone(), Varnode::constant(1, w)],
                    Some(shift_amt.clone()),
                );
            }
            let shifted = self.alloc_temp(w);
            let shift_op = if op == StackBinOp::Sar {
                PcodeOpcode::IntSRight
            } else {
                PcodeOpcode::IntRight
            };
            self.emit(shift_op, vec![a.clone(), shift_amt], Some(shifted.clone()));
            let bit = self.alloc_temp(w);
            self.emit(
                PcodeOpcode::IntAnd,
                vec![shifted, Varnode::constant(1, w)],
                Some(bit.clone()),
            );
            let bit_nz = self.alloc_temp(1);
            self.emit(
                PcodeOpcode::IntNotEqual,
                vec![bit, Varnode::constant(0, w)],
                Some(bit_nz.clone()),
            );
            let cf = self.alloc_temp(1);
            self.emit(
                PcodeOpcode::BoolAnd,
                vec![cnt_nz, bit_nz.clone()],
                Some(cf.clone()),
            );
            let cf_q = self.alloc_temp(8);
            self.emit(PcodeOpcode::IntZExt, vec![cf], Some(cf_q.clone()));
            let with_cf = self.alloc_temp(8);
            self.emit(PcodeOpcode::IntOr, vec![flags, cf_q], Some(with_cf.clone()));
            flags = with_cf;

            if matches!(op, StackBinOp::Shl | StackBinOp::Shr) {
                let cnt_is_1 = self.alloc_temp(1);
                self.emit(
                    PcodeOpcode::IntEqual,
                    vec![cnt, Varnode::constant(1, w)],
                    Some(cnt_is_1.clone()),
                );
                let of_raw = if op == StackBinOp::Shl {
                    let msb_r = self.alloc_temp(1);
                    self.emit(
                        PcodeOpcode::IntSLess,
                        vec![r, Varnode::constant(0, w)],
                        Some(msb_r.clone()),
                    );
                    let x = self.alloc_temp(1);
                    self.emit(PcodeOpcode::BoolXor, vec![msb_r, bit_nz], Some(x.clone()));
                    x
                } else {
                    let msb_a = self.alloc_temp(1);
                    self.emit(
                        PcodeOpcode::IntSLess,
                        vec![a, Varnode::constant(0, w)],
                        Some(msb_a.clone()),
                    );
                    msb_a
                };
                let of = self.alloc_temp(1);
                self.emit(
                    PcodeOpcode::BoolAnd,
                    vec![cnt_is_1, of_raw],
                    Some(of.clone()),
                );
                let of_q = self.alloc_temp(8);
                self.emit(PcodeOpcode::IntZExt, vec![of], Some(of_q.clone()));
                let of_bit = self.alloc_temp(8);
                self.emit(
                    PcodeOpcode::IntLeft,
                    vec![of_q, Varnode::constant(11, 4)],
                    Some(of_bit.clone()),
                );
                let with_of = self.alloc_temp(8);
                self.emit(
                    PcodeOpcode::IntOr,
                    vec![flags, of_bit],
                    Some(with_of.clone()),
                );
                flags = with_of;
            }
        }
        flags
    }

    fn lower_sym(&mut self, sym: &StackSym, size_hint: u32, depth: usize) -> Varnode {
        if depth > MAX_LOWER_DEPTH {
            return self.alloc_temp(size_hint);
        }
        match sym {
            StackSym::Const { value } => Varnode::constant(*value as i64, size_hint.max(1)),
            // Rejected by `check_lowerable` before lowering starts.
            StackSym::Unknown => self.alloc_temp(size_hint),
            StackSym::EntryVreg { offset, size } => Self::entry_vreg_vn(*offset, *size),
            StackSym::EntryStack { offset, size } => {
                let at = offset.saturating_add(self.entry_vsp_offset.unwrap_or(0));
                // The saved register these bytes lie in, if any.
                let saved = self.entry_vsp_offset.and_then(|_| {
                    let (&from, &(space_id, reg_off, reg_sz)) =
                        self.entry_regs.range(..=at).next_back()?;
                    let skip = u32::try_from(at.checked_sub(from)?).ok()?;
                    let inside = skip == 0 || skip.checked_add(u32::from(*size))? <= reg_sz;
                    inside.then(|| (make_vn(space_id, reg_off, reg_sz), skip))
                });
                match saved {
                    Some((register, 0)) => self.coerce_size(register, u32::from((*size).max(1))),
                    Some((register, skip)) => {
                        let out = self.alloc_temp(u32::from((*size).max(1)));
                        self.emit(
                            PcodeOpcode::SubPiece,
                            vec![register, Varnode::constant(i64::from(skip), 4)],
                            Some(out.clone()),
                        );
                        out
                    }
                    None => Self::stack_vn(at, *size),
                }
            }
            StackSym::VspOff { offset } => {
                Self::vspoff_vn(offset.saturating_add(self.entry_vsp_offset.unwrap_or(0)))
            }
            StackSym::Flags => Self::flags_vn(),
            StackSym::FlagsOf {
                op,
                width,
                result,
                lhs,
                rhs,
            } => self.lower_flags_of(*op, *width, result, lhs, rhs, depth + 1),
            StackSym::Not { width, inner } => {
                let w = u32::from((*width).max(1));
                let src = self.lower_sym(inner, w, depth + 1);
                let out = self.alloc_temp(w);
                self.emit(PcodeOpcode::IntNegate, vec![src], Some(out.clone()));
                out
            }
            StackSym::Neg { width, inner } => {
                let w = u32::from((*width).max(1));
                let src = self.lower_sym(inner, w, depth + 1);
                let out = self.alloc_temp(w);
                self.emit(PcodeOpcode::Int2Comp, vec![src], Some(out.clone()));
                out
            }
            StackSym::ZExt { src_width, inner } => {
                let sw = u32::from((*src_width).max(1));
                let src = self.lower_sym(inner, sw, depth + 1);
                let dw = size_hint.max(sw).max(1);
                let out = self.alloc_temp(dw);
                self.emit(PcodeOpcode::IntZExt, vec![src], Some(out.clone()));
                out
            }
            StackSym::SExt { src_width, inner } => {
                let sw = u32::from((*src_width).max(1));
                let src = self.lower_sym(inner, sw, depth + 1);
                let dw = size_hint.max(sw).max(1);
                let out = self.alloc_temp(dw);
                self.emit(PcodeOpcode::IntSExt, vec![src], Some(out.clone()));
                out
            }
            StackSym::Slice {
                byte_offset,
                width,
                inner,
            } => {
                let w = u32::from((*width).max(1));
                let src = self.lower_sym(inner, w.max(u32::from(*byte_offset) + w), depth + 1);
                let out = self.alloc_temp(w);
                self.emit(
                    PcodeOpcode::SubPiece,
                    vec![src, Varnode::constant(i64::from(*byte_offset), 4)],
                    Some(out.clone()),
                );
                out
            }
            StackSym::Bin {
                op,
                width,
                lhs,
                rhs,
            } => {
                let w = u32::from((*width).max(1));
                // Fast path: `(FlagsOf(...) & 0x40)` / `0x80` lowers directly
                // to the relevant ZF/SF predicate instead of packing all flags.
                if *op == StackBinOp::And {
                    let pair = match (lhs.as_ref(), rhs.as_ref()) {
                        (f @ StackSym::FlagsOf { .. }, StackSym::Const { value })
                        | (StackSym::Const { value }, f @ StackSym::FlagsOf { .. }) => {
                            Some((f, *value))
                        }
                        _ => None,
                    };
                    if let Some((
                        StackSym::FlagsOf {
                            width: fw, result, ..
                        },
                        0x04,
                    )) = pair
                    {
                        let fw_u32 = u32::from((*fw).max(1));
                        let raw_r = self.lower_sym(result, fw_u32, depth + 1);
                        let r = self.coerce_size(raw_r, fw_u32);
                        let pf = self.emit_parity_flag(&r);
                        let pf_w = self.alloc_temp(w);
                        self.emit(PcodeOpcode::IntZExt, vec![pf], Some(pf_w.clone()));
                        let out = self.alloc_temp(w);
                        self.emit(
                            PcodeOpcode::IntLeft,
                            vec![pf_w, Varnode::constant(2, 4)],
                            Some(out.clone()),
                        );
                        return out;
                    }
                    if let Some((
                        StackSym::FlagsOf {
                            op: StackBinOp::Add | StackBinOp::Sub,
                            width: fw,
                            result,
                            lhs: fl,
                            rhs: fr,
                        },
                        0x10,
                    )) = pair
                    {
                        let fw_u32 = u32::from((*fw).max(1));
                        let raw_r = self.lower_sym(result, fw_u32, depth + 1);
                        let r = self.coerce_size(raw_r, fw_u32);
                        let raw_a = self.lower_sym(fl, fw_u32, depth + 1);
                        let a = self.coerce_size(raw_a, fw_u32);
                        let raw_b = self.lower_sym(fr, fw_u32, depth + 1);
                        let b = self.coerce_size(raw_b, fw_u32);
                        let af = self.emit_aux_flag(&a, &b, &r, fw_u32);
                        let af_w = self.alloc_temp(w);
                        self.emit(PcodeOpcode::IntZExt, vec![af], Some(af_w.clone()));
                        let out = self.alloc_temp(w);
                        self.emit(
                            PcodeOpcode::IntLeft,
                            vec![af_w, Varnode::constant(4, 4)],
                            Some(out.clone()),
                        );
                        return out;
                    }
                    if let Some((
                        StackSym::FlagsOf {
                            width: fw, result, ..
                        },
                        0x40,
                    )) = pair
                    {
                        let fw_u32 = u32::from((*fw).max(1));
                        let raw_r = self.lower_sym(result, fw_u32, depth + 1);
                        let r = self.coerce_size(raw_r, fw_u32);
                        let zf = self.alloc_temp(1);
                        self.emit(
                            PcodeOpcode::IntEqual,
                            vec![r, Varnode::constant(0, fw_u32)],
                            Some(zf.clone()),
                        );
                        let zf_w = self.alloc_temp(w);
                        self.emit(PcodeOpcode::IntZExt, vec![zf], Some(zf_w.clone()));
                        let out = self.alloc_temp(w);
                        self.emit(
                            PcodeOpcode::IntLeft,
                            vec![zf_w, Varnode::constant(6, 4)],
                            Some(out.clone()),
                        );
                        return out;
                    }
                    if let Some((
                        StackSym::FlagsOf {
                            width: fw, result, ..
                        },
                        0x80,
                    )) = pair
                    {
                        let fw_u32 = u32::from((*fw).max(1));
                        let raw_r = self.lower_sym(result, fw_u32, depth + 1);
                        let r = self.coerce_size(raw_r, fw_u32);
                        let sf = self.alloc_temp(1);
                        self.emit(
                            PcodeOpcode::IntSLess,
                            vec![r, Varnode::constant(0, fw_u32)],
                            Some(sf.clone()),
                        );
                        let sf_w = self.alloc_temp(w);
                        self.emit(PcodeOpcode::IntZExt, vec![sf], Some(sf_w.clone()));
                        let out = self.alloc_temp(w);
                        self.emit(
                            PcodeOpcode::IntLeft,
                            vec![sf_w, Varnode::constant(7, 4)],
                            Some(out.clone()),
                        );
                        return out;
                    }
                }
                let raw_a = self.lower_sym(lhs, w, depth + 1);
                let raw_b = self.lower_sym(rhs, w, depth + 1);
                let is_shift = matches!(op, StackBinOp::Shl | StackBinOp::Shr | StackBinOp::Sar);
                let a = self.coerce_size(raw_a, w);
                let b = if is_shift {
                    raw_b
                } else {
                    self.coerce_size(raw_b, w)
                };
                let opcode = match op {
                    StackBinOp::Add => PcodeOpcode::IntAdd,
                    StackBinOp::Sub => PcodeOpcode::IntSub,
                    StackBinOp::Mul => PcodeOpcode::IntMult,
                    StackBinOp::Div => PcodeOpcode::IntDiv,
                    StackBinOp::Rem => PcodeOpcode::IntRem,
                    StackBinOp::SDiv => PcodeOpcode::IntSDiv,
                    StackBinOp::SRem => PcodeOpcode::IntSRem,
                    StackBinOp::And => PcodeOpcode::IntAnd,
                    StackBinOp::Or => PcodeOpcode::IntOr,
                    StackBinOp::Xor => PcodeOpcode::IntXor,
                    StackBinOp::Shl => PcodeOpcode::IntLeft,
                    StackBinOp::Shr => PcodeOpcode::IntRight,
                    StackBinOp::Sar => PcodeOpcode::IntSRight,
                };
                let out = self.alloc_temp(w);
                self.emit(opcode, vec![a, b], Some(out.clone()));
                out
            }
            StackSym::Mem { addr, size } => {
                let addr_vn = self.lower_sym(addr, 8, depth + 1);
                let out = self.alloc_temp(u32::from((*size).max(1)));
                self.emit(
                    PcodeOpcode::Load,
                    vec![Varnode::constant(RAM_SPACE_ID as i64, 8), addr_vn],
                    Some(out.clone()),
                );
                out
            }
            StackSym::Select {
                cond,
                when_zero,
                when_nonzero,
            } => {
                // Branchless mux: `mask = -(cond == 0); out = (z & mask) | (nz & ~mask)`.
                let w = size_hint.max(1);
                let cond_vn = self.lower_sym(cond, 8, depth + 1);
                let raw_z = self.lower_sym(when_zero, w, depth + 1);
                let raw_nz = self.lower_sym(when_nonzero, w, depth + 1);
                let z = self.coerce_size(raw_z, w);
                let nz = self.coerce_size(raw_nz, w);
                let is_zero = self.alloc_temp(1);
                self.emit(
                    PcodeOpcode::IntEqual,
                    vec![cond_vn.clone(), Varnode::constant(0, cond_vn.size)],
                    Some(is_zero.clone()),
                );
                let is_zero_w = self.alloc_temp(w);
                self.emit(PcodeOpcode::IntZExt, vec![is_zero], Some(is_zero_w.clone()));
                let z_mask = self.alloc_temp(w);
                self.emit(
                    PcodeOpcode::IntSub,
                    vec![Varnode::constant(0, w), is_zero_w],
                    Some(z_mask.clone()),
                );
                let nz_mask = self.alloc_temp(w);
                self.emit(
                    PcodeOpcode::IntNegate,
                    vec![z_mask.clone()],
                    Some(nz_mask.clone()),
                );
                let z_part = self.alloc_temp(w);
                self.emit(PcodeOpcode::IntAnd, vec![z, z_mask], Some(z_part.clone()));
                let nz_part = self.alloc_temp(w);
                self.emit(
                    PcodeOpcode::IntAnd,
                    vec![nz, nz_mask],
                    Some(nz_part.clone()),
                );
                let out = self.alloc_temp(w);
                self.emit(PcodeOpcode::IntOr, vec![z_part, nz_part], Some(out.clone()));
                out
            }
        }
    }
}

/// Whether lowering can express `sym`.
fn check_lowerable(sym: &StackSym) -> Result<(), &'static str> {
    fn walk(sym: &StackSym, depth: usize) -> Result<(), &'static str> {
        if depth > MAX_LOWER_DEPTH {
            return Err("a value too deep to lower");
        }
        if matches!(sym, StackSym::Unknown) {
            return Err("an unknown value");
        }
        children(sym)
            .into_iter()
            .flatten()
            .try_for_each(|child| walk(child, depth + 1))
    }
    walk(sym, 0)
}

/// An error unless every block was lifted to its end, every branch leads to a
/// lifted block, and every value the lowered code uses is known.
fn check_complete(cfg: &VmLiftedCfg) -> Result<(), String> {
    let starts: BTreeSet<u64> = cfg.blocks.iter().map(|b| b.start_vip).collect();
    for block in &cfg.blocks {
        let at = block.start_vip;
        let value = |sym: &StackSym| {
            check_lowerable(sym).map_err(|why| format!("VM block {at:#x} uses {why}"))
        };
        for write in &block.mem_writes {
            value(&write.address)?;
            value(&write.value)?;
        }
        block.calls.iter().try_for_each(value)?;
        // Virtual-register writes are never read back by the lowered code, so
        // an unknown one is left out rather than refused.
        for effect in &block.vreg_writes {
            if effect.value != StackSym::Unknown {
                value(&effect.value)?;
            }
        }
        let targets = match &block.terminator {
            VmBlockTerminator::Exit => {
                for effect in &block.exit_writes {
                    value(&effect.value)?;
                }
                Vec::new()
            }
            VmBlockTerminator::Jump { target } => vec![*target],
            VmBlockTerminator::CondBranch {
                cond,
                when_zero,
                when_nonzero,
            } => {
                value(cond)?;
                vec![*when_zero, *when_nonzero]
            }
            VmBlockTerminator::DynamicJump { target_expr } => {
                value(target_expr)?;
                Vec::new()
            }
            VmBlockTerminator::Truncated { reason } => {
                return Err(format!("VM block {at:#x} is truncated: {reason}"));
            }
        };
        if let Some(missing) = targets.iter().find(|target| !starts.contains(target)) {
            return Err(format!(
                "VM block {at:#x} branches to {missing:#x}, which was not lifted"
            ));
        }
    }
    Ok(())
}

/// Lower a lifted [`VmLiftedCfg`] to Fission's canonical `PcodeFunction`
/// surface, lowering virtual-register effects, guest memory stores, calls, and
/// branch conditions into real p-code ops ready for [`super::render_vm_nir`].
///
/// A CFG that is not complete is refused: a truncated block, a branch to a
/// block that was not lifted, or a use of a value the lifter could not state.
pub fn lower_lifted_cfg_to_pcode(cfg: &VmLiftedCfg) -> Result<PcodeFunction, String> {
    if cfg.blocks.is_empty() {
        return Err("cannot lower an empty lifted VM CFG".to_string());
    }
    check_complete(cfg)?;
    let entry_regs: BTreeMap<i64, (u64, u64, u32)> = cfg
        .entry
        .entry_registers
        .iter()
        .map(|slot| {
            (
                slot.stack_offset,
                (slot.space_id, slot.offset, u32::from(slot.size.max(1))),
            )
        })
        .collect();
    let mut staged: Vec<(PcodeBasicBlock, Vec<u64>)> = Vec::with_capacity(cfg.blocks.len());
    let mut seq = 0u32;
    let mut next_temp = TEMP_SLOT_BASE;
    let mut next_trampoline_va = cfg
        .blocks
        .iter()
        .map(|b| b.start_vip)
        .max()
        .unwrap_or(0)
        .saturating_add(0x10_0000);

    for (bi, block) in cfg.blocks.iter().enumerate() {
        let mut lowerer = CfgPcodeLowerer::new(
            block.start_vip,
            seq,
            next_temp,
            &entry_regs,
            block.entry_vsp_offset,
        );

        // Every effect refers to the state at block entry and to memory as it
        // was before the block's own stores, so compute all values first.
        let has_calls = !block.calls.is_empty();
        let mut vreg_values = Vec::new();
        for effect in &block.vreg_writes {
            if effect.value == StackSym::Unknown {
                continue;
            }
            let sz = u32::from(effect.size.max(1));
            let raw_val = lowerer.lower_sym(&effect.value, sz, 0);
            let val_vn = lowerer.coerce_size(raw_val, sz);
            let dst_vn = CfgPcodeLowerer::vreg_vn(effect.offset, effect.size);
            vreg_values.push((val_vn, dst_vn));
        }

        let mut stores = Vec::new();
        for write in &block.mem_writes {
            let raw_addr = lowerer.lower_sym(&write.address, 8, 0);
            let addr_vn = lowerer.coerce_size(raw_addr, 8);
            let sz = u32::from(write.size.max(1));
            let raw_val = lowerer.lower_sym(&write.value, sz, 0);
            let val_vn = lowerer.coerce_size(raw_val, sz);
            let addr_vn = lowerer.pin(addr_vn, has_calls);
            stores.push((addr_vn, lowerer.pin(val_vn, has_calls)));
        }

        let mut calls = Vec::new();
        for call in &block.calls {
            match call {
                StackSym::Const { value } => {
                    calls.push((PcodeOpcode::Call, Varnode::constant(*value as i64, 8)));
                }
                other => {
                    let target_vn = lowerer.lower_sym(other, 8, 0);
                    let target_vn = lowerer.pin(target_vn, has_calls);
                    calls.push((PcodeOpcode::CallInd, target_vn));
                }
            }
        }

        // Exit registers may trade values, so one that an earlier restore
        // overwrites is saved first.
        let mut restores: Vec<(Varnode, Varnode)> = Vec::new();
        if matches!(block.terminator, VmBlockTerminator::Exit) {
            for effect in &block.exit_writes {
                let sz = u32::from(effect.size.max(1));
                let raw_val = lowerer.lower_sym(&effect.value, sz, 0);
                let val_vn = lowerer.coerce_size(raw_val, sz);
                let clobbered = has_calls || restores.iter().any(|(_, dst)| overlaps(&val_vn, dst));
                let val_vn = lowerer.pin(val_vn, clobbered);
                restores.push((val_vn, make_vn(effect.space_id, effect.offset, sz)));
            }
        }
        let branch_value = match &block.terminator {
            VmBlockTerminator::CondBranch { cond: value, .. }
            | VmBlockTerminator::DynamicJump { target_expr: value } => {
                let value = lowerer.lower_sym(value, 8, 0);
                Some(lowerer.pin(value, has_calls))
            }
            _ => None,
        };

        for (value, dst) in vreg_values {
            lowerer.emit(PcodeOpcode::Copy, vec![value], Some(dst));
        }
        for (address, value) in stores {
            lowerer.emit(
                PcodeOpcode::Store,
                vec![Varnode::constant(RAM_SPACE_ID as i64, 8), address, value],
                None,
            );
        }
        for (opcode, target) in calls {
            lowerer.emit(opcode, vec![target], None);
        }

        let mut succ_addrs = Vec::new();
        let mut trampoline: Option<(PcodeBasicBlock, Vec<u64>)> = None;
        match &block.terminator {
            VmBlockTerminator::Exit => {
                for (value, dst) in restores {
                    lowerer.emit(PcodeOpcode::Copy, vec![value], Some(dst));
                }
                lowerer.emit(PcodeOpcode::Return, vec![Varnode::constant(0, 8)], None);
            }
            VmBlockTerminator::Jump { target } => {
                succ_addrs.push(*target);
                lowerer.emit(
                    PcodeOpcode::Branch,
                    vec![Varnode::constant(*target as i64, 8)],
                    None,
                );
            }
            VmBlockTerminator::CondBranch {
                when_zero,
                when_nonzero,
                ..
            } => {
                let Some(cond_vn) = branch_value else {
                    return Err("conditional VM block without a condition".to_string());
                };
                let next_vip = cfg.blocks.get(bi + 1).map(|b| b.start_vip);
                // Fission's CFG builder matches a `CBranch`'s taken target by
                // address and treats `blocks[bi + 1]` as its fallthrough edge.
                // When neither arm is `blocks[bi + 1]`, insert a trampoline
                // block right after `bi` that unconditionally branches to
                // `when_nonzero`.
                let (taken_vip, fall_vip, negate) = if next_vip == Some(*when_zero) {
                    (*when_nonzero, *when_zero, true)
                } else {
                    (*when_zero, *when_nonzero, false)
                };
                let needs_trampoline = next_vip != Some(fall_vip) && fall_vip != taken_vip;
                let cmp_op = if negate {
                    PcodeOpcode::IntNotEqual
                } else {
                    PcodeOpcode::IntEqual
                };
                let pred = lowerer.alloc_temp(1);
                lowerer.emit(
                    cmp_op,
                    vec![cond_vn.clone(), Varnode::constant(0, cond_vn.size)],
                    Some(pred.clone()),
                );
                succ_addrs.push(taken_vip);
                lowerer.emit(
                    PcodeOpcode::CBranch,
                    vec![Varnode::constant(taken_vip as i64, 8), pred],
                    None,
                );
                if needs_trampoline {
                    let tramp_va = next_trampoline_va;
                    next_trampoline_va = next_trampoline_va.saturating_add(0x10);
                    succ_addrs.push(tramp_va);
                    let tramp_op = PcodeOp {
                        seq_num: lowerer.seq,
                        opcode: PcodeOpcode::Branch,
                        address: tramp_va,
                        output: None,
                        inputs: vec![Varnode::constant(fall_vip as i64, 8)],
                        asm_mnemonic: None,
                    };
                    lowerer.seq = lowerer.seq.saturating_add(1);
                    trampoline = Some((
                        PcodeBasicBlock {
                            index: 0,
                            start_address: tramp_va,
                            successors: Vec::new(),
                            ops: vec![tramp_op],
                        },
                        vec![fall_vip],
                    ));
                } else if fall_vip != taken_vip {
                    succ_addrs.push(fall_vip);
                }
            }
            VmBlockTerminator::DynamicJump { .. } => {
                let Some(target_vn) = branch_value else {
                    return Err("indirect VM jump without a target".to_string());
                };
                lowerer.emit(PcodeOpcode::BranchInd, vec![target_vn], None);
            }
            VmBlockTerminator::Truncated { reason } => {
                return Err(format!(
                    "VM block {:#x} is truncated: {reason}",
                    block.start_vip
                ));
            }
        }

        seq = lowerer.seq;
        next_temp = lowerer.next_temp;
        staged.push((
            PcodeBasicBlock {
                index: 0,
                start_address: block.start_vip,
                successors: Vec::new(),
                ops: lowerer.ops,
            },
            succ_addrs,
        ));
        if let Some(tramp) = trampoline {
            staged.push(tramp);
        }
    }

    let idx_by_addr: BTreeMap<u64, u32> = staged
        .iter()
        .enumerate()
        .map(|(i, (b, _))| (b.start_address, i as u32))
        .collect();
    let mut blocks = Vec::with_capacity(staged.len());
    for (i, (mut block, succ_addrs)) in staged.into_iter().enumerate() {
        block.index = i as u32;
        for addr in succ_addrs {
            if let Some(&idx) = idx_by_addr.get(&addr)
                && !block.successors.contains(&idx)
            {
                block.successors.push(idx);
            }
        }
        blocks.push(block);
    }

    let function = PcodeFunction { blocks };
    function
        .validate()
        .map_err(|e| format!("lifted VM CFG produced invalid p-code: {e}"))?;
    Ok(function)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder, SectionInfo};

    fn instruction(op: VmRegisterHandlerOp, operand: Option<u64>) -> DecodedVmInstruction {
        DecodedVmInstruction {
            address: 0,
            opcode: 0,
            handler: 0,
            op,
            operand,
            key_before: 0,
            key_after: 0,
            size: 1,
        }
    }

    fn push_imm(machine: &mut StackMachine, width: u8, value: u64) {
        let op = VmRegisterHandlerOp::PushImm {
            operand_width: width,
            push_width: width,
            encrypted: false,
        };
        machine.step(&instruction(op, Some(value)));
    }

    fn load_reg(machine: &mut StackMachine, offset: u64) {
        let op = VmRegisterHandlerOp::LoadReg {
            width: 8,
            push_width: 8,
            encrypted_index: false,
        };
        machine.step(&instruction(op, Some(offset)));
    }

    #[test]
    fn a_constant_64_bit_multiply_keeps_its_high_half() {
        let mut machine = StackMachine::new();
        push_imm(&mut machine, 8, 1 << 40);
        push_imm(&mut machine, 8, 1 << 40);
        let mul = VmRegisterHandlerOp::Mul {
            width: 8,
            pushes_flags: false,
        };
        machine.step(&instruction(mul, None));
        let high = machine.read_stack(machine.vsp, 8);
        assert_eq!(high, StackSym::Const { value: 1 << 16 });
    }

    #[test]
    fn a_signed_multiply_sign_extends_its_high_half() {
        let mut machine = StackMachine::new();
        push_imm(&mut machine, 4, 3);
        push_imm(&mut machine, 4, 0xFFFF_FFFF);
        let imul = VmRegisterHandlerOp::Imul {
            width: 4,
            pushes_flags: false,
        };
        machine.step(&instruction(imul, None));
        let high = machine.read_stack(machine.vsp, 4);
        let low = machine.read_stack(machine.vsp + 4, 4);
        assert_eq!(high, StackSym::Const { value: 0xFFFF_FFFF });
        assert_eq!(low, StackSym::Const { value: 0xFFFF_FFFD });
    }

    #[test]
    fn a_symbolic_64_bit_multiply_is_not_sliced_past_its_width() {
        let mut machine = StackMachine::new();
        load_reg(&mut machine, 0);
        load_reg(&mut machine, 8);
        let mul = VmRegisterHandlerOp::Mul {
            width: 8,
            pushes_flags: false,
        };
        machine.step(&instruction(mul, None));
        assert!(
            !machine.stack.values().any(|(_, value)| matches!(
                value,
                StackSym::Slice { byte_offset, .. } if *byte_offset >= 8
            )),
            "{:?}",
            machine.stack
        );
    }

    #[test]
    fn a_double_shift_is_not_guessed_as_a_single_shift() {
        let mut machine = StackMachine::new();
        push_imm(&mut machine, 2, 1);
        load_reg(&mut machine, 0);
        load_reg(&mut machine, 8);
        let shld = VmRegisterHandlerOp::Shld {
            width: 8,
            pushes_flags: false,
        };
        machine.step(&instruction(shld, None));
        assert!(
            !machine
                .stack
                .values()
                .any(|(_, value)| matches!(value, StackSym::Bin { .. })),
            "{:?}",
            machine.stack
        );
    }

    #[test]
    fn a_three_operand_divide_is_not_modeled_with_two_operands() {
        let mut machine = StackMachine::new();
        load_reg(&mut machine, 0);
        load_reg(&mut machine, 8);
        load_reg(&mut machine, 16);
        let div = VmRegisterHandlerOp::Div {
            width: 8,
            pushes_flags: false,
        };
        machine.step(&instruction(div, None));
        assert!(
            !machine.stack.values().any(|(_, value)| matches!(
                value,
                StackSym::Bin {
                    op: StackBinOp::Div | StackBinOp::Rem,
                    ..
                }
            )),
            "{:?}",
            machine.stack
        );
    }

    #[test]
    fn a_select_with_one_executable_arm_stays_dynamic() {
        let binary = LoadedBinaryBuilder::new(
            "synthetic-select".to_string(),
            DataBuffer::Heap(vec![0xC3; 0x100]),
        )
        .format("PE64")
        .is_64bit(true)
        .image_base(0x1_0000)
        .entry_point(0x1_0000)
        .arch_spec("x86:LE:64:default")
        .add_sections([SectionInfo {
            name: ".vmp0".to_string(),
            virtual_address: 0x1_0000,
            virtual_size: 0x100,
            file_offset: 0,
            file_size: 0x100,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        }])
        .build()
        .expect("synthetic image");
        let target = StackSym::Select {
            cond: Box::new(StackSym::EntryVreg { offset: 0, size: 8 }),
            when_zero: Box::new(StackSym::Const { value: 0x1_0010 }),
            when_nonzero: Box::new(StackSym::Const { value: 0x9999_0000 }),
        };
        let (terminator, successors) = resolve_jump_terminator(&binary, target, None);
        assert!(
            matches!(terminator, VmBlockTerminator::DynamicJump { .. }),
            "{terminator:?}"
        );
        assert!(successors.is_empty());
    }

    #[test]
    fn predecessors_that_disagree_do_not_yield_the_function_entry_value() {
        let state = |value| {
            let mut machine = StackMachine::new();
            machine.write_vreg(8, 8, StackSym::Const { value });
            rebase_exit_state(&machine)
        };
        let joined = StackMachine::from_state(&meet_block_states(&[state(1), state(2)]));
        assert_ne!(
            joined.read_vreg(8, 8),
            StackSym::EntryVreg { offset: 8, size: 8 }
        );
    }

    #[test]
    fn an_entry_stack_value_is_rebased_with_the_frame_it_moves_into() {
        let mut machine = StackMachine::new();
        machine.write_vreg(
            0,
            8,
            StackSym::EntryStack {
                offset: 16,
                size: 8,
            },
        );
        machine.vsp = -8;
        assert_eq!(
            rebase_exit_state(&machine).vregs[&0].1,
            StackSym::EntryStack {
                offset: 24,
                size: 8
            }
        );
    }

    #[test]
    fn two_half_width_writes_are_read_back_as_one_value() {
        // A 32-bit result and its zeroed upper half, popped as 8 bytes.
        let mut machine = StackMachine::new();
        machine.write_vreg(8, 4, StackSym::Const { value: 5 });
        machine.write_vreg(12, 4, StackSym::Const { value: 0 });
        assert_eq!(machine.read_vreg(8, 8), StackSym::Const { value: 5 });
    }

    #[test]
    fn a_partly_written_slot_keeps_both_written_and_untouched_bytes() {
        for written_at in [0, 4] {
            let mut machine = StackMachine::new();
            machine.write_stack(written_at, 4, StackSym::Const { value: 1 });
            machine.write_vreg(written_at as u64, 4, StackSym::Const { value: 1 });
            // With every untouched byte set, only the written half is fixed.
            let expected = if written_at == 0 {
                0xFFFF_FFFF_0000_0001
            } else {
                0x0000_0001_FFFF_FFFF
            };
            for read in [machine.read_stack(0, 8), machine.read_vreg(0, 8)] {
                assert_eq!(
                    eval_with_single_leaf(&read, u64::MAX, 0),
                    Some(expected),
                    "{read:?}"
                );
            }
        }
    }

    #[test]
    fn untouched_bytes_of_an_unknown_frame_stay_unknown() {
        let mut machine = StackMachine::new();
        machine.unknown_stack_inputs = true;
        machine.unknown_vreg_inputs = true;
        machine.write_stack(0, 4, StackSym::Const { value: 1 });
        machine.write_vreg(0, 4, StackSym::Const { value: 1 });
        assert_eq!(machine.read_stack(0, 8), StackSym::Unknown);
        assert_eq!(machine.read_vreg(0, 8), StackSym::Unknown);
    }

    #[test]
    fn a_load_after_a_store_is_not_the_value_from_before_it() {
        let mut machine = StackMachine::new();
        push_imm(&mut machine, 8, 7);
        load_reg(&mut machine, 0);
        machine.step(&instruction(VmRegisterHandlerOp::Write { width: 8 }, None));
        load_reg(&mut machine, 0);
        machine.step(&instruction(VmRegisterHandlerOp::Read { width: 8 }, None));
        let loaded = machine.read_stack(machine.vsp, 8);
        assert!(!matches!(loaded, StackSym::Mem { .. }), "{loaded:?}");
    }

    #[test]
    fn a_loaded_value_does_not_cross_a_store_into_the_next_block() {
        let mut machine = StackMachine::new();
        let loaded = StackSym::Mem {
            addr: Box::new(StackSym::EntryVreg { offset: 0, size: 8 }),
            size: 8,
        };
        machine.write_vreg(8, 8, loaded.clone());
        push_imm(&mut machine, 8, 7);
        load_reg(&mut machine, 0);
        machine.step(&instruction(VmRegisterHandlerOp::Write { width: 8 }, None));
        assert_ne!(rebase_exit_state(&machine).vregs[&8].1, loaded);
    }

    #[test]
    fn a_write_through_a_vm_stack_address_updates_that_slot() {
        let mut machine = StackMachine::new();
        push_imm(&mut machine, 8, 0);
        push_imm(&mut machine, 8, 7);
        machine.push(8, StackSym::VspOff { offset: -8 });
        machine.step(&instruction(VmRegisterHandlerOp::Write { width: 8 }, None));
        assert_eq!(machine.read_stack(-8, 8), StackSym::Const { value: 7 });
    }

    #[test]
    fn a_selector_with_more_than_two_values_is_not_a_two_way_select() {
        let mut machine = StackMachine::new();
        machine.write_stack(0, 8, StackSym::Const { value: 1 });
        machine.write_stack(24, 8, StackSym::Const { value: 2 });
        let delta = StackSym::Bin {
            op: StackBinOp::And,
            width: 8,
            lhs: Box::new(StackSym::EntryVreg { offset: 0, size: 8 }),
            rhs: Box::new(StackSym::Const { value: 0x18 }),
        };
        let addr = StackSym::Bin {
            op: StackBinOp::Add,
            width: 8,
            lhs: Box::new(StackSym::VspOff { offset: 0 }),
            rhs: Box::new(delta),
        };
        let value = machine.read_mem(addr, 8);
        assert!(!matches!(value, StackSym::Select { .. }), "{value:?}");
    }

    #[test]
    fn a_shift_count_is_masked_as_the_processor_masks_it() {
        let mut machine = StackMachine::new();
        push_imm(&mut machine, 2, 64);
        load_reg(&mut machine, 0);
        let shl = VmRegisterHandlerOp::Shl {
            width: 8,
            pushes_flags: false,
        };
        machine.step(&instruction(shl, None));
        match machine.read_stack(machine.vsp, 8) {
            StackSym::Bin { rhs, .. } => assert_eq!(*rhs, StackSym::Const { value: 0 }),
            value => assert_eq!(value, StackSym::EntryVreg { offset: 0, size: 8 }),
        }
    }

    #[test]
    fn multiply_flags_are_not_derived_from_the_low_half() {
        let mut machine = StackMachine::new();
        load_reg(&mut machine, 0);
        load_reg(&mut machine, 8);
        let mul = VmRegisterHandlerOp::Mul {
            width: 8,
            pushes_flags: true,
        };
        machine.step(&instruction(mul, None));
        let flags = machine.read_stack(machine.vsp, 8);
        assert!(!matches!(flags, StackSym::FlagsOf { .. }), "{flags:?}");
    }

    #[test]
    fn exit_registers_that_trade_values_are_restored_in_parallel() {
        let register = |offset| (REGISTER_SPACE_ID, offset, 8u8);
        let (rax, rdx) = (register(0), register(16));
        let slot = |stack_offset, (space_id, offset, size): (u64, u64, u8)| {
            super::super::bytecode::VmEntryRegSlot {
                register: String::new(),
                space_id,
                offset,
                size,
                stack_offset,
            }
        };
        let restore = |(space_id, offset, size): (u64, u64, u8), from| VmExitRegEffect {
            register: String::new(),
            space_id,
            offset,
            size,
            value: StackSym::EntryStack {
                offset: from,
                size: 8,
            },
        };
        let cfg = VmLiftedCfg {
            entry: VmEntryState {
                entry_stub: 0x1000,
                vip_start: 0x2000,
                key_start: 0x2000,
                table_base: None,
                fetch_tail: None,
                blocks_traced: 1,
                ops_inspected: 0,
                entry_registers: vec![slot(0, rdx), slot(8, rax)],
                return_slot: None,
            },
            blocks: vec![VmLiftedBlock {
                start_vip: 0x2000,
                key_start: 0x2000,
                instruction_count: 1,
                vsp_delta: 0,
                entry_vsp_offset: Some(0),
                vreg_writes: vec![],
                exit_writes: vec![restore(rax, 0), restore(rdx, 8)],
                mem_writes: vec![],
                calls: vec![],
                terminator: VmBlockTerminator::Exit,
                successors: vec![],
            }],
            limitations: vec![],
        };
        let pcode = lower_lifted_cfg_to_pcode(&cfg).expect("lower");
        let mut values: BTreeMap<(u64, u64), u64> =
            [((rax.0, rax.1), 1), ((rdx.0, rdx.1), 2)].into();
        for op in &pcode.blocks[0].ops {
            if op.opcode == PcodeOpcode::Copy {
                let source = values[&(op.inputs[0].space_id, op.inputs[0].offset)];
                let out = op.output.as_ref().expect("copy output");
                values.insert((out.space_id, out.offset), source);
            }
        }
        assert_eq!(values[&(rax.0, rax.1)], 2);
        assert_eq!(values[&(rdx.0, rdx.1)], 1);
    }

    #[test]
    fn the_upper_half_of_a_saved_register_slot_is_read_from_that_register() {
        let rax = (REGISTER_SPACE_ID, 0u64, 8u8);
        let rcx = (REGISTER_SPACE_ID, 8u64, 8u8);
        let cfg = VmLiftedCfg {
            entry: VmEntryState {
                entry_stub: 0x1000,
                vip_start: 0x2000,
                key_start: 0x2000,
                table_base: None,
                fetch_tail: None,
                blocks_traced: 1,
                ops_inspected: 0,
                entry_registers: vec![super::super::bytecode::VmEntryRegSlot {
                    register: String::new(),
                    space_id: rax.0,
                    offset: rax.1,
                    size: rax.2,
                    stack_offset: 16,
                }],
                return_slot: None,
            },
            blocks: vec![VmLiftedBlock {
                start_vip: 0x2000,
                key_start: 0x2000,
                instruction_count: 1,
                vsp_delta: 0,
                entry_vsp_offset: Some(0),
                vreg_writes: vec![],
                exit_writes: vec![VmExitRegEffect {
                    register: String::new(),
                    space_id: rcx.0,
                    offset: rcx.1,
                    size: 4,
                    value: StackSym::EntryStack {
                        offset: 20,
                        size: 4,
                    },
                }],
                mem_writes: vec![],
                calls: vec![],
                terminator: VmBlockTerminator::Exit,
                successors: vec![],
            }],
            limitations: vec![],
        };
        let pcode = lower_lifted_cfg_to_pcode(&cfg).expect("lower");
        let upper_half = pcode.blocks[0].ops.iter().any(|op| {
            op.opcode == PcodeOpcode::SubPiece
                && (op.inputs[0].space_id, op.inputs[0].offset) == (rax.0, rax.1)
                && op.inputs[1].constant_val == 4
        });
        assert!(upper_half, "{:?}", pcode.blocks[0].ops);
    }

    #[test]
    fn a_vsp_adjustment_written_with_nots_is_still_a_vsp_offset() {
        // `~(~vsp + 16)` is `vsp - 16`.
        let inverted = sym_not(StackSym::VspOff { offset: 40 }, 8);
        let sum = sym_bin(StackBinOp::Add, 8, inverted, cval(16, 8));
        assert_eq!(sym_not(sum, 8), StackSym::VspOff { offset: 24 });
    }
}
