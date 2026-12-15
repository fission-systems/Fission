//! Shadow propagation for one p-code op: taint sets in `Taint` mode,
//! symbolic expressions in `Symbolic` mode.
//!
//! These were the JIT's shadow callbacks, which the interpreter shared through
//! raw pointers. With the JIT gone they take the emulator by reference.

use crate::core::Emulator;

/// Maximum per-byte shadow propagation span tracked across a single varnode.
/// Widths above this cap record an explicit truncation in
/// [`crate::metrics::EmulatorMetrics`].
pub(crate) const MAX_SHADOW_BYTES: usize = 64;

/// Apply per-byte shadow propagation from a pre-write source snapshot onto `dst`.
///
/// One rule for copy, cast, width extension, overlap and constant clearing.
pub(crate) fn apply_shadow_copy_from_snapshot(
    emu: &mut Emulator,
    dst_sp: u64,
    dst_off: u64,
    dst_sz: u64,
    src_snapshot: Option<&[Option<u32>]>,
    src_sz: u64,
    extend_high: bool,
) {
    if dst_sp == 0 {
        return;
    }
    if (dst_sz as usize) > MAX_SHADOW_BYTES
        || (src_snapshot.is_some() && (src_sz as usize) > MAX_SHADOW_BYTES)
    {
        emu.metrics.note_shadow_width_truncation();
    }
    let n = (dst_sz as usize).min(MAX_SHADOW_BYTES);
    match src_snapshot {
        None => {
            for i in 0..n {
                emu.state.clear_shadow_memory(dst_sp, dst_off + i as u64);
            }
        }
        Some(snap) => {
            let first = snap.first().copied().flatten();
            let src_limit = (src_sz as usize).min(n);
            for i in 0..n {
                let node = if i < src_limit {
                    snap.get(i).copied().flatten().or(first)
                } else if extend_high {
                    first
                } else {
                    None
                };
                match node {
                    Some(id) => emu.state.set_shadow_memory(dst_sp, dst_off + i as u64, id),
                    None => emu.state.clear_shadow_memory(dst_sp, dst_off + i as u64),
                }
            }
        }
    }
}

/// After LOAD: propagate memory-value and tainted-address provenance to dst.
pub(crate) fn shadow_load(
    emu: &mut Emulator,
    dst_sp: u64,
    dst_off: u64,
    dst_sz: u64,
    mem_sp: u64,
    addr: u64,
    addr_sp: u64,
    addr_off: u64,
    addr_size: u64,
) {
    if dst_sp == 0 {
        return;
    }
    let n = (dst_sz as usize).min(64) as u64;
    if matches!(emu.shadow_mode(), crate::observe::ShadowMode::Taint) {
        let pointer_size = (addr_size as usize).min(64) as u64;
        let mut pointer_data = None;
        let mut pointer_control = None;
        for offset in 0..pointer_size {
            let pointer_set = if addr_sp == 0 {
                None
            } else {
                emu.state.get_shadow_memory(addr_sp, addr_off + offset)
            };
            let direct = pointer_set.and_then(|set| emu.taint.data_projection(set));
            pointer_data = emu.taint.union(pointer_data, direct);
            let implicit = pointer_set.and_then(|set| emu.taint.control_projection(set));
            pointer_control = emu.taint.union(pointer_control, implicit);
        }
        let active = emu.taint.active_control_set();
        let control = emu.taint.union(active, pointer_control);
        for i in 0..n {
            let node = emu
                .state
                .get_shadow_memory(mem_sp, addr + i)
                .or_else(|| emu.state.get_shadow_memory(mem_sp, addr));
            let data = node.and_then(|set| emu.taint.data_projection(set));
            let data = emu.taint.union(data, pointer_data);
            let memory_control = node.and_then(|set| emu.taint.control_projection(set));
            let combined = emu.taint.union(control, memory_control);
            let merged = emu.taint.union(data, combined);
            if let Some(set) = merged {
                emu.state.set_shadow_memory(dst_sp, dst_off + i, set);
            } else {
                emu.state.clear_shadow_memory(dst_sp, dst_off + i);
            }
        }
        return;
    }
    let node = emu.state.get_shadow_memory(mem_sp, addr);
    for i in 0..n {
        if let Some(id) = node {
            // Prefer per-byte shadow when present.
            let b = emu.state.get_shadow_memory(mem_sp, addr + i).unwrap_or(id);
            emu.state.set_shadow_memory(dst_sp, dst_off + i, b);
        } else {
            emu.state.clear_shadow_memory(dst_sp, dst_off + i);
        }
    }
}

/// After STORE: propagate value, address, and active-control provenance to memory.
pub(crate) fn shadow_store(
    emu: &mut Emulator,
    mem_sp: u64,
    addr: u64,
    size: u64,
    val_sp: u64,
    val_off: u64,
    ptr_sp: u64,
    ptr_off: u64,
    ptr_size: u64,
) {
    let node = if val_sp == 0 {
        None
    } else {
        emu.state.get_shadow_memory(val_sp, val_off)
    };
    let n = (size as usize).min(64) as u64;
    if matches!(emu.shadow_mode(), crate::observe::ShadowMode::Taint) {
        let value_control = node.and_then(|set| emu.taint.control_projection(set));
        let pointer_size = (ptr_size as usize).min(64) as u64;
        let mut pointer_data = None;
        let mut pointer_control = None;
        for offset in 0..pointer_size {
            let pointer_set = if ptr_sp == 0 {
                None
            } else {
                emu.state.get_shadow_memory(ptr_sp, ptr_off + offset)
            };
            let direct = pointer_set.and_then(|set| emu.taint.data_projection(set));
            pointer_data = emu.taint.union(pointer_data, direct);
            let implicit = pointer_set.and_then(|set| emu.taint.control_projection(set));
            pointer_control = emu.taint.union(pointer_control, implicit);
        }
        let active = emu.taint.active_control_set();
        let active = emu.taint.union(active, value_control);
        let active = emu.taint.union(active, pointer_control);
        for i in 0..n {
            let value_set = if val_sp == 0 {
                None
            } else {
                emu.state.get_shadow_memory(val_sp, val_off + i)
            };
            let data = value_set.and_then(|set| emu.taint.data_projection(set));
            let data = emu.taint.union(data, pointer_data);
            let value_control = value_set.and_then(|set| emu.taint.control_projection(set));
            let mut byte_control = emu.taint.union(active, value_control);
            byte_control = emu.taint.union(byte_control, pointer_control);
            let merged = emu.taint.union(data, byte_control);
            if let Some(set) = merged {
                emu.state.set_shadow_memory(mem_sp, addr + i, set);
            } else {
                emu.state.clear_shadow_memory(mem_sp, addr + i);
            }
        }
        emu.invalidate_control_reconvergence_for_write(mem_sp, addr, size);
        return;
    }
    for i in 0..n {
        if let Some(id) = node {
            emu.state.set_shadow_memory(mem_sp, addr + i, id);
        } else {
            emu.state.clear_shadow_memory(mem_sp, addr + i);
        }
    }
}

/// Binary op kinds the symbolic shadow builds an expression for.
#[repr(u32)]
#[derive(Clone, Copy, Debug)]
pub enum SymBinOpKind {
    Add = 0,
    Sub = 1,
    Mul = 2,
    And = 3,
    Or = 4,
    Xor = 5,
    Eq = 6,
    Neq = 7,
    Ult = 8,
    Ule = 9,
    Slt = 10,
    Sle = 11,
    /// Float binops: mint a fresh symbolic Var (no IEEE theory in solver).
    FloatAdd = 20,
    FloatSub = 21,
    FloatMul = 22,
    FloatDiv = 23,
    FloatEq = 24,
    FloatNeq = 25,
    FloatLt = 26,
    FloatLe = 27,
}

/// Unary op kinds the symbolic shadow builds an expression for.
#[repr(u32)]
#[derive(Clone, Copy, Debug)]
pub enum SymUnOpKind {
    /// Bitwise not (INT_NEGATE)
    Not = 0,
    /// Two's complement negate (INT_2COMP)
    Neg = 1,
    /// Boolean not (BOOL_NEGATE)
    BoolNot = 2,
    /// Float ops: no IEEE AST in solver yet — mint a fresh symbolic Var leaf.
    FloatNeg = 10,
    FloatAbs = 11,
    FloatSqrt = 12,
    FloatNan = 13,
    FloatCeil = 14,
    FloatFloor = 15,
    FloatRound = 16,
    FloatTrunc = 17,
    FloatInt2Float = 18,
    FloatFloat2Float = 19,
}

/// Binary ALU: if either input is tainted, build a full [`SymExpr`] AST node
/// (not merely taint-id union) and attach it to the destination varnode.
///
/// Concrete values are supplied so untainted inputs become `Const` leaves.
pub(crate) fn shadow_binop(
    emu: &mut Emulator,
    dst_sp: u64,
    dst_off: u64,
    dst_sz: u64,
    a_sp: u64,
    a_off: u64,
    a_val: u64,
    a_size: u64,
    b_sp: u64,
    b_off: u64,
    b_val: u64,
    b_size: u64,
    op_kind: u32,
) {
    if dst_sp == 0 {
        return;
    }
    let a_node = if a_sp == 0 {
        None
    } else {
        emu.state.get_shadow_memory(a_sp, a_off)
    };
    let b_node = if b_sp == 0 {
        None
    } else {
        emu.state.get_shadow_memory(b_sp, b_off)
    };
    if a_node.is_none() && b_node.is_none() {
        let n = (dst_sz as usize).min(64) as u64;
        for i in 0..n {
            emu.state.clear_shadow_memory(dst_sp, dst_off + i);
        }
        return;
    }

    // Taint asks only which sources a byte derives from, so combining two
    // values is a set union -- no solver, no expression to allocate. The
    // symbolic domain below answers a harder question and pays for it.
    if matches!(emu.shadow_mode(), crate::observe::ShadowMode::Taint) {
        let merged = emu.taint.union(a_node, b_node);
        let n = (dst_sz as usize).min(64) as u64;
        for i in 0..n {
            match merged {
                Some(id) => {
                    emu.state.set_shadow_memory(dst_sp, dst_off + i, id);
                }
                None => {
                    emu.state.clear_shadow_memory(dst_sp, dst_off + i);
                }
            }
        }
        return;
    }

    use fission_solver::SymExpr;
    let a_width_bits = crate::bit_width_from_byte_size((a_size as u32).clamp(1, 8));
    let b_width_bits = crate::bit_width_from_byte_size((b_size as u32).clamp(1, 8));
    let a_expr = a_node
        .and_then(|id| emu.solver.nodes().get(&id).cloned())
        .unwrap_or_else(|| SymExpr::new_const(a_val, a_width_bits));
    let b_expr = b_node
        .and_then(|id| emu.solver.nodes().get(&id).cloned())
        .unwrap_or_else(|| SymExpr::new_const(b_val, b_width_bits));

    let new_expr = match op_kind {
        x if x == SymBinOpKind::Add as u32 => SymExpr::new_add(a_expr, b_expr),
        x if x == SymBinOpKind::Sub as u32 => SymExpr::new_sub(a_expr, b_expr),
        x if x == SymBinOpKind::Mul as u32 => SymExpr::Mul(Box::new(a_expr), Box::new(b_expr)),
        x if x == SymBinOpKind::And as u32 => SymExpr::new_and(a_expr, b_expr),
        x if x == SymBinOpKind::Or as u32 => SymExpr::Or(Box::new(a_expr), Box::new(b_expr)),
        x if x == SymBinOpKind::Xor as u32 => SymExpr::new_xor(a_expr, b_expr),
        x if x == SymBinOpKind::Eq as u32 => SymExpr::new_eq(a_expr, b_expr),
        x if x == SymBinOpKind::Neq as u32 => SymExpr::new_neq(a_expr, b_expr),
        x if x == SymBinOpKind::Ult as u32 => SymExpr::new_ult(a_expr, b_expr),
        x if x == SymBinOpKind::Ule as u32 => SymExpr::Ule(Box::new(a_expr), Box::new(b_expr)),
        x if x == SymBinOpKind::Slt as u32 => SymExpr::new_slt(a_expr, b_expr),
        x if x == SymBinOpKind::Sle as u32 => SymExpr::new_sle(a_expr, b_expr),
        x if x == SymBinOpKind::FloatAdd as u32 => SymExpr::new_fadd(a_expr, b_expr),
        x if x == SymBinOpKind::FloatSub as u32 => SymExpr::new_fsub(a_expr, b_expr),
        x if x == SymBinOpKind::FloatMul as u32 => SymExpr::new_fmul(a_expr, b_expr),
        x if x == SymBinOpKind::FloatDiv as u32 => SymExpr::new_fdiv(a_expr, b_expr),
        x if x == SymBinOpKind::FloatEq as u32 => SymExpr::new_feq(a_expr, b_expr),
        x if x == SymBinOpKind::FloatNeq as u32 => SymExpr::new_fneq(a_expr, b_expr),
        x if x == SymBinOpKind::FloatLt as u32 => SymExpr::new_flt(a_expr, b_expr),
        x if x == SymBinOpKind::FloatLe as u32 => SymExpr::new_fle(a_expr, b_expr),
        _ => {
            // Unknown op: fall back to first taint id (legacy union).
            let Some(id) = a_node.or(b_node) else {
                return;
            };
            let n = (dst_sz as usize).min(64) as u64;
            for i in 0..n {
                emu.state.set_shadow_memory(dst_sp, dst_off + i, id);
            }
            return;
        }
    };
    let new_id = emu.solver.register_node(new_expr);
    let n = (dst_sz as usize).min(64) as u64;
    for i in 0..n {
        emu.state.set_shadow_memory(dst_sp, dst_off + i, new_id);
    }
}

/// Unary int / float: build AST when the input is tainted.
pub(crate) fn shadow_unop(
    emu: &mut Emulator,
    dst_sp: u64,
    dst_off: u64,
    dst_sz: u64,
    a_sp: u64,
    a_off: u64,
    a_val: u64,
    a_size: u64,
    op_kind: u32,
) {
    if dst_sp == 0 {
        return;
    }
    let a_node = if a_sp == 0 {
        None
    } else {
        emu.state.get_shadow_memory(a_sp, a_off)
    };
    if a_node.is_none() {
        let n = (dst_sz as usize).min(64) as u64;
        for i in 0..n {
            emu.state.clear_shadow_memory(dst_sp, dst_off + i);
        }
        return;
    }
    // A unary op cannot add a source, so under taint the label passes through
    // unchanged -- `~x` derives from whatever `x` derived from.
    if matches!(emu.shadow_mode(), crate::observe::ShadowMode::Taint) {
        if let Some(id) = a_node {
            let n = (dst_sz as usize).min(64) as u64;
            for i in 0..n {
                emu.state.set_shadow_memory(dst_sp, dst_off + i, id);
            }
        }
        return;
    }
    use fission_solver::SymExpr;
    let a_width_bits = crate::bit_width_from_byte_size((a_size as u32).clamp(1, 8));
    let a_expr = a_node
        .and_then(|id| emu.solver.nodes().get(&id).cloned())
        .unwrap_or_else(|| SymExpr::new_const(a_val, a_width_bits));

    let new_expr = match op_kind {
        x if x == SymUnOpKind::Not as u32 => SymExpr::new_not(a_expr),
        x if x == SymUnOpKind::Neg as u32 => {
            SymExpr::new_sub(SymExpr::new_const(0, a_width_bits), a_expr)
        }
        x if x == SymUnOpKind::BoolNot as u32 => SymExpr::new_eq(a_expr, SymExpr::new_const(0, 1)),
        x if x == SymUnOpKind::FloatNeg as u32 => SymExpr::new_fneg(a_expr),
        x if x == SymUnOpKind::FloatAbs as u32 => SymExpr::new_fabs(a_expr),
        x if x == SymUnOpKind::FloatSqrt as u32 => SymExpr::new_fsqrt(a_expr),
        x if x == SymUnOpKind::FloatNan as u32 => SymExpr::new_fisnan(a_expr),
        // Ceil/Floor/Round/Trunc/casts: keep as float-sorted symbolic leaf for now.
        x if (14..=19).contains(&x) => {
            let name = format!("fsym_{op_kind}_{}", a_node.unwrap_or(0));
            let out_width_bits = crate::bit_width_from_byte_size((dst_sz as u32).clamp(1, 8));
            SymExpr::new_float_var(&name, out_width_bits)
        }
        _ => a_expr,
    };
    let new_id = emu.solver.register_node(new_expr);
    let n = (dst_sz as usize).min(64) as u64;
    for i in 0..n {
        emu.state.set_shadow_memory(dst_sp, dst_off + i, new_id);
    }
}

// ── Symbolic gate (concolic) ─────────────────────────────────────────────────
