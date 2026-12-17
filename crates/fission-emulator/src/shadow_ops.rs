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
    addr_node: Option<u32>,
) {
    if dst_sp == 0 {
        return;
    }
    let n = (dst_sz as usize).min(64) as u64;
    if !matches!(emu.shadow_mode(), crate::observe::ShadowMode::Taint)
        && try_symbolic_address_load(emu, dst_sp, dst_off, dst_sz, mem_sp, addr, addr_node)
    {
        return;
    }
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
    val_val: u64,
    ptr_sp: u64,
    ptr_off: u64,
    ptr_size: u64,
    addr_node: Option<u32>,
) {
    let node = if val_sp == 0 {
        None
    } else {
        emu.state.get_shadow_memory(val_sp, val_off)
    };
    let n = (size as usize).min(64) as u64;
    if !matches!(emu.shadow_mode(), crate::observe::ShadowMode::Taint)
        && try_symbolic_address_store(
            emu, mem_sp, addr, size, val_sp, val_off, val_val, node, addr_node,
        )
    {
        return;
    }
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
    Shl = 12,
    Lshr = 13,
    Ashr = 14,
    Udiv = 15,
    Sdiv = 16,
    Urem = 17,
    Srem = 18,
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
    /// Population count (POPCOUNT)
    PopCount = 3,
    /// Leading-zero count (LZCOUNT)
    LzCount = 4,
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

fn symbolic_address_limit(emu: &Emulator) -> Option<usize> {
    emu.symbolic_address_limit()
}

fn symbolic_address_candidates(
    emu: &mut Emulator,
    ptr_node: u32,
    max_targets: usize,
) -> Option<(fission_solver::SymExpr, Vec<u64>)> {
    let ptr_expr = emu.solver.nodes().get(&ptr_node)?.clone();
    let width = ptr_expr.get_bit_width();
    if !(1..=64).contains(&width) {
        return None;
    }
    let report = emu
        .solver
        .eval_detailed(&ptr_expr, max_targets.saturating_add(1));
    if !matches!(
        report.termination,
        fission_solver::solver::EvalTermination::Exhausted
    ) || report.values.len() > max_targets
    {
        return None;
    }
    Some((ptr_expr, report.values))
}

fn load_memory_expression(
    emu: &Emulator,
    space_id: u64,
    addr: u64,
    size: u64,
) -> Option<fission_solver::SymExpr> {
    use fission_solver::SymExpr;
    let size = (size as usize).min(MAX_SHADOW_BYTES);
    if size == 0 {
        return None;
    }
    let concrete = emu.state.read_space_readonly(space_id, addr, size).ok()?;
    let mut bytes = Vec::with_capacity(size);
    for i in 0..size {
        let expr = emu
            .state
            .get_shadow_memory(space_id, addr.wrapping_add(i as u64))
            .and_then(|id| emu.solver.nodes().get(&id).cloned())
            .map(|expr| resize_bv(expr, 8))
            .unwrap_or_else(|| SymExpr::new_const(u64::from(concrete[i]), 8));
        bytes.push(expr);
    }
    if !emu.state.spaces_layout.big_endian {
        bytes.reverse();
    }
    let mut iter = bytes.into_iter();
    let mut result = iter.next()?;
    for byte in iter {
        result = SymExpr::Concat(Box::new(result), Box::new(byte));
    }
    Some(result)
}

fn try_symbolic_address_load(
    emu: &mut Emulator,
    dst_sp: u64,
    dst_off: u64,
    dst_sz: u64,
    mem_sp: u64,
    concrete_addr: u64,
    addr_node: Option<u32>,
) -> bool {
    use fission_solver::SymExpr;
    let Some(max_targets) = symbolic_address_limit(emu) else {
        return false;
    };
    let Some(addr_node) = addr_node else {
        return false;
    };
    let Some((ptr_expr, candidates)) = symbolic_address_candidates(emu, addr_node, max_targets)
    else {
        return false;
    };
    let Some(mut result) = load_memory_expression(emu, mem_sp, concrete_addr, dst_sz) else {
        return false;
    };
    let width = ptr_expr.get_bit_width();
    for candidate in candidates {
        if candidate == concrete_addr {
            continue;
        }
        let Some(candidate_expr) = load_memory_expression(emu, mem_sp, candidate, dst_sz) else {
            continue;
        };
        let condition = SymExpr::new_eq(ptr_expr.clone(), SymExpr::new_const(candidate, width));
        result = SymExpr::Ite {
            cond: Box::new(condition),
            t: Box::new(candidate_expr),
            f: Box::new(result),
        };
    }
    let node = emu.solver.register_node(result);
    let n = (dst_sz as usize).min(MAX_SHADOW_BYTES) as u64;
    for i in 0..n {
        emu.state.set_shadow_memory(dst_sp, dst_off + i, node);
    }
    true
}

fn try_symbolic_address_store(
    emu: &mut Emulator,
    mem_sp: u64,
    concrete_addr: u64,
    size: u64,
    val_sp: u64,
    val_off: u64,
    val_val: u64,
    val_node: Option<u32>,
    addr_node: Option<u32>,
) -> bool {
    use fission_solver::SymExpr;
    let Some(max_targets) = symbolic_address_limit(emu) else {
        return false;
    };
    let Some(addr_node) = addr_node else {
        return false;
    };
    let size_usize = (size as usize).min(MAX_SHADOW_BYTES);
    if size_usize == 0 || size > 8 {
        return false;
    }
    let Some((ptr_expr, candidates)) = symbolic_address_candidates(emu, addr_node, max_targets)
    else {
        return false;
    };
    let value_bytes = if val_sp == 0 {
        crate::pcode::state::encode_u64(val_val, size_usize, emu.state.spaces_layout.big_endian)
            .to_vec()
    } else {
        match emu.state.read_space_readonly(val_sp, val_off, size_usize) {
            Ok(bytes) => bytes,
            Err(_) => return false,
        }
    };
    let value_expr = val_node
        .and_then(|id| emu.solver.nodes().get(&id).cloned())
        .map(|expr| resize_bv(expr, (size_usize as u32) * 8));
    let width = ptr_expr.get_bit_width();
    let mut targets = candidates;
    if !targets.contains(&concrete_addr) {
        targets.push(concrete_addr);
    }
    if targets.len() > max_targets {
        // Keep the concrete target as the fallback while never exceeding the
        // caller's bound on symbolic targets.
        targets.truncate(max_targets);
        if !targets.contains(&concrete_addr) {
            if let Some(last) = targets.last_mut() {
                *last = concrete_addr;
            }
        }
    }
    let mut updates = Vec::new();
    for target in targets {
        let condition = SymExpr::new_eq(ptr_expr.clone(), SymExpr::new_const(target, width));
        for byte_index in 0..size_usize {
            let value_byte = if let Some(expr) = &value_expr {
                let lsb = if emu.state.spaces_layout.big_endian {
                    ((size_usize - 1 - byte_index) * 8) as u32
                } else {
                    (byte_index * 8) as u32
                };
                SymExpr::Extract {
                    expr: Box::new(expr.clone()),
                    lsb,
                    size: 8,
                }
            } else {
                SymExpr::new_const(u64::from(value_bytes[byte_index]), 8)
            };
            let at = target.wrapping_add(byte_index as u64);
            let old = load_memory_expression(emu, mem_sp, at, 1)
                .unwrap_or_else(|| SymExpr::new_const(0, 8));
            let merged = SymExpr::Ite {
                cond: Box::new(condition.clone()),
                t: Box::new(value_byte),
                f: Box::new(old),
            };
            updates.push((at, merged));
        }
    }
    for (at, expr) in updates {
        let node = emu.solver.register_node(expr);
        emu.state.set_shadow_memory(mem_sp, at, node);
    }
    true
}

fn resize_bv(expr: fission_solver::SymExpr, width: u32) -> fission_solver::SymExpr {
    use fission_solver::SymExpr;
    let width = width.max(1);
    let current = expr.get_bit_width();
    if current == width {
        expr
    } else if current < width {
        SymExpr::Concat(
            Box::new(SymExpr::new_const(0, width - current)),
            Box::new(expr),
        )
    } else {
        SymExpr::Extract {
            expr: Box::new(expr),
            lsb: 0,
            size: width,
        }
    }
}

fn aligned_shift_operands(
    a: fission_solver::SymExpr,
    b: fission_solver::SymExpr,
    width: u32,
) -> (fission_solver::SymExpr, fission_solver::SymExpr) {
    (resize_bv(a, width), resize_bv(b, width))
}

fn aligned_div_operands(
    a: fission_solver::SymExpr,
    b: fission_solver::SymExpr,
    width: u32,
) -> (fission_solver::SymExpr, fission_solver::SymExpr) {
    (resize_bv(a, width), resize_bv(b, width))
}

/// Guard a division/remainder expression with the p-code rule that a zero
/// divisor yields zero, while leaving concrete divisors untouched.
fn guard_zero_divisor(
    divisor: &fission_solver::SymExpr,
    width: u32,
    operation: fission_solver::SymExpr,
) -> fission_solver::SymExpr {
    use fission_solver::SymExpr;
    if let SymExpr::Const { val, size } = divisor {
        let mask = if *size >= 64 {
            u64::MAX
        } else {
            (1u64 << size) - 1
        };
        if *val & mask == 0 {
            return SymExpr::new_const(0, width);
        }
        return operation;
    }
    let zero = SymExpr::new_const(0, width);
    SymExpr::Ite {
        cond: Box::new(SymExpr::new_eq(divisor.clone(), zero.clone())),
        t: Box::new(zero),
        f: Box::new(operation),
    }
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
        x if x == SymBinOpKind::Shl as u32 => {
            let (a, b) = aligned_shift_operands(a_expr, b_expr, a_width_bits);
            SymExpr::Shl(Box::new(a), Box::new(b))
        }
        x if x == SymBinOpKind::Lshr as u32 => {
            let (a, b) = aligned_shift_operands(a_expr, b_expr, a_width_bits);
            SymExpr::Lshr(Box::new(a), Box::new(b))
        }
        x if x == SymBinOpKind::Ashr as u32 => {
            let (a, b) = aligned_shift_operands(a_expr, b_expr, a_width_bits);
            SymExpr::Ashr(Box::new(a), Box::new(b))
        }
        // P-code division/remainder evaluate to 0 when the divisor is 0;
        // SMT-LIB bit-vector division defines division by zero differently
        // (all ones / dividend), so guard it with an explicit ITE.
        x if x == SymBinOpKind::Udiv as u32 => {
            let (a, b) = aligned_div_operands(a_expr, b_expr, a_width_bits);
            let operation = SymExpr::Udiv(Box::new(a), Box::new(b.clone()));
            guard_zero_divisor(&b, a_width_bits, operation)
        }
        x if x == SymBinOpKind::Sdiv as u32 => {
            let (a, b) = aligned_div_operands(a_expr, b_expr, a_width_bits);
            let operation = SymExpr::Sdiv(Box::new(a), Box::new(b.clone()));
            guard_zero_divisor(&b, a_width_bits, operation)
        }
        x if x == SymBinOpKind::Urem as u32 => {
            let (a, b) = aligned_div_operands(a_expr, b_expr, a_width_bits);
            let operation = SymExpr::Urem(Box::new(a), Box::new(b.clone()));
            guard_zero_divisor(&b, a_width_bits, operation)
        }
        x if x == SymBinOpKind::Srem as u32 => {
            let (a, b) = aligned_div_operands(a_expr, b_expr, a_width_bits);
            let operation = SymExpr::Srem(Box::new(a), Box::new(b.clone()));
            guard_zero_divisor(&b, a_width_bits, operation)
        }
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

    let out_width_bits = crate::bit_width_from_byte_size((dst_sz as u32).clamp(1, 8));
    let new_expr = match op_kind {
        x if x == SymUnOpKind::Not as u32 => SymExpr::new_not(a_expr),
        x if x == SymUnOpKind::Neg as u32 => {
            SymExpr::new_sub(SymExpr::new_const(0, a_width_bits), a_expr)
        }
        x if x == SymUnOpKind::BoolNot as u32 => SymExpr::new_eq(a_expr, SymExpr::new_const(0, 1)),
        x if x == SymUnOpKind::PopCount as u32 => {
            let input = resize_bv(a_expr, a_width_bits);
            let mut sum = SymExpr::new_const(0, out_width_bits);
            for bit_index in 0..a_width_bits {
                let bit = SymExpr::Extract {
                    expr: Box::new(input.clone()),
                    lsb: bit_index,
                    size: 1,
                };
                sum = SymExpr::new_add(sum, resize_bv(bit, out_width_bits));
            }
            sum
        }
        x if x == SymUnOpKind::LzCount as u32 => {
            let input = resize_bv(a_expr, a_width_bits);
            let mut acc = SymExpr::new_const(u64::from(a_width_bits), out_width_bits);
            for bit_index in 0..a_width_bits {
                let bit = SymExpr::Extract {
                    expr: Box::new(input.clone()),
                    lsb: bit_index,
                    size: 1,
                };
                let is_one = SymExpr::new_eq(bit, SymExpr::new_const(1, 1));
                let leading = SymExpr::new_const(
                    u64::from(a_width_bits.saturating_sub(1).saturating_sub(bit_index)),
                    out_width_bits,
                );
                acc = SymExpr::Ite {
                    cond: Box::new(is_one),
                    t: Box::new(leading),
                    f: Box::new(acc),
                };
            }
            acc
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::ArchInfo;
    use crate::core::Emulator;
    use crate::os::LinuxEnv;
    use crate::pcode::state::MachineState;
    use fission_loader::loader::LoadedBinary;
    use fission_sleigh::runtime::RuntimeSleighFrontend;
    use std::path::PathBuf;

    fn test_emulator() -> Emulator {
        let path =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/x64_static_printf_malloc.elf");
        let binary = LoadedBinary::from_file(&path).expect("fixture");
        let mut state = MachineState::new();
        crate::os::linux::loader::load_elf(&mut state, &binary).expect("elf");
        let load_spec = binary.load_spec().expect("load_spec").clone();
        let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
            .expect("frontend")
            .into_iter()
            .next()
            .expect("sleigh");
        let arch = ArchInfo::from_language_id(load_spec.pair.language_id.as_str(), Some(&binary))
            .expect("arch");
        let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(LinuxEnv::new()))
            .expect("emulator");
        emu.set_shadow_mode(crate::observe::ShadowMode::Symbolic);
        emu
    }

    const SCRATCH: u64 = 200;

    fn bin_expr(
        emu: &mut Emulator,
        kind: SymBinOpKind,
        a_value: u8,
        b_value: u8,
        symbolic_b: bool,
    ) -> (fission_solver::SymExpr, u32) {
        let a_id = emu.solver.register_var("a".to_string(), 8);
        let b_id = if symbolic_b {
            Some(emu.solver.register_var("b".to_string(), 8))
        } else {
            None
        };
        emu.state.set_shadow_memory(SCRATCH, 16, a_id);
        if let Some(id) = b_id {
            emu.state.set_shadow_memory(SCRATCH, 32, id);
        }
        shadow_binop(
            emu,
            SCRATCH,
            0,
            1,
            SCRATCH,
            16,
            u64::from(a_value),
            1,
            if symbolic_b { SCRATCH } else { 0 },
            if symbolic_b { 32 } else { 0 },
            u64::from(b_value),
            1,
            kind as u32,
        );
        let node = emu.state.get_shadow_memory(SCRATCH, 0).expect("shadow");
        let expr = emu.solver.nodes().get(&node).expect("node").clone();
        (expr, a_id)
    }

    fn un_expr(emu: &mut Emulator, kind: SymUnOpKind, value: u8) -> (fission_solver::SymExpr, u32) {
        let a_id = emu.solver.register_var("a".to_string(), 8);
        emu.state.set_shadow_memory(SCRATCH, 16, a_id);
        shadow_unop(
            emu,
            SCRATCH,
            0,
            1,
            SCRATCH,
            16,
            u64::from(value),
            1,
            kind as u32,
        );
        let node = emu.state.get_shadow_memory(SCRATCH, 0).expect("shadow");
        let expr = emu.solver.nodes().get(&node).expect("node").clone();
        (expr, a_id)
    }

    fn assert_eval_at(
        emu: &mut Emulator,
        expr: &fission_solver::SymExpr,
        var: u32,
        value: u8,
        expected: u8,
    ) {
        use fission_solver::{SatResult, SymExpr};
        emu.solver.clear_assertions();
        let var_expr = emu.solver.nodes().get(&var).expect("var").clone();
        emu.solver
            .try_assert(SymExpr::new_eq(
                var_expr,
                SymExpr::new_const(u64::from(value), 8),
            ))
            .expect("assert");
        let equals = SymExpr::new_eq(expr.clone(), SymExpr::new_const(u64::from(expected), 8));
        assert_eq!(
            emu.solver
                .check_sat_with_oracle(None, &[equals])
                .expect("solver query"),
            SatResult::Sat,
            "expected {expected:#x} for input {value:#x}"
        );
        let differs = SymExpr::new_neq(expr.clone(), SymExpr::new_const(u64::from(expected), 8));
        assert_eq!(
            emu.solver
                .check_sat_with_oracle(None, &[differs])
                .expect("solver query"),
            SatResult::Unsat,
            "expression is not fixed to {expected:#x} for input {value:#x}"
        );
    }

    fn assert_eval_with_two(
        emu: &mut Emulator,
        expr: &fission_solver::SymExpr,
        var_a: u32,
        a: u8,
        var_b: u32,
        b: u8,
        expected: u8,
    ) {
        use fission_solver::{SatResult, SymExpr};
        emu.solver.clear_assertions();
        let ea = emu.solver.nodes().get(&var_a).expect("var a").clone();
        let eb = emu.solver.nodes().get(&var_b).expect("var b").clone();
        emu.solver
            .try_assert(SymExpr::new_eq(ea, SymExpr::new_const(u64::from(a), 8)))
            .expect("assert a");
        emu.solver
            .try_assert(SymExpr::new_eq(eb, SymExpr::new_const(u64::from(b), 8)))
            .expect("assert b");
        let equals = SymExpr::new_eq(expr.clone(), SymExpr::new_const(u64::from(expected), 8));
        assert_eq!(
            emu.solver
                .check_sat_with_oracle(None, &[equals])
                .expect("solver query"),
            SatResult::Sat
        );
        let differs = SymExpr::new_neq(expr.clone(), SymExpr::new_const(u64::from(expected), 8));
        assert_eq!(
            emu.solver
                .check_sat_with_oracle(None, &[differs])
                .expect("solver query"),
            SatResult::Unsat
        );
    }

    #[test]
    fn shifts_div_rem_and_bit_ops_carry_symbolic_expressions() {
        let mut emu = test_emulator();
        for (kind, a, b, expected) in [
            (SymBinOpKind::Shl, 0x81, 2, 0x04),
            (SymBinOpKind::Lshr, 0x81, 1, 0x40),
            (SymBinOpKind::Ashr, 0x81, 1, 0xC0),
            (SymBinOpKind::Udiv, 100, 7, 14),
            (SymBinOpKind::Urem, 100, 7, 2),
            (SymBinOpKind::Sdiv, 0x9C, 7, 0xF2),
            (SymBinOpKind::Srem, 0x9C, 7, 0xFE),
        ] {
            let (expr, var) = bin_expr(&mut emu, kind, a, b, false);
            assert_eval_at(&mut emu, &expr, var, a, expected);
        }
        // Division/remainder by zero follow the evaluator's 0 result.
        for kind in [
            SymBinOpKind::Udiv,
            SymBinOpKind::Urem,
            SymBinOpKind::Sdiv,
            SymBinOpKind::Srem,
        ] {
            let (expr, var) = bin_expr(&mut emu, kind, 77, 0, false);
            assert_eval_at(&mut emu, &expr, var, 77, 0);
        }
        // Symbolic shift counts exercise the barrel-shifter path too.
        let (expr, var_a) = bin_expr(&mut emu, SymBinOpKind::Shl, 3, 4, true);
        let var_b = emu
            .state
            .get_shadow_memory(SCRATCH, 32)
            .expect("symbolic shift count");
        assert_eval_with_two(&mut emu, &expr, var_a, 3, var_b, 4, 48);
        assert_eval_with_two(&mut emu, &expr, var_a, 3, var_b, 8, 0);

        for (kind, value, expected) in [
            (SymUnOpKind::PopCount, 0xB5, 5),
            (SymUnOpKind::LzCount, 0x40, 1),
            (SymUnOpKind::LzCount, 0x00, 8),
        ] {
            let (expr, var) = un_expr(&mut emu, kind, value);
            assert_eval_at(&mut emu, &expr, var, value, expected);
        }
    }

    #[test]
    fn symbolic_address_policy_concretizes_load_and_store_targets() {
        use fission_solver::{SatResult, SymExpr};
        let mut emu = test_emulator();
        emu.set_symbolic_address_policy(crate::core::SymbolicAddressPolicy::Concretize {
            max_targets: 4,
        });
        let ram = emu.state.ram_space();
        let base = 0x1000_0000u64;
        emu.state.page_map.map_region(
            base,
            0x1000,
            crate::pcode::page_map::prot::VALID | crate::pcode::page_map::prot::RW,
            true,
        );
        emu.state.write_space(ram, base, &[0xAA, 0xBB]).unwrap();
        let p = emu.solver.register_var("p".to_string(), 64);
        let p_expr = emu.solver.nodes().get(&p).unwrap().clone();
        let candidates = SymExpr::Or(
            Box::new(SymExpr::new_eq(
                p_expr.clone(),
                SymExpr::new_const(base, 64),
            )),
            Box::new(SymExpr::new_eq(
                p_expr.clone(),
                SymExpr::new_const(base + 1, 64),
            )),
        );
        emu.solver.try_assert(candidates).unwrap();

        shadow_load(&mut emu, SCRATCH, 0, 1, ram, base, 0, 0, 0, Some(p));
        let loaded = emu
            .state
            .get_shadow_memory(SCRATCH, 0)
            .expect("loaded shadow");
        let loaded_expr = emu.solver.nodes().get(&loaded).unwrap().clone();
        let eq_bb = SymExpr::new_eq(loaded_expr.clone(), SymExpr::new_const(0xBB, 8));
        assert_eq!(
            emu.solver.check_sat_with_oracle(None, &[eq_bb]).unwrap(),
            SatResult::Sat
        );
        let eq_aa_at_1 = SymExpr::new_eq(loaded_expr, SymExpr::new_const(0xAA, 8));
        let p_at_1 = SymExpr::new_eq(p_expr.clone(), SymExpr::new_const(base + 1, 64));
        assert_eq!(
            emu.solver
                .check_sat_with_oracle(None, &[p_at_1, eq_aa_at_1])
                .unwrap(),
            SatResult::Unsat
        );

        shadow_store(&mut emu, ram, base, 1, 0, 0, 0x55, 0, 0, 0, Some(p));
        let stored_0 = emu
            .solver
            .nodes()
            .get(&emu.state.get_shadow_memory(ram, base).unwrap())
            .unwrap()
            .clone();
        let stored_1 = emu
            .solver
            .nodes()
            .get(&emu.state.get_shadow_memory(ram, base + 1).unwrap())
            .unwrap()
            .clone();
        let p0 = SymExpr::new_eq(p_expr.clone(), SymExpr::new_const(base, 64));
        let p1 = SymExpr::new_eq(p_expr.clone(), SymExpr::new_const(base + 1, 64));
        assert_eq!(
            emu.solver
                .check_sat_with_oracle(
                    None,
                    &[
                        p0.clone(),
                        SymExpr::new_eq(stored_0.clone(), SymExpr::new_const(0x55, 8))
                    ]
                )
                .unwrap(),
            SatResult::Sat
        );
        assert_eq!(
            emu.solver
                .check_sat_with_oracle(
                    None,
                    &[
                        p1.clone(),
                        SymExpr::new_eq(stored_1.clone(), SymExpr::new_const(0x55, 8))
                    ]
                )
                .unwrap(),
            SatResult::Sat
        );
        assert_eq!(
            emu.solver
                .check_sat_with_oracle(
                    None,
                    &[p1, SymExpr::new_eq(stored_0, SymExpr::new_const(0xAA, 8))]
                )
                .unwrap(),
            SatResult::Sat
        );
    }
}

// ── Symbolic gate (concolic) ─────────────────────────────────────────────────
