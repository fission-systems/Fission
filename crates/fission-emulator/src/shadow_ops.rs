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

/// Apply per-byte shadow propagation from a pre-write source snapshot onto
/// `dst` (COPY and CAST).
///
/// Each output byte takes its own source byte's node; a concrete source byte
/// leaves its output byte concrete (filling it from byte 0 would give it a
/// value the machine does not have), and output bytes past the source are
/// concrete.
pub(crate) fn apply_shadow_copy_from_snapshot(
    emu: &mut Emulator,
    dst_sp: u64,
    dst_off: u64,
    dst_sz: u64,
    src_snapshot: Option<&[Option<u32>]>,
    src_sz: u64,
    src_lead: usize,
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
    let src_limit = (src_sz as usize).min(n);
    let nodes: Vec<Option<u32>> = (0..n)
        .map(|i| {
            src_snapshot
                .filter(|_| i < src_limit)
                .and_then(|snap| snap.get(i).copied().flatten())
        })
        .collect();
    carry_shadow_bytes(emu, dst_sp, dst_off, &nodes, src_lead);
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
    // Wider than eight bytes (a vector load), the bytes are carried across
    // one by one, each keeping its own node; a byte that is concrete in
    // memory stays concrete in the destination.
    if n > 8 {
        let nodes: Vec<Option<u32>> = (0..n)
            .map(|i| emu.state.get_shadow_memory(mem_sp, addr.wrapping_add(i)))
            .collect();
        let lead = shadow_run_lead(emu, mem_sp, addr, nodes[0]);
        carry_shadow_bytes(emu, dst_sp, dst_off, &nodes, lead);
        return;
    }
    // The loaded value is built from the bytes it spans: a byte can hold a
    // byte expression (a symbolic-pointer store) or a slice of a wider value
    // (a load of part of it), not only the whole of one same-sized value.
    let value = shadow_span(emu, mem_sp, addr, n as usize)
        .and_then(|(nodes, concrete, lead)| span_value(emu, &nodes, &concrete, lead));
    match value {
        Some(value) => {
            let node = value.intern(emu);
            carry_shadow_bytes(emu, dst_sp, dst_off, &vec![Some(node); n as usize], 0);
        }
        None => {
            for i in 0..n {
                emu.state.clear_shadow_memory(dst_sp, dst_off + i);
            }
        }
    }
}

/// After STORE: propagate value, address, and active-control provenance to memory.
///
/// `plan` is the symbolic-pointer store [`plan_symbolic_address_store`] made
/// before the concrete write; without one the shadow follows the concrete
/// address.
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
    plan: Option<&SymbolicStorePlan>,
) {
    let node = if val_sp == 0 {
        None
    } else {
        emu.state.get_shadow_memory(val_sp, val_off)
    };
    let n = (size as usize).min(64) as u64;
    if !matches!(emu.shadow_mode(), crate::observe::ShadowMode::Taint)
        && let Some(plan) = plan
    {
        apply_symbolic_store_plan(emu, mem_sp, plan);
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
    // Each byte of the value carries its own node across: repeating byte 0's
    // node would turn a value whose low byte alone was written (`mov al`)
    // into copies of that byte, and drop a symbolic byte after a concrete
    // byte 0.
    let nodes: Vec<Option<u32>> = (0..n)
        .map(|i| {
            (val_sp != 0)
                .then(|| emu.state.get_shadow_memory(val_sp, val_off + i))
                .flatten()
        })
        .collect();
    let lead = if val_sp == 0 {
        0
    } else {
        shadow_run_lead(emu, val_sp, val_off, nodes.first().copied().flatten())
    };
    carry_shadow_bytes(emu, mem_sp, addr, &nodes, lead);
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

/// How many bytes just before `addr` carry the shadow node `node`: where a
/// byte sits in the run of bytes that share one whole-value node.
pub(crate) fn shadow_run_lead(
    emu: &Emulator,
    space_id: u64,
    addr: u64,
    node: Option<u32>,
) -> usize {
    let Some(node) = node else {
        return 0;
    };
    let mut lead = 0usize;
    while lead < MAX_SHADOW_BYTES {
        let Some(prev) = addr.checked_sub(lead as u64 + 1) else {
            break;
        };
        if emu.state.get_shadow_memory(space_id, prev) != Some(node) {
            break;
        }
        lead += 1;
    }
    lead
}

/// Write a span's per-byte shadow `nodes` to `dst`, byte by byte. `lead`
/// is how many bytes before the span share its first node (see
/// [`shadow_run_lead`]).
///
/// A byte's slice is read from its place in its run, counted modulo the
/// value's size. The span's first run keeps its node only if it lands in
/// `dst` at the place it had: after as many bytes of the same node before
/// `dst` as it had before the span, modulo the value's size (`mov rcx, rax`
/// next to RAX lands in phase; `AH` out of RAX, or a store four bytes after
/// a store of the same value, does not). Otherwise each of its bytes gets
/// its own 8-bit slice. Runs after the first start at their own first byte
/// and land in phase. (A run just past `dst` whose place the write moves is
/// split by the caller; see `Emulator::apply_symbolic_shadow_to_op`.)
pub(crate) fn carry_shadow_bytes(
    emu: &mut Emulator,
    dst_sp: u64,
    dst_off: u64,
    nodes: &[Option<u32>],
    lead: usize,
) {
    let first = nodes.first().copied().flatten();
    let first_run = match first {
        Some(node) => {
            let value_bytes = emu
                .solver
                .nodes()
                .get(&node)
                .map_or(1, |expr| expr.get_bit_width().div_ceil(8).max(1) as usize);
            let before = shadow_run_lead(emu, dst_sp, dst_off, first);
            let run = nodes.iter().take_while(|n| **n == first).count();
            // A run is counted back at most `MAX_SHADOW_BYTES`: one that
            // would grow past that (`rep stosq` of one value) is sliced.
            if before % value_bytes == lead % value_bytes && before + run <= MAX_SHADOW_BYTES {
                0
            } else {
                run
            }
        }
        None => 0,
    };
    let slices = byte_expressions(emu, &nodes[..first_run], &[], lead);
    for (i, node) in nodes.iter().enumerate() {
        let at = dst_off + i as u64;
        let node = match slices.get(i) {
            Some(slice) => Some(emu.solver.register_node(slice.clone())),
            None => *node,
        };
        match node {
            Some(id) => emu.state.set_shadow_memory(dst_sp, at, id),
            None => emu.state.clear_shadow_memory(dst_sp, at),
        }
    }
}

/// The value width, in bytes, of a node wider than one byte.
fn wide_node_bytes(emu: &Emulator, node: u32) -> Option<usize> {
    let width = emu.solver.nodes().get(&node)?.get_bit_width();
    (width > 8).then(|| width.div_ceil(8) as usize)
}

/// A run of one value's bytes that starts right after a write, with where
/// it sat before the write (see [`watch_run_after_write`]).
#[derive(Clone, Copy, Debug)]
pub(crate) struct RunAfterWrite {
    space_id: u64,
    at: u64,
    node: u32,
    lead: usize,
}

/// Before a write of `[start, start + len)`: note the run of a wide value
/// that starts right after it, if any, and where it sits. Its bytes are
/// read from their place in the run, which counts back over the bytes the
/// write changes; [`fix_run_after_write`] puts them back in place.
pub(crate) fn watch_run_after_write(
    emu: &Emulator,
    space_id: u64,
    start: u64,
    len: u64,
) -> Option<RunAfterWrite> {
    if len == 0 {
        return None;
    }
    let at = start.wrapping_add(len);
    let node = emu.state.get_shadow_memory(space_id, at)?;
    wide_node_bytes(emu, node)?;
    let lead = shadow_run_lead(emu, space_id, at, Some(node));
    Some(RunAfterWrite {
        space_id,
        at,
        node,
        lead,
    })
}

/// After the write: if the watched run would now be read from another
/// place in its value, give each of its bytes the 8-bit slice it had.
pub(crate) fn fix_run_after_write(emu: &mut Emulator, run: RunAfterWrite) {
    if emu.state.get_shadow_memory(run.space_id, run.at) != Some(run.node) {
        return;
    }
    let Some(value_bytes) = wide_node_bytes(emu, run.node) else {
        return;
    };
    let now = shadow_run_lead(emu, run.space_id, run.at, Some(run.node));
    let mut nodes = Vec::new();
    while nodes.len() < MAX_SHADOW_BYTES
        && emu
            .state
            .get_shadow_memory(run.space_id, run.at.wrapping_add(nodes.len() as u64))
            == Some(run.node)
    {
        nodes.push(Some(run.node));
    }
    // In phase and still within what a run is counted back over: the
    // bytes read as they did.
    if now % value_bytes == run.lead % value_bytes && now + nodes.len() <= MAX_SHADOW_BYTES {
        return;
    }
    let slices = byte_expressions(emu, &nodes, &[], run.lead);
    for (i, slice) in slices.into_iter().enumerate() {
        let id = emu.solver.register_node(slice);
        emu.state
            .set_shadow_memory(run.space_id, run.at.wrapping_add(i as u64), id);
    }
}

/// The node of an operand's whole value, from its per-byte shadow: the
/// node itself when the operand is exactly one value, else built from its
/// bytes. `None` when no byte of it is symbolic.
pub(crate) fn operand_node(
    emu: &mut Emulator,
    space_id: u64,
    offset: u64,
    size: usize,
) -> Option<u32> {
    let (nodes, concrete, lead) = shadow_span(emu, space_id, offset, size.min(8))?;
    let value = span_value(emu, &nodes, &concrete, lead)?;
    Some(value.intern(emu))
}

/// The 8-bit expression of each byte of a span, in address order, from its
/// per-byte shadow `nodes` and its `concrete` bytes.
///
/// A byte's node is either a byte expression (8 bits or fewer) or the whole
/// value the byte belongs to, repeated on each of that value's bytes (how
/// binop, copy and the concrete-address store record a value). The second
/// is cut down to the byte's own slice by the byte's place in the run of
/// bytes that share the node; `lead` is how many bytes before the span
/// share the span's first node.
fn byte_expressions(
    emu: &Emulator,
    nodes: &[Option<u32>],
    concrete: &[u8],
    lead: usize,
) -> Vec<fission_solver::SymExpr> {
    use fission_solver::SymExpr;
    let big_endian = emu.state.spaces_layout.big_endian;
    let mut bytes = Vec::with_capacity(nodes.len());
    let mut run = lead;
    for (i, node) in nodes.iter().enumerate() {
        if i > 0 {
            run = if node.is_some() && nodes[i - 1] == *node {
                run + 1
            } else {
                0
            };
        }
        let concrete_byte = SymExpr::new_const(u64::from(concrete.get(i).copied().unwrap_or(0)), 8);
        let Some(expr) = node.and_then(|id| emu.solver.nodes().get(&id).cloned()) else {
            bytes.push(concrete_byte);
            continue;
        };
        let width = expr.get_bit_width();
        if width <= 8 {
            bytes.push(resize_bv(expr, 8));
            continue;
        }
        let value_bytes = width.div_ceil(8) as usize;
        let k = run % value_bytes;
        let lsb = if big_endian {
            (value_bytes - 1 - k) * 8
        } else {
            k * 8
        } as u32;
        bytes.push(SymExpr::Extract {
            expr: Box::new(resize_bv(expr, (value_bytes * 8) as u32)),
            lsb,
            size: 8,
        });
    }
    bytes
}

/// The value whose bytes, in address order, are `bytes`.
fn value_from_bytes(
    mut bytes: Vec<fission_solver::SymExpr>,
    big_endian: bool,
) -> Option<fission_solver::SymExpr> {
    use fission_solver::SymExpr;
    if !big_endian {
        bytes.reverse();
    }
    let mut iter = bytes.into_iter();
    let mut result = iter.next()?;
    for byte in iter {
        result = SymExpr::Concat(Box::new(result), Box::new(byte));
    }
    Some(result)
}

/// The symbolic value of a span of bytes.
pub(crate) enum SpanValue {
    /// The span is exactly one whole value: its node, reused.
    Node(u32),
    /// Built from the span's bytes.
    Expr(fission_solver::SymExpr),
}

impl SpanValue {
    pub(crate) fn expr(&self, emu: &Emulator) -> Option<fission_solver::SymExpr> {
        match self {
            Self::Node(id) => emu.solver.nodes().get(id).cloned(),
            Self::Expr(expr) => Some(expr.clone()),
        }
    }

    pub(crate) fn intern(self, emu: &mut Emulator) -> u32 {
        match self {
            Self::Node(id) => id,
            Self::Expr(expr) => emu.solver.register_node(expr),
        }
    }
}

/// The value of a span from its per-byte shadow, or `None` when no byte of
/// it is symbolic.
pub(crate) fn span_value(
    emu: &Emulator,
    nodes: &[Option<u32>],
    concrete: &[u8],
    lead: usize,
) -> Option<SpanValue> {
    let first = *nodes.first()?;
    if nodes.iter().all(Option::is_none) {
        return None;
    }
    if let Some(first) = first
        && lead % nodes.len() == 0
        && nodes.iter().all(|node| *node == Some(first))
        && emu
            .solver
            .nodes()
            .get(&first)
            .is_some_and(|expr| expr.get_bit_width() as usize == nodes.len() * 8)
    {
        return Some(SpanValue::Node(first));
    }
    let bytes = byte_expressions(emu, nodes, concrete, lead);
    value_from_bytes(bytes, emu.state.spaces_layout.big_endian).map(SpanValue::Expr)
}

/// The per-byte shadow, concrete bytes and run lead of `size` bytes of
/// memory at `addr`, or `None` when they cannot be read.
pub(crate) fn shadow_span(
    emu: &Emulator,
    space_id: u64,
    addr: u64,
    size: usize,
) -> Option<(Vec<Option<u32>>, Vec<u8>, usize)> {
    if size == 0 {
        return None;
    }
    let concrete = emu.state.read_space_readonly(space_id, addr, size).ok()?;
    let nodes: Vec<Option<u32>> = (0..size)
        .map(|i| {
            emu.state
                .get_shadow_memory(space_id, addr.wrapping_add(i as u64))
        })
        .collect();
    let lead = shadow_run_lead(emu, space_id, addr, nodes[0]);
    Some((nodes, concrete, lead))
}

fn load_memory_expression(
    emu: &Emulator,
    space_id: u64,
    addr: u64,
    size: u64,
) -> Option<fission_solver::SymExpr> {
    let size = (size as usize).min(MAX_SHADOW_BYTES);
    let (nodes, concrete, lead) = shadow_span(emu, space_id, addr, size)?;
    match span_value(emu, &nodes, &concrete, lead) {
        Some(value) => value.expr(emu),
        None => value_from_bytes(
            byte_expressions(emu, &nodes, &concrete, lead),
            emu.state.spaces_layout.big_endian,
        ),
    }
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

/// A STORE through a symbolic pointer, planned before the concrete write.
///
/// The plan is made from the state before the op runs: the concrete write
/// has already replaced the bytes at the concrete target by the time the
/// shadow is updated, so the bytes a target held before the store (the
/// value memory keeps on every path where the pointer is not that target)
/// can only be read here.
pub(crate) struct SymbolicStorePlan {
    ptr: fission_solver::SymExpr,
    /// Every feasible target, sorted. A plan models all of them or there is
    /// no plan: a store that left out a feasible target would keep that
    /// target's old bytes on a path that overwrote them.
    pub(crate) targets: Vec<u64>,
    /// The stored value's bytes, in address order.
    value: Vec<fission_solver::SymExpr>,
    /// Every byte a target covers, with what it held before the store.
    old: std::collections::BTreeMap<u64, fission_solver::SymExpr>,
}

/// Where a STORE's value comes from.
pub(crate) enum StoreValue {
    Constant(u64),
    Varnode { space_id: u64, offset: u64 },
}

/// Plan a STORE of `size` bytes at `concrete_addr` through the pointer
/// expression `addr_node`, or `None` when the policy, the pointer or the
/// solver leaves it to the concrete-address store.
pub(crate) fn plan_symbolic_address_store(
    emu: &mut Emulator,
    mem_sp: u64,
    concrete_addr: u64,
    size: u64,
    value: StoreValue,
    addr_node: Option<u32>,
) -> Option<SymbolicStorePlan> {
    if matches!(emu.shadow_mode(), crate::observe::ShadowMode::Taint) {
        return None;
    }
    let max_targets = symbolic_address_limit(emu)?;
    let addr_node = addr_node?;
    if size == 0 || size > 8 {
        return None;
    }
    let size = size as usize;
    let (ptr, mut targets) = symbolic_address_candidates(emu, addr_node, max_targets)?;
    if !targets.contains(&concrete_addr) {
        targets.push(concrete_addr);
    }
    targets.sort_unstable();
    targets.dedup();
    if targets.len() > max_targets {
        return None;
    }
    let big_endian = emu.state.spaces_layout.big_endian;
    let value = match value {
        StoreValue::Constant(value) => crate::pcode::state::encode_u64(value, size, big_endian)
            .iter()
            .take(size)
            .map(|byte| fission_solver::SymExpr::new_const(u64::from(*byte), 8))
            .collect(),
        StoreValue::Varnode { space_id, offset } => {
            let (nodes, concrete, lead) = shadow_span(emu, space_id, offset, size)?;
            byte_expressions(emu, &nodes, &concrete, lead)
        }
    };
    let mut old = std::collections::BTreeMap::new();
    let mut readable = Vec::with_capacity(targets.len());
    for &target in &targets {
        // A target that cannot be read faults on its path; nothing is stored
        // there to model.
        let Some((nodes, concrete, lead)) = shadow_span(emu, mem_sp, target, size) else {
            continue;
        };
        for (i, byte) in byte_expressions(emu, &nodes, &concrete, lead)
            .into_iter()
            .enumerate()
        {
            old.entry(target.wrapping_add(i as u64)).or_insert(byte);
        }
        readable.push(target);
    }
    if !readable.contains(&concrete_addr) {
        return None;
    }
    Some(SymbolicStorePlan {
        ptr,
        targets: readable,
        value,
        old,
    })
}

/// Apply a planned symbolic-pointer STORE to the memory shadow: each byte a
/// target covers becomes "the stored byte if the pointer is this target,
/// else what it held before".
fn apply_symbolic_store_plan(emu: &mut Emulator, mem_sp: u64, plan: &SymbolicStorePlan) {
    use fission_solver::SymExpr;
    let width = plan.ptr.get_bit_width();
    let mut merged = plan.old.clone();
    for &target in &plan.targets {
        let condition = SymExpr::new_eq(plan.ptr.clone(), SymExpr::new_const(target, width));
        for (i, value_byte) in plan.value.iter().enumerate() {
            let at = target.wrapping_add(i as u64);
            let Some(current) = merged.remove(&at) else {
                continue;
            };
            merged.insert(
                at,
                SymExpr::Ite {
                    cond: Box::new(condition.clone()),
                    t: Box::new(value_byte.clone()),
                    f: Box::new(current),
                },
            );
        }
    }
    for (at, expr) in merged {
        let node = emu.solver.register_node(expr);
        emu.state.set_shadow_memory(mem_sp, at, node);
    }
}

/// `expr` at `width` bits: zero-extended or cut down to its low bits.
pub(crate) fn resize_expression(
    expr: fission_solver::SymExpr,
    width: u32,
) -> fission_solver::SymExpr {
    resize_bv(expr, width)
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

/// Whether `value` is nonzero, as one bit: what a CBRANCH asks of its
/// condition, and the form the solver takes a constraint in.
pub(crate) fn is_nonzero(value: fission_solver::SymExpr) -> fission_solver::SymExpr {
    use fission_solver::SymExpr;
    match value {
        // A flag read back from its byte: the bit under zeros.
        SymExpr::Concat(high, low) if matches!(*high, SymExpr::Const { val: 0, .. }) => {
            is_nonzero(*low)
        }
        value if value.get_bit_width() == 1 => value,
        value => {
            let width = value.get_bit_width();
            SymExpr::new_neq(value, SymExpr::new_const(0, width))
        }
    }
}

/// The bit that `INT_CARRY`, `INT_SCARRY`, `INT_SBORROW`, `BOOL_AND`,
/// `BOOL_OR` or `BOOL_XOR` makes of `a` and `b`.
pub(crate) fn one_bit_expression(
    opcode: fission_pcode_ir::ir::PcodeOpcode,
    a: fission_solver::SymExpr,
    b: fission_solver::SymExpr,
) -> fission_solver::SymExpr {
    use fission_pcode_ir::ir::PcodeOpcode;
    use fission_solver::SymExpr;
    // Any nonzero byte is true, so two true operands may share no set bit.
    match opcode {
        PcodeOpcode::BoolAnd => SymExpr::new_and(is_nonzero(a), is_nonzero(b)),
        PcodeOpcode::BoolOr => SymExpr::Or(Box::new(is_nonzero(a)), Box::new(is_nonzero(b))),
        PcodeOpcode::BoolXor => SymExpr::new_xor(is_nonzero(a), is_nonzero(b)),
        _ => overflow_expression(opcode, a, b),
    }
}

/// `INT_CARRY`, `INT_SCARRY` or `INT_SBORROW` of `a` and `b` as one bit, at
/// `a`'s width.
///
/// The unsigned sum carries out when it wraps below an operand. The signed sum
/// overflows when its sign is neither operand's, the signed difference when
/// the operands' signs differ and its own is not `a`'s.
fn overflow_expression(
    opcode: fission_pcode_ir::ir::PcodeOpcode,
    a: fission_solver::SymExpr,
    b: fission_solver::SymExpr,
) -> fission_solver::SymExpr {
    use fission_pcode_ir::ir::PcodeOpcode;
    use fission_solver::SymExpr;
    let width = a.get_bit_width().max(1);
    let b = resize_bv(b, width);
    if opcode == PcodeOpcode::IntCarry {
        return SymExpr::new_ult(SymExpr::new_add(a.clone(), b), a);
    }
    let (result, operands_allow) = if opcode == PcodeOpcode::IntSCarry {
        let sum = SymExpr::new_add(a.clone(), b.clone());
        (sum.clone(), SymExpr::new_xor(b, sum))
    } else {
        let difference = SymExpr::new_sub(a.clone(), b.clone());
        (difference, SymExpr::new_xor(a.clone(), b))
    };
    let lost = SymExpr::new_and(SymExpr::new_xor(a, result), operands_allow);
    SymExpr::Extract {
        expr: Box::new(lost),
        lsb: width - 1,
        size: 1,
    }
}

/// A shift's operands at the shifted value's width.
///
/// P-code lets the count be wider than the value. Cutting a wide count down
/// to the value's width would turn a count of at least the width (the
/// result is 0, or the sign for `INT_SRIGHT`) into a small one, so such a
/// count is replaced by the width itself, which shifts every bit out the
/// same way.
fn aligned_shift_operands(
    a: fission_solver::SymExpr,
    b: fission_solver::SymExpr,
    width: u32,
) -> (fission_solver::SymExpr, fission_solver::SymExpr) {
    use fission_solver::SymExpr;
    let width = width.max(1);
    let b_width = b.get_bit_width();
    let count = if b_width <= width {
        resize_bv(b, width)
    } else if let SymExpr::Const { val, .. } = b {
        SymExpr::new_const(val.min(u64::from(width)), width)
    } else {
        SymExpr::Ite {
            cond: Box::new(SymExpr::new_ult(
                b.clone(),
                SymExpr::new_const(u64::from(width), b_width),
            )),
            t: Box::new(resize_bv(b, width)),
            f: Box::new(SymExpr::new_const(u64::from(width), width)),
        }
    };
    (resize_bv(a, width), count)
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

/// Test adapter: [`shadow_binop_values`] with each operand read as the node
/// on its first byte at `(space, offset)` (space 0 for a constant).
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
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
    let a_expr = first_byte_expression(emu, a_sp, a_off);
    let b_expr = first_byte_expression(emu, b_sp, b_off);
    shadow_binop_values(
        emu, dst_sp, dst_off, dst_sz, a_expr, a_val, a_size, b_expr, b_val, b_size, op_kind,
    );
}

#[cfg(test)]
fn first_byte_expression(
    emu: &Emulator,
    space_id: u64,
    offset: u64,
) -> Option<fission_solver::SymExpr> {
    (space_id != 0)
        .then(|| emu.state.get_shadow_memory(space_id, offset))
        .flatten()
        .and_then(|id| emu.solver.nodes().get(&id).cloned())
}

/// The widest operand an op's expression is built for, in bytes: the
/// solver's widest bit-vector.
pub(crate) const MAX_OPERAND_BYTES: u64 = (fission_solver::MAX_BITVECTOR_WIDTH / 8) as u64;

/// Whether `op_kind` is a `SymBinOpKind` that `shadow_binop_values` models.
fn is_known_binop(op_kind: u32) -> bool {
    use SymBinOpKind as K;
    [
        K::Add,
        K::Sub,
        K::Mul,
        K::And,
        K::Or,
        K::Xor,
        K::Eq,
        K::Neq,
        K::Ult,
        K::Ule,
        K::Slt,
        K::Sle,
        K::Shl,
        K::Lshr,
        K::Ashr,
        K::Udiv,
        K::Sdiv,
        K::Urem,
        K::Srem,
        K::FloatAdd,
        K::FloatSub,
        K::FloatMul,
        K::FloatDiv,
        K::FloatEq,
        K::FloatNeq,
        K::FloatLt,
        K::FloatLe,
    ]
    .iter()
    .any(|kind| *kind as u32 == op_kind)
}

/// A binary op's output expression from its operands' expressions (`None`
/// for a concrete operand, which takes its value), written whole on each
/// output byte.
///
/// Each operand is its whole value: the interpreter builds it from all of
/// the operand's bytes (see `Emulator::snapshot_operand_value`), so an
/// operand whose bytes are slices, or whose byte 0 is concrete while
/// another byte is symbolic, is still exact, at its own width (`div r64`
/// works on 16 bytes). An operand the expression cannot hold (wider than
/// `MAX_OPERAND_BYTES`, a float wider than 8 bytes, or wider than 8 bytes
/// with no expression given) leaves the output concrete and is counted as
/// a shadow width truncation.
#[allow(clippy::too_many_arguments)]
pub(crate) fn shadow_binop_values(
    emu: &mut Emulator,
    dst_sp: u64,
    dst_off: u64,
    dst_sz: u64,
    a_expr: Option<fission_solver::SymExpr>,
    a_val: u64,
    a_size: u64,
    b_expr: Option<fission_solver::SymExpr>,
    b_val: u64,
    b_size: u64,
    op_kind: u32,
) {
    use fission_solver::SymExpr;
    let n = (dst_sz as usize).min(64) as u64;
    let clear = |emu: &mut Emulator| {
        for i in 0..n {
            emu.state.clear_shadow_memory(dst_sp, dst_off + i);
        }
    };
    if dst_sp == 0 {
        return;
    }
    if (a_expr.is_none() && b_expr.is_none()) || !is_known_binop(op_kind) {
        clear(emu);
        return;
    }
    // An operand wider than a constant from its u64 value can hold must come
    // with its expression, and the solver's bit-vectors stop at
    // `MAX_BITVECTOR_WIDTH`; float operands are modelled at 4 and 8 bytes
    // only (not the x87's 10).
    let is_float = op_kind >= SymBinOpKind::FloatAdd as u32;
    let modelled = |size: u64, expr: &Option<SymExpr>| {
        size <= MAX_OPERAND_BYTES && (expr.is_some() || size <= 8) && (!is_float || size <= 8)
    };
    if !modelled(a_size, &a_expr) || !modelled(b_size, &b_expr) {
        emu.metrics.note_shadow_width_truncation();
        clear(emu);
        return;
    }
    let a_width_bits = crate::bit_width_from_byte_size((a_size as u32).max(1));
    let b_width_bits = crate::bit_width_from_byte_size((b_size as u32).max(1));
    let a_expr = a_expr.unwrap_or_else(|| SymExpr::new_const(a_val, a_width_bits));
    let b_expr = b_expr.unwrap_or_else(|| SymExpr::new_const(b_val, b_width_bits));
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
            let (a, b) =
                aligned_shift_operands(a_expr, resize_bv(b_expr, b_width_bits), a_width_bits);
            SymExpr::Shl(Box::new(a), Box::new(b))
        }
        x if x == SymBinOpKind::Lshr as u32 => {
            let (a, b) =
                aligned_shift_operands(a_expr, resize_bv(b_expr, b_width_bits), a_width_bits);
            SymExpr::Lshr(Box::new(a), Box::new(b))
        }
        x if x == SymBinOpKind::Ashr as u32 => {
            let (a, b) =
                aligned_shift_operands(a_expr, resize_bv(b_expr, b_width_bits), a_width_bits);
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
        _ => unreachable!("checked by is_known_binop"),
    };
    let new_id = emu.solver.register_node(new_expr);
    for i in 0..n {
        emu.state.set_shadow_memory(dst_sp, dst_off + i, new_id);
    }
}

/// Test adapter: [`shadow_unop_values`] with the operand read as the node on
/// its first byte at `(space, offset)`.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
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
    let _ = a_val;
    let a_expr = first_byte_expression(emu, a_sp, a_off);
    shadow_unop_values(emu, dst_sp, dst_off, dst_sz, a_expr, a_size, op_kind);
}

/// A unary op's output expression from its operand's expression (`None`
/// when the operand is concrete, and so is the output), written whole on
/// each output byte. The operand is its whole value, as for
/// [`shadow_binop_values`], within the same limits.
#[allow(clippy::too_many_arguments)]
pub(crate) fn shadow_unop_values(
    emu: &mut Emulator,
    dst_sp: u64,
    dst_off: u64,
    dst_sz: u64,
    a_expr: Option<fission_solver::SymExpr>,
    a_size: u64,
    op_kind: u32,
) {
    use fission_solver::SymExpr;
    let n = (dst_sz as usize).min(64) as u64;
    if dst_sp == 0 {
        return;
    }
    let Some(a_expr) = a_expr else {
        for i in 0..n {
            emu.state.clear_shadow_memory(dst_sp, dst_off + i);
        }
        return;
    };
    // Floats are modelled at 4 and 8 bytes: an x87 operand, or an x87
    // register a cast writes (`fild`), has no expression.
    let is_float = op_kind >= SymUnOpKind::FloatNeg as u32;
    if a_size > MAX_OPERAND_BYTES || (is_float && (a_size > 8 || dst_sz > 8)) {
        emu.metrics.note_shadow_width_truncation();
        for i in 0..n {
            emu.state.clear_shadow_memory(dst_sp, dst_off + i);
        }
        return;
    }
    let a_width_bits = crate::bit_width_from_byte_size((a_size as u32).max(1));

    let out_width_bits =
        crate::bit_width_from_byte_size((dst_sz as u32).clamp(1, MAX_OPERAND_BYTES as u32));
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
            // A fresh leaf (`new_float_var` gives it its own id), named
            // after where it is written.
            let name = format!("fsym_{op_kind}_{dst_sp}_{dst_off:#x}");
            let out_width_bits = crate::bit_width_from_byte_size((dst_sz as u32).max(1));
            SymExpr::new_float_var(&name, out_width_bits)
        }
        _ => a_expr,
    };
    let new_id = emu.solver.register_node(new_expr);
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

        // The plan is made before the concrete write, as the interpreter
        // does; the write then runs and the shadow follows.
        let plan = plan_symbolic_address_store(
            &mut emu,
            ram,
            base,
            1,
            StoreValue::Constant(0x55),
            Some(p),
        )
        .expect("a two-target store is planned");
        emu.state.write_space(ram, base, &[0x55]).unwrap();
        shadow_store(&mut emu, ram, base, 1, 0, 0, 0, 0, 0, Some(&plan));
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
                    &[
                        p1.clone(),
                        SymExpr::new_eq(stored_0.clone(), SymExpr::new_const(0xAA, 8))
                    ]
                )
                .unwrap(),
            SatResult::Sat
        );
        // Off its target the store leaves the byte that was there before
        // it, not the byte the concrete write put there.
        assert_eq!(
            emu.solver
                .check_sat_with_oracle(
                    None,
                    &[p1, SymExpr::new_eq(stored_0, SymExpr::new_const(0x55, 8))]
                )
                .unwrap(),
            SatResult::Unsat
        );
    }

    #[test]
    fn a_store_with_more_targets_than_the_limit_is_not_planned() {
        use fission_solver::SymExpr;
        let mut emu = test_emulator();
        emu.set_symbolic_address_policy(crate::core::SymbolicAddressPolicy::Concretize {
            max_targets: 2,
        });
        let ram = emu.state.ram_space();
        let base = 0x1000_0000u64;
        emu.state.page_map.map_region(
            base,
            0x1000,
            crate::pcode::page_map::prot::VALID | crate::pcode::page_map::prot::RW,
            true,
        );
        let p = emu.solver.register_var("p".to_string(), 64);
        let p_expr = emu.solver.nodes().get(&p).unwrap().clone();
        emu.solver
            .try_assert(SymExpr::Or(
                Box::new(SymExpr::new_eq(
                    p_expr.clone(),
                    SymExpr::new_const(base, 64),
                )),
                Box::new(SymExpr::new_eq(p_expr, SymExpr::new_const(base + 1, 64))),
            ))
            .unwrap();
        // Two solver targets plus a third, concrete one: modelling only two
        // of the three would keep the third's old bytes on its own path.
        assert!(
            plan_symbolic_address_store(
                &mut emu,
                ram,
                base + 2,
                1,
                StoreValue::Constant(0x55),
                Some(p),
            )
            .is_none()
        );
        assert!(
            plan_symbolic_address_store(
                &mut emu,
                ram,
                base,
                1,
                StoreValue::Constant(0x55),
                Some(p),
            )
            .is_some()
        );
    }

    #[test]
    fn a_load_of_part_of_a_wider_value_takes_its_own_slice() {
        use fission_solver::{SatResult, SymExpr};
        let mut emu = test_emulator();
        emu.set_shadow_mode(crate::observe::ShadowMode::Symbolic);
        let ram = emu.state.ram_space();
        let base = 0x1000_0000u64;
        emu.state.page_map.map_region(
            base,
            0x1000,
            crate::pcode::page_map::prot::VALID | crate::pcode::page_map::prot::RW,
            true,
        );
        emu.state
            .write_space(ram, base, &0xAABB_CCDDu32.to_le_bytes())
            .unwrap();
        // A 4-byte value recorded the way a concrete-address store records
        // it: its whole expression on each of its bytes.
        let x = emu.solver.register_var("x".to_string(), 32);
        let x_expr = emu.solver.nodes().get(&x).unwrap().clone();
        for i in 0..4 {
            emu.state.set_shadow_memory(ram, base + i, x);
        }
        shadow_load(&mut emu, SCRATCH, 0, 1, ram, base + 1, 0, 0, 0, None);
        let loaded = emu
            .solver
            .nodes()
            .get(&emu.state.get_shadow_memory(SCRATCH, 0).expect("loaded"))
            .unwrap()
            .clone();
        assert_eq!(loaded.get_bit_width(), 8);
        let x_is = SymExpr::new_eq(x_expr.clone(), SymExpr::new_const(0xAABB_CCDD, 32));
        assert_eq!(
            emu.solver
                .check_sat_with_oracle(
                    None,
                    &[
                        x_is.clone(),
                        SymExpr::new_neq(loaded.clone(), SymExpr::new_const(0xCC, 8))
                    ]
                )
                .unwrap(),
            SatResult::Unsat
        );
        // The whole value, loaded at its own address and size, keeps its node.
        shadow_load(&mut emu, SCRATCH, 0, 4, ram, base, 0, 0, 0, None);
        assert_eq!(emu.state.get_shadow_memory(SCRATCH, 0), Some(x));
        // Two bytes straddling the value's end: one slice, one concrete byte.
        emu.state.write_space(ram, base + 4, &[0x11]).unwrap();
        shadow_load(&mut emu, SCRATCH, 0, 2, ram, base + 3, 0, 0, 0, None);
        let straddle = emu
            .solver
            .nodes()
            .get(&emu.state.get_shadow_memory(SCRATCH, 0).expect("straddle"))
            .unwrap()
            .clone();
        assert_eq!(
            emu.solver
                .check_sat_with_oracle(
                    None,
                    &[
                        x_is,
                        SymExpr::new_neq(straddle, SymExpr::new_const(0x11AA, 16))
                    ]
                )
                .unwrap(),
            SatResult::Unsat
        );
    }

    #[test]
    fn a_concrete_address_store_carries_each_bytes_own_node() {
        use fission_solver::{SatResult, SymExpr};
        let mut emu = test_emulator();
        emu.set_shadow_mode(crate::observe::ShadowMode::Symbolic);
        let ram = emu.state.ram_space();
        let base = 0x1000_0000u64;
        emu.state.page_map.map_region(
            base,
            0x1000,
            crate::pcode::page_map::prot::VALID | crate::pcode::page_map::prot::RW,
            true,
        );
        // A register whose low byte alone is symbolic (`mov al, [input]`).
        let b = emu.solver.register_var("b".to_string(), 8);
        let b_expr = emu.solver.nodes().get(&b).unwrap().clone();
        emu.state.set_shadow_memory(SCRATCH, 64, b);
        for i in 1..4 {
            emu.state.clear_shadow_memory(SCRATCH, 64 + i);
        }
        emu.state
            .write_space(ram, base, &[0x11, 0x22, 0x33, 0x44])
            .unwrap();
        shadow_store(&mut emu, ram, base, 4, SCRATCH, 64, 0, 0, 0, None);
        shadow_load(&mut emu, SCRATCH, 0, 4, ram, base, 0, 0, 0, None);
        let loaded = emu
            .solver
            .nodes()
            .get(&emu.state.get_shadow_memory(SCRATCH, 0).expect("loaded"))
            .unwrap()
            .clone();
        // The upper three bytes are the register's concrete bytes, not
        // copies of the symbolic low byte.
        assert_eq!(
            emu.solver
                .check_sat_with_oracle(
                    None,
                    &[
                        SymExpr::new_eq(b_expr, SymExpr::new_const(0x11, 8)),
                        SymExpr::new_neq(loaded, SymExpr::new_const(0x4433_2211, 32)),
                    ]
                )
                .unwrap(),
            SatResult::Unsat
        );
    }

    #[test]
    fn a_shift_count_wider_than_the_value_is_not_cut_down() {
        use fission_solver::{SatResult, SymExpr};
        let mut emu = test_emulator();
        emu.set_shadow_mode(crate::observe::ShadowMode::Symbolic);
        for kind in [SymBinOpKind::Shl, SymBinOpKind::Lshr, SymBinOpKind::Ashr] {
            let x = emu.solver.register_var("x".to_string(), 32);
            let n = emu.solver.register_var("n".to_string(), 64);
            let x_expr = emu.solver.nodes().get(&x).unwrap().clone();
            let n_expr = emu.solver.nodes().get(&n).unwrap().clone();
            for i in 0..4 {
                emu.state.set_shadow_memory(SCRATCH, 16 + i, x);
            }
            for i in 0..8 {
                emu.state.set_shadow_memory(SCRATCH, 32 + i, n);
            }
            shadow_binop(
                &mut emu,
                SCRATCH,
                0,
                4,
                SCRATCH,
                16,
                1,
                4,
                SCRATCH,
                32,
                0x1_0000_0001,
                8,
                kind as u32,
            );
            let out = emu
                .solver
                .nodes()
                .get(&emu.state.get_shadow_memory(SCRATCH, 0).expect("shift"))
                .unwrap()
                .clone();
            // 1 shifted by 2^32 + 1 is 0 in every direction: the count is past
            // the width, not 1.
            assert_eq!(
                emu.solver
                    .check_sat_with_oracle(
                        None,
                        &[
                            SymExpr::new_eq(x_expr.clone(), SymExpr::new_const(1, 32)),
                            SymExpr::new_eq(n_expr.clone(), SymExpr::new_const(0x1_0000_0001, 64)),
                            SymExpr::new_neq(out.clone(), SymExpr::new_const(0, 32)),
                        ]
                    )
                    .unwrap(),
                SatResult::Unsat,
                "{kind:?}"
            );
            // A one-byte count register (CL) whose shadow is its full
            // register's 64-bit node counts with its own byte: RCX =
            // 2^32 + 2 shifts by 2, not past the width.
            let c = emu.solver.register_var("c".to_string(), 64);
            let c_expr = emu.solver.nodes().get(&c).unwrap().clone();
            emu.state.set_shadow_memory(SCRATCH, 48, c);
            shadow_binop(
                &mut emu,
                SCRATCH,
                8,
                4,
                SCRATCH,
                16,
                0x10,
                4,
                SCRATCH,
                48,
                2,
                1,
                kind as u32,
            );
            let by_cl = emu
                .solver
                .nodes()
                .get(
                    &emu.state
                        .get_shadow_memory(SCRATCH, 8)
                        .expect("shift by cl"),
                )
                .unwrap()
                .clone();
            assert_eq!(
                emu.solver
                    .check_sat_with_oracle(
                        None,
                        &[
                            SymExpr::new_eq(x_expr.clone(), SymExpr::new_const(0x10, 32)),
                            SymExpr::new_eq(c_expr, SymExpr::new_const(0x1_0000_0002, 64)),
                            SymExpr::new_neq(
                                by_cl,
                                SymExpr::new_const(
                                    if matches!(kind, SymBinOpKind::Shl) {
                                        0x40
                                    } else {
                                        4
                                    },
                                    32,
                                ),
                            ),
                        ]
                    )
                    .unwrap(),
                SatResult::Unsat,
                "{kind:?} by CL"
            );
            // A count below the width still shifts.
            assert_eq!(
                emu.solver
                    .check_sat_with_oracle(
                        None,
                        &[
                            SymExpr::new_eq(x_expr, SymExpr::new_const(0x10, 32)),
                            SymExpr::new_eq(n_expr, SymExpr::new_const(4, 64)),
                            SymExpr::new_neq(
                                out,
                                SymExpr::new_const(
                                    if matches!(kind, SymBinOpKind::Shl) {
                                        0x100
                                    } else {
                                        1
                                    },
                                    32,
                                )
                            ),
                        ]
                    )
                    .unwrap(),
                SatResult::Unsat,
                "{kind:?}"
            );
        }
    }
}

// ── Symbolic gate (concolic) ─────────────────────────────────────────────────
