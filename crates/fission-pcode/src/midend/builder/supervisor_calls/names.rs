//! What the variables of the first lowering are worth: which of them may not
//! have the value the code gives them, and where each is assigned.
use super::*;
use crate::midend::builder::stale_reads::{HEAD, ReadAt, at_op};
use crate::midend::support::is_pure_intrinsic_call;
use fission_midend_structuring::guarded_tail_pure::{
    collect_stmt_var_defs, for_each_stmt_read_name, stmt_reads_var,
};

/// Whether the instruction of an operation decides if it runs.
pub(super) enum Guard {
    None,
    /// It is skipped when the branch at this operation is taken.
    SkippedBy(usize),
    Unknown,
}

pub(super) fn site((block_idx, op_idx): Point) -> LoweringSite {
    LoweringSite { block_idx, op_idx }
}

/// The first operation of the instruction the one at `at` belongs to.
pub(super) fn start_of_instruction(builder: &PreviewBuilder<'_>, (block, op_idx): Point) -> Point {
    let ops = &builder.pcode.blocks[block].ops;
    let address = ops[op_idx].address;
    let before = ops[..op_idx].iter().rev();
    let own = before.take_while(|op| op.address == address).count();
    (block, op_idx - own)
}

/// Whether the instruction at `at` may skip that operation.
pub(super) fn guard_of(builder: &PreviewBuilder<'_>, at: Point) -> Guard {
    let block = &builder.pcode.blocks[at.0];
    let spans = builder.same_block_forward_cmov_spans(block);
    let mut around = (spans.iter()).filter(|(branch, end)| (branch + 1..*end).contains(&at.1));
    match (around.next(), around.next()) {
        (None, _) => Guard::None,
        (Some(&(branch, _)), None) if block.ops[branch].address == block.ops[at.1].address => {
            Guard::SkippedBy(branch)
        }
        _ => Guard::Unknown,
    }
}

/// The variables that may not have the value the code gives them:
///
/// - one a statement assigns after a register read in it came out under a name
///   that may not have the value (`stale_reads.rs`), unless the register holds
///   the result of a supervisor call under that name: the writes those reads
///   are held against leave such calls out;
/// - one that takes the value of a variable no statement assigned before;
/// - one that takes one of the values of a merge, chosen by the condition of a
///   branch: not every path to the merge need come from that branch, what the
///   condition reads can have been assigned since, and the merge takes the
///   number of a supervisor call for its result;
/// - one of a stack slot that a store writes which the code does not state;
/// - one that is assigned from any of them. The result of a call is what the
///   call returned, whatever it was given.
pub(super) fn misread_names(
    builder: &PreviewBuilder<'_>,
    speller: &mut PreviewBuilder<'_>,
    first: &FirstLowering<'_>,
    bodies: &LoweredBodies,
    assigned: &HashMap<String, BTreeSet<Point>>,
) -> HashSet<String> {
    let mut misread = slots_of_unstated_stores(speller);
    let mut results: HashMap<Point, HashSet<&str>> = HashMap::default();
    let mut is_result = |write: Point, name: &str| {
        let op = &builder.pcode.blocks[write.0].ops[write.1];
        builder.supervisor_userop(op).map(|_| {
            (results.entry(write))
                .or_insert_with(|| names_of_result(first, bodies, write.0, op.address))
                .contains(name)
        })
    };
    for ((key, name), places) in builder.unrepaired_stale_reads(first) {
        let (block, op_idx, space, offset, size) = key;
        let storage = (space, offset, size);
        let register = register_varnode(storage);
        let track = builder.track_for_supervisor_call(&name, &register, first);
        let points = match &track {
            Some(track) => Some(&track.assigned),
            None => assigned.get(&name),
        };
        let is_reassigned = |from: Point, to: ReadAt| {
            points.is_some_and(|points| builder.runs_between(points, from, to))
        };
        let from = (block, at_op(op_idx));
        let read = ReadAt {
            point: from,
            along: None,
        };
        let is_held = match &track {
            Some(track) => track.has_value_at(from),
            None => is_held_by(builder, &name, &register, (block, op_idx), points),
        };
        let has_value = builder.ssa_emission_owns(&register)
            || is_held
            || (builder.register_reach(&register, (block, op_idx))).is_some_and(|reach| {
                !reach.entry
                    && reach.writes.iter().all(|&write| {
                        is_result(write, &name) == Some(true)
                            && !is_reassigned((write.0, at_op(write.1) + 1), read)
                    })
            });
        for to in places {
            if has_value && !is_reassigned(from, to) {
                continue;
            }
            let (block, at) = to.point;
            let op =
                (at.checked_sub(at_op(0))).and_then(|at| builder.pcode.blocks[block].ops.get(at));
            for stmt in first.statements_at(block, op.map(|op| op.address)) {
                if stmt_reads_var(stmt, &name) {
                    misread.extend(names_computed_by(stmt));
                }
            }
        }
    }
    let doubtful = unassigned_reads(builder, bodies, assigned)
        .into_iter()
        .chain(choices_of_merges(builder, bodies));
    misread.extend(doubtful.flat_map(names_computed_by));
    let mut known = 0;
    while known < misread.len() {
        known = misread.len();
        for stmt in bodies.iter().flat_map(|body| body.iter()) {
            let mut is_misread = false;
            for_each_stmt_read_name(stmt, &mut |name| is_misread |= misread.contains(name));
            if is_misread {
                misread.extend(names_computed_by(stmt));
            }
        }
    }
    misread
}

/// The stack variables of the stores that are left out of the code because they
/// save a register for the caller or pass for the arguments of the next call.
/// `push rdi; call f; pop rdi` reads one back.
fn slots_of_unstated_stores(speller: &mut PreviewBuilder<'_>) -> HashSet<String> {
    let pcode = speller.pcode;
    let mut slots = HashSet::default();
    for (block_idx, block) in pcode.blocks.iter().enumerate() {
        for (op_idx, op) in block.ops.iter().enumerate() {
            if op.opcode != PcodeOpcode::Store || op.inputs.len() < 3 {
                continue;
            }
            let slot = speller.with_lowering_site(LoweringSite { block_idx, op_idx }, |speller| {
                if !speller.is_callee_saved_push_store(op)
                    && !speller.store_is_recovered_call_arg(block, op_idx)
                {
                    return None;
                }
                let ty = type_from_size(op.inputs[2].size, false);
                speller.try_stack_slot_lvalue_for_memory_op(op, &op.inputs[1], ty)
            });
            slots.extend(slot.map(|(name, _)| name));
        }
    }
    slots
}

/// Whether the variable `name`, which nothing follows through the function,
/// has the value of `register` where the operation at `read` reads it: every
/// write the read can see was emitted under it, or the only one copied it, and
/// no other of its assignments at `assigned` comes in between.
fn is_held_by(
    builder: &PreviewBuilder<'_>,
    name: &String,
    register: &Varnode,
    read: Point,
    assigned: Option<&BTreeSet<Point>>,
) -> bool {
    let mut writes = BTreeSet::new();
    let mut entry = false;
    let mut pending = vec![read];
    while let Some(at) = pending.pop() {
        let Some(reach) = builder.register_reach(register, at) else {
            return false;
        };
        entry |= reach.entry;
        for write in reach.writes {
            if writes.insert(write) && !matches!(guard_of(builder, write), Guard::None) {
                pending.push(write);
            }
        }
    }
    let is_named = |&write: &Point| builder.name_of_write(site(write)) == Some(name);
    let is_the_only_one = writes.len() == 1 && !entry;
    if !(is_the_only_one || writes.iter().all(is_named))
        || (entry && !builder.names_parameter_in(name, register))
    {
        return false;
    }
    let mut others = assigned.cloned().unwrap_or_default();
    for write in writes.iter().filter(|write| is_named(write)) {
        let (block, start) = start_of_instruction(builder, *write);
        others.remove(&(block, at_op(start)));
        others.remove(&(block, at_op(write.1)));
    }
    let to = ReadAt {
        point: (read.0, at_op(read.1)),
        along: None,
    };
    (writes
        .iter()
        .map(|&(block, op_idx)| (block, at_op(op_idx) + 1)))
    .chain(entry.then_some((0, 0)))
    .all(|from| !builder.runs_between(&others, from, to))
}

/// The statements that take one of the values of a merge by the condition of a
/// branch. The choice of a conditional move is its own.
fn choices_of_merges<'b>(
    builder: &'b PreviewBuilder<'_>,
    bodies: &'b LoweredBodies,
) -> impl Iterator<Item = &'b PreHirStmt> {
    let blocks = builder.pcode.blocks.iter().zip(bodies.iter());
    blocks.flat_map(|(block, body)| {
        let choosing: HashSet<u64> = (block.ops.iter())
            .filter(|op| matches!(op.opcode, PcodeOpcode::CBranch | PcodeOpcode::CallOther))
            .map(|op| op.address)
            .collect();
        body.iter().filter(move |stmt| {
            let address = stmt_address(stmt);
            takes_choice_of_merge(stmt, address.is_some_and(|at| choosing.contains(&at)))
        })
    })
}

/// Whether `stmt` assigns a value that is made of a choice, other than its own
/// if it `chooses` one.
fn takes_choice_of_merge(stmt: &PreHirStmt, chooses: bool) -> bool {
    match stmt {
        PreHirStmt::Assign { rhs, .. } => {
            let mut value = rhs;
            while let PreHirExpr::Cast { expr, .. } = value {
                value = expr;
            }
            match value {
                PreHirExpr::Select {
                    cond,
                    then_expr,
                    else_expr,
                    ..
                } if chooses => [cond, then_expr, else_expr]
                    .into_iter()
                    .any(|part| contains_choice(part)),
                _ => contains_choice(value),
            }
        }
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            contains_choice(cond)
                || (then_body.iter().chain(else_body.iter()))
                    .any(|stmt| takes_choice_of_merge(stmt, false))
        }
        PreHirStmt::Block(body) => body.iter().any(|stmt| takes_choice_of_merge(stmt, chooses)),
        _ => false,
    }
}

fn contains_choice(expr: &PreHirExpr) -> bool {
    match expr {
        PreHirExpr::Select { .. } => true,
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::Load { ptr: expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. }
        | PreHirExpr::FieldAccess { base: expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. } => contains_choice(expr),
        PreHirExpr::Binary { lhs, rhs, .. }
        | PreHirExpr::Index {
            base: lhs,
            index: rhs,
            ..
        } => contains_choice(lhs) || contains_choice(rhs),
        PreHirExpr::Call { args, .. } => args.iter().any(contains_choice),
        PreHirExpr::Var(_)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::Const(..) => false,
    }
}

/// The variables `stmt` assigns, unless it assigns the result of a call.
fn names_computed_by(stmt: &PreHirStmt) -> Vec<String> {
    let mut names = HashMap::default();
    if !matches!(
        stmt,
        PreHirStmt::Assign {
            rhs: PreHirExpr::Call { target, .. },
            ..
        } if !is_pure_intrinsic_call(target)
    ) {
        collect_stmt_var_defs(stmt, &mut names);
    }
    names.into_keys().map(str::to_string).collect()
}

/// The statements that read a variable that some path to them does not assign:
/// a register always has a value, so the code lost where it comes from. A
/// parameter has one from the start.
fn unassigned_reads<'b>(
    builder: &PreviewBuilder<'_>,
    bodies: &'b LoweredBodies,
    assigned: &HashMap<String, BTreeSet<Point>>,
) -> Vec<&'b PreHirStmt> {
    let none = BTreeSet::new();
    let stands_for_register = |name: &str| {
        builder.lowered_temp_width(name).is_some()
            && !builder.params.values().any(|param| param.name == name)
    };
    let mut without: HashMap<String, BTreeSet<usize>> = HashMap::default();
    let mut unassigned = Vec::new();
    for (block, body) in bodies.iter().enumerate() {
        let mut here: HashMap<&str, usize> = HashMap::default();
        for stmt in body.iter() {
            let mut is_unassigned = false;
            for_each_stmt_read_name(stmt, &mut |name| {
                if is_unassigned || here.contains_key(name) || !stands_for_register(name) {
                    return;
                }
                let points = assigned.get(name).unwrap_or(&none);
                is_unassigned = (without.entry(name.to_string()))
                    .or_insert_with(|| builder.blocks_entered_without(points))
                    .contains(&block);
            });
            if is_unassigned {
                unassigned.push(stmt);
            }
            collect_stmt_var_defs(stmt, &mut here);
        }
    }
    unassigned
}

/// The variables that the result of the call at `address` in `block` is
/// assigned to, by its statement or by one that reads the variable that one
/// assigns.
fn names_of_result<'b>(
    first: &FirstLowering<'b>,
    bodies: &'b LoweredBodies,
    block: usize,
    address: u64,
) -> HashSet<&'b str> {
    let mut results = HashMap::default();
    for stmt in first.statements_at(block, Some(address)) {
        collect_stmt_var_defs(stmt, &mut results);
    }
    let mut names = results.clone();
    for stmt in bodies.iter().flat_map(|body| body.iter()) {
        if results.keys().any(|name| stmt_reads_var(stmt, name)) {
            collect_stmt_var_defs(stmt, &mut names);
        }
    }
    names.into_keys().collect()
}

/// Where the statements assign each variable, by the instruction they come
/// from. The result of a supervisor call is assigned at the call operation: its
/// instruction writes other registers first. A statement of no instruction
/// stands at the head of its block, at the end, or after the one before it.
pub(super) fn assignments(
    builder: &PreviewBuilder<'_>,
    bodies: &LoweredBodies,
) -> HashMap<String, BTreeSet<Point>> {
    let mut assigned: HashMap<String, BTreeSet<Point>> = HashMap::default();
    for (block, body) in bodies.iter().enumerate() {
        let ops = &builder.pcode.blocks[block].ops;
        let mut places: HashMap<u64, usize> = HashMap::default();
        let mut calls: HashMap<u64, usize> = HashMap::default();
        for (at, op) in ops.iter().enumerate() {
            places.entry(op.address).or_insert(at_op(at));
            if builder.supervisor_userop(op).is_some() {
                calls.insert(op.address, at_op(at));
            }
        }
        let place = |stmt: &PreHirStmt| {
            let address = stmt.origin().address()?;
            let call = match stmt {
                PreHirStmt::Assign {
                    rhs: PreHirExpr::Call { .. },
                    ..
                } => calls.get(&address),
                _ => None,
            };
            Some(call.or_else(|| places.get(&address)).copied())
        };
        let last = body.iter().rposition(|stmt| place(stmt).is_some());
        let mut previous = HEAD;
        for (at, stmt) in body.iter().enumerate() {
            let mut points = Vec::new();
            match place(stmt) {
                Some(Some(place)) => {
                    previous = place;
                    points.push(place);
                }
                // An instruction of another block.
                Some(None) => points.extend(1..=at_op(ops.len())),
                None => {
                    points.push(previous);
                    if last.is_none_or(|last| at > last) {
                        points.push(at_op(ops.len()));
                    }
                }
            }
            let mut names = HashMap::default();
            collect_stmt_var_defs(stmt, &mut names);
            for name in names.into_keys() {
                let known = assigned.entry(name.to_string()).or_default();
                known.extend(points.iter().map(|&point| (block, point)));
            }
        }
    }
    assigned
}
