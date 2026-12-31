//! What a supervisor call hands to the kernel.
//!
//! `syscall` lifts to a user operation that names none of the registers the
//! kernel reads, so the lowering finds nothing at the call to print, and
//! nothing that keeps a value alive only the call reads:
//!
//! ```c
//! do {
//!     n = syscall();          // syscall(1, 1, buf, len)
//! } while (0 < n && ...);     // buf += n; len -= n; is not in the body
//! ```
//!
//! The function is lowered as if the call read nothing. The arguments are
//! then found from the p-code (`values.rs`): each is an expression that has
//! the register's value at the call, or the marker for one that is not known.
//! Where no variable of the first lowering has the value, a new one follows
//! the register ([`Follower`]): it is assigned right after each write that
//! reaches the call. The function is lowered again with the arguments and
//! those assignments, and the result is kept only if every other statement is
//! the first lowering's. A call can so gain arguments, but never change what
//! the rest of the function says.
use super::calls::call_recovery::{is_argument_definition, overlaps, unrecovered_argument};
use super::split_joins::LoweredBodies;
use super::stale_reads::{
    FirstLowering, NameTrack, Point, PreludeResume, Storage, register_varnode, stmt_address,
    stmt_defines_var,
};
use super::*;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

mod names;
#[cfg(test)]
mod tests;
mod values;

use values::Planner;

/// The blocks a walk back from a read, or on from a write, may visit.
const MAX_BLOCKS: usize = 256;

/// The writes a register can have its value from at some point, by block and
/// operation, and whether it can also be as the function was entered with it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Reach {
    writes: BTreeSet<Point>,
    entry: bool,
    /// The operations that may have been the last to touch it and left it
    /// without a value of its own: a call clobbered it, or only some of its
    /// bytes were written.
    lost: BTreeSet<Point>,
}

impl Reach {
    /// The write that is the only origin of the value.
    fn only_write(&self) -> Option<Point> {
        match (self.writes.len(), self.entry) {
            (1, false) => self.writes.first().copied(),
            _ => None,
        }
    }
}

/// The registers one call is given, in order. The first `loaded` are its
/// arguments; the rest were written, but maybe not for the call.
struct SupervisorArguments {
    registers: Vec<Varnode>,
    loaded: usize,
}

/// Where in its block a follower is assigned.
#[derive(Debug, Clone, PartialEq, Eq)]
enum FollowPlace {
    /// Before the block's first statement: what the function was entered with.
    Start,
    /// Before the first statement of the instruction at this address: the
    /// value is an expression of what the instruction finds.
    Before(u64),
    /// After the last statement of the instruction at this address that
    /// assigns this variable.
    After(u64, String),
    /// By the call at this address itself, which had this type.
    Result(u64, NirType),
}

#[derive(Debug, Clone)]
struct FollowerCopy {
    block: usize,
    place: FollowPlace,
    value: PreHirExpr,
}

/// A new variable that has the value of one register behind every write in
/// `writes`, until the next write that is not one of them.
#[derive(Debug, Clone)]
struct Follower {
    binding: PreHirBinding,
    writes: BTreeSet<Point>,
    /// It starts out with what the function was entered with.
    entry: bool,
    copies: Vec<FollowerCopy>,
}

/// What the supervisor calls of a function are given in a rebuild.
#[derive(Debug, Clone, Default)]
pub(super) struct SupervisorCallPlan {
    /// The arguments of the calls, by block and instruction address.
    arguments: BTreeMap<(usize, u64), Vec<PreHirExpr>>,
    followers: BTreeMap<Storage, Follower>,
}

impl SupervisorCallPlan {
    fn follows_with(&self, name: &str) -> bool {
        (self.followers.values()).any(|follower| follower.binding.name == name)
    }

    /// Give the calls of `block` their arguments and add the assignments of
    /// the followers. The statements lowered from the block's operations
    /// `ops` begin at `from`.
    fn apply(&self, block: usize, ops: &[PcodeOp], from: usize, body: &mut Vec<PreHirStmt>) {
        for (&(_, address), arguments) in self.arguments.range((block, 0)..=(block, u64::MAX)) {
            if let Some(args) = (body[from..].iter_mut())
                .find_map(|stmt| call_in(stmt, address).map(|(args, _)| args))
            {
                args.clone_from(arguments);
            }
        }
        let place_of = |address: u64| ops.iter().position(|op| op.address == address);
        let mut copies: Vec<(Option<usize>, &Follower, &FollowerCopy)> = (self.followers.values())
            .flat_map(|follower| follower.copies.iter().map(move |copy| (follower, copy)))
            .filter(|(_, copy)| copy.block == block)
            .map(|(follower, copy)| (place_of(copy.address()), follower, copy))
            .collect();
        copies.sort_by_key(|&(place, ..)| place);
        for (place, follower, copy) in in_reading_order(copies) {
            let name = &follower.binding.name;
            let assign = |value: &PreHirExpr| PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var(name.clone()),
                rhs: value.clone(),
            };
            match &copy.place {
                FollowPlace::Start => body.insert(0, assign(&copy.value)),
                FollowPlace::Before(_) => {
                    let later = body[from..].iter().position(|stmt| {
                        stmt.origin()
                            .address()
                            .is_some_and(|address| place_of(address) >= place)
                    });
                    body.insert(
                        later.map_or(body.len(), |at| from + at),
                        assign(&copy.value),
                    );
                }
                FollowPlace::After(address, written) => {
                    let at = body.iter().rposition(|stmt| {
                        stmt_address(stmt) == Some(*address) && stmt_defines_var(stmt, written)
                    });
                    // Without its place nothing assigns the follower, and the
                    // comparison with the first lowering drops the rebuild.
                    if let Some(at) = at {
                        body.insert(at + 1, assign(&copy.value));
                    }
                }
                FollowPlace::Result(address, _) => {
                    take_result(body, *address, &follower.binding, &copy.value);
                }
            }
        }
    }

    /// The statements of `body` without what [`Self::apply`] does, and how
    /// many of its arguments and assignments were there.
    fn undo(&self, block: usize, body: &[PreHirStmt]) -> (Vec<PreHirStmt>, usize) {
        let mut undone = Vec::with_capacity(body.len());
        let mut found = 0;
        let mut stmts = body.iter().cloned().peekable();
        while let Some(mut stmt) = stmts.next() {
            if let Some(address) = stmt_address(&stmt)
                && self.arguments.contains_key(&(block, address))
                && let Some((args, _)) = call_in(&mut stmt, address)
            {
                args.clear();
                found += 1;
            }
            let follower = match &stmt {
                PreHirStmt::Assign {
                    lhs: PreHirLValue::Var(name),
                    ..
                } if self.follows_with(name) => name.clone(),
                _ => {
                    undone.push(stmt);
                    continue;
                }
            };
            found += 1;
            let Some(address) = stmt_address(&stmt) else {
                continue;
            };
            // The follower took the call's result: the variable that had it
            // is assigned from the follower next.
            if let Some((_, ty)) = call_in(&mut stmt, address)
                && let Some(before) = self.type_before(block, address)
            {
                ty.clone_from(before);
            }
            let PreHirStmt::Assign { rhs, origin, .. } = stmt else {
                continue;
            };
            let takes_over = matches!(stmts.peek(), Some(PreHirStmt::Assign { rhs, origin: at, .. })
                if at.address() == origin.address() && variable_read(rhs) == Some(&follower));
            undone.push(match stmts.next_if(|_| takes_over) {
                Some(PreHirStmt::Assign { lhs, .. }) => PreHirStmt::Assign { lhs, rhs, origin },
                _ => PreHirStmt::Expr(rhs, origin),
            });
        }
        (undone, found)
    }

    /// The type of the call at `address` before a follower took its result.
    fn type_before(&self, block: usize, address: u64) -> Option<&NirType> {
        let mut copies = self
            .followers
            .values()
            .flat_map(|follower| &follower.copies);
        copies.find_map(|copy| match &copy.place {
            FollowPlace::Result(at, ty) if copy.block == block && *at == address => Some(ty),
            _ => None,
        })
    }

    /// The blocks whose assignments of a follower are not in `body`.
    fn blocks_left_out(&self, body: &[PreHirStmt]) -> BTreeSet<usize> {
        let mut assigned = Vec::new();
        assigned_values(body, &mut assigned);
        let is_stated = |follower: &Follower, copy: &FollowerCopy| {
            let mut values = (assigned.iter())
                .filter(|(name, _)| *name == follower.binding.name)
                .map(|(_, value)| *value);
            match copy.place {
                FollowPlace::Result(..) => {
                    values.any(|value| matches!(value, PreHirExpr::Call { .. }))
                }
                _ => values.any(|value| *value == copy.value),
            }
        };
        (self.followers.values())
            .flat_map(|follower| follower.copies.iter().map(move |copy| (follower, copy)))
            .filter(|(follower, copy)| !is_stated(follower, copy))
            .map(|(_, copy)| copy.block)
            .collect()
    }

    /// How many arguments and assignments the plan has in `block`.
    fn count(&self, block: usize) -> usize {
        let copies = (self.followers.values())
            .flat_map(|follower| &follower.copies)
            .filter(|copy| copy.block == block);
        (self.arguments.range((block, 0)..=(block, u64::MAX))).count() + copies.count()
    }
}

impl FollowerCopy {
    /// The instruction the copy belongs to; the start of the function has
    /// none.
    fn address(&self) -> u64 {
        match self.place {
            FollowPlace::Start => u64::MAX,
            FollowPlace::Before(address)
            | FollowPlace::After(address, _)
            | FollowPlace::Result(address, _) => address,
        }
    }
}

/// Order the copies that stand ahead of one instruction so that none assigns
/// a follower another one still reads. The planner refuses a cycle.
fn in_reading_order<'c>(
    copies: Vec<(Option<usize>, &'c Follower, &'c FollowerCopy)>,
) -> Vec<(Option<usize>, &'c Follower, &'c FollowerCopy)> {
    let mut ordered = Vec::with_capacity(copies.len());
    let mut pending = copies;
    while !pending.is_empty() {
        let first = pending[0].0;
        let group = pending.iter().take_while(|copy| copy.0 == first).count();
        let next = (0..group)
            .find(|&at| !is_read_by_another(&pending[..group], at))
            .unwrap_or(0);
        ordered.push(pending.remove(next));
    }
    ordered
}

/// Whether the follower the copy at `at` assigns is read by another copy.
fn is_read_by_another(copies: &[(Option<usize>, &Follower, &FollowerCopy)], at: usize) -> bool {
    let assigned = &copies[at].1.binding.name;
    (copies.iter().enumerate()).any(|(other, (_, _, copy))| {
        other != at
            && fission_midend_structuring::guarded_tail_pure::expr_contains_var(
                &copy.value,
                assigned,
            )
    })
}

/// The variable `expr` is a view of.
fn variable_read(expr: &PreHirExpr) -> Option<&String> {
    match expr {
        PreHirExpr::Var(name) => Some(name),
        PreHirExpr::Cast { expr, .. } => variable_read(expr),
        _ => None,
    }
}

/// The arguments and the type of the call the statement at `address` is.
fn call_in(stmt: &mut PreHirStmt, address: u64) -> Option<(&mut Vec<PreHirExpr>, &mut NirType)> {
    if stmt_address(stmt) != Some(address) {
        return None;
    }
    let (PreHirStmt::Assign { rhs: call, .. } | PreHirStmt::Expr(call, _)) = stmt else {
        return None;
    };
    match call {
        PreHirExpr::Call { args, ty, .. } => Some((args, ty)),
        _ => None,
    }
}

/// Have the call at `address` assign `follower`, and the variable it assigned
/// take `value`, its view of the follower.
fn take_result(
    body: &mut Vec<PreHirStmt>,
    address: u64,
    follower: &PreHirBinding,
    value: &PreHirExpr,
) {
    let Some(at) = (body.iter_mut()).position(|stmt| call_in(stmt, address).is_some()) else {
        return;
    };
    if let Some((_, ty)) = call_in(&mut body[at], address) {
        *ty = follower.ty.clone();
    }
    let result = PreHirLValue::Var(follower.name.clone());
    let (lhs, rhs, origin) = match body.remove(at) {
        PreHirStmt::Assign { lhs, rhs, origin } => (Some(lhs), rhs, origin),
        PreHirStmt::Expr(rhs, origin) => (None, rhs, origin),
        other => return body.insert(at, other),
    };
    body.insert(
        at,
        PreHirStmt::Assign {
            origin,
            lhs: result,
            rhs,
        },
    );
    if let Some(lhs) = lhs {
        body.insert(
            at + 1,
            PreHirStmt::Assign {
                origin,
                lhs,
                rhs: value.clone(),
            },
        );
    }
}

/// The values `stmts` assign to variables, with the arms of a choice apart.
fn assigned_values<'s>(stmts: &'s [PreHirStmt], out: &mut Vec<(&'s str, &'s PreHirExpr)>) {
    fn arms<'s>(name: &'s str, value: &'s PreHirExpr, out: &mut Vec<(&'s str, &'s PreHirExpr)>) {
        out.push((name, value));
        if let PreHirExpr::Select {
            then_expr,
            else_expr,
            ..
        } = value
        {
            arms(name, then_expr, out);
            arms(name, else_expr, out);
        }
    }
    for stmt in stmts {
        match stmt {
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                rhs,
                ..
            } => arms(name, rhs, out),
            PreHirStmt::Block(body)
            | PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. } => assigned_values(body, out),
            PreHirStmt::For {
                init, update, body, ..
            } => {
                for stmt in init.iter().chain(update) {
                    assigned_values(std::slice::from_ref(&**stmt), out);
                }
                assigned_values(body, out);
            }
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                assigned_values(then_body, out);
                assigned_values(else_body, out);
            }
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    assigned_values(&case.body, out);
                }
                assigned_values(default, out);
            }
            _ => {}
        }
    }
}

impl<'a> PreviewBuilder<'a> {
    /// The supervisor calls whose registers are known.
    fn supervisor_calls(&self) -> Vec<Point> {
        let blocks = self.pcode.blocks.iter().enumerate();
        blocks
            .flat_map(|(block, lifted)| {
                let ops = lifted.ops.iter().enumerate();
                ops.filter(|(_, op)| {
                    self.supervisor_userop(op).is_some_and(|userop| {
                        !(self.register_namer())
                            .supervisor_call_argument_registers(userop)
                            .is_empty()
                    })
                })
                .map(move |(op_idx, _)| (block, op_idx))
            })
            .collect()
    }

    /// Whether the function makes a supervisor call this module can give
    /// arguments.
    pub(super) fn enters_the_kernel(&self) -> bool {
        !self.supervisor_calls().is_empty()
    }

    /// Note that the kernel reads all of the parameters that reach a supervisor
    /// call. No operation of the function reads them there, so nothing else
    /// keeps `int` from cutting a pointer in half.
    pub(super) fn widen_supervisor_call_parameters(&mut self) {
        for (slot, register) in self.supervisor_call_parameters() {
            self.record_register_param_width_evidence(slot, register.size.saturating_mul(8));
        }
    }

    /// The parameters whose value on entry reaches a supervisor call, by slot.
    fn supervisor_call_parameters(&self) -> BTreeMap<usize, Varnode> {
        let calls = self.supervisor_calls();
        match calls.is_empty() {
            true => BTreeMap::new(),
            false => Planner::new(self, None).parameters_of(&calls),
        }
    }

    /// The user operation `op` enters the kernel by.
    fn supervisor_userop(&self, op: &PcodeOp) -> Option<&'a str> {
        if !super::init::op_is_supervisor_call(self.options, op) {
            return None;
        }
        let index = super::expr::callother_index(op.inputs.first()?)?;
        self.options
            .userops
            .get(&u32::try_from(index).ok()?)
            .map(String::as_str)
    }

    /// The registers the supervisor call at `call` is given.
    ///
    /// Arguments take registers in order, so every register below one that was
    /// loaded for the call is an argument too, known or not: `mov r10, rcx;
    /// mov eax, 9; syscall` passes the first three parameters on untouched,
    /// while `mov eax, 39; syscall` says nothing about them. Above it, the
    /// registers count that were written on every path, up to the first that
    /// was not.
    fn supervisor_call_arguments(&self, call: Point) -> SupervisorArguments {
        let userop = self.supervisor_userop(&self.pcode.blocks[call.0].ops[call.1]);
        let table = userop.map_or_else(Vec::new, |userop| {
            (self.register_namer()).supervisor_call_argument_registers(userop)
        });
        let held: Vec<(Varnode, Reach)> = table
            .into_iter()
            .map_while(|register| {
                let reach = self.register_origins(&register, call)?;
                Some((register, reach))
            })
            .collect();
        let is_loaded = |(register, reach): &(Varnode, Reach)| {
            (reach.writes.iter().chain(&reach.lost))
                .any(|&write| self.write_is_read_by_no_operation(register, write))
        };
        let loaded = held.iter().rposition(is_loaded).map_or(0, |top| top + 1);
        let written = held[loaded..]
            .iter()
            .take_while(|(_, reach)| !reach.writes.is_empty() && reach.lost.is_empty())
            .count();
        let registers = held.into_iter().map(|(register, _)| register);
        SupervisorArguments {
            registers: registers.take(loaded + written).collect(),
            loaded,
        }
    }

    /// The slot of the parameter `register` carries into the function.
    fn incoming_parameter_slot(&self, register: &Varnode) -> Option<usize> {
        let slot = self.abi_state().param_slot_for_varnode(register)?;
        (!self.suppress_entry_register_params
            && self
                .declared_variadic_fixed_arity
                .is_none_or(|fixed| slot < fixed))
        .then_some(slot)
    }

    /// Whether `name` is the one of the parameter that comes in `register`.
    fn names_parameter_in(&self, name: &str, register: &Varnode) -> bool {
        let slot = self.incoming_parameter_slot(register);
        slot.is_some_and(|slot| self.abi_state().param_name(slot) == name)
    }

    /// Follow `name` for `register`. A parameter is known to the first lowering
    /// only if it read one, but has its value from the start all the same.
    fn track_for_supervisor_call<'t>(
        &'t self,
        name: &String,
        register: &Varnode,
        first: &'t FirstLowering<'_>,
    ) -> Option<NameTrack<'t>> {
        let storage = (register.space_id, register.offset, register.size);
        let mut track = self.track_of(name, storage, first)?;
        track.on_entry |= self.names_parameter_in(name, register);
        Some(track)
    }

    /// Where `register` can have its value from when the operation at `at`
    /// runs. `None` when some path may leave it without one that is known.
    fn register_reach(&self, register: &Varnode, at: Point) -> Option<Reach> {
        (self.register_origins(register, at)).filter(|reach| reach.lost.is_empty())
    }

    /// The blocks control can enter before any of `points` ran.
    fn blocks_entered_without(&self, points: &BTreeSet<Point>) -> BTreeSet<usize> {
        let mut without = BTreeSet::from([0]);
        let mut pending = vec![0];
        while let Some(block) = pending.pop() {
            if (points.range((block, 0)..=(block, usize::MAX)))
                .next()
                .is_some()
            {
                continue;
            }
            for &successor in &self.heritage_successors[block] {
                if without.insert(successor) {
                    pending.push(successor);
                }
            }
        }
        without
    }

    /// The operations that can have been the last to touch `register` when the
    /// one at `at` runs. `None` when they cannot be listed.
    ///
    /// A write the instruction guards is the last one: it replaces the value
    /// or keeps it.
    fn register_origins(&self, register: &Varnode, at: Point) -> Option<Reach> {
        let mut reach = Reach::default();
        let mut seen = BTreeSet::new();
        let mut pending = vec![at];
        while let Some((block, end)) = pending.pop() {
            let ops = &self.pcode.blocks[block].ops;
            let mut before = ops[..end.min(ops.len())].iter().enumerate().rev();
            let is_last = before.find_map(|(op_idx, op)| {
                let origins = if self.replaces_register(op, register) {
                    &mut reach.writes
                } else if self.loses_register(op, register) {
                    &mut reach.lost
                } else {
                    return None;
                };
                origins.insert((block, op_idx));
                Some(())
            });
            if is_last.is_some() {
                continue;
            }
            let preds = self.heritage_predecessors.get(block)?;
            if block == 0 {
                reach.entry = true;
            } else if preds.is_empty() {
                return None;
            }
            pending.extend(
                (preds.iter())
                    .filter(|&&pred| seen.insert(pred))
                    .map(|&pred| (pred, usize::MAX)),
            );
            if seen.len() > MAX_BLOCKS {
                return None;
            }
        }
        Some(reach)
    }

    /// Whether `op` writes all of `register`, or is a call that leaves its
    /// result there.
    fn replaces_register(&self, op: &PcodeOp, register: &Varnode) -> bool {
        match &op.output {
            Some(output) => {
                output.space_id == register.space_id
                    && output.offset == register.offset
                    && (output.size == register.size
                        || (output.size > register.size && !self.options.is_big_endian))
            }
            None => self.returns_in_register(op, register),
        }
    }

    /// Whether `op` is a call whose result `register` holds.
    fn returns_in_register(&self, op: &PcodeOp, register: &Varnode) -> bool {
        let is_call = matches!(op.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd)
            || self.supervisor_userop(op).is_some();
        is_call
            && op.output.is_none()
            && self
                .register_namer()
                .return_registers()
                .first()
                .is_some_and(|result| {
                    result.offset == register.offset && register.size <= result.size
                })
    }

    /// Whether `op` leaves `register` without the value it held: a call, a
    /// supervisor call that does not hand this register back, or a write of
    /// some of its bytes.
    fn loses_register(&self, op: &PcodeOp, register: &Varnode) -> bool {
        if (op.output.as_ref()).is_some_and(|output| overlaps(output, register)) {
            return true;
        }
        self.kernel_changes_register(op, register)
            .unwrap_or_else(|| self.call_clobbers_register_varnode(register, op))
    }

    /// Whether the supervisor call `op` hands `register` back with another
    /// value. `None` for any other operation, and where the registers the
    /// kernel does not hand back are not known.
    pub(super) fn kernel_changes_register(&self, op: &PcodeOp, register: &Varnode) -> Option<bool> {
        let userop = self.supervisor_userop(op)?;
        let clobbered = (self.register_namer()).supervisor_call_clobbered_registers(userop);
        (!clobbered.is_empty()).then(|| clobbered.iter().any(|lost| overlaps(lost, register)))
    }

    /// Whether the register was loaded for a call: the write puts a value
    /// there that nothing else in the function reads.
    ///
    /// A call the value reaches might read it, so it counts as a read, and so
    /// does leaving the function other than by returning.
    fn write_is_read_by_no_operation(&self, register: &Varnode, write: Point) -> bool {
        let writer = &self.pcode.blocks[write.0].ops;
        if writer[write.1].output.is_none() || !is_argument_definition(writer, write.1) {
            return false;
        }
        let address = writer[write.1].address;
        let mut seen = BTreeSet::new();
        let mut pending = vec![(write.0, write.1 + 1)];
        while let Some((block, start)) = pending.pop() {
            let ops = &self.pcode.blocks[block].ops;
            let mut replaced = false;
            for op in &ops[start..] {
                // A write's own instruction reads it back to set flags.
                if matches!(op.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd)
                    || (op.address != address
                        && op.inputs.iter().any(|read| overlaps(read, register)))
                {
                    return false;
                }
                if op.output.as_ref().is_some_and(|output| {
                    output.size >= register.size && overlaps(output, register)
                }) {
                    replaced = true;
                    break;
                }
            }
            if replaced {
                continue;
            }
            let successors = (self.heritage_successors.get(block)).map_or(&[][..], Vec::as_slice);
            if successors.is_empty() && ops.last().is_none_or(|op| op.opcode != PcodeOpcode::Return)
            {
                return false;
            }
            for &successor in successors {
                if seen.insert(successor) {
                    pending.push((successor, 0));
                }
            }
            if seen.len() > MAX_BLOCKS {
                return false;
            }
        }
        true
    }

    /// Add what a rebuild planned in `block` to its statements; those of its
    /// operations begin at `from`.
    pub(super) fn apply_supervisor_call_plan(
        &self,
        block: usize,
        from: usize,
        body: &mut Vec<PreHirStmt>,
    ) {
        if let Some(plan) = &self.join_web.supervisor_calls {
            plan.apply(block, &self.pcode.blocks[block].ops, from, body);
        }
    }

    /// Lower the function again with the arguments of its supervisor calls,
    /// and return the result if it is `self`, the first lowering, but for
    /// those. The caller owns the per-thread wave counters.
    pub(super) fn rebuild_with_supervisor_call_arguments(
        &self,
        address: u64,
        resume: &PreludeResume<'a>,
    ) -> Option<(PreviewBuilder<'a>, PreHirFunction)> {
        let name = self.current_function_name.as_deref()?;
        let bodies = self.lowered_bodies()?;
        let first = FirstLowering::new(self, &bodies);
        let calls = self.supervisor_calls();
        let parameters = self.supervisor_call_parameters();
        // Structuring can leave a block out, and a follower's assignment with
        // it. Such a follower is given up.
        let mut left_out = BTreeSet::new();
        for _ in 0..2 {
            let plan =
                Planner::new(self, Some((&first, &bodies, &left_out, &parameters))).plan(&calls);
            if plan.arguments.is_empty() {
                return None;
            }
            if join_web::join_web_diag_enabled() {
                eprintln!("[JOINWEB] supervisor-calls fn=0x{address:x} plan={plan:?}");
            }
            let mut fresh = resume.copy().resume();
            fresh.join_web.seed = self.join_web.seed.clone();
            fresh.join_web.edge_copies = Rc::clone(&self.join_web.edge_copies);
            if let Some(repairs) = &self.join_web.stale_reads {
                fresh.plan_stale_read_carriers(Rc::clone(repairs));
            }
            for (storage, follower) in &plan.followers {
                let binding = follower.binding.clone();
                fresh.record_register_origin(&binding.name, storage.1, storage.2);
                fresh.temps.insert(binding.name.clone(), binding);
            }
            // The prelude can have lowered a block already, without the plan.
            (fresh.lowered_block_stmts_cache).retain(|&block, _| plan.count(block) == 0);
            let plan = Rc::new(plan);
            fresh.join_web.supervisor_calls = Some(Rc::clone(&plan));
            let mut second = fresh.build_hir_after_prelude(name, address).ok()?;
            if !fresh.is_lowering_but_for_plan(&bodies, &plan) {
                break;
            }
            let missing = plan.blocks_left_out(&second.body);
            if missing.is_empty() {
                // Only now, for a parameter that is known to the lowering is
                // one it reads: the body would come out another.
                for (&slot, register) in &parameters {
                    fresh.ensure_register_param_binding(register, slot);
                }
                second.params = fresh.params.values().cloned().collect();
                return Some((fresh, second));
            }
            left_out.extend(missing);
        }
        if join_web::join_web_diag_enabled() {
            eprintln!("[JOINWEB] supervisor-calls-discarded fn=0x{address:x}");
        }
        None
    }

    /// Whether this builder lowered every block to `first` and `plan`.
    fn is_lowering_but_for_plan(&self, first: &LoweredBodies, plan: &SupervisorCallPlan) -> bool {
        let Some(bodies) = self.lowered_bodies() else {
            return false;
        };
        (first.iter().zip(&bodies).enumerate()).all(|(block, (first, second))| {
            let (undone, found) = plan.undo(block, second);
            found == plan.count(block) && undone == **first
        })
    }
}
