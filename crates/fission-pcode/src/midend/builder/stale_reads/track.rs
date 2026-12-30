//! Where a name has the value of a register.
//!
//! What does not depend on the read asked about is looked up in the function
//! once: the statements by instruction and by the variable they assign
//! ([`FirstLowering`]), and the writes of each register ([`RegisterWrites`]).
//! Following a name then costs its own assignments and the edges of the graph.
use super::*;
use fission_midend_structuring::guarded_tail_pure::collect_stmt_var_defs;
use std::cell::{OnceCell, RefCell};

/// The first lowering, indexed.
pub(super) struct FirstLowering<'b> {
    bodies: &'b LoweredBodies,
    /// Of each block, the address of every statement and its place, sorted.
    by_address: Vec<Vec<(Option<u64>, usize)>>,
    /// Of each block, the address of every operation and its place, sorted.
    ops_by_address: Vec<Vec<(u64, usize)>>,
    /// The block and place of every statement that assigns a variable.
    assigning: HashMap<&'b str, Vec<Point>>,
    writes: RefCell<HashMap<Storage, Rc<RegisterWrites>>>,
    leaving: Box<dyn Fn(usize, &str) -> bool + 'b>,
}

/// Of each block, the operations that may write a register, each with whether
/// it leaves the register as it was.
pub(super) struct RegisterWrites(Vec<Vec<(usize, bool)>>);

/// What a name goes through, block by block.
pub(super) struct NameTrack<'t> {
    pub(super) writes: Rc<RegisterWrites>,
    /// Where it gets or loses the value of the register, in order, in the
    /// blocks that assign it. In any other block every write is a loss.
    effects: BTreeMap<usize, Vec<(usize, bool)>>,
    /// Where it is assigned.
    pub(super) assigned: BTreeSet<Point>,
    /// The blocks every path enters with the name having the value.
    entering: OnceCell<Vec<bool>>,
    successors: &'t [Vec<usize>],
    predecessors: &'t [Vec<usize>],
    /// Whether it has the value when the function begins.
    on_entry: bool,
}

/// What an operation's statement does to a name.
#[derive(PartialEq)]
enum Assignment {
    None,
    /// It is what the operation writes.
    Write,
    /// It widens the name in place.
    Unchanged,
    /// It gets a value the instruction wrote under another name.
    Copy,
}

/// The part of `sorted` with this key.
fn at_key<K: Ord + Copy>(sorted: &[(K, usize)], key: K) -> &[(K, usize)] {
    let from = sorted.partition_point(|(other, _)| *other < key);
    let len = sorted[from..].partition_point(|(other, _)| *other == key);
    &sorted[from..from + len]
}

impl<'b> FirstLowering<'b> {
    pub(super) fn new<'a>(builder: &'b PreviewBuilder<'a>, bodies: &'b LoweredBodies) -> Self {
        let mut assigning: HashMap<&'b str, Vec<Point>> = HashMap::default();
        let mut by_address = Vec::with_capacity(bodies.len());
        for (block, body) in bodies.iter().enumerate() {
            let mut addresses = Vec::with_capacity(body.len());
            for (at, stmt) in body.iter().enumerate() {
                addresses.push((stmt_address(stmt), at));
                let mut names = HashMap::default();
                collect_stmt_var_defs(stmt, &mut names);
                for name in names.into_keys() {
                    assigning.entry(name).or_default().push((block, at));
                }
            }
            addresses.sort_unstable();
            by_address.push(addresses);
        }
        let ops_by_address = (builder.pcode.blocks.iter())
            .map(|block| {
                let ops = block.ops.iter().enumerate();
                let mut ops: Vec<_> = ops.map(|(at, op)| (op.address, at)).collect();
                ops.sort_unstable();
                ops
            })
            .collect();
        let (all, nothing) = (OnceCell::new(), OnceCell::new());
        let leaving = move |block: usize, name: &str| {
            let is_dropped = returns(&builder.pcode.blocks[block])
                && *nothing.get_or_init(|| builder.returns_nothing());
            let all = || all.get_or_init(|| builder.reads_leaving_blocks()).as_ref();
            // One that does not lower is not known to be without the name.
            !is_dropped
                && all()
                    .is_none_or(|all| (all[block].iter()).any(|read| expr_contains_var(read, name)))
        };
        Self {
            bodies,
            by_address,
            ops_by_address,
            assigning,
            writes: RefCell::default(),
            leaving: Box::new(leaving),
        }
    }

    /// The statements of `block` lowered from the instruction at `address`, or
    /// from none.
    pub(super) fn statements_at(
        &self,
        block: usize,
        address: Option<u64>,
    ) -> impl DoubleEndedIterator<Item = &'b PreHirStmt> + '_ {
        let body = &self.bodies[block];
        at_key(&self.by_address[block], address)
            .iter()
            .map(|&(_, at)| &body[at])
    }

    /// Whether what leaves `block` reads `name`, and counts.
    pub(super) fn leaving_reads(&self, block: usize, name: &str) -> bool {
        (self.leaving)(block, name)
    }

    pub(super) fn writes_of(
        &self,
        builder: &PreviewBuilder<'_>,
        storage: Storage,
    ) -> Rc<RegisterWrites> {
        let mut known = self.writes.borrow_mut();
        let writes = known
            .entry(storage)
            .or_insert_with(|| Rc::new(builder.register_writes(&register_varnode(storage))));
        Rc::clone(writes)
    }
}

impl RegisterWrites {
    /// The last write in `block` ahead of operation `op`.
    pub(super) fn last_before(&self, block: usize, op: usize) -> Option<usize> {
        let writes = &self.0[block];
        let ahead = writes.partition_point(|(write, _)| *write < op);
        Some(writes[..ahead].last()?.0)
    }
}

impl NameTrack<'_> {
    /// Whether an operation gives the name the register's value.
    pub(super) fn ever_has_value(&self) -> bool {
        (self.effects.values().flatten()).any(|&(_, has_value)| has_value)
    }

    pub(super) fn has_value_at(&self, (block, at): Point) -> bool {
        self.value_from_within(block, at)
            .unwrap_or_else(|| self.entering.get_or_init(|| self.enter_blocks())[block])
    }

    /// The last effect of `block` ahead of `at`.
    fn value_from_within(&self, block: usize, at: usize) -> Option<bool> {
        match self.effects.get(&block) {
            Some(effects) => {
                let before = effects.iter().rev().find(|(by, _)| *by < at);
                before.map(|(_, has_value)| *has_value)
            }
            None => {
                let mut writes = self.writes.0[block].iter();
                writes
                    .any(|&(op_idx, is_unchanged)| !is_unchanged && at_op(op_idx) < at)
                    .then_some(false)
            }
        }
    }

    /// Follow the name along every edge: it has the value at the head of a
    /// block unless some way there lost it.
    fn enter_blocks(&self) -> Vec<bool> {
        let count = self.successors.len();
        let leaves: Vec<Option<bool>> = (0..count)
            .map(|block| self.value_from_within(block, usize::MAX))
            .collect();
        let mut entering = vec![true; count];
        let mut lost: Vec<usize> = (0..count)
            .filter(|&block| match block {
                0 => !self.on_entry,
                _ => self.predecessors[block].is_empty(),
            })
            .collect();
        for block in 0..count {
            if leaves[block] == Some(false) {
                lost.extend(&self.successors[block]);
            }
        }
        while let Some(block) = lost.pop() {
            if std::mem::replace(&mut entering[block], false) && leaves[block].is_none() {
                lost.extend(&self.successors[block]);
            }
        }
        entering
    }
}

impl<'a> PreviewBuilder<'a> {
    fn register_writes(&self, storage: &Varnode) -> RegisterWrites {
        let blocks = self.pcode.blocks.iter().enumerate();
        let writes = blocks.map(|(block_idx, block)| {
            let ops = block.ops.iter().enumerate();
            ops.filter(|(_, op)| self.may_write_storage(op, storage))
                .map(|(op_idx, op)| {
                    let site = LoweringSite { block_idx, op_idx };
                    let is_unchanged =
                        widens_itself(op, storage) && self.writes_all_of_storage(site, storage);
                    (op_idx, is_unchanged)
                })
                .collect()
        });
        RegisterWrites(writes.collect())
    }

    /// Whether the value of every `return` is dropped later on: what the exit
    /// register holds is no result.
    fn returns_nothing(&self) -> bool {
        let hints = (self.type_context).and_then(|context| context.function_hints.as_ref());
        let declared = hints.and_then(|hints| hints.return_type_name.as_deref());
        declared.is_some_and(|name| name.trim() == "void")
            || self.return_register_unwritten_on_a_return_path()
    }

    /// Follow `name` for `storage`. `None` when a statement of no known
    /// operation assigns it.
    pub(super) fn track_of<'t>(
        &'t self,
        name: &String,
        storage: Storage,
        first: &'t FirstLowering<'_>,
    ) -> Option<NameTrack<'t>> {
        let writes = first.writes_of(self, storage);
        let read = register_varnode(storage);
        let mut track = NameTrack {
            writes,
            effects: BTreeMap::new(),
            assigned: BTreeSet::new(),
            entering: OnceCell::new(),
            successors: &self.heritage_successors,
            predecessors: &self.heritage_predecessors,
            on_entry: self.is_param_in(name, &read),
        };
        let assigning = first.assigning.get(name.as_str());
        for stmts in (assigning.map_or(&[][..], Vec::as_slice)).chunk_by(|a, b| a.0 == b.0) {
            self.track_block(name, &read, (first, stmts), &mut track)?;
        }
        Some(track)
    }

    /// Whether `name` is the parameter that comes in the register `storage`.
    pub(in crate::midend::builder) fn is_param_in(&self, name: &str, storage: &Varnode) -> bool {
        let mut named = self.params.iter().filter(|(_, param)| param.name == name);
        named.next().is_some_and(|(index, _)| {
            self.abi_state().param_slot_for_varnode(storage) == Some(*index)
        })
    }

    /// Follow `name` through the block whose statements `stmts` assign it.
    fn track_block(
        &self,
        name: &String,
        storage: &Varnode,
        (first, stmts): (&FirstLowering<'_>, &[Point]),
        track: &mut NameTrack<'_>,
    ) -> Option<()> {
        let block = stmts.first()?.0;
        let mut effects = Vec::new();
        let mut ops: BTreeSet<usize> = track.writes.0[block].iter().map(|(op, _)| *op).collect();
        for &(_, at) in stmts {
            let Some(address) = stmt_address(&first.bodies[block][at]) else {
                let (point, has_value) = self.unaddressed_assignment(name, storage, block)?;
                track.assigned.insert((block, point));
                effects.push((point, has_value));
                continue;
            };
            let own = at_key(&first.ops_by_address[block], address);
            if own.is_empty() {
                return None;
            }
            ops.extend(own.iter().map(|(_, op_idx)| *op_idx));
        }
        for op_idx in ops {
            let at = at_op(op_idx);
            match self.assignment_by(name, storage, (block, op_idx), first) {
                Assignment::Unchanged => {}
                Assignment::Copy => {
                    track.assigned.insert((block, at));
                    effects.push((at, false));
                }
                assignment => {
                    let is_assigned = assignment == Assignment::Write;
                    if is_assigned {
                        track.assigned.insert((block, at));
                    }
                    let site = LoweringSite {
                        block_idx: block,
                        op_idx,
                    };
                    let effect = self.effect_of(site, storage, is_assigned);
                    effects.extend(effect.map(|has_value| (at, has_value)));
                }
            }
        }
        effects.sort_by_key(|(at, _)| *at);
        track.effects.insert(block, effects);
        Some(())
    }

    /// Where a statement of `block` that no instruction owns assigns `name`,
    /// and whether it is the value of `storage` then: a value a merge chose at
    /// its head, or a copy for a later join at the end (`split_joins.rs`).
    fn unaddressed_assignment(
        &self,
        name: &str,
        storage: &Varnode,
        block: usize,
    ) -> Option<(usize, bool)> {
        let mut copies = self.join_web.edge_copies.iter();
        if copies.any(|copy| copy.block == block && copy.join == *name) {
            return Some((at_op(self.pcode.blocks[block].ops.len()), true));
        }
        let key = (block, VarnodeKey::from(storage));
        let is_named = |bound: Option<&String>| bound.is_some_and(|bound| bound == name);
        if is_named(self.explicit_merge_bindings.get(&key))
            || is_named(self.halved_join_carriers.get(&key))
        {
            return Some((HEAD, true));
        }
        // A parameter beside the halves of a join takes the whole value of
        // the carrier there (`synthesize.rs`).
        let whole = Varnode {
            size: 8,
            ..storage.clone()
        };
        if self
            .halved_join_carriers
            .contains_key(&(block, VarnodeKey::from(&whole)))
            && self.is_param_in(name, &whole)
        {
            return Some((HEAD, true));
        }
        (self.explicit_merge_bindings.iter())
            .any(|((at, _), bound)| *at == block && bound == name)
            .then_some((HEAD, false))
    }

    /// How the operation assigns the name.
    fn assignment_by(
        &self,
        name: &String,
        storage: &Varnode,
        (block_idx, op_idx): (usize, usize),
        first: &FirstLowering<'_>,
    ) -> Assignment {
        let ops = &self.pcode.blocks[block_idx].ops;
        let address = ops[op_idx].address;
        let mut stmts = first.statements_at(block_idx, Some(address));
        let Some(stmt) = stmts.rfind(|stmt| stmt_defines_var(stmt, name)) else {
            return Assignment::None;
        };
        let is_named =
            |op_idx: usize| self.name_of_write(LoweringSite { block_idx, op_idx }) == Some(name);
        if is_named(op_idx) {
            // `x = (u64)x` leaves the name with what it had.
            let is_unchanged = widens_itself(&ops[op_idx], storage)
                && matches!(stmt, PreHirStmt::Assign { rhs, .. } if name_read(rhs) == Some(name));
            return match is_unchanged {
                true => Assignment::Unchanged,
                false => Assignment::Write,
            };
        }
        // The statement may copy what the instruction wrote under another name.
        let same_instruction = at_key(&first.ops_by_address[block_idx], address);
        let is_last = same_instruction.last().is_some_and(|(_, op)| *op == op_idx);
        match is_last && !same_instruction.iter().any(|(_, op)| is_named(*op)) {
            true => Assignment::Copy,
            false => Assignment::None,
        }
    }

    /// What the operation at `site` does to whether a name has the value of
    /// `storage`; `is_assigned` if it was emitted under that name.
    fn effect_of(&self, site: LoweringSite, storage: &Varnode, is_assigned: bool) -> Option<bool> {
        let op = &self.pcode.blocks[site.block_idx].ops[site.op_idx];
        if !self.may_write_storage(op, storage) {
            return is_assigned.then_some(false);
        }
        let is_replaced = self.writes_all_of_storage(site, storage);
        let is_unchanged = is_replaced && !is_assigned && widens_itself(op, storage);
        (!is_unchanged).then_some(is_replaced && is_assigned)
    }
}
