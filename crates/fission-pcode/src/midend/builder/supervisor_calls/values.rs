//! The value of a register at a supervisor call, as an expression.
//!
//! The p-code says what a register is made of; the first lowering says which
//! variables exist. An expression is taken from the first and may read a
//! variable of the second only where that is known to have the value read: a
//! name the register was written under, followed along every path
//! (`stale_reads/track.rs`), the parameter that comes in the register, or a
//! stack slot. An expression is moved from the write that computed it to the
//! call only if nothing it reads changes on the way. A value that merges, or
//! that cannot be moved, is given a follower. What none of these gives is
//! unknown, and nothing is guessed for it.
//!
//! Every expression is worth what its operation was where the instruction of
//! that operation starts ([`Planner::start_of`]): what an instruction reads
//! that it wrote itself is replaced by how it wrote it.
use super::names::{Guard, assignments, guard_of, misread_names, site, start_of_instruction};
use super::*;
use crate::midend::builder::stale_reads::{ReadAt, at_op, low_bytes, widens_itself};
use fission_midend_structuring::guarded_tail_pure::{expr_contains_var, for_each_expr_var_name};
use fission_midend_structuring::structuring_quality::expr_size;

/// The reads one argument may be made of.
const MAX_READS: usize = 400;
/// The nodes of an expression that is written out where it is read.
const MAX_INLINE: usize = 16;
/// The nodes of an expression a follower is assigned.
const MAX_COPIED: usize = 48;

/// Stands for the overflow flag of a subtraction until a comparison takes it.
const SIGNED_BORROW: &str = "__sborrow";
/// Stands for a value that is only looked at for the parameters it reads.
const ANY: &str = "?";

/// An integer expression, worth `size` bytes, and what it depends on.
#[derive(Debug, Clone)]
struct Value {
    expr: PreHirExpr,
    size: u32,
    /// Variables of the first lowering it reads.
    names: BTreeSet<String>,
    /// Registers whose followers it reads.
    follows: BTreeSet<Storage>,
    /// It reads memory.
    reads_memory: bool,
}

/// The first lowering, for a plan that is to be lowered.
struct Lowered<'p, 'a> {
    first: &'p FirstLowering<'p>,
    bodies: &'p LoweredBodies,
    /// Where each variable is assigned, by the start of the instruction.
    assigned: HashMap<String, BTreeSet<Point>>,
    /// The variables that may not have the value the code gives them.
    misread: HashSet<String>,
    /// Blocks that no variable may be assigned in.
    left_out: &'p BTreeSet<usize>,
    /// The parameters that reach the calls, which it may not know.
    parameters: &'p BTreeMap<usize, Varnode>,
    /// A copy of the builder, to spell stack and global memory as it does.
    speller: PreviewBuilder<'a>,
}

/// Plans the arguments of supervisor calls. Without a first lowering it only
/// finds the parameters they are made of.
pub(super) struct Planner<'p, 'a> {
    builder: &'p PreviewBuilder<'a>,
    lowered: Option<Lowered<'p, 'a>>,
    followers: BTreeMap<Storage, Follower>,
    /// The parameters read, by slot, each as wide as it is read.
    parameters: BTreeMap<usize, Varnode>,
    next_id: u32,
    reads_left: usize,
}

impl Value {
    fn plain(expr: PreHirExpr, size: u32) -> Self {
        Self {
            expr,
            size,
            names: BTreeSet::new(),
            follows: BTreeSet::new(),
            reads_memory: false,
        }
    }

    fn constant(value: u64, size: u32) -> Self {
        let value = value & low_mask(size);
        Self::plain(
            PreHirExpr::Const(value as i64, type_from_size(size, false)),
            size,
        )
    }

    fn as_constant(&self) -> Option<u64> {
        match self.expr {
            PreHirExpr::Const(value, _) => Some(value as u64 & low_mask(self.size)),
            _ => None,
        }
    }

    /// The same dependencies for another expression.
    fn with(self, expr: PreHirExpr, size: u32) -> Self {
        Self { expr, size, ..self }
    }

    fn depending_on(mut self, other: &Self) -> Self {
        self.names.extend(other.names.iter().cloned());
        self.follows.extend(other.follows.iter().copied());
        self.reads_memory |= other.reads_memory;
        self
    }

    /// Whether it is a constant or another variable, extended or cut.
    fn is_copy(&self) -> bool {
        let mut expr = &self.expr;
        while let PreHirExpr::Cast { expr: inner, .. } = expr {
            expr = inner;
        }
        self.follows.is_empty() && matches!(expr, PreHirExpr::Const(..) | PreHirExpr::Var(_))
    }

    /// Whether it still holds a flag no comparison took.
    fn is_unfinished(&self) -> bool {
        has_borrow(&self.expr)
    }

    /// The expression, typed as an integer of its size.
    fn view(&self, signed: bool) -> PreHirExpr {
        let ty = type_from_size(self.size, signed);
        match &self.expr {
            PreHirExpr::Const(..) => {
                let value = self.as_constant().unwrap_or_default();
                let value = match signed {
                    true => sign_extended(value, self.size) as i64,
                    false => value as i64,
                };
                PreHirExpr::Const(value, ty)
            }
            PreHirExpr::Cast { ty: known, .. } if *known == ty => self.expr.clone(),
            expr => PreHirExpr::Cast {
                ty,
                expr: Box::new(expr.clone()),
            },
        }
    }

    fn zero_extended(self, size: u32) -> Self {
        if size <= self.size {
            return self.low(size);
        }
        if let Some(value) = self.as_constant() {
            return Self::constant(value, size);
        }
        let expr = match is_condition(&self.expr) {
            true => self.expr.clone(),
            false => self.view(false),
        };
        let ty = type_from_size(size, false);
        self.with(
            PreHirExpr::Cast {
                ty,
                expr: Box::new(expr),
            },
            size,
        )
    }

    fn sign_extended(self, size: u32) -> Self {
        if let Some(value) = self.as_constant() {
            return Self::constant(sign_extended(value, self.size), size);
        }
        let expr = PreHirExpr::Cast {
            ty: type_from_size(size, true),
            expr: Box::new(self.view(true)),
        };
        self.with(expr, size)
    }

    /// The low `size` bytes.
    fn low(self, size: u32) -> Self {
        if size >= self.size {
            return self;
        }
        if let Some(value) = self.as_constant() {
            return Self::constant(value, size);
        }
        // Of a value that was extended from as many bytes, what it was
        // extended from.
        if let PreHirExpr::Cast { expr, .. } = &self.expr
            && let PreHirExpr::Cast { ty, .. } = expr.as_ref()
            && (*ty == type_from_size(size, false) || *ty == type_from_size(size, true))
        {
            let expr = expr.as_ref().clone();
            return self.with(expr, size);
        }
        let expr = PreHirExpr::Cast {
            ty: type_from_size(size, false),
            expr: Box::new(self.expr.clone()),
        };
        self.with(expr, size)
    }

    fn negated_condition(self) -> Self {
        let expr = match self.expr.clone() {
            PreHirExpr::Unary {
                op: PreHirUnaryOp::Not,
                expr,
                ..
            } => *expr,
            expr => PreHirExpr::Unary {
                op: PreHirUnaryOp::Not,
                expr: Box::new(expr),
                ty: NirType::Bool,
            },
        };
        self.with(expr, 1)
    }
}

fn low_mask(size: u32) -> u64 {
    match size {
        0..8 => (1u64 << (size * 8)) - 1,
        _ => u64::MAX,
    }
}

fn sign_extended(value: u64, size: u32) -> u64 {
    let unused = 64 - (size.min(8) * 8).max(1);
    (((value << unused) as i64) >> unused) as u64
}

/// Whether `expr` is a truth value already.
fn is_condition(expr: &PreHirExpr) -> bool {
    matches!(
        expr,
        PreHirExpr::Unary { ty, .. } | PreHirExpr::Binary { ty, .. } if *ty == NirType::Bool
    )
}

fn has_borrow(expr: &PreHirExpr) -> bool {
    let any = |parts: &[&PreHirExpr]| parts.iter().any(|part| has_borrow(part));
    match expr {
        PreHirExpr::Call { target, .. } => target == SIGNED_BORROW,
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::Load { ptr: expr, .. } => has_borrow(expr),
        PreHirExpr::Binary { lhs, rhs, .. } => any(&[lhs, rhs]),
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => any(&[cond, then_expr, else_expr]),
        _ => false,
    }
}

/// What `a - b < 0`, one operand of a comparison, compares as signed numbers
/// when the other operand is the overflow of `a - b`.
fn compared_by_flags(sign: &PreHirExpr, overflow: &PreHirExpr) -> Option<(PreHirExpr, PreHirExpr)> {
    let PreHirExpr::Call { target, args, .. } = overflow else {
        return None;
    };
    let PreHirExpr::Binary {
        op: PreHirBinaryOp::SLt,
        lhs,
        rhs,
        ..
    } = sign
    else {
        return None;
    };
    let (PreHirExpr::Cast { expr, .. }, PreHirExpr::Const(0, _)) = (lhs.as_ref(), rhs.as_ref())
    else {
        return None;
    };
    let PreHirExpr::Binary {
        op: PreHirBinaryOp::Sub,
        lhs,
        rhs,
        ..
    } = expr.as_ref()
    else {
        return None;
    };
    let [a, b] = args.as_slice() else {
        return None;
    };
    let same = |of: &PreHirExpr, viewed: &PreHirExpr| match viewed {
        PreHirExpr::Cast { expr, .. } => of == viewed || of == expr.as_ref(),
        PreHirExpr::Const(value, ty) => {
            matches!(of, PreHirExpr::Const(other, _)
                if nir_bits(ty).is_some_and(|bits| (value ^ other) as u64 & low_mask(bits / 8) == 0))
        }
        _ => of == viewed,
    };
    (target == SIGNED_BORROW && same(lhs, a) && same(rhs, b)).then(|| (a.clone(), b.clone()))
}

fn nir_bits(ty: &NirType) -> Option<u32> {
    match ty {
        NirType::Int { bits, .. } => Some(*bits),
        _ => None,
    }
}

fn condition(op: PreHirBinaryOp, lhs: PreHirExpr, rhs: PreHirExpr) -> PreHirExpr {
    PreHirExpr::Binary {
        op,
        lhs: Box::new(lhs),
        rhs: Box::new(rhs),
        ty: NirType::Bool,
    }
}

/// `opcode` on two constants of `size` bytes, for a result of `out` bytes.
fn fold(opcode: PcodeOpcode, a: u64, b: u64, size: u32, out: u32) -> Option<u64> {
    let value = match opcode {
        PcodeOpcode::IntAdd | PcodeOpcode::PtrSub => a.wrapping_add(b),
        PcodeOpcode::IntSub => a.wrapping_sub(b),
        PcodeOpcode::IntMult => a.wrapping_mul(b),
        PcodeOpcode::IntAnd | PcodeOpcode::BoolAnd => a & b,
        PcodeOpcode::IntOr | PcodeOpcode::BoolOr => a | b,
        PcodeOpcode::IntXor | PcodeOpcode::BoolXor => a ^ b,
        PcodeOpcode::IntLeft if b < u64::from(size) * 8 => a << b,
        PcodeOpcode::IntRight if b < u64::from(size) * 8 => a >> b,
        PcodeOpcode::IntSRight if b < u64::from(size) * 8 => {
            ((sign_extended(a, size) as i64) >> b) as u64
        }
        PcodeOpcode::IntEqual => u64::from(a == b),
        PcodeOpcode::IntNotEqual => u64::from(a != b),
        PcodeOpcode::IntLess => u64::from(a < b),
        PcodeOpcode::IntLessEqual => u64::from(a <= b),
        PcodeOpcode::IntSLess => {
            u64::from((sign_extended(a, size) as i64) < (sign_extended(b, size) as i64))
        }
        PcodeOpcode::IntSLessEqual => {
            u64::from((sign_extended(a, size) as i64) <= (sign_extended(b, size) as i64))
        }
        _ => return None,
    };
    Some(value & low_mask(out))
}

fn storage_of(vn: &Varnode) -> Storage {
    (vn.space_id, vn.offset, vn.size)
}

impl<'p, 'a> Planner<'p, 'a> {
    pub(super) fn new(
        builder: &'p PreviewBuilder<'a>,
        lowered: Option<(
            &'p FirstLowering<'p>,
            &'p LoweredBodies,
            &'p BTreeSet<usize>,
            &'p BTreeMap<usize, Varnode>,
        )>,
    ) -> Self {
        let lowered = lowered.map(|(first, bodies, left_out, parameters)| {
            let assigned = assignments(builder, bodies);
            let mut speller = builder.clone();
            Lowered {
                first,
                bodies,
                misread: misread_names(builder, &mut speller, first, bodies, &assigned),
                assigned,
                left_out,
                parameters,
                speller,
            }
        });
        Self {
            builder,
            lowered,
            followers: BTreeMap::new(),
            parameters: BTreeMap::new(),
            next_id: builder.temp_next_id,
            reads_left: 0,
        }
    }

    /// The parameters whose value on entry reaches one of `calls`.
    pub(super) fn parameters_of(mut self, calls: &[Point]) -> BTreeMap<usize, Varnode> {
        for &call in calls {
            for register in self.builder.supervisor_call_arguments(call).registers {
                self.argument(&register, call);
            }
        }
        self.parameters
    }

    pub(super) fn plan(mut self, calls: &[Point]) -> SupervisorCallPlan {
        let mut arguments = BTreeMap::new();
        for &call in calls {
            let address = self.op(call).address;
            if !self.is_stated(call) {
                continue;
            }
            let given = self.builder.supervisor_call_arguments(call);
            let mut args = Vec::with_capacity(given.registers.len());
            for (index, register) in given.registers.iter().enumerate() {
                match self.argument(register, call) {
                    Some(value) => args.push(self.spelled(value, call)),
                    // Whether the call takes it is not known either.
                    None if index >= given.loaded => break,
                    None => args.push(unrecovered_argument(register.size)),
                }
            }
            if !args.is_empty() {
                arguments.insert((call.0, address), args);
            }
        }
        SupervisorCallPlan {
            arguments,
            followers: self.followers,
        }
    }

    /// The value of `register` at `call`. What was planned for one that turns
    /// out to be unknown is taken back.
    fn argument(&mut self, register: &Varnode, call: Point) -> Option<Value> {
        let followers = self.followers.clone();
        let parameters = self.parameters.clone();
        self.reads_left = MAX_READS;
        let value = self.value_at(register, call).filter(|value| {
            !value.is_unfinished()
                && expr_size(&value.expr) <= MAX_COPIED
                && self.copies_can_be_ordered()
        });
        if value.is_none() {
            self.followers = followers;
            self.parameters = parameters;
        }
        value
    }

    /// `value` as an argument is written.
    fn spelled(&mut self, value: Value, call: Point) -> PreHirExpr {
        let Some(constant) = value.as_constant() else {
            return value.expr;
        };
        let expr = self.spell(call, |speller| {
            let constant = Varnode::constant(constant as i64, value.size);
            speller.lower_varnode(&constant, &mut HashSet::default())
        });
        let expr = expr.unwrap_or(value.expr);
        self.builder.normalize_recovered_call_arg(expr)
    }

    fn op(&self, (block, op_idx): Point) -> &'a PcodeOp {
        &self.builder.pcode.blocks[block].ops[op_idx]
    }

    fn start_of(&self, at: Point) -> Point {
        start_of_instruction(self.builder, at)
    }

    /// Whether the call at `at` is a statement of the first lowering.
    fn is_stated(&self, (block, op_idx): Point) -> bool {
        self.stated_call((block, op_idx)).is_some()
    }

    /// The variable the call at `at` assigns, if its statement assigns one,
    /// and the type of the call.
    fn stated_call(&self, at: Point) -> Option<(Option<&'p String>, &'p NirType)> {
        let bodies = self.lowered.as_ref()?.bodies;
        let address = self.op(at).address;
        let mut stmts = bodies[at.0].iter();
        stmts.find_map(|stmt| {
            if stmt_address(stmt) != Some(address) {
                return None;
            }
            match stmt {
                PreHirStmt::Expr(PreHirExpr::Call { ty, .. }, _) => Some((None, ty)),
                PreHirStmt::Assign {
                    lhs: PreHirLValue::Var(name),
                    rhs: PreHirExpr::Call { ty, .. },
                    ..
                } => Some((Some(name), ty)),
                _ => None,
            }
        })
    }

    /// The value `vn` has when the operation at `at` runs.
    fn value_at(&mut self, vn: &Varnode, at: Point) -> Option<Value> {
        self.reads_left = self.reads_left.checked_sub(1)?;
        if vn.is_constant {
            return Some(Value::constant(vn.constant_val as u64, vn.size));
        }
        let numbering = self.builder.pcode_space_numbering;
        if numbering.is_temporary_space(vn.space_id) {
            let write = self.write_in_instruction(vn, at)?;
            return self.written_value(vn.size, write);
        }
        if !numbering.is_register_space(vn.space_id) {
            return self.global_value(vn, at);
        }
        if (self.builder.register_namer()).is_stack_pointer_varnode(vn) {
            return None;
        }
        // An instruction that writes a part of a register writes the rest
        // too, or keeps it; the whole register is what later ones read.
        let whole = Varnode {
            size: self.builder.options.pointer_size.max(vn.size),
            ..vn.clone()
        };
        if let Some(reach) = self.builder.register_reach(&whole, at) {
            return self.register_value(&whole, vn.size, &reach, at);
        }
        let reach = self.builder.register_reach(vn, at)?;
        self.register_value(vn, vn.size, &reach, at)
    }

    /// The operation of the instruction at `at` that wrote the temporary `vn`.
    fn write_in_instruction(&self, vn: &Varnode, at: Point) -> Option<Point> {
        let (block, start) = self.start_of(at);
        let ops = &self.builder.pcode.blocks[block].ops[start..at.1];
        let write = ops.iter().rposition(|op| {
            op.output
                .as_ref()
                .is_some_and(|output| overlaps(output, vn))
        })?;
        let output = ops[write].output.as_ref()?;
        (output.offset == vn.offset && output.size >= vn.size).then_some((block, start + write))
    }

    /// The low `size` bytes of `register`, which `reach` found to have its
    /// value from there, when the operation at `at` runs.
    fn register_value(
        &mut self,
        register: &Varnode,
        size: u32,
        reach: &Reach,
        at: Point,
    ) -> Option<Value> {
        // The call reads its arguments after what its instruction writes first.
        let start = match self.builder.supervisor_userop(self.op(at)) {
            Some(_) => at,
            None => self.start_of(at),
        };
        if let Some(write) = reach.only_write()
            && write.0 == at.0
            && (start.1..at.1).contains(&write.1)
        {
            return Some(self.written_value(register.size, write)?.low(size));
        }
        let (followers, parameters) = (self.followers.clone(), self.parameters.clone());
        if let Some(write) = reach.only_write()
            && is_conversion(self.op(write).opcode)
            && let Some(value) = self.written_value(register.size, write)
            && value.is_copy()
            && self.keeps_its_value(&value, write, start)
        {
            return Some(value.low(size));
        }
        (self.followers, self.parameters) = (followers, parameters);
        if let Some(value) = self.named_value(register, size, reach, start) {
            return Some(value);
        }
        if let Some(value) = self.followed_value(register, size, reach) {
            return Some(value);
        }
        if reach.writes.is_empty() {
            if let Some(value) = self.entry_value(register, size, Some(start)) {
                return Some(value);
            }
        } else if let Some(write) = reach.only_write() {
            let (followers, parameters) = (self.followers.clone(), self.parameters.clone());
            if let Some(value) = self.written_value(register.size, write)
                && expr_size(&value.expr) <= MAX_INLINE
                && self.keeps_its_value(&value, write, start)
            {
                return Some(value.low(size));
            }
            (self.followers, self.parameters) = (followers, parameters);
        }
        self.follow(register, reach)?;
        self.followed_value(register, size, reach)
    }

    /// The variable the first lowering has for the value of `register` where
    /// the instruction at `start` begins.
    fn named_value(
        &self,
        register: &Varnode,
        size: u32,
        reach: &Reach,
        start: Point,
    ) -> Option<Value> {
        self.lowered.as_ref()?;
        if let Some((name, width)) = self.name_holding(register, reach, start) {
            let expr = low_bytes(&name, width, size);
            return Some(self.reading(name, expr, size));
        }
        // `mov edi, eax` clears the upper half. Its variable may have only
        // the lower one.
        let mut lanes = reach.writes.iter().map(|&write| {
            let op = self.op(write);
            let lane = op.inputs.first()?;
            (op.opcode == PcodeOpcode::IntZExt && lane.offset == register.offset)
                .then_some(lane)
                .filter(|lane| lane.space_id == register.space_id)
        });
        let lane = lanes.next().flatten()?;
        if reach.entry || !lanes.all(|other| other == Some(lane)) {
            return None;
        }
        let (name, width) = self.name_holding(lane, &self.lane_reach(lane, reach), start)?;
        let expr = low_bytes(&name, width, lane.size);
        let value = self.reading(name, expr, lane.size);
        Some(value.zero_extended(register.size).low(size))
    }

    /// Where the writes of `reach` had the `lane` from that they extend.
    fn lane_reach(&self, lane: &Varnode, reach: &Reach) -> Reach {
        let writes = reach.writes.iter();
        Reach {
            writes: writes
                .map(|&write| self.write_in_instruction(lane, write).unwrap_or(write))
                .collect(),
            ..Reach::default()
        }
    }

    fn reading(&self, name: String, expr: PreHirExpr, size: u32) -> Value {
        Value {
            names: BTreeSet::from([name]),
            ..Value::plain(expr, size)
        }
    }

    /// The variable, and its width, that every write of `reach` was emitted
    /// under and that still has the value where the instruction at `start`
    /// begins.
    fn name_holding(
        &self,
        register: &Varnode,
        reach: &Reach,
        start: Point,
    ) -> Option<(String, u32)> {
        let lowered = self.lowered.as_ref()?;
        let builder = self.builder;
        let name = match reach.writes.first() {
            Some(&write) => builder.name_of_write(site(write))?.clone(),
            None => return None,
        };
        if lowered.misread.contains(&name) {
            return None;
        }
        let width = (builder.lowered_temp_width(&name))
            .or_else(|| self.parameter_width(&name, register))?;
        let is_void = |&write: &Point| builder.void_receiver(site(write), lowered.first).is_some();
        if width < register.size || reach.writes.iter().any(is_void) {
            return None;
        }
        let track = builder.track_for_supervisor_call(&name, register, lowered.first)?;
        let mut seen = BTreeSet::new();
        let mut pending = vec![start];
        while let Some(at) = pending.pop() {
            if !track.has_value_at((at.0, at_op(at.1))) {
                return None;
            }
            // Where a guarded write did not run, the name has the value only
            // if it had it before.
            for write in builder.register_reach(register, at)?.writes {
                let keeps = !matches!(guard_of(self.builder, write), Guard::None)
                    || widens_itself(self.op(write), register);
                if keeps && seen.insert(write) {
                    pending.push(write);
                }
            }
        }
        Some((name, width))
    }

    /// The follower of `register`, if it is assigned behind all of `reach`.
    fn followed_value(&self, register: &Varnode, size: u32, reach: &Reach) -> Option<Value> {
        let storage = storage_of(register);
        let follower = self.followers.get(&storage)?;
        if !reach.writes.is_subset(&follower.writes) || (reach.entry && !follower.entry) {
            return None;
        }
        let read = PreHirExpr::Var(follower.binding.name.clone());
        let value = Value {
            follows: BTreeSet::from([storage]),
            ..Value::plain(read, register.size)
        };
        Some(value.low(size))
    }

    /// The bytes of the parameter `name`: as wide as the first lowering read it,
    /// or, where it did not, as the calls will, if it comes in `register`.
    fn parameter_width(&self, name: &str, register: &Varnode) -> Option<u32> {
        let unread = || {
            if !self.builder.names_parameter_in(name, register) {
                return None;
            }
            let slot = self.builder.incoming_parameter_slot(register)?;
            Some(self.lowered.as_ref()?.parameters.get(&slot)?.size)
        };
        self.builder.param_width(name).or_else(unread)
    }

    /// The parameter that comes in `register`, where the instruction at `at`
    /// begins, or at the start of the function.
    fn entry_value(&mut self, register: &Varnode, size: u32, at: Option<Point>) -> Option<Value> {
        let slot = self.builder.incoming_parameter_slot(register)?;
        let name = self.builder.abi_state().param_name(slot);
        let Some(lowered) = &self.lowered else {
            let read = Varnode {
                size,
                ..register.clone()
            };
            let known = self.parameters.entry(slot).or_insert_with(|| read.clone());
            if known.size < read.size {
                *known = read;
            }
            return Some(Value::plain(PreHirExpr::Var(ANY.to_string()), size));
        };
        let width = self.parameter_width(&name, register)?;
        if width < size {
            return None;
        }
        if let (Some(at), Some(assigned)) = (at, lowered.assigned.get(&name)) {
            // The function's first block may be one its own loop goes back to.
            let is_replaced = !self.builder.heritage_predecessors[0].is_empty()
                || self.runs_between(assigned, (0, 0), at);
            if is_replaced {
                return None;
            }
        }
        let expr = low_bytes(&name, width, size);
        Some(self.reading(name, expr, size))
    }

    /// Whether one of `points` is on the way from the instruction at `from` to
    /// the one at `to`, without coming back to `from`.
    fn runs_between(&self, points: &BTreeSet<Point>, from: Point, to: Point) -> bool {
        let to = ReadAt {
            point: (to.0, at_op(to.1)),
            along: None,
        };
        (self.builder).runs_between(points, (from.0, at_op(from.1)), to)
    }

    /// Whether `value`, worth what `write` wrote where its instruction began,
    /// is still worth that where the one at `start` does.
    fn keeps_its_value(&self, value: &Value, write: Point, start: Point) -> bool {
        let Some(lowered) = &self.lowered else {
            return true;
        };
        let from = self.start_of(write);
        let ops = &self.builder.pcode.blocks[from.0].ops;
        let between = (from.0 == start.0 && from.1 < start.1).then(|| &ops[from.1..start.1]);
        let is_untouched = |changes: &dyn Fn(&PcodeOp) -> bool| {
            between.is_some_and(|between| !between.iter().any(changes))
        };
        if value.reads_memory && !is_untouched(&|op| self.may_write_memory(op)) {
            return false;
        }
        let follows = value.follows.iter().all(|&storage| {
            let register = register_varnode(storage);
            is_untouched(&|op| {
                self.builder.replaces_register(op, &register)
                    || self.builder.loses_register(op, &register)
            })
        });
        follows
            && value.names.iter().all(|name| {
                let assigned = lowered.assigned.get(name);
                assigned.is_none_or(|points| !self.runs_between(points, from, start))
            })
    }

    fn may_write_memory(&self, op: &PcodeOp) -> bool {
        let numbering = self.builder.pcode_space_numbering;
        op.opcode.is_call()
            || op.opcode == PcodeOpcode::Store
            || op.output.as_ref().is_some_and(|output| {
                !numbering.is_register_space(output.space_id)
                    && !numbering.is_temporary_space(output.space_id)
            })
    }

    /// Have the follower of `register` assigned behind every write of `reach`.
    fn follow(&mut self, register: &Varnode, reach: &Reach) -> Option<()> {
        let storage = storage_of(register);
        if !self.followers.contains_key(&storage) {
            let binding = self.new_binding(register.size);
            let follower = Follower {
                binding,
                writes: BTreeSet::new(),
                entry: false,
                copies: Vec::new(),
            };
            self.followers.insert(storage, follower);
        }
        let follower = self.followers.get_mut(&storage)?;
        let new: Vec<Point> = reach.writes.difference(&follower.writes).copied().collect();
        // Before their values are looked for: one may read this register.
        follower.writes.extend(&new);
        if reach.entry && !std::mem::replace(&mut follower.entry, true) {
            if !self.builder.heritage_predecessors[0].is_empty() {
                return None;
            }
            let value = self.entry_value(register, register.size, None)?;
            self.add_copy(storage, 0, FollowPlace::Start, value)?;
        }
        for write in new {
            let (place, value) = self.copy_of_write(register, write)?;
            self.add_copy(storage, write.0, place, value)?;
        }
        Some(())
    }

    fn add_copy(
        &mut self,
        storage: Storage,
        block: usize,
        place: FollowPlace,
        value: Value,
    ) -> Option<()> {
        let is_left_out =
            (self.lowered.as_ref()).is_some_and(|lowered| lowered.left_out.contains(&block));
        if is_left_out || value.is_unfinished() || expr_size(&value.expr) > MAX_COPIED {
            return None;
        }
        self.followers.get_mut(&storage)?.copies.push(FollowerCopy {
            block,
            place,
            value: value.expr,
        });
        Some(())
    }

    fn new_binding(&mut self, size: u32) -> PreHirBinding {
        let ty = type_from_size(size, false);
        let name = loop {
            let name = next_temp_name(&ty, &mut self.next_id);
            let is_assigned =
                (self.lowered.as_ref()).is_some_and(|lowered| lowered.assigned.contains_key(&name));
            if !is_assigned && !self.builder.binding_name_exists(&name) {
                break name;
            }
        };
        PreHirBinding {
            name,
            ty,
            surface_type_name: None,
            origin: Some(NirBindingOrigin::Temp),
            initializer: None,
        }
    }

    /// The value `write` left in all of `register`, and where a follower takes
    /// it.
    fn copy_of_write(&mut self, register: &Varnode, write: Point) -> Option<(FollowPlace, Value)> {
        let op = self.op(write);
        if op.output.is_none() {
            return self.copy_of_result(register, write);
        }
        let (followers, parameters) = (self.followers.clone(), self.parameters.clone());
        let computed = self.written_value(register.size, write);
        let is_constant =
            |value: &Option<Value>| value.as_ref().is_some_and(|v| v.as_constant().is_some());
        if !is_constant(&computed)
            && let Some((name, value)) = self.stated_value(register, write)
        {
            (self.followers, self.parameters) = (followers, parameters);
            return Some((FollowPlace::After(op.address, name), value));
        }
        Some((FollowPlace::Before(op.address), computed?))
    }

    /// The variable the first lowering assigns what `write` leaves in all of
    /// `register`, with its view of it.
    fn stated_value(&self, register: &Varnode, write: Point) -> Option<(String, Value)> {
        let lowered = self.lowered.as_ref()?;
        let op = self.op(write);
        let stated = |register: &Varnode, write: Point| {
            if !matches!(guard_of(self.builder, write), Guard::None) {
                return None;
            }
            let (name, width) =
                (self.builder).stated_write(site(write), register, lowered.first)?;
            if lowered.misread.contains(name) {
                return None;
            }
            let expr = low_bytes(name, width, register.size);
            Some((name.clone(), Value::plain(expr, register.size)))
        };
        if let Some(stated) = stated(register, write) {
            return Some(stated);
        }
        let lane = op.inputs.first().filter(|lane| {
            op.opcode == PcodeOpcode::IntZExt
                && lane.space_id == register.space_id
                && lane.offset == register.offset
        })?;
        let (name, value) = stated(lane, self.write_in_instruction(lane, write)?)?;
        Some((name, value.zero_extended(register.size)))
    }

    /// The result of the call at `write`, which a follower takes from the
    /// variable it was assigned to, or in its place.
    fn copy_of_result(&self, register: &Varnode, write: Point) -> Option<(FollowPlace, Value)> {
        let address = self.op(write).address;
        let Some(lowered) = &self.lowered else {
            let any = PreHirExpr::Var(ANY.to_string());
            return Some((
                FollowPlace::Before(address),
                Value::plain(any, register.size),
            ));
        };
        let builder = self.builder;
        if (builder.void_receiver(site(write), lowered.first)).is_some() {
            return None;
        }
        let (name, ty) = self.stated_call(write)?;
        let result = FollowPlace::Result(address, ty.clone());
        let Some(name) = name else {
            return Some((result, Value::constant(0, register.size)));
        };
        let width =
            (builder.lowered_temp_width(name)).or_else(|| self.parameter_width(name, register))?;
        if width >= register.size {
            let expr = low_bytes(name, width, register.size);
            return Some((
                FollowPlace::After(address, name.clone()),
                Value::plain(expr, register.size),
            ));
        }
        let follower = &self.followers.get(&storage_of(register))?.binding;
        let expr = low_bytes(&follower.name, register.size, width);
        Some((result, Value::plain(expr, width)))
    }

    /// Whether the assignments that stand ahead of one instruction have an
    /// order in which none overwrites what another one still reads.
    fn copies_can_be_ordered(&self) -> bool {
        let mut groups: BTreeMap<(usize, u64), Vec<(&String, &PreHirExpr)>> = BTreeMap::new();
        for follower in self.followers.values() {
            for copy in &follower.copies {
                if let FollowPlace::Before(address) = copy.place {
                    let group = groups.entry((copy.block, address)).or_default();
                    group.push((&follower.binding.name, &copy.value));
                }
            }
        }
        groups.into_values().all(|mut group| {
            while !group.is_empty() {
                let is_free = |&at: &usize| {
                    (group.iter().enumerate()).all(|(other, (_, value))| {
                        other == at || !expr_contains_var(value, group[at].0)
                    })
                };
                match (0..group.len()).find(is_free) {
                    Some(free) => group.swap_remove(free),
                    None => return false,
                };
            }
            true
        })
    }

    /// Whether the instruction at `at` branches back to one of its own
    /// operations.
    fn repeats_itself(&self, at: Point) -> bool {
        let (block, start) = self.start_of(at);
        let ops = &self.builder.pcode.blocks[block].ops[start..];
        let own = ops.iter().take_while(|op| op.address == ops[0].address);
        { own }.any(|op| {
            matches!(op.opcode, PcodeOpcode::Branch | PcodeOpcode::CBranch)
                && (op.inputs.first())
                    .and_then(|target| {
                        crate::midend::cfg::instruction_local_branch_target_seq(op, target)
                    })
                    .is_some_and(|target| target <= op.seq_num)
        })
    }

    /// The low `size` bytes of what the operation at `write` wrote.
    fn written_value(&mut self, size: u32, write: Point) -> Option<Value> {
        let op = self.op(write);
        let output = op.output.as_ref()?;
        if self.repeats_itself(write) {
            return None;
        }
        let value = match guard_of(self.builder, write) {
            Guard::None => self.operation_value(op, write)?,
            Guard::SkippedBy(branch) => {
                let at = (write.0, branch);
                let kept = self.value_at(output, at)?;
                let written = self.operation_value(op, write)?;
                let is_skipped = self.value_at(self.op(at).inputs.get(1)?, at)?;
                selected(is_skipped, kept, written)?
            }
            Guard::Unknown => return None,
        };
        Some(value.low(size))
    }

    /// What `op`, the operation at `at`, computes.
    fn operation_value(&mut self, op: &PcodeOp, at: Point) -> Option<Value> {
        let size = op.output.as_ref()?.size;
        if let Some(address) = self.stack_address(op, at) {
            return address;
        }
        match op.opcode {
            PcodeOpcode::Copy | PcodeOpcode::Cast => {
                Some(self.value_at(op.inputs.first()?, at)?.low(size))
            }
            PcodeOpcode::IntZExt => {
                Some(self.value_at(op.inputs.first()?, at)?.zero_extended(size))
            }
            PcodeOpcode::IntSExt => {
                let value = self.value_at(op.inputs.first()?, at)?;
                (!value.is_unfinished()).then(|| value.sign_extended(size))
            }
            PcodeOpcode::SubPiece => {
                let skipped = op.inputs.get(1).filter(|skipped| skipped.is_constant)?;
                let value = self.value_at(op.inputs.first()?, at)?;
                let bits = Value::constant((skipped.constant_val as u64).checked_mul(8)?, 4);
                match bits.as_constant() {
                    Some(0) => Some(value.low(size)),
                    _ if value.size <= 8 => {
                        let whole = value.size;
                        Some(combined(PcodeOpcode::IntRight, value, bits, whole)?.low(size))
                    }
                    _ => None,
                }
            }
            PcodeOpcode::BoolNegate => {
                let value = self.value_at(op.inputs.first()?, at)?;
                match value.as_constant() {
                    Some(constant) => Some(Value::constant(constant ^ 1, 1)),
                    None => (!value.is_unfinished()).then(|| value.negated_condition()),
                }
            }
            PcodeOpcode::IntNegate | PcodeOpcode::Int2Comp => {
                let value = self.value_at(op.inputs.first()?, at)?;
                let is_not = op.opcode == PcodeOpcode::IntNegate;
                if let Some(constant) = value.as_constant() {
                    let plus = u64::from(!is_not);
                    return Some(Value::constant((!constant).wrapping_add(plus), size));
                }
                let expr = PreHirExpr::Unary {
                    op: match is_not {
                        true => PreHirUnaryOp::BitNot,
                        false => PreHirUnaryOp::Neg,
                    },
                    expr: Box::new(value.view(false)),
                    ty: type_from_size(size, false),
                };
                (!value.is_unfinished()).then(|| value.with(expr, size))
            }
            PcodeOpcode::Load => self.loaded_value(op, at),
            PcodeOpcode::IntXor | PcodeOpcode::IntSub
                if op.inputs.len() == 2 && op.inputs[0] == op.inputs[1] =>
            {
                Some(Value::constant(0, size))
            }
            PcodeOpcode::IntAdd
            | PcodeOpcode::IntSub
            | PcodeOpcode::IntMult
            | PcodeOpcode::IntAnd
            | PcodeOpcode::IntOr
            | PcodeOpcode::IntXor
            | PcodeOpcode::IntLeft
            | PcodeOpcode::IntRight
            | PcodeOpcode::IntSRight
            | PcodeOpcode::IntSBorrow
            | PcodeOpcode::IntEqual
            | PcodeOpcode::IntNotEqual
            | PcodeOpcode::IntLess
            | PcodeOpcode::IntLessEqual
            | PcodeOpcode::IntSLess
            | PcodeOpcode::IntSLessEqual
            | PcodeOpcode::BoolAnd
            | PcodeOpcode::BoolOr
            | PcodeOpcode::BoolXor => {
                let lhs = self.value_at(op.inputs.first()?, at)?;
                let rhs = self.value_at(op.inputs.get(1)?, at)?;
                combined(op.opcode, lhs, rhs, size)
            }
            _ => None,
        }
    }

    /// The address `op` computes, if it is one in the function's frame, as
    /// the builder spells it. One without a known variable is unknown.
    fn stack_address(&mut self, op: &PcodeOp, at: Point) -> Option<Option<Value>> {
        let size = op.output.as_ref()?.size;
        let is_arithmetic = matches!(
            op.opcode,
            PcodeOpcode::Copy
                | PcodeOpcode::IntAdd
                | PcodeOpcode::IntSub
                | PcodeOpcode::PtrAdd
                | PcodeOpcode::PtrSub
        );
        if size != self.builder.options.pointer_size
            || !is_arithmetic
            || !op.inputs.iter().any(|input| !input.is_constant)
        {
            return None;
        }
        let Some(lowered) = &mut self.lowered else {
            // The frame holds no parameter's value.
            let reads_stack = (op.inputs.iter())
                .any(|input| (self.builder.register_namer()).is_stack_pointer_varnode(input));
            return reads_stack.then(|| Some(Value::plain(PreHirExpr::Var(ANY.to_string()), size)));
        };
        let expr = lowered.speller.with_lowering_site(site(at), |speller| {
            speller.resolve_stack_address_of_operation(op)?;
            Some(speller.stack_local_address_expr(op))
        })?;
        let is_known = |expr: &PreHirExpr| {
            let base = match expr {
                PreHirExpr::PtrOffset { base, .. } => base.as_ref(),
                expr => expr,
            };
            matches!(base, PreHirExpr::AddressOfLocal(name) if self.builder.binding_name_exists(name))
        };
        Some(expr.filter(is_known).map(|expr| Value::plain(expr, size)))
    }

    /// What the load `op` reads.
    fn loaded_value(&mut self, op: &PcodeOp, at: Point) -> Option<Value> {
        let size = op.output.as_ref()?.size;
        let pointer = op.inputs.get(1)?;
        let Some(lowered) = &mut self.lowered else {
            // A pointer into the frame has no value of its own here.
            let _ = self.value_at(pointer, at);
            let any = PreHirExpr::Var(ANY.to_string());
            return Some(Value::plain(any, size));
        };
        let is_in_frame = lowered.speller.with_lowering_site(site(at), |speller| {
            speller.resolve_stack_address_from_memory_op(op).is_some()
                || speller.resolve_stack_address(pointer).is_some()
        });
        if is_in_frame {
            let expr = self.spell(at, |speller| {
                speller.lower_def_op(op, &mut HashSet::default())
            })?;
            return self.slot_value(expr, size);
        }
        let pointer = self.value_at(pointer, at)?;
        if pointer.is_unfinished() {
            return None;
        }
        if pointer.as_constant().is_some() {
            let expr = self.spell(at, |speller| {
                speller.lower_def_op(op, &mut HashSet::default())
            })?;
            return self.global_expr(expr, size);
        }
        let expr = PreHirExpr::Load {
            ptr: Box::new(pointer.expr.clone()),
            ty: type_from_size(size, false),
        };
        Some(Value {
            reads_memory: true,
            ..pointer.with(expr, size)
        })
    }

    /// `expr`, a load from the frame, if it reads variables the first lowering
    /// has, and as many bytes as they hold.
    fn slot_value(&self, expr: PreHirExpr, size: u32) -> Option<Value> {
        let mut names = BTreeSet::new();
        for_each_expr_var_name(&expr, &mut |name| {
            names.insert(name.to_string());
        });
        let misread = &self.lowered.as_ref()?.misread;
        let is_known =
            |name: &String| self.builder.binding_name_exists(name) && !misread.contains(name);
        if names.is_empty() || !names.iter().all(is_known) {
            return None;
        }
        let ty = self.builder.lookup_expr_source_type(&expr);
        let width = u32::try_from(self.builder.nir_type_byte_size(&ty)?).ok()?;
        if width < size {
            return None;
        }
        let value = Value {
            names,
            reads_memory: true,
            ..Value::plain(expr, width)
        };
        Some(value.low(size))
    }

    /// The value of `vn`, a place in global memory.
    fn global_value(&mut self, vn: &Varnode, at: Point) -> Option<Value> {
        if self.lowered.is_none() {
            let any = PreHirExpr::Var(ANY.to_string());
            return Some(Value::plain(any, vn.size));
        }
        let expr = self.spell(at, |speller| {
            speller.lower_varnode(vn, &mut HashSet::default())
        })?;
        self.global_expr(expr, vn.size)
    }

    /// `expr`, a read of global memory, if it reads the memory itself and no
    /// variable of the function.
    fn global_expr(&self, expr: PreHirExpr, size: u32) -> Option<Value> {
        let speller = &self.lowered.as_ref()?.speller;
        let mut is_global = true;
        for_each_expr_var_name(&expr, &mut |name| {
            is_global &= !speller.binding_name_exists(name);
        });
        let is_constant = matches!(expr, PreHirExpr::Const(..));
        is_global.then(|| Value {
            reads_memory: !is_constant,
            ..Value::plain(expr, size)
        })
    }

    /// What the builder makes of `lower` at `at`.
    fn spell(
        &mut self,
        at: Point,
        lower: impl FnOnce(&mut PreviewBuilder<'a>) -> Result<PreHirExpr, MlilPreviewError>,
    ) -> Option<PreHirExpr> {
        let speller = &mut self.lowered.as_mut()?.speller;
        speller.with_lowering_site(site(at), lower).ok()
    }
}

/// `is_skipped ? kept : written`.
fn selected(is_skipped: Value, kept: Value, written: Value) -> Option<Value> {
    let size = written.size;
    if is_skipped.is_unfinished() || kept.is_unfinished() || written.is_unfinished() {
        return None;
    }
    match is_skipped.as_constant() {
        Some(0) => return Some(written),
        Some(_) => return Some(kept),
        None => {}
    }
    let kept = kept.low(size);
    let (cond, then_value, else_value) = match &is_skipped.expr {
        PreHirExpr::Unary {
            op: PreHirUnaryOp::Not,
            expr,
            ..
        } => (expr.as_ref().clone(), &written, &kept),
        expr => (expr.clone(), &kept, &written),
    };
    let expr = PreHirExpr::Select {
        cond: Box::new(cond),
        then_expr: Box::new(then_value.view(false)),
        else_expr: Box::new(else_value.view(false)),
        ty: type_from_size(size, false),
    };
    let value = Value::plain(expr, size);
    Some(
        value
            .depending_on(&is_skipped)
            .depending_on(&kept)
            .depending_on(&written),
    )
}

/// `lhs opcode rhs`, a result of `out` bytes.
fn combined(opcode: PcodeOpcode, lhs: Value, rhs: Value, out: u32) -> Option<Value> {
    if let (Some(a), Some(b)) = (lhs.as_constant(), rhs.as_constant())
        && let Some(value) = fold(opcode, a, b, lhs.size, out)
    {
        return Some(Value::constant(value, out));
    }
    let depends = Value::plain(PreHirExpr::Const(0, NirType::Bool), out)
        .depending_on(&lhs)
        .depending_on(&rhs);
    if opcode == PcodeOpcode::IntSBorrow {
        let expr = PreHirExpr::Call {
            origin: None,
            target: SIGNED_BORROW.to_string(),
            args: vec![lhs.view(true), rhs.view(true)],
            ty: NirType::Bool,
        };
        let is_whole = !lhs.is_unfinished() && !rhs.is_unfinished();
        return is_whole.then(|| depends.with(expr, out));
    }
    let is_equality = matches!(opcode, PcodeOpcode::IntEqual | PcodeOpcode::IntNotEqual);
    if lhs.is_unfinished() || rhs.is_unfinished() {
        // The sign and the overflow of one subtraction: `jl` and its kin.
        let (a, b) = compared_by_flags(&lhs.expr, &rhs.expr)
            .or_else(|| compared_by_flags(&rhs.expr, &lhs.expr))
            .filter(|_| is_equality)?;
        let expr = match opcode {
            PcodeOpcode::IntNotEqual => condition(PreHirBinaryOp::SLt, a, b),
            _ => condition(PreHirBinaryOp::SLe, b, a),
        };
        return Some(depends.with(expr, out));
    }
    if is_equality && is_condition(&lhs.expr) && rhs.as_constant() == Some(0) {
        return Some(match opcode {
            PcodeOpcode::IntNotEqual => lhs,
            _ => lhs.negated_condition(),
        });
    }
    let is_signed = matches!(
        opcode,
        PcodeOpcode::IntSLess | PcodeOpcode::IntSLessEqual | PcodeOpcode::IntSRight
    );
    let is_comparison = is_equality
        || matches!(
            opcode,
            PcodeOpcode::IntLess
                | PcodeOpcode::IntLessEqual
                | PcodeOpcode::IntSLess
                | PcodeOpcode::IntSLessEqual
        );
    let op = map_binary_op(opcode).ok()?;
    let expr = match opcode {
        PcodeOpcode::BoolAnd | PcodeOpcode::BoolOr | PcodeOpcode::BoolXor => {
            condition(op, lhs.expr, rhs.expr)
        }
        _ if is_comparison => condition(op, lhs.view(is_signed), rhs.view(is_signed)),
        PcodeOpcode::IntLeft | PcodeOpcode::IntRight | PcodeOpcode::IntSRight => {
            PreHirExpr::Binary {
                op,
                lhs: Box::new(lhs.view(is_signed)),
                rhs: Box::new(rhs.view(false)),
                ty: type_from_size(out, is_signed),
            }
        }
        _ => {
            // `x + 0xff..fc` is `x - 4`.
            let (op, rhs) = match (opcode, rhs.as_constant()) {
                (PcodeOpcode::IntAdd, Some(value))
                    if (sign_extended(value, rhs.size) as i64) < 0 =>
                {
                    let less = Value::constant(value.wrapping_neg(), rhs.size);
                    (PreHirBinaryOp::Sub, less)
                }
                _ => (op, rhs),
            };
            PreHirExpr::Binary {
                op,
                lhs: Box::new(lhs.expr),
                rhs: Box::new(rhs.expr),
                ty: type_from_size(out, false),
            }
        }
    };
    Some(depends.with(expr, out))
}

fn is_conversion(opcode: PcodeOpcode) -> bool {
    use PcodeOpcode::{Copy, IntSExt, IntZExt};
    matches!(opcode, Copy | IntSExt | IntZExt)
}
