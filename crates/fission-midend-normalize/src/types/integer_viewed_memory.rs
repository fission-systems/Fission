//! Pointers whose memory the function reads or writes as integer bits.
//!
//! A pointer's element type decides how every `*p` through it is read, and C
//! converts between `float` and integer values instead of copying their bits.
//! Where a function moves a float into memory whose bits it also uses as an
//! integer (a masked `movss` store over a value loaded into `eax`), the element
//! must keep the integer storage type; the printer spells the float access with
//! a float pointer.
//!
//! A pointer keeps its eligibility for a float element where nothing shows an
//! integer in its memory, or where a value loaded from it is, or may be, read
//! as a float. The bindings loaded from an integer-viewed pointer keep their
//! integer type too: `rax = *p` followed by `rax = (ulonglong)rax` must not
//! declare `rax` a float.

use crate::prelude::*;
use crate::{HashMap, HashSet};

/// One element's address: a binding and a constant byte offset from it.
type Place = (String, i64);

/// How the bits of a value are read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reading {
    Integer,
    /// As a float, or by a reader whose type the tree does not say.
    FloatOrUnknown,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Readings {
    integer: bool,
    float_or_unknown: bool,
}

impl Readings {
    fn note(&mut self, reading: Reading) {
        match reading {
            Reading::Integer => self.integer = true,
            Reading::FloatOrUnknown => self.float_or_unknown = true,
        }
    }

    fn absorb(&mut self, other: Self) -> bool {
        let before = *self;
        self.integer |= other.integer;
        self.float_or_unknown |= other.float_or_unknown;
        before != *self
    }
}

const PLACE_DEPTH: usize = 8;
const MAX_VISITED_PLACES: usize = 64;

struct Scan<'a> {
    return_type: &'a NirType,
    types: HashMap<&'a str, &'a NirType>,
    /// Address-like definitions of a binding, self-steps excluded.
    address_definitions: HashMap<String, Vec<Place>>,
    /// Bindings with a definition that is not an address of another binding.
    own_definitions: HashSet<String>,
    values: HashMap<String, Readings>,
    loads: HashMap<Place, Readings>,
    stored_integer: HashSet<Place>,
    stored_float: HashSet<Place>,
    copies: Vec<(String, String)>,
    /// Memory copied to memory: source and destination.
    moved: Vec<(Place, Place)>,
    /// A binding that holds what was loaded from a place.
    loaded_into: Vec<(String, Place)>,
    /// A binding whose value is stored to a place.
    stored_from: Vec<(String, Place)>,
}

/// The bindings whose type must not turn into a float.
#[derive(Debug, Default)]
pub(super) struct IntegerViewed {
    /// Point at memory the function uses as integer bits.
    pointers: HashSet<String>,
    /// Hold what was loaded from such memory.
    values: HashSet<String>,
}

impl IntegerViewed {
    /// The type `name` may take where inference proposes `candidate`: the
    /// integer storage type of the same width in place of a float.
    pub(super) fn restrict(&self, name: &str, candidate: NirType) -> NirType {
        match candidate {
            NirType::Float { bits } if self.values.contains(name) => integer_storage(bits),
            NirType::Ptr(element) if self.pointers.contains(name) => match *element {
                NirType::Float { bits } => NirType::Ptr(Box::new(integer_storage(bits))),
                other => NirType::Ptr(Box::new(other)),
            },
            other => other,
        }
    }
}

fn integer_storage(bits: u32) -> NirType {
    NirType::Int {
        bits,
        signed: false,
    }
}

pub(super) fn integer_viewed_memory(func: &PreHirFunction) -> IntegerViewed {
    let mut scan = Scan {
        return_type: &func.return_type,
        types: func
            .params
            .iter()
            .chain(func.locals.iter())
            .map(|binding| (binding.name.as_str(), &binding.ty))
            .collect(),
        address_definitions: HashMap::default(),
        own_definitions: HashSet::default(),
        values: HashMap::default(),
        loads: HashMap::default(),
        stored_integer: HashSet::default(),
        stored_float: HashSet::default(),
        copies: Vec::new(),
        moved: Vec::new(),
        loaded_into: Vec::new(),
        stored_from: Vec::new(),
    };
    for binding in func.params.iter().chain(func.locals.iter()) {
        if matches!(binding.ty, NirType::Float { .. }) {
            scan.note_value(&binding.name, Reading::FloatOrUnknown);
        } else if is_integer_register_param(func, binding) {
            scan.note_value(&binding.name, Reading::Integer);
        }
        if let Some(initializer) = &binding.initializer {
            scan.collect_definition(&binding.name, initializer);
        }
    }
    scan.collect_definitions(&func.body);
    for binding in &func.locals {
        if let Some(initializer) = &binding.initializer {
            scan.assign_var(&binding.name, initializer);
        }
    }
    scan.walk_stmts(&func.body);
    scan.solve();

    let integer_places: HashSet<Place> = scan
        .loads
        .iter()
        .filter(|(_, readings)| readings.integer)
        .map(|(place, _)| place)
        .chain(scan.stored_integer.iter())
        .filter(|place| {
            !scan
                .loads
                .get(*place)
                .is_some_and(|readings| readings.float_or_unknown)
        })
        .cloned()
        .collect();
    if integer_places.is_empty() {
        return IntegerViewed::default();
    }
    let pointers = func
        .params
        .iter()
        .chain(func.locals.iter())
        .filter(|binding| {
            scan.places_of(&binding.name)
                .iter()
                .any(|place| integer_places.contains(place))
        })
        .map(|binding| binding.name.clone())
        .collect();
    let mut values: HashSet<String> = scan
        .loaded_into
        .iter()
        .filter(|(_, place)| integer_places.contains(place))
        .map(|(name, _)| name.clone())
        .collect();
    loop {
        let before = values.len();
        for (left, right) in &scan.copies {
            if values.contains(left) || values.contains(right) {
                values.insert(left.clone());
                values.insert(right.clone());
            }
        }
        if values.len() == before {
            break;
        }
    }
    IntegerViewed { pointers, values }
}

/// A parameter that arrives in a general-purpose register: the float bank is
/// separate, so its value is not a float.
fn is_integer_register_param(func: &PreHirFunction, binding: &PreHirBinding) -> bool {
    !func.float_shares_int_slots
        && matches!(binding.ty, NirType::Int { .. })
        && matches!(
            binding.origin,
            Some(NirBindingOrigin::ParamIndex(index)) if index < func.int_param_offsets.len()
        )
}

fn const_value(expr: &PreHirExpr) -> Option<i64> {
    match expr {
        PreHirExpr::Const(value, _) => Some(*value),
        _ => None,
    }
}

fn int_bits(ty: &NirType) -> Option<u32> {
    match ty {
        NirType::Int { bits, .. } => Some(*bits),
        NirType::Bool => Some(8),
        _ => None,
    }
}

/// The result is an integer whatever its operands are.
fn is_integer_valued(expr: &PreHirExpr) -> bool {
    match expr {
        PreHirExpr::Cast { ty, .. }
        | PreHirExpr::Unary { ty, .. }
        | PreHirExpr::Binary { ty, .. } => {
            matches!(ty, NirType::Int { .. } | NirType::Bool | NirType::Ptr(_))
        }
        PreHirExpr::Const(value, ty) => *value != 0 && !matches!(ty, NirType::Float { .. }),
        _ => false,
    }
}

fn is_float_valued(expr: &PreHirExpr, types: &HashMap<&str, &NirType>) -> bool {
    match expr {
        PreHirExpr::Var(name) => {
            matches!(types.get(name.as_str()), Some(NirType::Float { .. }))
        }
        PreHirExpr::Const(_, ty)
        | PreHirExpr::Cast { ty, .. }
        | PreHirExpr::Unary { ty, .. }
        | PreHirExpr::Binary { ty, .. }
        | PreHirExpr::Call { ty, .. }
        | PreHirExpr::Load { ty, .. }
        | PreHirExpr::Index { elem_ty: ty, .. } => matches!(ty, NirType::Float { .. }),
        _ => false,
    }
}

/// The operand of `(ty)inner` when only an integer can be extended or
/// narrowed this way. A conversion from `float` is signed or unsigned but
/// yields 32 or 64 bits, so a same-width one says nothing about its operand.
fn integer_operand_of_cast<'e>(
    ty: &NirType,
    inner: &'e PreHirExpr,
    types: &HashMap<&str, &NirType>,
) -> Option<&'e PreHirExpr> {
    let NirType::Int { bits, signed } = ty else {
        return None;
    };
    let width = |expr: &PreHirExpr| match expr {
        PreHirExpr::Var(name) => types.get(name.as_str()).and_then(|ty| int_bits(ty)),
        PreHirExpr::Cast { ty, .. }
        | PreHirExpr::Load { ty, .. }
        | PreHirExpr::Index { elem_ty: ty, .. } => int_bits(ty),
        _ => None,
    };
    if *bits < 32 {
        return Some(inner);
    }
    if !*signed {
        // Zero extension, through any integer view of the narrower value.
        if width(inner).is_some_and(|inner_bits| inner_bits < *bits) {
            let mut operand = inner;
            while let PreHirExpr::Cast { ty, expr } = operand
                && int_bits(ty).is_some()
            {
                operand = expr;
            }
            return Some(operand);
        }
        return None;
    }
    // Sign extension reads the narrower value as signed first.
    if let PreHirExpr::Cast {
        ty: NirType::Int {
            bits: view,
            signed: true,
        },
        expr,
    } = inner
        && view < bits
    {
        return Some(expr);
    }
    None
}

/// The operand of `(uN)x` where `x` already is an `N`-bit integer: the view an
/// integer operator states of its operand (`(ulonglong)*p / 4`), not a
/// conversion. A load that only float operations consume is typed `Float`, so
/// this does not take a conversion from floating point for a view.
fn unsigned_view_operand<'e>(
    expr: &'e PreHirExpr,
    types: &HashMap<&str, &NirType>,
) -> Option<&'e PreHirExpr> {
    let PreHirExpr::Cast {
        ty: NirType::Int {
            bits,
            signed: false,
        },
        expr: inner,
    } = expr
    else {
        return None;
    };
    let of = match inner.as_ref() {
        PreHirExpr::Var(name) => types.get(name.as_str()).copied(),
        PreHirExpr::Load { ty, .. } | PreHirExpr::Index { elem_ty: ty, .. } => Some(ty),
        _ => None,
    };
    matches!(of, Some(NirType::Int { bits: of, .. }) if of == bits).then_some(inner)
}

impl Scan<'_> {
    fn note_value(&mut self, name: &str, reading: Reading) {
        match self.values.get_mut(name) {
            Some(readings) => readings.note(reading),
            None => self
                .values
                .entry(name.to_owned())
                .or_default()
                .note(reading),
        }
    }

    /// `expr` as `binding + constant`, the form an address takes.
    fn address_place(&self, expr: &PreHirExpr) -> Option<Place> {
        match expr {
            PreHirExpr::Var(name) => Some((name.clone(), 0)),
            PreHirExpr::Cast { ty, expr }
                if matches!(ty, NirType::Ptr(_) | NirType::Int { bits: 32 | 64, .. }) =>
            {
                self.address_place(expr)
            }
            PreHirExpr::PtrOffset { base, offset } => {
                let (name, inner) = self.address_place(base)?;
                Some((name, inner.checked_add(*offset)?))
            }
            PreHirExpr::Binary {
                op: PreHirBinaryOp::Add,
                lhs,
                rhs,
                ..
            } => {
                if let Some(offset) = const_value(rhs) {
                    let (name, inner) = self.address_place(lhs)?;
                    return Some((name, inner.checked_add(offset)?));
                }
                if let Some(offset) = const_value(lhs) {
                    let (name, inner) = self.address_place(rhs)?;
                    return Some((name, inner.checked_add(offset)?));
                }
                // Indexing keeps the element type of the base.
                let is_pointer = |expr: &PreHirExpr| {
                    matches!(expr, PreHirExpr::Var(name)
                        if matches!(self.types.get(name.as_str()), Some(NirType::Ptr(_))))
                };
                if is_pointer(lhs) || !matches!(rhs.as_ref(), PreHirExpr::Var(_)) {
                    self.address_place(lhs)
                } else if is_pointer(rhs) || !matches!(lhs.as_ref(), PreHirExpr::Var(_)) {
                    self.address_place(rhs)
                } else {
                    None
                }
            }
            PreHirExpr::Binary {
                op: PreHirBinaryOp::Sub,
                lhs,
                rhs,
                ..
            } => {
                let offset = const_value(rhs)?;
                let (name, inner) = self.address_place(lhs)?;
                Some((name, inner.checked_sub(offset)?))
            }
            _ => None,
        }
    }

    fn collect_definition(&mut self, name: &str, rhs: &PreHirExpr) {
        match self.address_place(rhs) {
            Some((base, _)) if base == name => {}
            Some(place) => self
                .address_definitions
                .entry(name.to_owned())
                .or_default()
                .push(place),
            None => {
                self.own_definitions.insert(name.to_owned());
            }
        }
    }

    fn collect_definitions(&mut self, stmts: &[PreHirStmt]) {
        for stmt in stmts {
            match stmt {
                PreHirStmt::Assign {
                    lhs: PreHirLValue::Var(name),
                    rhs,
                    ..
                } => self.collect_definition(name, rhs),
                PreHirStmt::Block(body)
                | PreHirStmt::While { body, .. }
                | PreHirStmt::DoWhile { body, .. } => self.collect_definitions(body),
                PreHirStmt::If {
                    then_body,
                    else_body,
                    ..
                } => {
                    self.collect_definitions(then_body);
                    self.collect_definitions(else_body);
                }
                PreHirStmt::Switch { cases, default, .. } => {
                    for case in cases {
                        self.collect_definitions(&case.body);
                    }
                    self.collect_definitions(default);
                }
                PreHirStmt::For {
                    init, update, body, ..
                } => {
                    for part in [init, update].into_iter().flatten() {
                        self.collect_definitions(std::slice::from_ref(part.as_ref()));
                    }
                    self.collect_definitions(body);
                }
                _ => {}
            }
        }
    }

    /// The places a binding may point at: the bindings it was copied or
    /// offset from, and itself where it also holds another value. The search
    /// is bounded: a place missed only loses evidence about that place.
    fn places_of(&self, name: &str) -> Vec<Place> {
        let mut places = Vec::new();
        let mut seen: HashSet<(&str, i64)> = HashSet::default();
        let mut work = vec![(name, 0i64, 0usize)];
        while let Some((name, offset, depth)) = work.pop() {
            if seen.len() >= MAX_VISITED_PLACES || !seen.insert((name, offset)) {
                continue;
            }
            match self.address_definitions.get(name) {
                Some(definitions) if depth < PLACE_DEPTH => {
                    if self.own_definitions.contains(name) {
                        places.push((name.to_owned(), offset));
                    }
                    work.extend(definitions.iter().filter_map(|(base, inner)| {
                        Some((base.as_str(), offset.checked_add(*inner)?, depth + 1))
                    }));
                }
                _ => places.push((name.to_owned(), offset)),
            }
        }
        places.sort();
        places.dedup();
        places
    }

    fn places_at(&self, address: &PreHirExpr) -> Vec<Place> {
        let Some((name, offset)) = self.address_place(address) else {
            return Vec::new();
        };
        self.places_of(&name)
            .into_iter()
            .filter_map(|(root, inner)| Some((root, inner.checked_add(offset)?)))
            .collect()
    }

    fn indexed_places(&self, base: &PreHirExpr, index: &PreHirExpr, ty: &NirType) -> Vec<Place> {
        let step = match ty {
            NirType::Int { bits, .. } | NirType::Float { bits } => i64::from(*bits / 8),
            _ => 0,
        };
        let offset = const_value(index).map_or(0, |index| index.wrapping_mul(step));
        self.places_at(base)
            .into_iter()
            .filter_map(|(root, inner)| Some((root, inner.checked_add(offset)?)))
            .collect()
    }

    fn note_load(&mut self, places: &[Place], ty: &NirType, reading: Option<Reading>) {
        let reading = if matches!(ty, NirType::Float { .. }) {
            Some(Reading::FloatOrUnknown)
        } else {
            reading
        };
        for place in places {
            let readings = self.loads.entry(place.clone()).or_default();
            if let Some(reading) = reading {
                readings.note(reading);
            }
        }
    }

    /// Walk `expr`, whose value the surrounding tree reads as `reading`.
    fn walk(&mut self, expr: &PreHirExpr, reading: Option<Reading>) {
        match expr {
            PreHirExpr::Var(name) => {
                if let Some(reading) = reading {
                    self.note_value(name, reading);
                }
            }
            PreHirExpr::Load { ptr, ty } => {
                let places = self.places_at(ptr);
                self.note_load(&places, ty, reading);
                self.walk(ptr, None);
            }
            PreHirExpr::Index {
                base,
                index,
                elem_ty,
            } => {
                let places = self.indexed_places(base, index, elem_ty);
                self.note_load(&places, elem_ty, reading);
                self.walk(base, None);
                self.walk(index, Some(Reading::Integer));
            }
            PreHirExpr::Cast { ty, expr: inner } => {
                if let Some(operand) = integer_operand_of_cast(ty, inner, &self.types) {
                    self.walk(operand, Some(Reading::Integer));
                } else if matches!(ty, NirType::Ptr(_)) {
                    self.walk(inner, Some(Reading::Integer));
                } else {
                    // A conversion, or a view that cannot be told from one.
                    self.walk(inner, Some(Reading::FloatOrUnknown));
                }
            }
            PreHirExpr::Unary { op, expr, ty } => {
                let operand = if matches!(ty, NirType::Float { .. }) {
                    Some(Reading::FloatOrUnknown)
                } else if matches!(op, PreHirUnaryOp::Not) {
                    None
                } else {
                    Some(Reading::Integer)
                };
                self.walk(expr, operand);
            }
            PreHirExpr::Binary { op, lhs, rhs, ty } => {
                use PreHirBinaryOp as Op;
                let operands = match op {
                    Op::LogicalAnd | Op::LogicalOr => None,
                    Op::SLt | Op::SLe | Op::SGt | Op::SGe => Some(Reading::Integer),
                    Op::Eq | Op::Ne | Op::Lt | Op::Le | Op::Gt | Op::Ge => {
                        if is_float_valued(lhs, &self.types) || is_float_valued(rhs, &self.types) {
                            Some(Reading::FloatOrUnknown)
                        } else if is_integer_valued(lhs) || is_integer_valued(rhs) {
                            Some(Reading::Integer)
                        } else {
                            None
                        }
                    }
                    _ if matches!(ty, NirType::Float { .. }) => Some(Reading::FloatOrUnknown),
                    _ => Some(Reading::Integer),
                };
                // Unsigned division, and its shift and mask forms, state
                // their signedness by a view of each operand.
                let states_views = matches!(op, Op::Div | Op::Mod | Op::Shr | Op::And);
                for operand in [lhs, rhs] {
                    match unsigned_view_operand(operand, &self.types) {
                        Some(viewed) if states_views => {
                            self.walk(viewed, Some(Reading::Integer));
                        }
                        _ => self.walk(operand, operands),
                    }
                }
            }
            PreHirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ty,
            } => {
                let arms = reading.or_else(|| reading_of(ty));
                self.walk(cond, Some(Reading::Integer));
                self.walk(then_expr, arms);
                self.walk(else_expr, arms);
            }
            PreHirExpr::Call { args, .. } => {
                for arg in args {
                    self.walk(arg, Some(Reading::FloatOrUnknown));
                }
            }
            PreHirExpr::PtrOffset { base, .. } | PreHirExpr::FieldAccess { base, .. } => {
                self.walk(base, None);
            }
            PreHirExpr::AggregateCopy { src, .. } => self.walk(src, None),
            PreHirExpr::AddressOfGlobal(_)
            | PreHirExpr::AddressOfLocal(_)
            | PreHirExpr::Const(_, _) => {}
        }
    }

    fn assign_var(&mut self, name: &str, rhs: &PreHirExpr) {
        match rhs {
            // A register extended in place, whatever width its binding has.
            PreHirExpr::Cast {
                ty: NirType::Int { signed: false, .. },
                expr,
            } if matches!(expr.as_ref(), PreHirExpr::Var(source) if source == name) => {
                self.note_value(name, Reading::Integer);
            }
            PreHirExpr::Var(source) => self.copies.push((name.to_owned(), source.clone())),
            PreHirExpr::Load { ptr, ty } => {
                let places = self.places_at(ptr);
                self.note_load(&places, ty, None);
                self.loaded_into
                    .extend(places.into_iter().map(|place| (name.to_owned(), place)));
                self.walk(ptr, None);
            }
            PreHirExpr::Index {
                base,
                index,
                elem_ty,
            } => {
                let places = self.indexed_places(base, index, elem_ty);
                self.note_load(&places, elem_ty, None);
                self.loaded_into
                    .extend(places.into_iter().map(|place| (name.to_owned(), place)));
                self.walk(base, None);
                self.walk(index, Some(Reading::Integer));
            }
            _ => {
                if is_integer_valued(rhs) {
                    self.note_value(name, Reading::Integer);
                } else if is_float_valued(rhs, &self.types) {
                    self.note_value(name, Reading::FloatOrUnknown);
                }
                self.walk(rhs, None);
            }
        }
    }

    fn store(&mut self, places: Vec<Place>, value: &PreHirExpr) {
        if is_integer_valued(value) {
            self.stored_integer.extend(places);
            self.walk(value, None);
            return;
        }
        if is_float_valued(value, &self.types) {
            self.stored_float.extend(places.iter().cloned());
        }
        match value {
            PreHirExpr::Var(name) => self
                .stored_from
                .extend(places.into_iter().map(|place| (name.clone(), place))),
            PreHirExpr::Load { ptr, ty } => {
                let sources = self.places_at(ptr);
                self.note_load(&sources, ty, None);
                for source in sources {
                    self.moved
                        .extend(places.iter().map(|place| (source.clone(), place.clone())));
                }
                self.walk(ptr, None);
            }
            _ => self.walk(value, None),
        }
    }

    fn walk_stmts(&mut self, stmts: &[PreHirStmt]) {
        for stmt in stmts {
            self.walk_stmt(stmt);
        }
    }

    fn walk_stmt(&mut self, stmt: &PreHirStmt) {
        match stmt {
            PreHirStmt::Assign { lhs, rhs, .. } => match lhs {
                PreHirLValue::Var(name) => self.assign_var(name, rhs),
                PreHirLValue::Deref { ptr, .. } => {
                    let places = self.places_at(ptr);
                    self.store(places, rhs);
                    self.walk(ptr, None);
                }
                PreHirLValue::Index {
                    base,
                    index,
                    elem_ty,
                } => {
                    let places = self.indexed_places(base, index, elem_ty);
                    self.store(places, rhs);
                    self.walk(base, None);
                    self.walk(index, Some(Reading::Integer));
                }
                PreHirLValue::FieldAccess { base, .. } => {
                    self.walk(base, None);
                    self.walk(rhs, None);
                }
            },
            PreHirStmt::Expr(expr, _) => self.walk(expr, None),
            PreHirStmt::VaStart { va_list, .. } => self.walk(va_list, None),
            PreHirStmt::Return(Some(expr), _) => {
                let reading = reading_of(self.return_type).unwrap_or(Reading::FloatOrUnknown);
                self.walk(expr, Some(reading));
            }
            PreHirStmt::Block(body) => self.walk_stmts(body),
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                self.walk(cond, Some(Reading::Integer));
                self.walk_stmts(then_body);
                self.walk_stmts(else_body);
            }
            PreHirStmt::While { cond, body, .. } | PreHirStmt::DoWhile { body, cond, .. } => {
                self.walk(cond, Some(Reading::Integer));
                self.walk_stmts(body);
            }
            PreHirStmt::For {
                init,
                cond,
                update,
                body,
                ..
            } => {
                if let Some(init) = init {
                    self.walk_stmt(init);
                }
                if let Some(cond) = cond {
                    self.walk(cond, Some(Reading::Integer));
                }
                if let Some(update) = update {
                    self.walk_stmt(update);
                }
                self.walk_stmts(body);
            }
            PreHirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                self.walk(expr, Some(Reading::Integer));
                for case in cases {
                    self.walk_stmts(&case.body);
                }
                self.walk_stmts(default);
            }
            PreHirStmt::Return(None, _)
            | PreHirStmt::Label(_)
            | PreHirStmt::Goto(_)
            | PreHirStmt::Break
            | PreHirStmt::Continue => {}
        }
    }

    fn is_float_place(&self, place: &Place) -> bool {
        self.stored_float.contains(place)
            || self
                .loads
                .get(place)
                .is_some_and(|readings| readings.float_or_unknown)
    }

    /// Carry readings across copies, and from a binding to the memory it was
    /// loaded from. A value with nothing to say it is an integer is a float
    /// where it moves on into float memory: its source keeps the float type.
    fn solve(&mut self) {
        loop {
            let mut changed = false;
            for (left, right) in &self.copies {
                let mut joined = self.values.get(left).copied().unwrap_or_default();
                joined.absorb(self.values.get(right).copied().unwrap_or_default());
                for name in [left, right] {
                    changed |= self.values.entry(name.clone()).or_default().absorb(joined);
                }
            }
            for (name, place) in &self.loaded_into {
                if let Some(readings) = self.values.get(name) {
                    changed |= self
                        .loads
                        .entry(place.clone())
                        .or_default()
                        .absorb(*readings);
                }
            }
            for index in 0..self.stored_from.len() {
                let (name, place) = &self.stored_from[index];
                let integer = self
                    .values
                    .get(name)
                    .is_some_and(|readings| readings.integer);
                if !integer && self.is_float_place(place) {
                    let readings = self.values.entry(name.clone()).or_default();
                    changed |= !readings.float_or_unknown;
                    readings.float_or_unknown = true;
                }
            }
            for index in 0..self.moved.len() {
                let (source, destination) = &self.moved[index];
                let integer = self
                    .loads
                    .get(source)
                    .is_some_and(|readings| readings.integer);
                if !integer && self.is_float_place(destination) {
                    let readings = self.loads.entry(source.clone()).or_default();
                    changed |= !readings.float_or_unknown;
                    readings.float_or_unknown = true;
                }
            }
            if !changed {
                break;
            }
        }
        for (name, place) in &self.stored_from {
            if self
                .values
                .get(name)
                .is_some_and(|readings| readings.integer && !readings.float_or_unknown)
            {
                self.stored_integer.insert(place.clone());
            }
        }
    }
}

fn reading_of(ty: &NirType) -> Option<Reading> {
    match ty {
        NirType::Bool | NirType::Int { .. } | NirType::Ptr(_) => Some(Reading::Integer),
        NirType::Float { .. } => Some(Reading::FloatOrUnknown),
        NirType::Unknown | NirType::Aggregate { .. } | NirType::Vector(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WORD: NirType = NirType::Int {
        bits: 32,
        signed: false,
    };
    const SINGLE: NirType = NirType::Float { bits: 32 };

    fn binding(name: &str, ty: NirType) -> PreHirBinding {
        PreHirBinding {
            name: name.to_owned(),
            ty,
            surface_type_name: None,
            origin: Some(NirBindingOrigin::Temp),
            initializer: None,
        }
    }

    fn var(name: &str) -> PreHirExpr {
        PreHirExpr::Var(name.to_owned())
    }

    fn load(name: &str, ty: NirType) -> PreHirExpr {
        PreHirExpr::Load {
            ptr: Box::new(var(name)),
            ty,
        }
    }

    fn assign(lhs: &str, rhs: PreHirExpr) -> PreHirStmt {
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var(lhs.to_owned()),
            rhs,
        }
    }

    fn store(ptr: &str, rhs: PreHirExpr) -> PreHirStmt {
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Deref {
                ptr: Box::new(var(ptr)),
                ty: WORD,
            },
            rhs,
        }
    }

    fn function(locals: Vec<PreHirBinding>, body: Vec<PreHirStmt>) -> PreHirFunction {
        PreHirFunction {
            name: "viewed".to_owned(),
            params: vec![
                binding("p", NirType::Ptr(Box::new(WORD))),
                binding("q", NirType::Ptr(Box::new(WORD))),
                binding("x", SINGLE),
            ],
            locals,
            body,
            return_type: WORD,
            is_64bit: true,
            ..Default::default()
        }
    }

    fn float_pointer() -> NirType {
        NirType::Ptr(Box::new(SINGLE))
    }

    fn word_pointer() -> NirType {
        NirType::Ptr(Box::new(WORD))
    }

    /// `v = *p; *p = x; return v;`: the float goes into memory that is also
    /// read as an integer, so neither `p` nor `v` may become a float.
    #[test]
    fn memory_reloaded_as_an_integer_keeps_its_integer_element() {
        let func = function(
            vec![binding("v", WORD)],
            vec![
                assign("v", load("p", WORD)),
                store("p", var("x")),
                PreHirStmt::Return(Some(var("v")), Default::default()),
            ],
        );

        let viewed = integer_viewed_memory(&func);

        assert_eq!(viewed.restrict("p", float_pointer()), word_pointer());
        assert_eq!(viewed.restrict("v", SINGLE), WORD);
        assert_eq!(viewed.restrict("q", float_pointer()), float_pointer());
    }

    /// An unsigned division, shift or mask states its view of an operand with a
    /// cast of the same width. That is not a conversion, so the memory behind
    /// the operand stays integer, through a load or through a variable.
    #[test]
    fn an_unsigned_view_under_an_integer_operator_keeps_the_integer_element() {
        let view = |inner: PreHirExpr| PreHirExpr::Cast {
            ty: WORD,
            expr: Box::new(inner),
        };
        let operator = |op, inner: PreHirExpr| PreHirExpr::Binary {
            op,
            lhs: Box::new(view(inner)),
            rhs: Box::new(PreHirExpr::Const(4, WORD)),
            ty: WORD,
        };
        use PreHirBinaryOp as Op;
        for op in [Op::Div, Op::Mod, Op::Shr, Op::And] {
            let direct = function(
                vec![],
                vec![
                    PreHirStmt::Return(Some(operator(op, load("p", WORD))), Default::default()),
                    store("p", var("x")),
                ],
            );
            let through_a_variable = function(
                vec![binding("v", WORD)],
                vec![
                    assign("v", load("p", WORD)),
                    store("p", var("x")),
                    PreHirStmt::Return(Some(operator(op, var("v"))), Default::default()),
                ],
            );
            for func in [direct, through_a_variable] {
                let viewed = integer_viewed_memory(&func);
                assert_eq!(
                    viewed.restrict("p", float_pointer()),
                    word_pointer(),
                    "{op:?} {:?}",
                    func.body
                );
            }
        }
        // A conversion from a float load still is one.
        let converted = function(
            vec![],
            vec![PreHirStmt::Return(
                Some(operator(Op::Div, load("p", SINGLE))),
                Default::default(),
            )],
        );
        assert_eq!(
            integer_viewed_memory(&converted).restrict("p", float_pointer()),
            float_pointer()
        );
    }

    /// A value loaded from `p` that is read as a float, or moved on into float
    /// memory with nothing to say it is an integer, leaves `p` a float.
    #[test]
    fn memory_read_as_a_float_keeps_its_float_element() {
        let read = function(
            vec![binding("v", SINGLE)],
            vec![assign("v", load("p", SINGLE)), store("p", var("x"))],
        );
        let moved = function(
            vec![],
            vec![store("q", var("x")), store("q", load("p", WORD))],
        );

        for func in [read, moved] {
            let viewed = integer_viewed_memory(&func);
            assert_eq!(viewed.restrict("p", float_pointer()), float_pointer());
        }
    }
}
