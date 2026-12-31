//! When may a disjoint-live-range merge widen a narrow variable?
//!
//! Merging a narrow temporary into a wider one makes every read of the narrow
//! name read the wide storage. The value held there is whatever the
//! assignments leave above the narrow width, and a read that looks above that
//! width (a compare against a 32-bit peer, a truth test, a right shift, a
//! flag intrinsic) then sees a different number. The width alone cannot be
//! trusted to say how a value must be extended: the narrow temporary's
//! signedness is settled later, by the very uses that read it.
//!
//! The rule implemented here, per narrow name `N` of original width `n`:
//!
//! * every read of `N` is classified by what it observes above bit `n`
//!   ([`Need`]): nothing (a modular operation whose result is no wider than
//!   `n`, a narrowing cast, a store), only that the value is some extension of
//!   its `n` low bits (a truth test), a particular extension (an ordered
//!   compare, a `>>`, a widening cast), or something that cannot be preserved
//!   (an index, a flag intrinsic);
//! * the needs of all reads must agree on one extension;
//! * the widening is then allowed, and every assignment into `N` is made to
//!   produce that extension explicitly ([`plan_extension_casts`]), so the
//!   merged storage holds exactly what the readers interpret.
//!
//! Anything the classification cannot prove stays unmerged.

use crate::prelude::*;
use crate::{HashMap, HashSet};

/// How the bits above a variable's own width must be filled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Ext {
    Zero,
    Sign,
}

impl Ext {
    fn signed(self) -> bool {
        self == Ext::Sign
    }
}

/// What a read of a narrow variable observes above the variable's width.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Need {
    /// Only the low `n` bits (modular arithmetic truncated to `n`, stores).
    Free,
    /// A consumer that truncates to `min_bits`: free when the variable is at
    /// least that wide, otherwise it reads the extension the variable's own
    /// declared type gives it (a copy into a wider variable).
    Narrowing,
    /// A cast to `min_bits`: free when the variable is at least that wide,
    /// otherwise it reads the extension of the cast's own type, whatever type
    /// recovery made of the variable (`canonicalize_extension_binding_casts`).
    Cast(Ext),
    /// A bare read whose consumer depends on the variable's width (a flag
    /// intrinsic): the read is rewritten to a cast to the declared type.
    ReadCast,
    /// The value must be an extension of its low `n` bits, either kind
    /// (`x != 0`, `x && y`, a shift count).
    Normalized,
    /// The value must be this extension of its low `n` bits.
    Extended(Ext),
    /// The read depends on state a wider variable cannot reproduce.
    Exact,
}

#[derive(Clone, Copy, Debug)]
struct ReadUse {
    need: Need,
    /// The read stays equivalent only while the variable is at least this wide
    /// (a compare against a wider peer reads the variable's own extension).
    min_bits: u32,
}

const FREE: ReadUse = ReadUse {
    need: Need::Free,
    min_bits: 0,
};
const NORMALIZED: ReadUse = ReadUse {
    need: Need::Normalized,
    min_bits: 0,
};
const EXACT: ReadUse = ReadUse {
    need: Need::Exact,
    min_bits: 0,
};

/// A read of the variable that only observes its low `bits` bits, if the
/// consumer truncates to a known integer width.
fn narrowing_use(ty: &NirType) -> ReadUse {
    match ty {
        NirType::Int { bits, .. } => ReadUse {
            need: Need::Narrowing,
            min_bits: *bits,
        },
        // A cast to bool, or a store into one, is a truth test.
        NirType::Bool => NORMALIZED,
        _ => EXACT,
    }
}

/// What a widened name's assignments must produce.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Requirement {
    /// Nothing above the original width is observed.
    None,
    /// Some extension of the low bits.
    Normalized,
    /// This extension of the low bits.
    Extension(Ext),
}

/// What the merge must do for a name it widens.
#[derive(Clone, Debug)]
pub(super) struct WidenedName {
    /// The name's own width before the merge.
    pub(super) bits: u32,
    /// What its assignments must produce.
    pub(super) requirement: Requirement,
    /// Its width-sensitive bare reads become casts to this declared type.
    pub(super) read_cast: Option<NirType>,
}

impl WidenedName {
    pub(super) fn is_noop(&self) -> bool {
        self.requirement == Requirement::None && self.read_cast.is_none()
    }
}

pub(super) struct WideningFacts {
    uses: HashMap<String, Vec<ReadUse>>,
    /// Declared type of every binding when the pass started.
    types: HashMap<String, NirType>,
    params: HashSet<String>,
    return_type: NirType,
}

impl WideningFacts {
    pub(super) fn collect(func: &PreHirFunction) -> Self {
        let types: HashMap<String, NirType> = func
            .locals
            .iter()
            .chain(func.params.iter())
            .map(|binding| (binding.name.clone(), binding.ty.clone()))
            .collect();
        let params = func
            .params
            .iter()
            .map(|binding| binding.name.clone())
            .collect();
        let mut facts = Self {
            uses: HashMap::default(),
            types,
            params,
            return_type: func.return_type.clone(),
        };
        facts.visit_stmts(&func.body);
        for binding in func.locals.iter().chain(func.params.iter()) {
            if let Some(initializer) = &binding.initializer {
                // An initializer is evaluated outside the statement list.
                facts.visit_expr(initializer, EXACT);
            }
        }
        facts
    }

    /// The width `name` had when the pass started, when it is an integer.
    pub(super) fn original_bits(&self, name: &str) -> Option<u32> {
        match self.types.get(name)? {
            NirType::Int { bits, .. } => Some(*bits),
            _ => None,
        }
    }

    /// What every assignment into `name` must produce for the storage of
    /// `name` to be replaced by one `to_bits` wide, or `None` when a read of
    /// `name` cannot be preserved at that width.
    pub(super) fn widening_requirement(&self, name: &str, from_bits: u32) -> Option<WidenedName> {
        let mut requirement = Requirement::None;
        let mut read_cast = None;
        for read in self.uses.get(name).map(Vec::as_slice).unwrap_or_default() {
            let need = match read.need {
                Need::Narrowing | Need::Cast(_) if from_bits >= read.min_bits => Need::Free,
                Need::Cast(ext) => Need::Extended(ext),
                Need::Narrowing => match self.types.get(name) {
                    // The pass is semantics-preserving on the IR as typed
                    // now: the read sees the extension the declared type
                    // gives the value.
                    Some(NirType::Int { bits, signed }) if *bits == from_bits => {
                        Need::Extended(if *signed { Ext::Sign } else { Ext::Zero })
                    }
                    _ => return None,
                },
                _ if read.min_bits > from_bits => return None,
                other => other,
            };
            if need == Need::ReadCast {
                match self.types.get(name) {
                    Some(ty @ NirType::Int { bits, .. }) if *bits == from_bits => {
                        read_cast = Some(ty.clone());
                        continue;
                    }
                    _ => return None,
                }
            }
            requirement = match (requirement, need) {
                (_, Need::Exact | Need::Narrowing | Need::Cast(_) | Need::ReadCast) => {
                    return None;
                }
                (current, Need::Free) => current,
                (Requirement::None, Need::Normalized) => Requirement::Normalized,
                (current, Need::Normalized) => current,
                (Requirement::None | Requirement::Normalized, Need::Extended(ext)) => {
                    Requirement::Extension(ext)
                }
                (Requirement::Extension(have), Need::Extended(want)) => {
                    if have != want {
                        return None;
                    }
                    Requirement::Extension(have)
                }
            };
        }
        Some(WidenedName {
            bits: from_bits,
            requirement,
            read_cast,
        })
    }

    fn record(&mut self, name: &str, read: ReadUse) {
        self.uses.entry(name.to_owned()).or_default().push(read);
    }

    fn visit_stmts(&mut self, stmts: &[PreHirStmt]) {
        for stmt in stmts {
            self.visit_stmt(stmt);
        }
    }

    fn visit_stmt(&mut self, stmt: &PreHirStmt) {
        match stmt {
            PreHirStmt::Assign { lhs, rhs, .. } => {
                let rhs_use = match lhs {
                    PreHirLValue::Var(target) => match self.types.get(target) {
                        Some(ty) => narrowing_use(ty),
                        None => EXACT,
                    },
                    PreHirLValue::Deref { ty, .. }
                    | PreHirLValue::FieldAccess { ty, .. }
                    | PreHirLValue::Index { elem_ty: ty, .. } => narrowing_use(ty),
                };
                self.visit_lvalue(lhs);
                self.visit_expr(rhs, rhs_use);
            }
            PreHirStmt::Expr(expr, _) => self.visit_expr(expr, FREE),
            PreHirStmt::Return(Some(expr), _) => {
                let ret = narrowing_use(&self.return_type.clone());
                self.visit_expr(expr, ret);
            }
            PreHirStmt::Block(body) => self.visit_stmts(body),
            PreHirStmt::While { cond, body, .. } | PreHirStmt::DoWhile { body, cond, .. } => {
                self.visit_expr(cond, NORMALIZED);
                self.visit_stmts(body);
            }
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                self.visit_expr(cond, NORMALIZED);
                self.visit_stmts(then_body);
                self.visit_stmts(else_body);
            }
            PreHirStmt::For {
                init,
                cond,
                update,
                body,
                ..
            } => {
                if let Some(init) = init {
                    self.visit_stmt(init);
                }
                if let Some(cond) = cond {
                    self.visit_expr(cond, NORMALIZED);
                }
                if let Some(update) = update {
                    self.visit_stmt(update);
                }
                self.visit_stmts(body);
            }
            PreHirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                self.visit_expr(expr, EXACT);
                for case in cases {
                    self.visit_stmts(&case.body);
                }
                self.visit_stmts(default);
            }
            PreHirStmt::VaStart { va_list, .. } => self.visit_expr(va_list, EXACT),
            PreHirStmt::Label(_)
            | PreHirStmt::Goto(_)
            | PreHirStmt::Return(None, _)
            | PreHirStmt::Break
            | PreHirStmt::Continue => {}
        }
    }

    fn visit_lvalue(&mut self, lvalue: &PreHirLValue) {
        match lvalue {
            PreHirLValue::Var(_) => {}
            PreHirLValue::Deref { ptr, .. } => self.visit_expr(ptr, EXACT),
            PreHirLValue::Index { base, index, .. } => {
                self.visit_expr(base, EXACT);
                self.visit_expr(index, EXACT);
            }
            PreHirLValue::FieldAccess { base, .. } => self.visit_expr(base, EXACT),
        }
    }

    /// `at` is what a bare `Var` at this position would be read as.
    fn visit_expr(&mut self, expr: &PreHirExpr, at: ReadUse) {
        match expr {
            PreHirExpr::Var(name) => self.record(name, at),
            PreHirExpr::AddressOfLocal(name) => self.record(name, EXACT),
            PreHirExpr::AddressOfGlobal(_) | PreHirExpr::Const(_, _) => {}
            PreHirExpr::Cast { ty, expr } => {
                let read = match (ty, expr.as_ref()) {
                    (NirType::Int { bits, signed }, PreHirExpr::Var(_)) => ReadUse {
                        need: Need::Cast(if *signed { Ext::Sign } else { Ext::Zero }),
                        min_bits: *bits,
                    },
                    _ => narrowing_use(ty),
                };
                self.visit_expr(expr, read);
            }
            PreHirExpr::Unary { op, expr, ty } => {
                let inner = match op {
                    PreHirUnaryOp::Not => NORMALIZED,
                    PreHirUnaryOp::Neg | PreHirUnaryOp::BitNot => narrowing_use(ty),
                };
                self.visit_expr(expr, inner);
            }
            PreHirExpr::Binary { op, lhs, rhs, ty } => {
                let (left, right) = self.binary_operand_uses(*op, lhs, rhs, ty);
                self.visit_expr(lhs, left);
                self.visit_expr(rhs, right);
            }
            PreHirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ty,
            } => {
                self.visit_expr(cond, NORMALIZED);
                let arm = narrowing_use(ty);
                self.visit_expr(then_expr, arm);
                self.visit_expr(else_expr, arm);
            }
            PreHirExpr::Call { target, args, .. } => {
                // The flag intrinsics compute at their first operand's width.
                let width_sensitive = fission_midend_prehir::util::is_pure_intrinsic_call(target);
                for arg in args {
                    match arg {
                        PreHirExpr::Var(name) if width_sensitive => self.record(
                            name,
                            ReadUse {
                                need: Need::ReadCast,
                                min_bits: 0,
                            },
                        ),
                        _ => self.visit_expr(arg, FREE),
                    }
                }
            }
            PreHirExpr::Load { ptr, .. } => self.visit_expr(ptr, EXACT),
            PreHirExpr::PtrOffset { base, .. }
            | PreHirExpr::FieldAccess { base, .. }
            | PreHirExpr::AggregateCopy { src: base, .. } => self.visit_expr(base, EXACT),
            PreHirExpr::Index { base, index, .. } => {
                self.visit_expr(base, EXACT);
                self.visit_expr(index, EXACT);
            }
        }
    }

    fn binary_operand_uses(
        &self,
        op: PreHirBinaryOp,
        lhs: &PreHirExpr,
        rhs: &PreHirExpr,
        ty: &NirType,
    ) -> (ReadUse, ReadUse) {
        use PreHirBinaryOp as Op;
        match op {
            // Modular: the low bits of the result depend on the low bits of
            // the operands only, provided the result is no wider than them.
            Op::Add | Op::Sub | Op::Mul | Op::And | Op::Or | Op::Xor => {
                let operand = narrowing_use(ty);
                (operand, operand)
            }
            Op::Shl => (narrowing_use(ty), NORMALIZED),
            Op::Shr => (ext_use(Ext::Zero, 0), NORMALIZED),
            Op::Sar => (ext_use(Ext::Sign, 0), NORMALIZED),
            Op::LogicalAnd | Op::LogicalOr => (NORMALIZED, NORMALIZED),
            Op::Eq | Op::Ne => {
                let left = self.compare_use(rhs, None);
                let right = self.compare_use(lhs, None);
                (left, right)
            }
            Op::Lt | Op::Le | Op::Gt | Op::Ge => (
                self.compare_use(rhs, Some(Ext::Zero)),
                self.compare_use(lhs, Some(Ext::Zero)),
            ),
            Op::SLt | Op::SLe | Op::SGt | Op::SGe => (
                self.compare_use(rhs, Some(Ext::Sign)),
                self.compare_use(lhs, Some(Ext::Sign)),
            ),
            Op::Div | Op::Mod => {
                let ext = match ty {
                    NirType::Int { signed: true, .. } => Ext::Sign,
                    NirType::Int { .. } => Ext::Zero,
                    _ => return (EXACT, EXACT),
                };
                (
                    self.compare_use(rhs, Some(ext)),
                    self.compare_use(lhs, Some(ext)),
                )
            }
        }
    }

    /// The use of `operand` where it meets `peer` at a common width (a
    /// compare or a division). At the operands' own width only the low bits
    /// are looked at; once `operand` is wider the full value is, so it must
    /// carry the extension `peer` is held with (`op_ext` forces it for ordered
    /// compares, where the peer must already be held that way).
    fn compare_use(&self, peer: &PreHirExpr, op_ext: Option<Ext>) -> ReadUse {
        let Some(peer_view) = self.peer_view(peer) else {
            return EXACT;
        };
        match peer_view {
            PeerView::Typed { bits, ext } => match op_ext {
                Some(want) if want != ext => EXACT,
                _ => ReadUse {
                    need: Need::Extended(ext),
                    min_bits: bits,
                },
            },
            PeerView::Constant(value) => const_compare_use(value, op_ext),
        }
    }

    /// How the peer of a compare is held: by the declared type of a
    /// parameter or by the result type of a normalized expression. A local
    /// variable is not stable (it may itself be widened by this pass).
    fn peer_view(&self, peer: &PreHirExpr) -> Option<PeerView> {
        let held = |ty: &NirType| match ty {
            NirType::Int { bits, signed } => Some(PeerView::Typed {
                bits: *bits,
                ext: if *signed { Ext::Sign } else { Ext::Zero },
            }),
            _ => None,
        };
        match peer {
            PreHirExpr::Var(name) if self.params.contains(name) => held(self.types.get(name)?),
            PreHirExpr::Var(_) => None,
            PreHirExpr::Const(value, _) => Some(PeerView::Constant(*value)),
            PreHirExpr::Cast { ty, .. }
            | PreHirExpr::Load { ty, .. }
            | PreHirExpr::Binary { ty, .. }
            | PreHirExpr::Unary { ty, .. }
            | PreHirExpr::Index { elem_ty: ty, .. } => held(ty),
            _ => None,
        }
    }
}

fn ext_use(ext: Ext, min_bits: u32) -> ReadUse {
    ReadUse {
        need: Need::Extended(ext),
        min_bits,
    }
}

#[derive(Clone, Copy, Debug)]
enum PeerView {
    Typed { bits: u32, ext: Ext },
    Constant(i64),
}

/// The use of a variable compared with the constant `value`. The constant is
/// held as a full 64-bit number; the compare at the variable's own width saw
/// only its low bits, so the widened compare must see the same number: `value`
/// has to be the extension, by the kind the compare needs, of an `n`-bit
/// pattern.
fn const_compare_use(value: i64, op_ext: Option<Ext>) -> ReadUse {
    let ext = match (op_ext, value < 0) {
        // A negative constant is never a zero extension.
        (Some(Ext::Zero), true) => return EXACT,
        (Some(want), _) => want,
        (None, true) => Ext::Sign,
        // Equality with a small non-negative constant: both extensions agree.
        (None, false) => {
            return ReadUse {
                need: Need::Normalized,
                min_bits: constant_min_bits(value, Ext::Sign),
            };
        }
    };
    ReadUse {
        need: Need::Extended(ext),
        min_bits: constant_min_bits(value, ext),
    }
}

/// The least width at which `value` is the `ext` extension of an
/// `n`-bit pattern.
fn constant_min_bits(value: i64, ext: Ext) -> u32 {
    for bits in [8u32, 16, 32, 64] {
        let fits = match ext {
            Ext::Sign => {
                bits == 64 || (value >= -(1i64 << (bits - 1)) && value < (1i64 << (bits - 1)))
            }
            Ext::Zero => bits == 64 || (value >= 0 && value < (1i64 << bits)),
        };
        if fits {
            return bits;
        }
    }
    64
}

/// How an assignment's right-hand side is held, for deciding whether it
/// already is the extension a read needs.
fn held_kind(rhs: &PreHirExpr) -> Option<(u32, Ext)> {
    let of = |ty: &NirType| match ty {
        NirType::Int { bits, signed } => Some((*bits, if *signed { Ext::Sign } else { Ext::Zero })),
        _ => None,
    };
    match rhs {
        PreHirExpr::Cast { ty, .. }
        | PreHirExpr::Load { ty, .. }
        | PreHirExpr::Binary { ty, .. }
        | PreHirExpr::Unary { ty, .. }
        | PreHirExpr::Index { elem_ty: ty, .. } => of(ty),
        _ => None,
    }
}

fn already_extended(rhs: &PreHirExpr, bits: u32, requirement: Requirement) -> bool {
    if let PreHirExpr::Const(value, _) = rhs {
        let fits = |ext| constant_min_bits(*value, ext) <= bits;
        return match requirement {
            Requirement::None => true,
            Requirement::Normalized => fits(Ext::Sign) || fits(Ext::Zero),
            Requirement::Extension(ext) => fits(ext),
        };
    }
    match (held_kind(rhs), requirement) {
        (_, Requirement::None) => true,
        (Some((rhs_bits, _)), Requirement::Normalized) => rhs_bits == bits,
        (Some((rhs_bits, held)), Requirement::Extension(want)) => rhs_bits == bits && held == want,
        (None, _) => false,
    }
}

/// Re-express a 32-bit operation tagged signed as the same operation tagged
/// unsigned and reinterpreted as signed: `(int)(a + b)`. The low bits of these
/// operations do not depend on the tag, and pruning keeps a cast that changes
/// the signedness, unlike one to the node's own type.
fn spell_sign_extension(rhs: &mut PreHirExpr, bits: u32) -> bool {
    use PreHirBinaryOp as Op;
    // A narrower result is cut to its signed type where it is printed.
    if bits != 32 {
        return false;
    }
    let ty = match rhs {
        PreHirExpr::Binary {
            op: Op::Add | Op::Sub | Op::Mul | Op::And | Op::Or | Op::Xor | Op::Shl | Op::Shr,
            ty,
            ..
        }
        | PreHirExpr::Unary { ty, .. }
        | PreHirExpr::Select { ty, .. } => ty,
        _ => return false,
    };
    if *ty != (NirType::Int { bits, signed: true }) {
        return false;
    }
    *ty = NirType::Int {
        bits,
        signed: false,
    };
    let inner = std::mem::replace(rhs, PreHirExpr::Const(0, NirType::Unknown));
    *rhs = PreHirExpr::Cast {
        ty: NirType::Int { bits, signed: true },
        expr: Box::new(inner),
    };
    true
}

/// Whether C reads `expr` as a signed value of `bits` bits without a cast. The
/// `signed` tag of an arithmetic node does not make C compute it signed: C
/// takes that from the operands, and the printer adds no cast where such a
/// node is only widened.
fn c_reads_signed(expr: &PreHirExpr, bits: u32, types: &HashMap<String, NirType>) -> bool {
    use PreHirBinaryOp as Op;
    match expr {
        PreHirExpr::Binary { op, lhs, rhs, .. } => match op {
            Op::Add | Op::Sub | Op::Mul | Op::And | Op::Or | Op::Xor => {
                c_reads_signed(lhs, bits, types) && c_reads_signed(rhs, bits, types)
            }
            Op::Shl => c_reads_signed(lhs, bits, types),
            // These read their operands in the signedness the node names.
            Op::Div | Op::Mod | Op::Sar => true,
            _ => false,
        },
        PreHirExpr::Unary { expr, .. } => c_reads_signed(expr, bits, types),
        PreHirExpr::Select {
            then_expr,
            else_expr,
            ..
        } => c_reads_signed(then_expr, bits, types) && c_reads_signed(else_expr, bits, types),
        PreHirExpr::Const(..) => true,
        // An unsigned operand narrower than `int` is promoted to `int`.
        other => matches!(source_kind(other, types), Some((width, signed))
            if if signed { width <= bits } else { width < bits && width < 32 }),
    }
}

/// The integer width and signedness `expr` is converted from when it is cast.
/// A constant carries its value and needs no source view.
fn source_kind(expr: &PreHirExpr, types: &HashMap<String, NirType>) -> Option<(u32, bool)> {
    let ty = match expr {
        PreHirExpr::Const(..) => return None,
        PreHirExpr::Var(name) => types.get(name)?.clone(),
        other => expr_type(other),
    };
    match ty {
        NirType::Int { bits, signed } => Some((bits, signed)),
        _ => None,
    }
}

/// `rhs`, converted to the `bits`-wide name's old type and extended from there
/// as `signed` says.
///
/// A widening integer cast names its extension by its destination
/// (`canonicalize_extension_binding_casts` reads it so), while C extends by the
/// source. Both readings agree only when a cast that widens has the source's
/// signedness: a plain `(int)x` over a `uchar` would be read as a sign
/// extension, and a zero-extending load would print as `(int)(char)x`.
fn extension_cast(
    rhs: PreHirExpr,
    bits: u32,
    signed: bool,
    source: Option<(u32, bool)>,
) -> PreHirExpr {
    let cast = |signed, expr| PreHirExpr::Cast {
        ty: NirType::Int { bits, signed },
        expr: Box::new(expr),
    };
    match source {
        Some((source_bits, source_signed)) if source_bits < bits && source_signed != signed => {
            let widened = cast(source_signed, rhs);
            // A zero-extended value is not negative at `bits`, so both
            // extensions of it agree. A sign-extended one is reinterpreted.
            if source_signed {
                cast(signed, widened)
            } else {
                widened
            }
        }
        _ => cast(signed, rhs),
    }
}

/// Make every assignment into a widened name produce the extension its
/// readers need: `x = rhs` becomes `x = (intN)rhs` or `x = (uintN)rhs`.
/// `types` are the binding types before the merge renames anything.
pub(super) fn apply_widening_plan(
    func: &mut super::PreHirFunction,
    plan: &HashMap<String, WidenedName>,
) -> bool {
    let types = func
        .locals
        .iter()
        .chain(func.params.iter())
        .map(|binding| (binding.name.clone(), binding.ty.clone()))
        .collect();
    let mut changed = plan_extension_casts(&mut func.body, plan, &types);
    changed |= plan_read_casts(&mut func.body, plan);
    changed
}

fn plan_extension_casts(
    body: &mut [PreHirStmt],
    plan: &HashMap<String, WidenedName>,
    types: &HashMap<String, NirType>,
) -> bool {
    let mut changed = false;
    for stmt in body {
        match stmt {
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                rhs,
                ..
            } => {
                let Some(&WidenedName {
                    bits, requirement, ..
                }) = plan.get(name.as_str())
                else {
                    continue;
                };
                if requirement == Requirement::Extension(Ext::Sign)
                    && !c_reads_signed(rhs, bits, types)
                    && spell_sign_extension(rhs, bits)
                {
                    changed = true;
                    continue;
                }
                if already_extended(rhs, bits, requirement) {
                    continue;
                }
                let signed = match requirement {
                    Requirement::Extension(ext) => ext.signed(),
                    Requirement::Normalized | Requirement::None => false,
                };
                let source = source_kind(rhs, types);
                let inner = std::mem::replace(rhs, PreHirExpr::Const(0, NirType::Unknown));
                *rhs = extension_cast(inner, bits, signed, source);
                changed = true;
            }
            PreHirStmt::Block(inner)
            | PreHirStmt::While { body: inner, .. }
            | PreHirStmt::DoWhile { body: inner, .. } => {
                changed |= plan_extension_casts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(inner),
                    plan,
                    types,
                );
            }
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                changed |= plan_extension_casts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body),
                    plan,
                    types,
                );
                changed |= plan_extension_casts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body),
                    plan,
                    types,
                );
            }
            PreHirStmt::For {
                init, update, body, ..
            } => {
                if let Some(init) = init {
                    changed |=
                        plan_extension_casts(std::slice::from_mut(init.as_mut()), plan, types);
                }
                if let Some(update) = update {
                    changed |=
                        plan_extension_casts(std::slice::from_mut(update.as_mut()), plan, types);
                }
                changed |= plan_extension_casts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                    plan,
                    types,
                );
            }
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    changed |= plan_extension_casts(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body),
                        plan,
                        types,
                    );
                }
                changed |= plan_extension_casts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default),
                    plan,
                    types,
                );
            }
            _ => {}
        }
    }
    changed
}

/// Rewrite the width-sensitive bare reads of widened names (arguments of the
/// flag intrinsics) into casts to the declared type, so they keep computing at
/// the width and extension the narrow variable had.
fn plan_read_casts(body: &mut [PreHirStmt], plan: &HashMap<String, WidenedName>) -> bool {
    let mut changed = false;
    for stmt in body {
        match stmt {
            PreHirStmt::Assign { lhs, rhs, .. } => {
                match lhs {
                    PreHirLValue::Var(_) => {}
                    PreHirLValue::Deref { ptr, .. } => changed |= cast_reads_in_expr(ptr, plan),
                    PreHirLValue::Index { base, index, .. } => {
                        changed |= cast_reads_in_expr(base, plan);
                        changed |= cast_reads_in_expr(index, plan);
                    }
                    PreHirLValue::FieldAccess { base, .. } => {
                        changed |= cast_reads_in_expr(base, plan)
                    }
                }
                changed |= cast_reads_in_expr(rhs, plan);
            }
            PreHirStmt::Expr(expr, _) | PreHirStmt::Return(Some(expr), _) => {
                changed |= cast_reads_in_expr(expr, plan)
            }
            PreHirStmt::VaStart { va_list, .. } => changed |= cast_reads_in_expr(va_list, plan),
            PreHirStmt::Block(inner) => {
                changed |= plan_read_casts(std::rc::Rc::<Vec<PreHirStmt>>::make_mut(inner), plan);
            }
            PreHirStmt::While { cond, body, .. } | PreHirStmt::DoWhile { body, cond, .. } => {
                changed |= cast_reads_in_expr(cond, plan);
                changed |= plan_read_casts(std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body), plan);
            }
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                changed |= cast_reads_in_expr(cond, plan);
                changed |=
                    plan_read_casts(std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body), plan);
                changed |=
                    plan_read_casts(std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body), plan);
            }
            PreHirStmt::For {
                init,
                cond,
                update,
                body,
                ..
            } => {
                if let Some(init) = init {
                    changed |= plan_read_casts(std::slice::from_mut(init.as_mut()), plan);
                }
                if let Some(cond) = cond {
                    changed |= cast_reads_in_expr(cond, plan);
                }
                if let Some(update) = update {
                    changed |= plan_read_casts(std::slice::from_mut(update.as_mut()), plan);
                }
                changed |= plan_read_casts(std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body), plan);
            }
            PreHirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                changed |= cast_reads_in_expr(expr, plan);
                for case in cases {
                    changed |= plan_read_casts(
                        std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body),
                        plan,
                    );
                }
                changed |= plan_read_casts(std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default), plan);
            }
            PreHirStmt::Label(_)
            | PreHirStmt::Goto(_)
            | PreHirStmt::Return(None, _)
            | PreHirStmt::Break
            | PreHirStmt::Continue => {}
        }
    }
    changed
}

fn cast_reads_in_expr(expr: &mut PreHirExpr, plan: &HashMap<String, WidenedName>) -> bool {
    let mut changed = false;
    match expr {
        PreHirExpr::Var(_)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::Const(_, _) => {}
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::Load { ptr: expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. }
        | PreHirExpr::FieldAccess { base: expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. } => changed |= cast_reads_in_expr(expr, plan),
        PreHirExpr::Binary { lhs, rhs, .. } => {
            changed |= cast_reads_in_expr(lhs, plan);
            changed |= cast_reads_in_expr(rhs, plan);
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            changed |= cast_reads_in_expr(cond, plan);
            changed |= cast_reads_in_expr(then_expr, plan);
            changed |= cast_reads_in_expr(else_expr, plan);
        }
        PreHirExpr::Index { base, index, .. } => {
            changed |= cast_reads_in_expr(base, plan);
            changed |= cast_reads_in_expr(index, plan);
        }
        PreHirExpr::Call { target, args, .. } => {
            let width_sensitive = fission_midend_prehir::util::is_pure_intrinsic_call(target);
            for arg in args {
                if width_sensitive
                    && let PreHirExpr::Var(name) = arg
                    && let Some(WidenedName {
                        read_cast: Some(ty),
                        ..
                    }) = plan.get(name.as_str())
                {
                    let inner = std::mem::replace(arg, PreHirExpr::Const(0, NirType::Unknown));
                    *arg = PreHirExpr::Cast {
                        ty: ty.clone(),
                        expr: Box::new(inner),
                    };
                    changed = true;
                } else {
                    changed |= cast_reads_in_expr(arg, plan);
                }
            }
        }
    }
    changed
}
