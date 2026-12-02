//! Static semantics: names, operand directions and widths.
//!
//! A width parameter ranges over a finite, declared set, so an op is checked
//! by checking every instance (`W = 8`, `W = 16`, ...). That keeps typing
//! decidable with no solver: the result is a table of monomorphic instances,
//! and a diagnostic for an instance names it.

use super::syntax::{
    AliasDecl, BinOp, Builtin, CastKind, CmpOp, Diagnostic, Direction, EncodingField, Endian, Expr,
    ExprKind, Ident, Item, OpDecl, Span, Spec, Stmt, UnOp, WidthExpr,
};
use std::collections::{BTreeMap, BTreeSet};

/// Widest value the fragment has.
pub const MAX_WIDTH: u32 = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Register {
    pub name: String,
    pub width: u32,
    pub offset: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alias {
    pub name: String,
    pub base: usize,
    pub hi: u32,
    pub lo: u32,
    pub zero_extend: bool,
}

impl Alias {
    pub fn width(&self) -> u32 {
        self.hi - self.lo + 1
    }
}

/// Named storage: a register or a slice of one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Storage {
    Register(usize),
    Alias(usize),
}

/// A typed, resolved expression.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TExpr {
    pub kind: TExprKind,
    pub width: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TExprKind {
    Const(u64),
    Local(usize),
    Operand(usize),
    Storage(Storage),
    Unary(UnOp, Box<TExpr>),
    Binary(BinOp, Box<TExpr>, Box<TExpr>),
    Compare(CmpOp, Box<TExpr>, Box<TExpr>),
    /// Bits `lo .. lo + width` of the inner value.
    Extract(Box<TExpr>, u32),
    Cast(CastKind, Box<TExpr>),
    Builtin(Builtin, Box<TExpr>, Box<TExpr>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    Operand(usize),
    Storage(Storage),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TStmt {
    Let { slot: usize, value: TExpr },
    Assign { target: Target, value: TExpr },
    Undefined { target: Target },
    Fault { name: String, cond: TExpr },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperandType {
    pub name: String,
    pub direction: Direction,
    pub width: u32,
}

/// One op at one width.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Instance {
    pub width: Option<u32>,
    pub operands: Vec<OperandType>,
    pub locals: Vec<u32>,
    pub body: Vec<TStmt>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Op {
    pub name: String,
    /// Keyed by the width parameter's value (`None` for an op without one).
    pub instances: BTreeMap<Option<u32>, Instance>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Field {
    Byte(u8),
    Immediate { name: String, bytes: u32 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EncodingArg {
    Storage(Storage),
    Field(usize),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Encoding {
    pub pattern: Vec<Field>,
    pub op: usize,
    pub width: Option<u32>,
    pub args: Vec<EncodingArg>,
}

/// A checked spec.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Isa {
    pub name: String,
    pub endian: Endian,
    pub registers: Vec<Register>,
    pub aliases: Vec<Alias>,
    pub ops: Vec<Op>,
    pub encodings: Vec<Encoding>,
}

impl Isa {
    pub fn storage(&self, name: &str) -> Option<Storage> {
        if let Some(i) = self.registers.iter().position(|r| r.name == name) {
            return Some(Storage::Register(i));
        }
        self.aliases
            .iter()
            .position(|a| a.name == name)
            .map(Storage::Alias)
    }

    pub fn storage_width(&self, storage: Storage) -> u32 {
        match storage {
            Storage::Register(i) => self.registers[i].width,
            Storage::Alias(i) => self.aliases[i].width(),
        }
    }

    pub fn op(&self, name: &str) -> Option<usize> {
        self.ops.iter().position(|op| op.name == name)
    }
}

fn diag(span: Span, message: impl Into<String>) -> Diagnostic {
    Diagnostic {
        span,
        message: message.into(),
    }
}

fn mask(width: u32) -> u64 {
    if width >= 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    }
}

/// Check a parsed spec. On failure every diagnostic found is returned,
/// sorted by position and deduplicated.
pub fn check(spec: &Spec) -> Result<Isa, Vec<Diagnostic>> {
    let mut checker = Checker {
        diagnostics: BTreeSet::new(),
    };
    let isa = checker.spec(spec);
    if checker.diagnostics.is_empty() {
        Ok(isa)
    } else {
        Err(checker.diagnostics.into_iter().collect())
    }
}

struct Checker {
    diagnostics: BTreeSet<Diagnostic>,
}

/// Names visible in an op body, for one instance.
struct Scope<'a> {
    isa: &'a Isa,
    param: Option<(&'a str, u32)>,
    operands: Vec<OperandType>,
    /// Name and slot of each `let`.
    locals: Vec<(String, u32)>,
    /// Operands assigned so far (an `out` operand may not be read before).
    written: BTreeSet<usize>,
    /// `" (W = 8)"` or empty, appended to instance-specific messages.
    instance: String,
}

enum Resolved {
    Local(usize, u32),
    Operand(usize),
    Storage(Storage),
}

impl Checker {
    fn report(&mut self, span: Span, message: impl Into<String>) {
        self.diagnostics.insert(diag(span, message));
    }

    fn spec(&mut self, spec: &Spec) -> Isa {
        let mut isa = Isa {
            name: spec.isa.name.clone(),
            endian: spec.endian,
            registers: Vec::new(),
            aliases: Vec::new(),
            ops: Vec::new(),
            encodings: Vec::new(),
        };
        let mut global_names: BTreeMap<String, Span> = BTreeMap::new();
        let mut declare = |checker: &mut Checker, ident: &Ident| {
            if let Some(previous) = global_names.get(&ident.name) {
                checker.report(
                    ident.span,
                    format!(
                        "`{}` is already declared (at {}..{})",
                        ident.name, previous.start, previous.end
                    ),
                );
                false
            } else {
                global_names.insert(ident.name.clone(), ident.span);
                true
            }
        };

        // Storage first, so ops and encodings may refer to anything.
        for item in &spec.items {
            match item {
                Item::Register(r) => {
                    if !declare(self, &r.name) {
                        continue;
                    }
                    if r.width == 0 || r.width > MAX_WIDTH {
                        self.report(r.span, format!("a register is 1 to {MAX_WIDTH} bits wide"));
                        continue;
                    }
                    isa.registers.push(super::check::Register {
                        name: r.name.name.clone(),
                        width: r.width,
                        offset: r.offset,
                    });
                }
                Item::Alias(_) | Item::Op(_) | Item::Encoding(_) => {}
            }
        }
        for item in &spec.items {
            if let Item::Alias(a) = item {
                if !declare(self, &a.name) {
                    continue;
                }
                self.alias(&mut isa, a);
            }
        }
        for item in &spec.items {
            if let Item::Op(op) = item {
                if !declare(self, &op.name) {
                    continue;
                }
                let checked = self.op(&isa, op);
                isa.ops.push(checked);
            }
        }
        for item in &spec.items {
            if let Item::Encoding(e) = item {
                self.encoding(&mut isa, e);
            }
        }
        isa
    }

    fn alias(&mut self, isa: &mut Isa, a: &AliasDecl) {
        let Some(base) = isa.registers.iter().position(|r| r.name == a.base.name) else {
            self.report(
                a.base.span,
                format!(
                    "`{}` is not a register (an alias slices a register)",
                    a.base.name
                ),
            );
            return;
        };
        let width = isa.registers[base].width;
        if a.lo > a.hi || a.hi >= width {
            self.report(
                a.span,
                format!(
                    "`[{}:{}]` is not a slice of the {width}-bit register `{}`",
                    a.hi, a.lo, a.base.name
                ),
            );
            return;
        }
        if a.zero_extend && a.lo != 0 {
            self.report(
                a.span,
                "a `zero_extend` alias must start at bit 0 (its write replaces the whole register)",
            );
            return;
        }
        isa.aliases.push(Alias {
            name: a.name.name.clone(),
            base,
            hi: a.hi,
            lo: a.lo,
            zero_extend: a.zero_extend,
        });
    }

    fn op(&mut self, isa: &Isa, op: &OpDecl) -> Op {
        let mut instances = BTreeMap::new();
        let mut operand_names: BTreeMap<&str, Span> = BTreeMap::new();
        for operand in &op.operands {
            if let Some(previous) = operand_names.get(operand.name.name.as_str()) {
                self.report(
                    operand.name.span,
                    format!(
                        "operand `{}` is already declared (at {}..{})",
                        operand.name.name, previous.start, previous.end
                    ),
                );
            }
            operand_names.insert(&operand.name.name, operand.name.span);
            if isa.storage(&operand.name.name).is_some() {
                self.report(
                    operand.name.span,
                    format!(
                        "operand `{}` would hide storage of the same name",
                        operand.name.name
                    ),
                );
            }
        }
        let widths: Vec<Option<u32>> = match &op.param {
            None => vec![None],
            Some(param) => {
                let mut seen = BTreeSet::new();
                for &(w, span) in &param.allowed {
                    if w == 0 || w > MAX_WIDTH {
                        self.report(span, format!("a width is 1 to {MAX_WIDTH}"));
                    }
                    if !seen.insert(w) {
                        self.report(span, format!("width {w} is listed twice"));
                    }
                }
                if isa.storage(&param.name.name).is_some() {
                    self.report(
                        param.name.span,
                        format!("width parameter `{}` would hide storage", param.name.name),
                    );
                }
                seen.into_iter()
                    .filter(|w| (1..=MAX_WIDTH).contains(w))
                    .map(Some)
                    .collect()
            }
        };
        for width in widths {
            let param = match (&op.param, width) {
                (Some(p), Some(w)) => Some((p.name.name.as_str(), w)),
                _ => None,
            };
            let instance = width
                .zip(op.param.as_ref())
                .map(|(w, p)| format!(" ({} = {w})", p.name.name))
                .unwrap_or_default();
            let mut scope = Scope {
                isa,
                param,
                operands: Vec::new(),
                locals: Vec::new(),
                written: BTreeSet::new(),
                instance,
            };
            let mut ok = true;
            for operand in &op.operands {
                match self.width(&scope, &operand.width) {
                    Some(w) if (1..=MAX_WIDTH).contains(&w) => scope.operands.push(OperandType {
                        name: operand.name.name.clone(),
                        direction: operand.direction,
                        width: w,
                    }),
                    Some(w) => {
                        self.report(
                            operand.width.span(),
                            format!(
                                "an operand is 1 to {MAX_WIDTH} bits, not {w}{}",
                                scope.instance
                            ),
                        );
                        ok = false;
                    }
                    None => ok = false,
                }
            }
            if !ok {
                continue;
            }
            let mut body = Vec::new();
            for stmt in &op.body {
                if let Some(checked) = self.stmt(&mut scope, stmt) {
                    body.push(checked);
                }
            }
            for (i, operand) in op.operands.iter().enumerate() {
                if operand.direction == Direction::Out && !scope.written.contains(&i) {
                    self.report(
                        operand.name.span,
                        format!("`out` operand `{}` is never assigned", operand.name.name),
                    );
                }
            }
            instances.insert(
                width,
                Instance {
                    width,
                    operands: scope.operands,
                    locals: scope.locals.iter().map(|(_, w)| *w).collect(),
                    body,
                },
            );
        }
        Op {
            name: op.name.name.clone(),
            instances,
        }
    }

    fn width(&mut self, scope: &Scope<'_>, expr: &WidthExpr) -> Option<u32> {
        let value = self.width_value(scope, expr)?;
        if value < 0 || value > i64::from(MAX_WIDTH) * 2 {
            self.report(
                expr.span(),
                format!("width evaluates to {value}{}", scope.instance),
            );
            return None;
        }
        Some(value as u32)
    }

    fn width_value(&mut self, scope: &Scope<'_>, expr: &WidthExpr) -> Option<i64> {
        match expr {
            WidthExpr::Lit(value, _) => Some(i64::from(*value)),
            WidthExpr::Param(ident) => match scope.param {
                Some((name, value)) if name == ident.name => Some(i64::from(value)),
                _ => {
                    self.report(
                        ident.span,
                        format!("`{}` is not this op's width parameter", ident.name),
                    );
                    None
                }
            },
            WidthExpr::Add(a, b) => Some(self.width_value(scope, a)? + self.width_value(scope, b)?),
            WidthExpr::Sub(a, b) => Some(self.width_value(scope, a)? - self.width_value(scope, b)?),
        }
    }

    fn resolve(&mut self, scope: &Scope<'_>, ident: &Ident) -> Option<Resolved> {
        if let Some(slot) = scope.locals.iter().position(|(n, _)| *n == ident.name) {
            return Some(Resolved::Local(slot, scope.locals[slot].1));
        }
        if let Some(i) = scope.operands.iter().position(|o| o.name == ident.name) {
            return Some(Resolved::Operand(i));
        }
        if let Some(storage) = scope.isa.storage(&ident.name) {
            return Some(Resolved::Storage(storage));
        }
        self.report(ident.span, format!("`{}` is not declared", ident.name));
        None
    }

    fn stmt(&mut self, scope: &mut Scope<'_>, stmt: &Stmt) -> Option<TStmt> {
        match stmt {
            Stmt::Let { name, value, .. } => {
                let taken = scope.locals.iter().any(|(n, _)| *n == name.name)
                    || scope.operands.iter().any(|o| o.name == name.name)
                    || scope.isa.storage(&name.name).is_some()
                    || scope.param.is_some_and(|(p, _)| p == name.name);
                if taken {
                    self.report(
                        name.span,
                        format!(
                            "`{}` is already a name here; `let` does not shadow",
                            name.name
                        ),
                    );
                    return None;
                }
                let value = self.expr(scope, value, None)?;
                scope.locals.push((name.name.clone(), value.width));
                Some(TStmt::Let {
                    slot: scope.locals.len() - 1,
                    value,
                })
            }
            Stmt::Assign { target, .. } | Stmt::Undefined { target, .. } => {
                let (resolved_target, width) = match self.resolve(scope, target)? {
                    Resolved::Local(..) => {
                        self.report(
                            target.span,
                            format!("`{}` is a `let`; it cannot be assigned", target.name),
                        );
                        return None;
                    }
                    Resolved::Operand(i) => {
                        if scope.operands[i].direction == Direction::In {
                            self.report(
                                target.span,
                                format!(
                                    "`{}` is an `in` operand; it cannot be assigned",
                                    target.name
                                ),
                            );
                            return None;
                        }
                        (Target::Operand(i), scope.operands[i].width)
                    }
                    Resolved::Storage(storage) => {
                        (Target::Storage(storage), scope.isa.storage_width(storage))
                    }
                };
                let checked = if let Stmt::Assign { value, .. } = stmt {
                    let value = self.expr(scope, value, Some(width))?;
                    if value.width != width {
                        self.report(
                            stmt_span(stmt),
                            format!(
                                "assigning a {}-bit value to the {width}-bit `{}`{}",
                                value.width, target.name, scope.instance
                            ),
                        );
                        return None;
                    }
                    TStmt::Assign {
                        target: resolved_target,
                        value,
                    }
                } else {
                    TStmt::Undefined {
                        target: resolved_target,
                    }
                };
                if let Target::Operand(i) = resolved_target {
                    scope.written.insert(i);
                }
                Some(checked)
            }
            Stmt::Fault { name, cond, .. } => {
                let cond = self.expr(scope, cond, Some(1))?;
                if cond.width != 1 {
                    self.report(
                        stmt_span(stmt),
                        format!(
                            "a fault condition is 1 bit, not {}{}",
                            cond.width, scope.instance
                        ),
                    );
                    return None;
                }
                Some(TStmt::Fault {
                    name: name.clone(),
                    cond,
                })
            }
        }
    }

    /// Type `expr`. `expected` is the width the context wants, used only to
    /// size an unsized literal; the caller still checks the result.
    fn expr(&mut self, scope: &Scope<'_>, expr: &Expr, expected: Option<u32>) -> Option<TExpr> {
        match &expr.kind {
            ExprKind::Lit(value, width) => {
                let width = match width {
                    Some(w) => self.width(scope, w)?,
                    None => match expected {
                        Some(w) => w,
                        None => {
                            self.report(
                                expr.span,
                                "this literal needs a width (`5:8`): nothing here gives it one",
                            );
                            return None;
                        }
                    },
                };
                if width == 0 || width > MAX_WIDTH {
                    self.report(
                        expr.span,
                        format!("a literal is 1 to {MAX_WIDTH} bits wide"),
                    );
                    return None;
                }
                if *value & !mask(width) != 0 {
                    self.report(
                        expr.span,
                        format!("{value:#x} does not fit in {width} bits{}", scope.instance),
                    );
                    return None;
                }
                Some(TExpr {
                    kind: TExprKind::Const(*value),
                    width,
                })
            }
            ExprKind::Name(ident) => {
                let (kind, width) = match self.resolve(scope, ident)? {
                    Resolved::Local(slot, width) => (TExprKind::Local(slot), width),
                    Resolved::Operand(i) => {
                        if scope.operands[i].direction == Direction::Out
                            && !scope.written.contains(&i)
                        {
                            self.report(
                                ident.span,
                                format!(
                                    "`out` operand `{}` is read before it is assigned",
                                    ident.name
                                ),
                            );
                            return None;
                        }
                        (TExprKind::Operand(i), scope.operands[i].width)
                    }
                    Resolved::Storage(s) => (TExprKind::Storage(s), scope.isa.storage_width(s)),
                };
                Some(TExpr { kind, width })
            }
            ExprKind::Unary(op, inner) => {
                let inner = self.expr(scope, inner, expected)?;
                Some(TExpr {
                    width: inner.width,
                    kind: TExprKind::Unary(*op, Box::new(inner)),
                })
            }
            ExprKind::Binary(BinOp::Concat, a, b) => {
                let a = self.sized(scope, a)?;
                let b = self.sized(scope, b)?;
                let width = a.width + b.width;
                if width > MAX_WIDTH {
                    self.report(
                        expr.span,
                        format!(
                            "a concatenation of {width} bits is wider than {MAX_WIDTH}{}",
                            scope.instance
                        ),
                    );
                    return None;
                }
                Some(TExpr {
                    kind: TExprKind::Binary(BinOp::Concat, Box::new(a), Box::new(b)),
                    width,
                })
            }
            ExprKind::Binary(op @ (BinOp::Shl | BinOp::Lshr | BinOp::Ashr), a, b) => {
                // The amount may have any width; it counts bits.
                let a = self.expr(scope, a, expected)?;
                let b = self.expr(scope, b, Some(a.width))?;
                Some(TExpr {
                    width: a.width,
                    kind: TExprKind::Binary(*op, Box::new(a), Box::new(b)),
                })
            }
            ExprKind::Binary(op, a, b) => {
                let (a, b) = self.pair(scope, a, b, expected, expr.span)?;
                Some(TExpr {
                    width: a.width,
                    kind: TExprKind::Binary(*op, Box::new(a), Box::new(b)),
                })
            }
            ExprKind::Compare(op, a, b) => {
                let (a, b) = self.pair(scope, a, b, None, expr.span)?;
                Some(TExpr {
                    width: 1,
                    kind: TExprKind::Compare(*op, Box::new(a), Box::new(b)),
                })
            }
            ExprKind::Extract(inner, hi, lo) => {
                let inner = self.sized(scope, inner)?;
                let hi = self.width(scope, hi)?;
                let lo = self.width(scope, lo)?;
                if lo > hi || hi >= inner.width {
                    self.report(
                        expr.span,
                        format!(
                            "`[{hi}:{lo}]` is not within a {}-bit value{}",
                            inner.width, scope.instance
                        ),
                    );
                    return None;
                }
                Some(TExpr {
                    width: hi - lo + 1,
                    kind: TExprKind::Extract(Box::new(inner), lo),
                })
            }
            ExprKind::Cast(kind, width, inner) => {
                let target = self.width(scope, width)?;
                let inner = self.sized(scope, inner)?;
                let ok = match kind {
                    CastKind::Zext | CastKind::Sext => target >= inner.width,
                    CastKind::Trunc => target <= inner.width,
                };
                if !ok || target == 0 || target > MAX_WIDTH {
                    let verb = match kind {
                        CastKind::Zext => "zero-extend",
                        CastKind::Sext => "sign-extend",
                        CastKind::Trunc => "truncate",
                    };
                    self.report(
                        expr.span,
                        format!(
                            "cannot {verb} a {}-bit value to {target} bits{}",
                            inner.width, scope.instance
                        ),
                    );
                    return None;
                }
                Some(TExpr {
                    width: target,
                    kind: TExprKind::Cast(*kind, Box::new(inner)),
                })
            }
            ExprKind::Call(builtin, args) => {
                if args.len() != 2 {
                    self.report(expr.span, "this builtin takes two operands");
                    return None;
                }
                let (a, b) = self.pair(scope, &args[0], &args[1], None, expr.span)?;
                Some(TExpr {
                    width: 1,
                    kind: TExprKind::Builtin(*builtin, Box::new(a), Box::new(b)),
                })
            }
        }
    }

    /// An expression that must carry its own width.
    fn sized(&mut self, scope: &Scope<'_>, expr: &Expr) -> Option<TExpr> {
        self.expr(scope, expr, None)
    }

    /// Two operands of one width. An unsized literal takes the other side's
    /// width; two unsized literals take `expected`, if any.
    fn pair(
        &mut self,
        scope: &Scope<'_>,
        a: &Expr,
        b: &Expr,
        expected: Option<u32>,
        span: Span,
    ) -> Option<(TExpr, TExpr)> {
        let unsized_literal = |e: &Expr| matches!(e.kind, ExprKind::Lit(_, None));
        let (a, b) = if unsized_literal(a) && !unsized_literal(b) {
            let b = self.expr(scope, b, expected)?;
            let a = self.expr(scope, a, Some(b.width))?;
            (a, b)
        } else {
            let a = self.expr(scope, a, expected)?;
            let b = self.expr(scope, b, Some(a.width))?;
            (a, b)
        };
        if a.width != b.width {
            self.report(
                span,
                format!(
                    "operands are {} and {} bits wide{}; widen or narrow one explicitly",
                    a.width, b.width, scope.instance
                ),
            );
            return None;
        }
        Some((a, b))
    }

    fn encoding(&mut self, isa: &mut Isa, e: &super::syntax::EncodingDecl) {
        let Some(op) = isa.op(&e.op.name) else {
            self.report(e.op.span, format!("`{}` is not an op", e.op.name));
            return;
        };
        let width = e.width.map(|(w, _)| w);
        let Some(instance) = isa.ops[op].instances.get(&width) else {
            let span = e.width.map(|(_, s)| s).unwrap_or(e.op.span);
            self.report(
                span,
                format!("`{}` has no instance at this width", e.op.name),
            );
            return;
        };
        let mut pattern = Vec::new();
        let mut field_names: Vec<String> = Vec::new();
        for field in &e.pattern {
            match field {
                EncodingField::Byte(b, _) => pattern.push(Field::Byte(*b)),
                EncodingField::Field(name, bits) => {
                    if field_names.contains(&name.name) {
                        self.report(name.span, format!("field `{}` appears twice", name.name));
                        return;
                    }
                    field_names.push(name.name.clone());
                    pattern.push(Field::Immediate {
                        name: name.name.clone(),
                        bytes: bits / 8,
                    });
                }
            }
        }
        if !matches!(pattern.first(), Some(Field::Byte(_))) {
            self.report(e.span, "an encoding starts with a fixed opcode byte");
            return;
        }
        if e.args.len() != instance.operands.len() {
            self.report(
                e.span,
                format!(
                    "`{}` takes {} operands, the encoding gives {}",
                    e.op.name,
                    instance.operands.len(),
                    e.args.len()
                ),
            );
            return;
        }
        let mut args = Vec::new();
        for (arg, operand) in e.args.iter().zip(&instance.operands) {
            if let Some(index) = field_names.iter().position(|n| *n == arg.name) {
                let bytes = match &pattern
                    .iter()
                    .filter(|f| matches!(f, Field::Immediate { .. }))
                    .nth(index)
                {
                    Some(Field::Immediate { bytes, .. }) => *bytes,
                    _ => unreachable!("field names follow the pattern"),
                };
                if operand.direction != Direction::In {
                    self.report(
                        arg.span,
                        format!(
                            "an immediate cannot be the `{}` operand `{}`",
                            direction_name(operand.direction),
                            operand.name
                        ),
                    );
                    return;
                }
                if bytes * 8 != operand.width {
                    self.report(
                        arg.span,
                        format!(
                            "field `{}` is {} bits, operand `{}` is {}",
                            arg.name,
                            bytes * 8,
                            operand.name,
                            operand.width
                        ),
                    );
                    return;
                }
                args.push(EncodingArg::Field(index));
            } else if let Some(storage) = isa.storage(&arg.name) {
                if isa.storage_width(storage) != operand.width {
                    self.report(
                        arg.span,
                        format!(
                            "`{}` is {} bits, operand `{}` is {}",
                            arg.name,
                            isa.storage_width(storage),
                            operand.name,
                            operand.width
                        ),
                    );
                    return;
                }
                args.push(EncodingArg::Storage(storage));
            } else {
                self.report(
                    arg.span,
                    format!("`{}` is neither a field nor storage", arg.name),
                );
                return;
            }
        }
        // Two encodings with the same leading bytes would make decoding
        // depend on declaration order: refuse rather than pick one.
        let key: Vec<u8> = pattern
            .iter()
            .map_while(|f| match f {
                Field::Byte(b) => Some(*b),
                Field::Immediate { .. } => None,
            })
            .collect();
        for other in &isa.encodings {
            let other_key: Vec<u8> = other
                .pattern
                .iter()
                .map_while(|f| match f {
                    Field::Byte(b) => Some(*b),
                    Field::Immediate { .. } => None,
                })
                .collect();
            if key.starts_with(&other_key) || other_key.starts_with(&key) {
                self.report(
                    e.span,
                    "this encoding is ambiguous with an earlier one (one's fixed bytes prefix the other's)",
                );
                return;
            }
        }
        isa.encodings.push(Encoding {
            pattern,
            op,
            width,
            args,
        });
    }
}

fn direction_name(direction: Direction) -> &'static str {
    match direction {
        Direction::In => "in",
        Direction::Out => "out",
        Direction::InOut => "inout",
    }
}

fn stmt_span(stmt: &Stmt) -> Span {
    match stmt {
        Stmt::Let { span, .. }
        | Stmt::Assign { span, .. }
        | Stmt::Undefined { span, .. }
        | Stmt::Fault { span, .. } => *span,
    }
}

/// Parse and check `source`.
pub fn load(source: &str) -> Result<Isa, Vec<Diagnostic>> {
    let spec = super::syntax::parse(source).map_err(|d| vec![d])?;
    check(&spec)
}
