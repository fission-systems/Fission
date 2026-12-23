//! The Go emitter.
//!
//! Go has no implicit conversions, no `?:`, no `while`/`do`, a `switch` that
//! does not fall through, and a `goto` that may not enter a block. Each is
//! spelled out here from what the C print means (see `types.rs`):
//!
//! - every operand is converted to the type C would compute in;
//! - raw memory is `unsafe.Pointer` plus `unsafe.Add`, and a load or store
//!   names its width: `*(*int32)(unsafe.Add(p, 8))`;
//! - `?:` becomes an `if` when it is a whole assignment or return, and an
//!   immediately-called function literal elsewhere, so it still evaluates
//!   only the arm it picks, where it stood;
//! - `while` and `do` become `for`; a `continue` in a `do` reaches the
//!   condition through a label;
//! - a case that falls into the next one says `fallthrough`;
//! - every local is declared at the top of the function, so no `goto` jumps
//!   over a declaration; a function with a `goto` into a block is printed as
//!   a state machine instead (`flatten.rs`).
//!
//! Symbols the function uses but does not define are listed as
//! `//fission:extern` comments above it, typed from their first use: Go has
//! no declaration without a definition, so whoever builds the output
//! supplies them. The text needs `import "unsafe"`, and `import "math"`
//! when a float constant has no untyped spelling (an infinity, a NaN, or
//! `-0.0`).

use super::super::{HirExpr, HirFunction, HirLValue, HirUnaryOp, MlilPreviewOptions, NirType};
use super::common::{self, Prepared, decode_string_literal};
use super::flatten::{Exit, GotoShape, Machine, flatten};
use super::types::{Arith, FloatBits, Scalar, TypeEnv, arith, bits_view, promote, wrap_constant};
use super::walk::{LoopKind, ScopeId, Stmt, for_each_stmt, lower};
use fission_midend_core::ir::HirBinaryOp;
use std::collections::{BTreeSet, HashMap, HashSet};

/// The marker on a `return` the C function does not have: its end is
/// reachable, or it says `return;` in a function with a value.
pub(crate) const SYNTHETIC_RETURN_MARKER: &str = "// fission: no value in C";

/// Print `hir_tree` (after presentation) as Go.
pub(super) fn render(hir_tree: &HirFunction, options: &MlilPreviewOptions) -> String {
    let prepared = common::prepare(hir_tree, options);
    let mut emitter = GoEmitter::new(&prepared);
    emitter.function()
}

/// A printed Go expression and the type of its value.
#[derive(Clone, Debug)]
struct G {
    text: String,
    ty: Scalar,
    /// Needs no parentheses as an operand.
    atomic: bool,
    /// An untyped integer literal, re-spelled exactly when converted.
    literal: Option<i64>,
    /// A float constant, folded when converted or negated.
    float: Option<FloatBits>,
}

impl G {
    fn new(text: String, ty: Scalar, atomic: bool) -> Self {
        Self {
            text,
            ty,
            atomic,
            literal: None,
            float: None,
        }
    }

    fn operand(&self) -> String {
        if self.atomic {
            self.text.clone()
        } else {
            format!("({})", self.text)
        }
    }
}

#[derive(Clone)]
enum ContinueForm {
    Native,
    Label(String),
}

struct GoEmitter<'a> {
    prepared: &'a Prepared,
    env: &'a TypeEnv,
    function: &'a HirFunction,
    out: super::walk::Out,
    helpers: BTreeSet<String>,
    continue_forms: HashMap<ScopeId, ContinueForm>,
    continued: HashSet<ScopeId>,
    broken: HashSet<ScopeId>,
    ret: Option<Scalar>,
}

impl<'a> GoEmitter<'a> {
    fn new(prepared: &'a Prepared) -> Self {
        let function = &prepared.function;
        let ret = (!common::is_c_void(function)).then(|| match &function.return_type {
            NirType::Unknown => Scalar::U64,
            other => prepared.env.scalar(other),
        });
        Self {
            prepared,
            env: &prepared.env,
            function,
            out: Default::default(),
            helpers: BTreeSet::new(),
            continue_forms: HashMap::new(),
            continued: HashSet::new(),
            broken: HashSet::new(),
            ret,
        }
    }

    fn function(&mut self) -> String {
        let function = self.function;
        let name = ident(&function.name);
        if self.prepared.declaration_only {
            let ret = self.ret.map(go_type).unwrap_or_default();
            return format!(
                "// {name}: parameters unknown; declared, not defined\n\
                 //fission:extern func {name}(args ...any) {ret}\n"
            );
        }
        let lowered = lower(&function.body);
        for_each_stmt(&lowered.body, &mut |stmt| match stmt {
            Stmt::Continue(id) => {
                self.continued.insert(*id);
            }
            Stmt::Break(id) => {
                self.broken.insert(*id);
            }
            _ => {}
        });
        let shape = GotoShape::of(&lowered.body);
        let machine = (shape.has_gotos() && !shape.all_jumps_stay_out_of_blocks())
            .then(|| flatten(&lowered.body));

        // The body first: it decides which helpers the header must list.
        let mut body = std::mem::take(&mut self.out);
        body.indent();
        self.out = body;
        let locals: Vec<_> = function.locals.iter().collect();
        for local in &locals {
            let ty = self.env.scalar(&local.ty);
            self.out
                .line(&format!("var {} {}", ident(&local.name), go_type(ty)));
        }
        if machine.is_some() {
            self.out.line("var fission_state int");
        }
        if !locals.is_empty() {
            let blanks = vec!["_"; locals.len()].join(", ");
            let names = locals
                .iter()
                .map(|local| ident(&local.name))
                .collect::<Vec<_>>()
                .join(", ");
            self.out.line(&format!("{blanks} = {names}"));
        }
        for local in &locals {
            if let Some(initializer) = &local.initializer {
                let ty = self.env.scalar(&local.ty);
                let value = self.expr(initializer);
                let value = self.conv(value, ty);
                self.out
                    .line(&format!("{} = {}", ident(&local.name), value.text));
            }
        }
        let terminated = match &machine {
            Some(machine) => {
                self.machine(machine);
                true
            }
            None => {
                self.body(&lowered.body);
                self.terminates(&lowered.body)
            }
        };
        if !terminated && let Some(ret) = self.ret {
            self.out
                .line(&format!("return {} {SYNTHETIC_RETURN_MARKER}", zero(ret)));
        }
        let body = std::mem::take(&mut self.out).finish();

        let mut out = String::new();
        // A Go import nothing uses is an error, and a folded conversion can
        // drop a literal that spelled `math.`: read the body itself.
        let imports = if names_package(&body, "math") {
            "imports \"math\" and \"unsafe\""
        } else {
            "import \"unsafe\""
        };
        out.push_str(&format!("// Go rendering; needs {imports}. //fission:extern lines name symbols defined elsewhere.\n"));
        for (name, ty) in &self.prepared.globals {
            out.push_str(&format!(
                "//fission:extern var {} {}\n",
                ident(name),
                go_type(self.env.scalar(ty))
            ));
        }
        for (name, callee) in &self.prepared.callees {
            let ret = go_type(callee.ret);
            let params = if callee.variadic {
                "args ...any".to_string()
            } else {
                callee
                    .params
                    .iter()
                    .enumerate()
                    .map(|(index, ty)| format!("a{index} {}", go_type(*ty)))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            out.push_str(&format!(
                "//fission:extern func {}({params}) {ret}\n",
                ident(name)
            ));
        }
        for helper in &self.helpers {
            out.push_str(&format!("//fission:extern {helper}\n"));
        }
        let fixed = function
            .variadic_fixed_arity
            .unwrap_or(function.params.len())
            .min(function.params.len());
        let mut params: Vec<String> = function
            .params
            .iter()
            .take(fixed)
            .map(|param| {
                format!(
                    "{} {}",
                    ident(&param.name),
                    go_type(self.env.scalar(&param.ty))
                )
            })
            .collect();
        if function.variadic_fixed_arity.is_some() {
            params.push("fission_va ...any".to_string());
        }
        let ret = self
            .ret
            .map(|ret| format!(" {}", go_type(ret)))
            .unwrap_or_default();
        out.push_str(&format!("func {name}({}){ret} {{\n", params.join(", ")));
        out.push_str(&body);
        out.push_str("}\n");
        out
    }

    // ---- statements ----

    fn body(&mut self, stmts: &[Stmt]) {
        for stmt in stmts {
            self.stmt(stmt);
        }
    }

    fn block(&mut self, stmts: &[Stmt]) {
        self.out.indent();
        self.body(stmts);
        self.out.dedent();
    }

    fn stmt(&mut self, stmt: &Stmt) {
        match stmt {
            Stmt::Assign { lhs, rhs } => self.assign(lhs, rhs),
            Stmt::Expr(expr) => self.expr_stmt(expr),
            Stmt::VaStart { va_list, .. } => {
                self.helpers
                    .insert("func fission_va_start(ap unsafe.Pointer)".to_string());
                let ap = self.expr(va_list);
                let ap = self.conv(ap, Scalar::Ptr { stride: 1 });
                self.out.line(&format!("fission_va_start({})", ap.text));
            }
            Stmt::Return(value) => self.return_(value.as_ref()),
            Stmt::If {
                cond,
                then_body,
                else_body,
            } => self.if_(cond, then_body, else_body, false),
            Stmt::Loop { id, kind, body } => self.loop_(*id, kind, body),
            Stmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                let tag = self.expr(expr);
                let tag_ty = switch_type(tag.ty);
                let tag = self.conv(tag, tag_ty);
                self.out.line(&format!("switch {} {{", tag.text));
                for case in cases {
                    if case.values.is_empty() {
                        // Reachable only by falling in from the clause above.
                        self.out.line("case fission_never():");
                        self.helpers.insert("func fission_never() bool".to_string());
                    } else {
                        let values = case
                            .values
                            .iter()
                            .map(|value| literal(*value, tag_ty).text)
                            .collect::<Vec<_>>()
                            .join(", ");
                        self.out.line(&format!("case {values}:"));
                    }
                    self.block(&case.body);
                    if case.falls_through {
                        self.out.indent();
                        self.out.line("fallthrough");
                        self.out.dedent();
                    }
                }
                if let Some(default) = default {
                    self.out.line("default:");
                    self.block(default);
                }
                self.out.line("}");
            }
            Stmt::Block(body) => {
                self.out.line("{");
                self.block(body);
                self.out.line("}");
            }
            Stmt::Break(_) => self.out.line("break"),
            Stmt::Continue(id) => match self.continue_forms.get(id).cloned() {
                Some(ContinueForm::Label(label)) => self.out.line(&format!("goto {label}")),
                _ => self.out.line("continue"),
            },
            Stmt::Label(label) => self.out.flush_left(&format!("{}:", ident(label))),
            Stmt::Goto(label) => self.out.line(&format!("goto {}", ident(label))),
            Stmt::StrayJump(what) => self.out.line(&format!(
                "// fission: the C print has a `{what}` outside any loop or switch here"
            )),
        }
    }

    fn if_(&mut self, cond: &HirExpr, then_body: &[Stmt], else_body: &[Stmt], chained: bool) {
        let cond = self.expr(cond);
        let cond = self.conv(cond, Scalar::Bool);
        let header = format!("if {} {{", cond.text);
        if chained {
            self.out.line(&format!("}} else {header}"));
        } else {
            self.out.line(&header);
        }
        self.block(then_body);
        match else_body {
            [] => self.out.line("}"),
            [
                Stmt::If {
                    cond,
                    then_body,
                    else_body,
                },
            ] => self.if_(cond, then_body, else_body, true),
            _ => {
                self.out.line("} else {");
                self.block(else_body);
                self.out.line("}");
            }
        }
    }

    fn loop_(&mut self, id: ScopeId, kind: &LoopKind, body: &[Stmt]) {
        let continue_label = format!("fission_continue_{id}");
        match kind {
            LoopKind::While(cond) => {
                self.continue_forms.insert(id, ContinueForm::Native);
                let header = if is_true_constant(cond) {
                    "for {".to_string()
                } else {
                    let cond = self.expr(cond);
                    format!("for {} {{", self.conv(cond, Scalar::Bool).text)
                };
                self.out.line(&header);
                self.block(body);
                self.out.line("}");
            }
            LoopKind::DoWhile(cond) if is_true_constant(cond) => {
                self.continue_forms.insert(id, ContinueForm::Native);
                self.out.line("for {");
                self.block(body);
                self.out.line("}");
            }
            LoopKind::DoWhile(cond) => {
                let continued = self.continued.contains(&id);
                self.continue_forms.insert(
                    id,
                    if continued {
                        ContinueForm::Label(continue_label.clone())
                    } else {
                        ContinueForm::Native
                    },
                );
                self.out.line("for {");
                self.block(body);
                if continued {
                    self.out.flush_left(&format!("{continue_label}:"));
                }
                let cond = self.expr(cond);
                let cond = self.conv(cond, Scalar::Bool);
                self.out.indent();
                self.out.line(&format!("if !{} {{", cond.operand()));
                self.out.indent();
                self.out.line("break");
                self.out.dedent();
                self.out.line("}");
                self.out.dedent();
                self.out.line("}");
            }
            LoopKind::For { init, cond, update } => {
                self.body(init);
                let cond_text = cond
                    .as_ref()
                    .filter(|cond| !is_true_constant(cond))
                    .map(|cond| {
                        let cond = self.expr(cond);
                        self.conv(cond, Scalar::Bool).text
                    });
                let simple_update = match update.as_slice() {
                    [] => Some(String::new()),
                    [single] => self.simple_stmt(single),
                    _ => None,
                };
                match simple_update {
                    Some(update_text) => {
                        self.continue_forms.insert(id, ContinueForm::Native);
                        let header = match (cond_text, update_text.is_empty()) {
                            (None, true) => "for {".to_string(),
                            (Some(cond), true) => format!("for {cond} {{"),
                            (cond, false) => {
                                format!("for ; {}; {update_text} {{", cond.unwrap_or_default())
                            }
                        };
                        self.out.line(&header);
                        self.block(body);
                        self.out.line("}");
                    }
                    None => {
                        let continued = self.continued.contains(&id);
                        self.continue_forms.insert(
                            id,
                            if continued {
                                ContinueForm::Label(continue_label.clone())
                            } else {
                                ContinueForm::Native
                            },
                        );
                        match cond_text {
                            Some(cond) => self.out.line(&format!("for {cond} {{")),
                            None => self.out.line("for {"),
                        }
                        self.block(body);
                        if continued {
                            self.out.flush_left(&format!("{continue_label}:"));
                        }
                        self.block(update);
                        self.out.line("}");
                    }
                }
            }
        }
    }

    /// One statement as a Go simple statement (a `for` post statement), when
    /// it prints as a single line that is one.
    fn simple_stmt(&mut self, stmt: &Stmt) -> Option<String> {
        let simple = match stmt {
            Stmt::Assign { rhs, .. } => !matches!(rhs, HirExpr::Select { .. }),
            Stmt::Expr(HirExpr::Call { .. }) => true,
            _ => false,
        };
        if !simple {
            return None;
        }
        let saved = std::mem::take(&mut self.out);
        self.stmt(stmt);
        let text = std::mem::replace(&mut self.out, saved).finish();
        let mut lines = text.lines();
        let line = lines.next()?.trim().to_string();
        lines.next().is_none().then_some(line)
    }

    fn assign(&mut self, lhs: &HirLValue, rhs: &HirExpr) {
        if let (HirLValue::Var(_), HirExpr::Select { .. }) = (lhs, rhs) {
            // `x = c ? a : b` is an `if`: same evaluation, no function literal.
            let HirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ..
            } = rhs
            else {
                unreachable!()
            };
            let arm = |value: &HirExpr| Stmt::Assign {
                lhs: lhs.clone(),
                rhs: value.clone(),
            };
            self.if_(cond, &[arm(then_expr)], &[arm(else_expr)], false);
            return;
        }
        let (target, ty) = self.lvalue(lhs);
        let value = self.expr(rhs);
        let value = self.conv(value, ty);
        self.out.line(&format!("{target} = {}", value.text));
    }

    fn expr_stmt(&mut self, expr: &HirExpr) {
        match expr {
            HirExpr::Call { .. } => {
                let call = self.call(expr);
                self.out.line(&call.text);
            }
            HirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ..
            } => {
                let arm = |value: &HirExpr| Stmt::Expr(value.clone());
                self.if_(cond, &[arm(then_expr)], &[arm(else_expr)], false);
            }
            other => {
                let value = self.expr(other);
                let value = self.typed(value);
                self.out.line(&format!("_ = {}", value.text));
            }
        }
    }

    fn return_(&mut self, value: Option<&HirExpr>) {
        match (value, self.ret) {
            (
                Some(HirExpr::Select {
                    cond,
                    then_expr,
                    else_expr,
                    ..
                }),
                Some(_),
            ) => {
                let arm = |value: &HirExpr| Stmt::Return(Some(value.clone()));
                self.if_(cond, &[arm(then_expr)], &[arm(else_expr)], false);
            }
            (Some(value), Some(ret)) => {
                let value = self.expr(value);
                let value = self.conv(value, ret);
                self.out.line(&format!("return {}", value.text));
            }
            (None, Some(ret)) => self
                .out
                .line(&format!("return {} {SYNTHETIC_RETURN_MARKER}", zero(ret))),
            (Some(value), None) => {
                self.expr_stmt(value);
                self.out.line("return");
            }
            (None, None) => self.out.line("return"),
        }
    }

    fn machine(&mut self, machine: &Machine) {
        self.out.line("for {");
        self.out.indent();
        self.out.line("switch fission_state {");
        for (index, block) in machine.blocks.iter().enumerate() {
            self.out.line(&format!("case {index}:"));
            self.out.indent();
            self.body(&block.stmts);
            match &block.exit {
                Exit::Jump(target) => self.out.line(&format!("fission_state = {target}")),
                Exit::Branch {
                    cond,
                    then_block,
                    else_block,
                } => {
                    let cond = self.expr(cond);
                    let cond = self.conv(cond, Scalar::Bool);
                    self.out.line(&format!("if {} {{", cond.text));
                    self.out.indent();
                    self.out.line(&format!("fission_state = {then_block}"));
                    self.out.dedent();
                    self.out.line("} else {");
                    self.out.indent();
                    self.out.line(&format!("fission_state = {else_block}"));
                    self.out.dedent();
                    self.out.line("}");
                }
                Exit::Switch {
                    expr,
                    cases,
                    default,
                } => {
                    let tag = self.expr(expr);
                    let tag_ty = switch_type(tag.ty);
                    let tag = self.conv(tag, tag_ty);
                    self.out.line(&format!("switch {} {{", tag.text));
                    for (values, target) in cases {
                        if values.is_empty() {
                            continue;
                        }
                        let values = values
                            .iter()
                            .map(|value| literal(*value, tag_ty).text)
                            .collect::<Vec<_>>()
                            .join(", ");
                        self.out.line(&format!("case {values}:"));
                        self.out.indent();
                        self.out.line(&format!("fission_state = {target}"));
                        self.out.dedent();
                    }
                    self.out.line("default:");
                    self.out.indent();
                    self.out.line(&format!("fission_state = {default}"));
                    self.out.dedent();
                    self.out.line("}");
                }
                Exit::Return(value) => self.return_(value.as_ref()),
                Exit::FallOff => match self.ret {
                    Some(ret) => self
                        .out
                        .line(&format!("return {} {SYNTHETIC_RETURN_MARKER}", zero(ret))),
                    None => self.out.line("return"),
                },
            }
            self.out.dedent();
        }
        self.out.line("}");
        self.out.dedent();
        self.out.line("}");
    }

    /// Whether `stmts` ends in a Go terminating statement, so the function
    /// needs no `return` after it.
    fn terminates(&self, stmts: &[Stmt]) -> bool {
        let Some(last) = stmts.last() else {
            return false;
        };
        match last {
            Stmt::Return(_) | Stmt::Goto(_) => true,
            Stmt::Block(body) => self.terminates(body),
            Stmt::If {
                then_body,
                else_body,
                ..
            } => !else_body.is_empty() && self.terminates(then_body) && self.terminates(else_body),
            Stmt::Loop { id, kind, .. } => {
                let unconditional = match kind {
                    LoopKind::While(cond) | LoopKind::DoWhile(cond) => is_true_constant(cond),
                    LoopKind::For { cond, .. } => cond.as_ref().is_none_or(is_true_constant),
                };
                unconditional && !self.broken.contains(id)
            }
            Stmt::Switch {
                id, cases, default, ..
            } => {
                default
                    .as_ref()
                    .is_some_and(|default| self.terminates(default))
                    && !self.broken.contains(id)
                    && cases
                        .iter()
                        .all(|case| case.falls_through || self.terminates(&case.body))
            }
            _ => false,
        }
    }

    // ---- lvalues ----

    fn lvalue(&mut self, lhs: &HirLValue) -> (String, Scalar) {
        match lhs {
            HirLValue::Var(name) => {
                let ty = self
                    .env
                    .var_type(name)
                    .map(|ty| self.env.scalar(ty))
                    .unwrap_or_else(|| self.env.word());
                (ident(name), ty)
            }
            HirLValue::Deref { ptr, ty } => {
                let ty = self.env.scalar(ty);
                let ptr = self.expr(ptr);
                let ptr = self.conv(ptr, Scalar::Ptr { stride: 1 });
                (format!("*(*{})({})", go_type(ty), ptr.text), ty)
            }
            HirLValue::Index {
                base,
                index,
                elem_ty,
            } => {
                let ty = self.env.scalar(elem_ty);
                let address = self.element_address(base, index, elem_ty);
                (format!("*(*{})({address})", go_type(ty)), ty)
            }
            HirLValue::FieldAccess {
                base, offset, ty, ..
            } => {
                let ty = self.env.scalar(ty);
                let address = self.field_address(base, *offset);
                (format!("*(*{})({address})", go_type(ty)), ty)
            }
        }
    }

    fn element_address(&mut self, base: &HirExpr, index: &HirExpr, elem_ty: &NirType) -> String {
        let stride = self
            .env
            .size_of(elem_ty)
            .unwrap_or(self.env.pointer_bits / 8);
        let base = self.expr(base);
        let base = self.conv(base, Scalar::Ptr { stride });
        let index = self.expr(index);
        let index = self.conv(index, Scalar::I64);
        let offset = if stride == 1 {
            index.text
        } else {
            format!("{}*{stride}", index.operand())
        };
        format!("unsafe.Add({}, {offset})", base.text)
    }

    fn field_address(&mut self, base: &HirExpr, offset: u32) -> String {
        let base_value = self.expr(base);
        let pointer = if base_value.ty.is_ptr() {
            base_value.text
        } else if let HirExpr::Var(name) = base {
            format!("unsafe.Pointer(&{})", ident(name))
        } else {
            // A field of a value that has no address: copy it somewhere
            // that does, once.
            format!(
                "func() unsafe.Pointer {{ v := {}; return unsafe.Pointer(&v) }}()",
                base_value.text
            )
        };
        if offset == 0 {
            pointer
        } else {
            format!("unsafe.Add({pointer}, {offset})")
        }
    }

    // ---- expressions ----

    fn expr(&mut self, expr: &HirExpr) -> G {
        match expr {
            // A string literal the global recovery spelled as a name reads
            // as its address, as in the C print.
            HirExpr::Var(name) if fission_midend_core::ir::is_string_literal_name(name) => {
                self.expr(&HirExpr::AddressOfGlobal(name.clone()))
            }
            HirExpr::Var(name) => G::new(ident(name), self.env.of(expr), true),
            HirExpr::Const(value, ty) => match ty {
                NirType::Ptr(_) => G::new(
                    format!("unsafe.Add(nil, uintptr(0x{:x}))", *value as u64),
                    self.env.of(expr),
                    true,
                ),
                _ => literal(*value, self.env.of(expr)),
            },
            HirExpr::AddressOfLocal(name) => G::new(
                format!("unsafe.Pointer(&{})", ident(name)),
                self.env.of(expr),
                true,
            ),
            HirExpr::AddressOfGlobal(name) => {
                let text = match decode_string_literal(name) {
                    Some(bytes) => {
                        format!("unsafe.Pointer(unsafe.StringData({}))", go_string(&bytes))
                    }
                    None => format!("unsafe.Pointer(&{})", ident(name)),
                };
                G::new(text, self.env.of(expr), true)
            }
            HirExpr::Cast { ty, expr: inner } => {
                let value = self.expr(inner);
                self.conv(value, self.env.scalar(ty))
            }
            HirExpr::Unary {
                op, expr: inner, ..
            } => {
                let value = self.expr(inner);
                match op {
                    HirUnaryOp::Not => {
                        let value = self.conv(value, Scalar::Bool);
                        G::new(format!("!{}", value.operand()), Scalar::Bool, false)
                    }
                    // Folded: in Go, `-0.0` is the constant zero.
                    HirUnaryOp::Neg if let Some(constant) = value.float => {
                        float_literal(constant.negated(), value.ty)
                    }
                    HirUnaryOp::Neg | HirUnaryOp::BitNot => {
                        let ty = promote(value.ty);
                        if let (Some(constant), true) = (value.literal, ty.is_int()) {
                            let folded = match op {
                                HirUnaryOp::Neg => constant.wrapping_neg(),
                                _ => !constant,
                            };
                            return literal(folded, ty);
                        }
                        let value = self.conv(value, ty);
                        let symbol = if matches!(op, HirUnaryOp::Neg) {
                            "-"
                        } else {
                            "^"
                        };
                        G::new(format!("{symbol}{}", value.operand()), ty, false)
                    }
                }
            }
            HirExpr::Binary { op, lhs, rhs, .. } => self.binary(*op, lhs, rhs),
            HirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ..
            } => {
                let ty = self.env.of(expr);
                let cond = self.expr(cond);
                let cond = self.conv(cond, Scalar::Bool);
                let then_value = self.expr(then_expr);
                let then_value = self.conv(then_value, ty);
                let else_value = self.expr(else_expr);
                let else_value = self.conv(else_value, ty);
                G::new(
                    format!(
                        "func() {} {{ if {} {{ return {} }}; return {} }}()",
                        go_type(ty),
                        cond.text,
                        then_value.text,
                        else_value.text
                    ),
                    ty,
                    true,
                )
            }
            HirExpr::Call { .. } => self.call(expr),
            HirExpr::Load { ptr, ty } => {
                let ty = self.env.scalar(ty);
                let ptr = self.expr(ptr);
                let ptr = self.conv(ptr, Scalar::Ptr { stride: 1 });
                G::new(format!("*(*{})({})", go_type(ty), ptr.text), ty, false)
            }
            HirExpr::PtrOffset { base, offset } => {
                let base = self.expr(base);
                let base = self.conv(base, Scalar::Ptr { stride: 1 });
                let text = if *offset == 0 {
                    base.text
                } else {
                    format!("unsafe.Add({}, {offset})", base.text)
                };
                G::new(text, Scalar::Ptr { stride: 1 }, true)
            }
            HirExpr::Index {
                base,
                index,
                elem_ty,
            } => {
                let ty = self.env.scalar(elem_ty);
                let address = self.element_address(base, index, elem_ty);
                G::new(format!("*(*{})({address})", go_type(ty)), ty, false)
            }
            HirExpr::FieldAccess {
                base, offset, ty, ..
            } => {
                let ty = self.env.scalar(ty);
                let address = self.field_address(base, *offset);
                G::new(format!("*(*{})({address})", go_type(ty)), ty, false)
            }
            HirExpr::AggregateCopy { src, size } => {
                let src = self.expr(src);
                let src = self.conv(src, Scalar::Ptr { stride: 1 });
                G::new(
                    format!("*(*[{size}]byte)({})", src.text),
                    Scalar::Agg { size: *size },
                    false,
                )
            }
        }
    }

    fn binary(&mut self, op: HirBinaryOp, lhs: &HirExpr, rhs: &HirExpr) -> G {
        let left = self.expr(lhs);
        let right = self.expr(rhs);
        match arith(op, left.ty, right.ty) {
            Arith::Logical => {
                let left = self.conv(left, Scalar::Bool);
                let right = self.conv(right, Scalar::Bool);
                let symbol = if op == HirBinaryOp::LogicalAnd {
                    "&&"
                } else {
                    "||"
                };
                G::new(
                    format!("{} {symbol} {}", left.operand(), right.operand()),
                    Scalar::Bool,
                    false,
                )
            }
            Arith::Compare(ty) => {
                let left = self.conv(left, ty);
                let right = self.conv(right, ty);
                G::new(
                    format!(
                        "{} {} {}",
                        left.operand(),
                        compare_symbol(op),
                        right.operand()
                    ),
                    Scalar::Bool,
                    false,
                )
            }
            Arith::PtrStep { ptr, ptr_on_left } => {
                let (pointer, count) = if ptr_on_left {
                    (left, right)
                } else {
                    (right, left)
                };
                let Scalar::Ptr { stride } = ptr else {
                    unreachable!("a pointer step steps a pointer")
                };
                let pointer = self.conv(pointer, ptr);
                let count = self.conv(count, Scalar::I64);
                let scaled = match (count.literal, stride) {
                    (Some(value), _) => literal(value.wrapping_mul(stride as i64), Scalar::I64),
                    (None, 1) => count,
                    (None, _) => {
                        G::new(format!("{}*{stride}", count.operand()), Scalar::I64, false)
                    }
                };
                let delta = if op == HirBinaryOp::Sub {
                    match scaled.literal {
                        Some(value) => literal(value.wrapping_neg(), Scalar::I64).text,
                        None => format!("-{}", scaled.operand()),
                    }
                } else {
                    scaled.text
                };
                G::new(format!("unsafe.Add({}, {delta})", pointer.text), ptr, true)
            }
            Arith::Shift { view, value } => {
                let left = self.bits(left);
                let left = self.conv(left, view);
                let left = self.conv(left, value);
                let left = self.typed(left);
                let bits = value.bits(self.env.pointer_bits);
                let symbol = if op == HirBinaryOp::Shl { "<<" } else { ">>" };
                if let Some(count) = right
                    .literal
                    .filter(|count| *count as u64 >= u64::from(bits))
                {
                    // Past the width the shift gives zero (or the sign for an
                    // arithmetic one), as Go itself does for a variable count;
                    // spelled as two in-range shifts so the operand is still
                    // evaluated and no constant shift is out of range.
                    let _ = count;
                    return G::new(
                        format!("{} {symbol} {} {symbol} 1", left.operand(), bits - 1),
                        value,
                        false,
                    );
                }
                let right = self.conv(right, Scalar::U64);
                G::new(
                    format!("{} {symbol} {}", left.operand(), right.operand()),
                    value,
                    false,
                )
            }
            Arith::Plain(ty) => {
                let (left, right) = if matches!(
                    op,
                    HirBinaryOp::And | HirBinaryOp::Or | HirBinaryOp::Xor | HirBinaryOp::Mod
                ) {
                    (self.bits(left), self.bits(right))
                } else {
                    (left, right)
                };
                let left = self.conv(left, ty);
                let right = self.conv(right, ty);
                let symbol = match op {
                    HirBinaryOp::Add => "+",
                    HirBinaryOp::Sub => "-",
                    HirBinaryOp::Mul => "*",
                    HirBinaryOp::Div => "/",
                    HirBinaryOp::Mod => "%",
                    HirBinaryOp::And => "&",
                    HirBinaryOp::Or => "|",
                    _ => "^",
                };
                G::new(
                    format!("{} {symbol} {}", left.operand(), right.operand()),
                    ty,
                    false,
                )
            }
        }
    }

    fn call(&mut self, expr: &HirExpr) -> G {
        let HirExpr::Call {
            target, args, ty, ..
        } = expr
        else {
            unreachable!("call() takes a call")
        };
        let call_ty = match ty {
            NirType::Unknown => Scalar::U64,
            other => self.env.scalar(other),
        };
        if fission_midend_core::labels::is_transfer_through_pointer(target) && !args.is_empty() {
            let helper = format!(
                "fission_call_{}",
                go_type(call_ty).replace(['.', '[', ']'], "_")
            );
            self.helpers.insert(format!(
                "func {helper}(fn unsafe.Pointer, args ...any) {}",
                go_type(call_ty)
            ));
            let callee = self.expr(&args[0]);
            let callee = self.conv(callee, Scalar::Ptr { stride: 1 });
            let mut printed = vec![callee.text];
            for arg in &args[1..] {
                let value = self.expr(arg);
                printed.push(self.typed(value).text);
            }
            return G::new(format!("{helper}({})", printed.join(", ")), call_ty, true);
        }
        let (params, ret, variadic) = if *target == self.function.name {
            let params = self
                .function
                .params
                .iter()
                .map(|param| self.env.scalar(&param.ty))
                .collect::<Vec<_>>();
            (
                params,
                self.ret.unwrap_or(Scalar::U64),
                self.function.variadic_fixed_arity.is_some(),
            )
        } else {
            match self.prepared.callees.get(target) {
                Some(callee) => (callee.params.clone(), callee.ret, callee.variadic),
                None => (Vec::new(), call_ty, true),
            }
        };
        let mut printed = Vec::with_capacity(args.len());
        for (index, arg) in args.iter().enumerate() {
            let value = self.expr(arg);
            let value = match params.get(index) {
                Some(param) if !variadic => self.conv(value, *param),
                _ => self.typed(value),
            };
            printed.push(value.text);
        }
        let text = format!("{}({})", ident(target), printed.join(", "));
        if *target == self.function.name && self.ret.is_none() {
            return G::new(text, Scalar::U64, true);
        }
        G::new(text, ret, true)
    }

    // ---- conversions ----

    /// A literal with its type made explicit (where an untyped constant
    /// would take the wrong type from its context).
    fn typed(&self, value: G) -> G {
        if value.literal.is_some() || value.float.is_some_and(untyped_float) {
            G::new(
                format!("{}({})", go_type(value.ty), value.text),
                value.ty,
                true,
            )
        } else {
            value
        }
    }

    /// A float or small aggregate as the unsigned integer with its bits.
    fn bits(&mut self, value: G) -> G {
        let Some(ty) = bits_view(value.ty) else {
            return value;
        };
        G::new(
            format!(
                "func() {} {{ v := {}; return *(*{})(unsafe.Pointer(&v)) }}()",
                go_type(ty),
                self.typed(value.clone()).text,
                go_type(ty)
            ),
            ty,
            true,
        )
    }

    fn conv(&mut self, value: G, to: Scalar) -> G {
        if value.ty == to {
            return value;
        }
        if let Some(constant) = value.float
            && matches!(to, Scalar::Int { .. } | Scalar::Float { .. })
        {
            return convert_float_constant(constant, to);
        }
        let target = go_type(to);
        match (value.ty, to) {
            (Scalar::Ptr { .. }, Scalar::Ptr { .. }) => G { ty: to, ..value },
            (from, Scalar::Bool) => {
                let zero = match from {
                    Scalar::Ptr { .. } => "nil".to_string(),
                    Scalar::Agg { .. } => {
                        return G::new(
                            format!("{} != {}", value.operand(), zero(from)),
                            Scalar::Bool,
                            false,
                        );
                    }
                    _ => "0".to_string(),
                };
                if let Some(constant) = value.literal {
                    return G::new((constant != 0).to_string(), Scalar::Bool, true);
                }
                G::new(
                    format!("{} != {zero}", value.operand()),
                    Scalar::Bool,
                    false,
                )
            }
            (Scalar::Bool, Scalar::Int { .. } | Scalar::Float { .. }) => G::new(
                format!(
                    "func() {target} {{ if {} {{ return 1 }}; return 0 }}()",
                    value.text
                ),
                to,
                true,
            ),
            (Scalar::Bool, Scalar::Ptr { .. }) => {
                let as_int = self.conv(value, Scalar::U64);
                self.conv(as_int, to)
            }
            (Scalar::Int { bits, signed }, Scalar::Float { bits: to_bits })
                if value.literal.is_some() =>
            {
                let exact = wrap_constant(value.literal.unwrap_or_default(), bits, signed);
                float_literal(FloatBits::of_int(exact, to_bits), to)
            }
            (Scalar::Int { .. }, Scalar::Int { .. }) if value.literal.is_some() => {
                literal(value.literal.unwrap_or_default(), to)
            }
            (
                Scalar::Int { .. } | Scalar::Float { .. },
                Scalar::Int { .. } | Scalar::Float { .. },
            ) => G::new(format!("{target}({})", value.text), to, true),
            (Scalar::Ptr { .. }, Scalar::Int { .. } | Scalar::Float { .. }) => {
                G::new(format!("{target}(uintptr({}))", value.text), to, true)
            }
            // `unsafe.Add(nil, n)` is the address `n` without the
            // `unsafe.Pointer(uintptr)` conversion go vet reports.
            (Scalar::Int { .. }, Scalar::Ptr { .. }) => G::new(
                format!("unsafe.Add(nil, uintptr({}))", value.text),
                to,
                true,
            ),
            (Scalar::Float { .. }, Scalar::Ptr { .. }) => {
                let as_int = self.conv(value, Scalar::U64);
                self.conv(as_int, to)
            }
            (Scalar::Agg { .. }, _) | (_, Scalar::Agg { .. }) => {
                // A reinterpretation of the bytes, as the C print's pointer
                // cast does; the value is evaluated once.
                let from = go_type(value.ty);
                G::new(
                    format!(
                        "func() (r {target}) {{ var v {from} = {}; copy(unsafe.Slice((*byte)(unsafe.Pointer(&r)), unsafe.Sizeof(r)), unsafe.Slice((*byte)(unsafe.Pointer(&v)), min(unsafe.Sizeof(r), unsafe.Sizeof(v)))); return }}()",
                        value.text
                    ),
                    to,
                    true,
                )
            }
        }
    }
}

/// Go spelling of a representation.
fn go_type(value: Scalar) -> String {
    match value {
        Scalar::Bool => "bool".into(),
        Scalar::Int { bits: 128, signed } => {
            // Go has no 128-bit integer; name a type nothing defines rather
            // than print a narrower one under the same name.
            if signed {
                "fission_int128".into()
            } else {
                "fission_uint128".into()
            }
        }
        Scalar::Int { bits, signed } => format!("{}int{bits}", if signed { "" } else { "u" }),
        Scalar::Float { bits: 32 } => "float32".into(),
        // x87 extended precision has no Go type; float64 is the nearest.
        Scalar::Float { .. } => "float64".into(),
        Scalar::Ptr { .. } => "unsafe.Pointer".into(),
        Scalar::Agg { size } => format!("[{size}]byte"),
    }
}

fn zero(value: Scalar) -> String {
    match value {
        Scalar::Bool => "false".into(),
        Scalar::Ptr { .. } => "nil".into(),
        Scalar::Agg { size } => format!("[{size}]byte{{}}"),
        _ => "0".into(),
    }
}

/// `value` as a literal of type `ty` (an untyped constant that fits it).
fn literal(value: i64, ty: Scalar) -> G {
    match ty {
        Scalar::Int { bits, signed } => {
            let wrapped = wrap_constant(value, bits, signed);
            G {
                text: wrapped.to_string(),
                ty,
                atomic: wrapped >= 0,
                literal: Some(wrapped as i64),
                float: None,
            }
        }
        Scalar::Float { bits } => float_literal(FloatBits::of_const(value, bits), ty),
        Scalar::Bool => G::new((value != 0).to_string(), ty, true),
        Scalar::Ptr { .. } => G::new(
            format!("unsafe.Add(nil, uintptr(0x{:x}))", value as u64),
            ty,
            true,
        ),
        Scalar::Agg { size } => G::new(format!("[{size}]byte{{}}"), ty, true),
    }
}

/// The float constant `value` as a value of type `ty`: an untyped
/// decimal where Go has one (`1.0`, `-0.5`, `1e20`), else `math.Inf`,
/// or the bits for `-0.0` and a NaN (keeping its payload).
fn float_literal(value: FloatBits, ty: Scalar) -> G {
    let text = match value.decimal() {
        Some(decimal) if untyped_float(value) => decimal,
        None if value.is_infinite() => {
            let sign = if value.is_negative() { -1 } else { 1 };
            if value.single {
                format!("float32(math.Inf({sign}))")
            } else {
                format!("math.Inf({sign})")
            }
        }
        _ => float_from_bits(value),
    };
    G {
        atomic: !text.starts_with('-'),
        text,
        ty,
        literal: None,
        float: Some(value),
    }
}

/// The float constant `value` converted to the number type `to`, as C
/// converts it: folded where the result is a constant Go accepts. Go
/// rejects a constant conversion that truncates or overflows
/// (`int32(0.5)`), so any other one converts at run time, from the bits.
fn convert_float_constant(value: FloatBits, to: Scalar) -> G {
    match to {
        Scalar::Float { bits } if let Some(converted) = value.to_width(bits) => {
            return float_literal(converted, to);
        }
        Scalar::Int { bits, signed } if bits <= 64 => {
            let truncated = value.value().trunc();
            let half = 2f64.powi(bits as i32 - 1);
            let (low, high) = if signed {
                (-half, half)
            } else {
                (0.0, 2.0 * half)
            };
            // NaN fails both comparisons.
            if truncated >= low && truncated < high {
                return literal(truncated as i128 as i64, to);
            }
        }
        _ => {}
    }
    G::new(
        format!("{}({})", go_type(to), float_from_bits(value)),
        to,
        true,
    )
}

/// A float constant Go can spell as an untyped constant: a finite value
/// other than `-0.0` (a Go constant has no negative zero).
fn untyped_float(value: FloatBits) -> bool {
    value.decimal().is_some() && !value.is_negative_zero()
}

/// `body` names `package.` outside string literals and comments. The
/// package names the output uses are reserved (`ident`), so no local
/// shadows one.
fn names_package(body: &str, package: &str) -> bool {
    #[derive(Clone, Copy)]
    enum Scan {
        Code,
        String,
        Escape,
        Comment,
    }
    let needle = format!("{package}.");
    let bytes = body.as_bytes();
    let mut scan = Scan::Code;
    let mut after_ident = false;
    for (index, &byte) in bytes.iter().enumerate() {
        scan = match (scan, byte) {
            (Scan::Escape, _) => Scan::String,
            (Scan::String, b'\\') => Scan::Escape,
            (Scan::String, b'"') | (Scan::Comment, b'\n') => Scan::Code,
            (Scan::String | Scan::Comment, _) => scan,
            (Scan::Code, b'"') => Scan::String,
            (Scan::Code, b'/') if bytes[index..].starts_with(b"//") => Scan::Comment,
            (Scan::Code, _) if !after_ident && bytes[index..].starts_with(needle.as_bytes()) => {
                return true;
            }
            (Scan::Code, _) => Scan::Code,
        };
        after_ident = byte.is_ascii_alphanumeric() || byte == b'_';
    }
    false
}

/// The bits of `value` read back as a float: never a constant expression.
fn float_from_bits(value: FloatBits) -> String {
    if value.single {
        format!("math.Float32frombits(0x{:x})", value.raw)
    } else {
        format!("math.Float64frombits(0x{:x})", value.raw)
    }
}

fn switch_type(tag: Scalar) -> Scalar {
    match tag {
        Scalar::Int { .. } | Scalar::Bool => promote(tag),
        _ => Scalar::U64,
    }
}

fn compare_symbol(op: HirBinaryOp) -> &'static str {
    match op {
        HirBinaryOp::Eq => "==",
        HirBinaryOp::Ne => "!=",
        HirBinaryOp::Lt | HirBinaryOp::SLt => "<",
        HirBinaryOp::Le | HirBinaryOp::SLe => "<=",
        HirBinaryOp::Gt | HirBinaryOp::SGt => ">",
        _ => ">=",
    }
}

fn is_true_constant(expr: &HirExpr) -> bool {
    matches!(expr, HirExpr::Const(value, _) if *value != 0)
}

/// A Go identifier for a C one: keywords and the predeclared names the
/// output itself relies on get a trailing underscore.
pub(crate) fn ident(name: &str) -> String {
    const RESERVED: &[&str] = &[
        "break",
        "case",
        "chan",
        "const",
        "continue",
        "default",
        "defer",
        "else",
        "fallthrough",
        "for",
        "func",
        "go",
        "goto",
        "if",
        "import",
        "interface",
        "map",
        "package",
        "range",
        "return",
        "select",
        "struct",
        "switch",
        "type",
        "var",
        // predeclared names the output spells
        "unsafe",
        "math",
        "any",
        "bool",
        "byte",
        "int",
        "int8",
        "int16",
        "int32",
        "int64",
        "uint",
        "uint8",
        "uint16",
        "uint32",
        "uint64",
        "uintptr",
        "float32",
        "float64",
        "nil",
        "true",
        "false",
        "min",
        "copy",
        "init",
        "main",
        "_",
    ];
    if RESERVED.contains(&name) {
        format!("{name}_")
    } else {
        name.to_string()
    }
}

/// A Go string literal for `bytes`, which carry their own terminator. A Go
/// string is bytes: text that is not UTF-8 (a UTF-16 literal's high bytes)
/// is spelled byte by byte.
fn go_string(bytes: &[u8]) -> String {
    let mut out = String::from("\"");
    for chunk in bytes.utf8_chunks() {
        for ch in chunk.valid().chars() {
            match ch {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\n' => out.push_str("\\n"),
                '\t' => out.push_str("\\t"),
                '\r' => out.push_str("\\r"),
                ' '..='~' => out.push(ch),
                ch if (ch as u32) < 0x80 => out.push_str(&format!("\\x{:02x}", ch as u32)),
                ch if (ch as u32) <= 0xffff => out.push_str(&format!("\\u{:04x}", ch as u32)),
                ch => out.push_str(&format!("\\U{:08x}", ch as u32)),
            }
        }
        for byte in chunk.invalid() {
            out.push_str(&format!("\\x{byte:02x}"));
        }
    }
    out.push('"');
    out
}
