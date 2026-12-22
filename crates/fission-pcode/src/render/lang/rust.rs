//! The Rust emitter.
//!
//! Rust has no `goto`, no fall-through, no implicit conversions and no
//! unchecked arithmetic. Each is spelled out from what the C print means
//! (see `types.rs`):
//!
//! - every loop and switch carries a label, and every `break` / `continue`
//!   names it, so the blocks and loops this emitter adds never capture a jump
//!   meant for the C construct around them;
//! - a forward `goto` leaves a labeled block that ends at its label
//!   (`'g: { ... break 'g; ... } label:`); a backward one restarts a loop that
//!   begins at its label (`'b: loop { ... continue 'b; ... break 'b; }`);
//!   when those blocks cannot nest -- a jump into a loop or into another
//!   block -- the whole function becomes a state machine
//!   (`loop { match state { ... } }`, `flatten.rs`);
//! - a switch is a `match`; one whose cases fall through is a cascade of
//!   labeled blocks entered from the `match`;
//! - integer arithmetic is `wrapping_*`, as two's-complement C compiles it;
//!   a shift by the width or more gives what p-code gives (zero, or the sign
//!   for an arithmetic shift) instead of panicking;
//! - raw memory is `*mut u8` plus `wrapping_offset`, and a load or store names
//!   its width: `p.wrapping_offset(8).cast::<i32>().read_unaligned()`.
//!
//! None of these duplicates or reorders an evaluation (ADR 0011): every
//! call, load and store in the tree appears once, in the order the C print
//! has it. Symbols the function uses but does not define are declared in an
//! `unsafe extern "C"` block above it.

use super::super::{HirExpr, HirFunction, HirLValue, HirUnaryOp, MlilPreviewOptions, NirType};
use super::common::{self, Prepared, decode_string_literal};
use super::flatten::{Exit, Machine, flatten, has_goto};
use super::types::{Arith, FloatBits, Scalar, TypeEnv, arith, bits_view, promote, wrap_constant};
use super::walk::{Case, LoopKind, Out, ScopeId, Stmt, for_each_stmt, lower};
use fission_midend_core::ir::HirBinaryOp;
use std::collections::{BTreeSet, HashMap, HashSet};

/// The marker on a `return` the C function does not have.
pub(crate) const SYNTHETIC_RETURN_MARKER: &str = "// fission: no value in C";

/// Print `hir_tree` (after presentation) as Rust.
pub(super) fn render(hir_tree: &HirFunction, options: &MlilPreviewOptions) -> String {
    let prepared = common::prepare(hir_tree, options);
    let mut emitter = RustEmitter::new(&prepared);
    emitter.function()
}

#[derive(Clone, Debug)]
struct R {
    text: String,
    ty: Scalar,
    atomic: bool,
    literal: Option<i64>,
}

impl R {
    fn new(text: String, ty: Scalar, atomic: bool) -> Self {
        Self {
            text,
            ty,
            atomic,
            literal: None,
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

/// The labeled blocks and loops one statement list needs for its gotos.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Interval {
    label: String,
    /// `true`: a loop starting at the label (backward jumps);
    /// `false`: a block ending just before the label (forward jumps).
    backward: bool,
    start: usize,
    /// Inclusive.
    end: usize,
}

/// Per statement list (keyed by its address), the intervals it opens.
type GotoPlan = HashMap<*const Stmt, Vec<Interval>>;

struct RustEmitter<'a> {
    prepared: &'a Prepared,
    env: &'a TypeEnv,
    function: &'a HirFunction,
    out: Out,
    helpers: BTreeSet<String>,
    continued: HashSet<ScopeId>,
    /// Loops whose `continue` leaves a labeled block (do-while, for-update).
    continue_blocks: HashSet<ScopeId>,
    plan: GotoPlan,
    /// Goto intervals currently open, innermost last.
    open: Vec<Interval>,
    ret: Option<Scalar>,
}

impl<'a> RustEmitter<'a> {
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
            out: Out::default(),
            helpers: BTreeSet::new(),
            continued: HashSet::new(),
            continue_blocks: HashSet::new(),
            plan: HashMap::new(),
            open: Vec::new(),
            ret,
        }
    }

    fn function(&mut self) -> String {
        let function = self.function;
        let name = ident(&function.name);
        let ret_text = self
            .ret
            .map(|ret| format!(" -> {}", rust_type(ret)))
            .unwrap_or_default();
        if self.prepared.declaration_only {
            return format!(
                "// {name}: parameters unknown; declared, not defined\n\
                 unsafe extern \"C\" {{\n    fn {name}(...){ret_text};\n}}\n"
            );
        }
        let lowered = lower(&function.body);
        for_each_stmt(&lowered.body, &mut |stmt| {
            if let Stmt::Continue(id) = stmt {
                self.continued.insert(*id);
            }
        });
        let machine = if has_goto(&lowered.body) {
            match plan_gotos(&lowered.body) {
                Some(plan) => {
                    self.plan = plan;
                    None
                }
                None => Some(flatten(&lowered.body)),
            }
        } else {
            None
        };

        self.out.indent();
        self.out.line("unsafe {");
        self.out.indent();
        for local in &function.locals {
            let ty = self.env.scalar(&local.ty);
            self.out.line(&format!(
                "let mut {}: {} = {};",
                ident(&local.name),
                rust_type(ty),
                zero(ty)
            ));
        }
        if machine.is_some() {
            self.out.line("let mut fission_state: u32 = 0;");
        }
        for local in &function.locals {
            if let Some(initializer) = &local.initializer {
                let ty = self.env.scalar(&local.ty);
                let value = self.expr(initializer);
                let value = self.conv(value, ty);
                self.out
                    .line(&format!("{} = {};", ident(&local.name), value.text));
            }
        }
        let terminated = match &machine {
            Some(machine) => {
                self.machine(machine);
                true
            }
            None => {
                self.list(&lowered.body);
                self.terminates(&lowered.body)
            }
        };
        if !terminated && let Some(ret) = self.ret {
            self.out
                .line(&format!("return {}; {SYNTHETIC_RETURN_MARKER}", zero(ret)));
        }
        self.out.dedent();
        self.out.line("}");
        let body = std::mem::take(&mut self.out).finish();

        let mut out = String::new();
        out.push_str("// Rust rendering; symbols used but not defined here are declared extern.\n");
        let mut externs: Vec<String> = Vec::new();
        for (name, ty) in &self.prepared.globals {
            externs.push(format!(
                "static mut {}: {};",
                ident(name),
                rust_type(self.env.scalar(ty))
            ));
        }
        for (name, callee) in &self.prepared.callees {
            let fixed = if callee.variadic {
                callee.fixed.min(callee.params.len())
            } else {
                callee.params.len()
            };
            let mut params: Vec<String> = callee
                .params
                .iter()
                .take(fixed)
                .enumerate()
                .map(|(index, ty)| format!("a{index}: {}", rust_type(*ty)))
                .collect();
            if callee.variadic {
                params.push("...".into());
            }
            externs.push(format!(
                "fn {}({}) -> {};",
                ident(name),
                params.join(", "),
                rust_type(callee.ret)
            ));
        }
        externs.extend(self.helpers.iter().cloned());
        if !externs.is_empty() {
            out.push_str("unsafe extern \"C\" {\n");
            for item in externs {
                out.push_str(&format!("    {item}\n"));
            }
            out.push_str("}\n");
        }
        let fixed = function
            .variadic_fixed_arity
            .unwrap_or(function.params.len())
            .min(function.params.len());
        let params: Vec<String> = function
            .params
            .iter()
            .take(fixed)
            .map(|param| {
                format!(
                    "mut {}: {}",
                    ident(&param.name),
                    rust_type(self.env.scalar(&param.ty))
                )
            })
            .collect();
        if function.variadic_fixed_arity.is_some() {
            out.push_str("// C declares this function variadic; Rust cannot define one.\n");
        }
        out.push_str("#[allow(unused_mut, unused_variables, unused_assignments, unused_labels, unreachable_code, unused_unsafe, unused_parens, non_snake_case, non_upper_case_globals)]\n");
        out.push_str(&format!(
            "pub unsafe extern \"C\" fn {name}({}){ret_text} {{\n",
            params.join(", ")
        ));
        out.push_str(&body);
        out.push_str("}\n");
        out
    }

    // ---- statements ----

    /// A statement list, with the goto blocks and loops planned for it.
    fn list(&mut self, stmts: &[Stmt]) {
        let intervals = if stmts.is_empty() {
            Vec::new()
        } else {
            self.plan.get(&stmts.as_ptr()).cloned().unwrap_or_default()
        };
        if intervals.is_empty() {
            for stmt in stmts {
                self.stmt(stmt);
            }
            return;
        }
        for (index, stmt) in stmts.iter().enumerate() {
            // Open the intervals starting here, outermost (longest) first.
            let mut starting: Vec<&Interval> =
                intervals.iter().filter(|i| i.start == index).collect();
            starting.sort_by_key(|interval| std::cmp::Reverse(interval.end));
            for interval in starting {
                let label = interval_label(interval);
                if interval.backward {
                    self.out.line(&format!("{label}: loop {{"));
                } else {
                    self.out.line(&format!("{label}: {{"));
                }
                self.out.indent();
                self.open.push(interval.clone());
            }
            self.stmt(stmt);
            // Close the intervals ending here, innermost first.
            while let Some(interval) = self.open.last().cloned() {
                if interval.end != index || !intervals.contains(&interval) {
                    break;
                }
                self.open.pop();
                if interval.backward {
                    self.out
                        .line(&format!("break {};", interval_label(&interval)));
                }
                self.out.dedent();
                self.out.line("}");
            }
        }
    }

    fn block(&mut self, stmts: &[Stmt]) {
        self.out.indent();
        self.list(stmts);
        self.out.dedent();
    }

    fn stmt(&mut self, stmt: &Stmt) {
        match stmt {
            Stmt::Assign { lhs, rhs } => self.assign(lhs, rhs),
            Stmt::Expr(expr) => {
                let value = self.expr(expr);
                self.out.line(&format!("{};", value.text));
            }
            Stmt::VaStart { va_list, .. } => {
                self.helpers
                    .insert("fn fission_va_start(ap: *mut u8);".to_string());
                let ap = self.expr(va_list);
                let ap = self.conv(ap, Scalar::Ptr { stride: 1 });
                self.out.line(&format!("fission_va_start({});", ap.text));
            }
            Stmt::Return(value) => self.return_(value.as_ref()),
            Stmt::If {
                cond,
                then_body,
                else_body,
            } => self.if_(cond, then_body, else_body, false),
            Stmt::Loop { id, kind, body } => self.loop_(*id, kind, body),
            Stmt::Switch {
                id,
                expr,
                cases,
                default,
            } => self.switch(*id, expr, cases, default.as_deref()),
            Stmt::Block(body) => {
                self.out.line("{");
                self.block(body);
                self.out.line("}");
            }
            Stmt::Break(id) => self.out.line(&format!("break 's{id};")),
            Stmt::Continue(id) => {
                if self.continue_blocks.contains(id) {
                    self.out.line(&format!("break 'c{id};"));
                } else {
                    self.out.line(&format!("continue 's{id};"));
                }
            }
            Stmt::Label(_) => {}
            Stmt::Goto(label) => {
                // The innermost open interval for this label decides: a loop
                // starting at it is re-entered, a block ending at it is left.
                let interval = self
                    .open
                    .iter()
                    .rev()
                    .find(|interval| &interval.label == label)
                    .cloned();
                match interval {
                    Some(interval) if interval.backward => self
                        .out
                        .line(&format!("continue {};", interval_label(&interval))),
                    Some(interval) => self
                        .out
                        .line(&format!("break {};", interval_label(&interval))),
                    None => self.out.line(&format!(
                        "// fission: goto {label} has no enclosing block to leave"
                    )),
                }
            }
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
            ] if !self.plan.contains_key(&else_body.as_ptr()) => {
                self.if_(cond, then_body, else_body, true)
            }
            _ => {
                self.out.line("} else {");
                self.block(else_body);
                self.out.line("}");
            }
        }
    }

    fn loop_(&mut self, id: ScopeId, kind: &LoopKind, body: &[Stmt]) {
        let label = format!("'s{id}");
        match kind {
            LoopKind::While(cond) if is_true_constant(cond) => {
                self.out.line(&format!("{label}: loop {{"));
                self.block(body);
                self.out.line("}");
            }
            LoopKind::While(cond) => {
                let cond = self.expr(cond);
                let cond = self.conv(cond, Scalar::Bool);
                self.out.line(&format!("{label}: while {} {{", cond.text));
                self.block(body);
                self.out.line("}");
            }
            LoopKind::DoWhile(cond) if is_true_constant(cond) => {
                self.out.line(&format!("{label}: loop {{"));
                self.block(body);
                self.out.line("}");
            }
            LoopKind::DoWhile(cond) => {
                self.out.line(&format!("{label}: loop {{"));
                self.out.indent();
                self.continued_body(id, body);
                let cond = self.expr(cond);
                let cond = self.conv(cond, Scalar::Bool);
                self.out.line(&format!("if !{} {{", cond.operand()));
                self.out.indent();
                self.out.line(&format!("break {label};"));
                self.out.dedent();
                self.out.line("}");
                self.out.dedent();
                self.out.line("}");
            }
            LoopKind::For { init, cond, update } => {
                self.list(init);
                let cond = cond.as_ref().filter(|cond| !is_true_constant(cond));
                if update.is_empty() {
                    match cond {
                        Some(cond) => {
                            let cond = self.expr(cond);
                            let cond = self.conv(cond, Scalar::Bool);
                            self.out.line(&format!("{label}: while {} {{", cond.text));
                        }
                        None => self.out.line(&format!("{label}: loop {{")),
                    }
                    self.block(body);
                    self.out.line("}");
                    return;
                }
                self.out.line(&format!("{label}: loop {{"));
                self.out.indent();
                if let Some(cond) = cond {
                    let cond = self.expr(cond);
                    let cond = self.conv(cond, Scalar::Bool);
                    self.out.line(&format!("if !{} {{", cond.operand()));
                    self.out.indent();
                    self.out.line(&format!("break {label};"));
                    self.out.dedent();
                    self.out.line("}");
                }
                self.continued_body(id, body);
                self.list(update);
                self.out.dedent();
                self.out.line("}");
            }
        }
    }

    /// A loop body whose `continue` must still run what follows it (the
    /// condition of a `do`, the update of a `for`): it is a labeled block,
    /// and `continue` leaves the block.
    fn continued_body(&mut self, id: ScopeId, body: &[Stmt]) {
        if self.continued.contains(&id) {
            self.continue_blocks.insert(id);
            self.out.line(&format!("'c{id}: {{"));
            self.block(body);
            self.out.line("}");
        } else {
            self.list(body);
        }
    }

    fn switch(&mut self, id: ScopeId, expr: &HirExpr, cases: &[Case], default: Option<&[Stmt]>) {
        let tag = self.expr(expr);
        let tag_ty = switch_type(tag.ty);
        let tag = self.conv(tag, tag_ty);
        let pattern = |values: &[i64]| -> String {
            if values.is_empty() {
                "_ if false".to_string()
            } else {
                values
                    .iter()
                    .map(|value| pattern_literal(*value, tag_ty))
                    .collect::<Vec<_>>()
                    .join(" | ")
            }
        };
        let label = format!("'s{id}");
        if !cases.iter().any(|case| case.falls_through) {
            self.out.line(&format!("{label}: {{"));
            self.out.indent();
            self.out.line(&format!("match {} {{", tag.text));
            self.out.indent();
            for case in cases {
                self.out.line(&format!("{} => {{", pattern(&case.values)));
                self.block(&case.body);
                self.out.line("}");
            }
            self.out.line("_ => {");
            if let Some(default) = default {
                self.block(default);
            }
            self.out.line("}");
            self.out.dedent();
            self.out.line("}");
            self.out.dedent();
            self.out.line("}");
            return;
        }
        // Cases that fall through: each clause's code follows the end of a
        // labeled block the `match` leaves, so finishing one clause runs
        // into the next. Clause `i` is entered by `break 'k{id}_{i}`.
        let clauses = cases.len() + usize::from(default.is_some());
        self.out.line(&format!("{label}: {{"));
        self.out.indent();
        for index in (0..clauses).rev() {
            self.out.line(&format!("'k{id}_{index}: {{"));
            self.out.indent();
        }
        self.out.line(&format!("match {} {{", tag.text));
        self.out.indent();
        for (index, case) in cases.iter().enumerate() {
            self.out.line(&format!(
                "{} => break 'k{id}_{index},",
                pattern(&case.values)
            ));
        }
        match default {
            Some(_) => self
                .out
                .line(&format!("_ => break 'k{id}_{},", cases.len())),
            None => self.out.line(&format!("_ => break {label},")),
        }
        self.out.dedent();
        self.out.line("}");
        for (index, case) in cases.iter().enumerate() {
            self.out.dedent();
            self.out.line("}");
            self.list(&case.body);
            if !case.falls_through && index + 1 < clauses {
                self.out.line(&format!("break {label};"));
            }
        }
        if let Some(default) = default {
            self.out.dedent();
            self.out.line("}");
            self.list(default);
        }
        self.out.dedent();
        self.out.line("}");
    }

    fn assign(&mut self, lhs: &HirLValue, rhs: &HirExpr) {
        match lhs {
            HirLValue::Var(name) => {
                let ty = self
                    .env
                    .var_type(name)
                    .map(|ty| self.env.scalar(ty))
                    .unwrap_or_else(|| self.env.word());
                let value = self.expr(rhs);
                let value = self.conv(value, ty);
                self.out.line(&format!("{} = {};", ident(name), value.text));
            }
            other => {
                let (address, ty) = self.address_of_lvalue(other);
                let value = self.expr(rhs);
                let value = self.conv(value, ty);
                self.out.line(&store(&address, ty, &value.text));
            }
        }
    }

    fn return_(&mut self, value: Option<&HirExpr>) {
        match (value, self.ret) {
            (Some(value), Some(ret)) => {
                let value = self.expr(value);
                let value = self.conv(value, ret);
                self.out.line(&format!("return {};", value.text));
            }
            (None, Some(ret)) => self
                .out
                .line(&format!("return {}; {SYNTHETIC_RETURN_MARKER}", zero(ret))),
            (Some(value), None) => {
                let value = self.expr(value);
                self.out.line(&format!("{};", value.text));
                self.out.line("return;");
            }
            (None, None) => self.out.line("return;"),
        }
    }

    fn machine(&mut self, machine: &Machine) {
        self.out.line("loop {");
        self.out.indent();
        self.out.line("match fission_state {");
        self.out.indent();
        for (index, block) in machine.blocks.iter().enumerate() {
            self.out.line(&format!("{index} => {{"));
            self.out.indent();
            for stmt in &block.stmts {
                self.stmt(stmt);
            }
            match &block.exit {
                Exit::Jump(target) => self.out.line(&format!("fission_state = {target};")),
                Exit::Branch {
                    cond,
                    then_block,
                    else_block,
                } => {
                    let cond = self.expr(cond);
                    let cond = self.conv(cond, Scalar::Bool);
                    self.out.line(&format!(
                        "fission_state = if {} {{ {then_block} }} else {{ {else_block} }};",
                        cond.text
                    ));
                }
                Exit::Switch {
                    expr,
                    cases,
                    default,
                } => {
                    let tag = self.expr(expr);
                    let tag_ty = switch_type(tag.ty);
                    let tag = self.conv(tag, tag_ty);
                    self.out
                        .line(&format!("fission_state = match {} {{", tag.text));
                    self.out.indent();
                    for (values, target) in cases {
                        if values.is_empty() {
                            continue;
                        }
                        let values = values
                            .iter()
                            .map(|value| pattern_literal(*value, tag_ty))
                            .collect::<Vec<_>>()
                            .join(" | ");
                        self.out.line(&format!("{values} => {target},"));
                    }
                    self.out.line(&format!("_ => {default},"));
                    self.out.dedent();
                    self.out.line("};");
                }
                Exit::Return(value) => self.return_(value.as_ref()),
                Exit::FallOff => match self.ret {
                    Some(ret) => self
                        .out
                        .line(&format!("return {}; {SYNTHETIC_RETURN_MARKER}", zero(ret))),
                    None => self.out.line("return;"),
                },
            }
            self.out.dedent();
            self.out.line("}");
        }
        self.out.line("_ => unreachable!(),");
        self.out.dedent();
        self.out.line("}");
        self.out.dedent();
        self.out.line("}");
    }

    /// Whether rustc will see `stmts` diverge at its end, so the function
    /// needs no `return` after it. Conservative: a wrong `false` costs an
    /// unreachable `return`, a wrong `true` a type error.
    fn terminates(&self, stmts: &[Stmt]) -> bool {
        let Some(last) = stmts.last() else {
            return false;
        };
        let last_index = stmts.len() - 1;
        if self
            .plan
            .get(&stmts.as_ptr())
            .is_some_and(|intervals| intervals.iter().any(|i| i.end == last_index))
        {
            return false;
        }
        match last {
            Stmt::Return(_) => true,
            Stmt::Block(body) => self.terminates(body),
            Stmt::If {
                then_body,
                else_body,
                ..
            } => !else_body.is_empty() && self.terminates(then_body) && self.terminates(else_body),
            Stmt::Loop { id, kind, body } => {
                let emitted_as_loop = match kind {
                    LoopKind::While(cond) | LoopKind::DoWhile(cond) => is_true_constant(cond),
                    LoopKind::For { cond, .. } => cond.as_ref().is_none_or(is_true_constant),
                };
                let mut breaks = false;
                for_each_stmt(body, &mut |stmt| breaks |= *stmt == Stmt::Break(*id));
                emitted_as_loop && !breaks
            }
            _ => false,
        }
    }

    // ---- places ----

    /// The address an lvalue other than a variable stores to, and the type.
    fn address_of_lvalue(&mut self, lhs: &HirLValue) -> (String, Scalar) {
        match lhs {
            HirLValue::Var(name) => (
                format!("(&raw mut {}).cast::<u8>()", ident(name)),
                self.env
                    .var_type(name)
                    .map(|ty| self.env.scalar(ty))
                    .unwrap_or_else(|| self.env.word()),
            ),
            HirLValue::Deref { ptr, ty } => {
                let ty = self.env.scalar(ty);
                let ptr = self.expr(ptr);
                (self.conv(ptr, Scalar::Ptr { stride: 1 }).operand(), ty)
            }
            HirLValue::Index {
                base,
                index,
                elem_ty,
            } => (
                self.element_address(base, index, elem_ty),
                self.env.scalar(elem_ty),
            ),
            HirLValue::FieldAccess {
                base, offset, ty, ..
            } => (self.field_address(base, *offset), self.env.scalar(ty)),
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
        let offset = match index.literal {
            Some(value) => format!("{}isize", value.wrapping_mul(stride as i64)),
            None if stride == 1 => format!("{} as isize", index.operand()),
            None => format!("({} as isize).wrapping_mul({stride})", index.operand()),
        };
        format!("{}.wrapping_offset({offset})", base.operand())
    }

    fn field_address(&mut self, base: &HirExpr, offset: u32) -> String {
        let base_value = self.expr(base);
        let pointer = if base_value.ty.is_ptr() {
            base_value.operand()
        } else if let HirExpr::Var(name) = base {
            format!("(&raw mut {}).cast::<u8>()", ident(name))
        } else {
            format!(
                "{{ let mut v = {}; (&raw mut v).cast::<u8>() }}",
                base_value.text
            )
        };
        if offset == 0 {
            pointer
        } else {
            format!("{pointer}.wrapping_add({offset})")
        }
    }

    // ---- expressions ----

    fn expr(&mut self, expr: &HirExpr) -> R {
        match expr {
            // A string literal the global recovery spelled as a name reads
            // as its address, as in the C print.
            HirExpr::Var(name) if fission_midend_core::ir::is_string_literal_name(name) => {
                self.expr(&HirExpr::AddressOfGlobal(name.clone()))
            }
            HirExpr::Var(name) => R::new(ident(name), self.env.of(expr), true),
            HirExpr::Const(value, ty) => match ty {
                NirType::Ptr(_) => R::new(
                    format!("(0x{:x}usize as *mut u8)", *value as u64),
                    self.env.of(expr),
                    true,
                ),
                _ => literal(*value, self.env.of(expr)),
            },
            HirExpr::AddressOfLocal(name) => R::new(
                format!("(&raw mut {}).cast::<u8>()", ident(name)),
                self.env.of(expr),
                true,
            ),
            HirExpr::AddressOfGlobal(name) => {
                let text = match decode_string_literal(name) {
                    Some(bytes) => format!("{}.as_ptr().cast_mut()", rust_bytes(&bytes)),
                    None => format!("(&raw mut {}).cast::<u8>()", ident(name)),
                };
                R::new(text, self.env.of(expr), true)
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
                        R::new(format!("!{}", value.operand()), Scalar::Bool, false)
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
                        let text = match (op, ty.is_int()) {
                            (HirUnaryOp::Neg, true) => {
                                format!("{}.wrapping_neg()", value.operand())
                            }
                            (HirUnaryOp::Neg, false) => format!("-{}", value.operand()),
                            _ => format!("!{}", value.operand()),
                        };
                        R::new(text, ty, false)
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
                R::new(
                    format!(
                        "if {} {{ {} }} else {{ {} }}",
                        cond.text, then_value.text, else_value.text
                    ),
                    ty,
                    false,
                )
            }
            HirExpr::Call { .. } => self.call(expr),
            HirExpr::Load { ptr, ty } => {
                let ty = self.env.scalar(ty);
                let ptr = self.expr(ptr);
                let ptr = self.conv(ptr, Scalar::Ptr { stride: 1 });
                load(&ptr.operand(), ty)
            }
            HirExpr::PtrOffset { base, offset } => {
                let base = self.expr(base);
                let base = self.conv(base, Scalar::Ptr { stride: 1 });
                if *offset == 0 {
                    base
                } else {
                    R::new(
                        format!("{}.wrapping_offset({offset}isize)", base.operand()),
                        Scalar::Ptr { stride: 1 },
                        true,
                    )
                }
            }
            HirExpr::Index {
                base,
                index,
                elem_ty,
            } => {
                let ty = self.env.scalar(elem_ty);
                let address = self.element_address(base, index, elem_ty);
                load(&address, ty)
            }
            HirExpr::FieldAccess {
                base, offset, ty, ..
            } => {
                let ty = self.env.scalar(ty);
                let address = self.field_address(base, *offset);
                load(&address, ty)
            }
            HirExpr::AggregateCopy { src, size } => {
                let src = self.expr(src);
                let src = self.conv(src, Scalar::Ptr { stride: 1 });
                load(&src.operand(), Scalar::Agg { size: *size })
            }
        }
    }

    fn binary(&mut self, op: HirBinaryOp, lhs: &HirExpr, rhs: &HirExpr) -> R {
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
                R::new(
                    format!("{} {symbol} {}", left.operand(), right.operand()),
                    Scalar::Bool,
                    false,
                )
            }
            Arith::Compare(ty) => {
                let left = self.conv(left, ty);
                let right = self.conv(right, ty);
                R::new(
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
                let negate = op == HirBinaryOp::Sub;
                let delta = match count.literal {
                    Some(value) => {
                        let bytes = value.wrapping_mul(stride as i64);
                        format!("{}isize", if negate { bytes.wrapping_neg() } else { bytes })
                    }
                    None => {
                        let mut delta = format!("({} as isize)", count.operand());
                        if stride != 1 {
                            delta = format!("{delta}.wrapping_mul({stride})");
                        }
                        if negate {
                            delta = format!("{delta}.wrapping_neg()");
                        }
                        delta
                    }
                };
                R::new(
                    format!("{}.wrapping_offset({delta})", pointer.operand()),
                    ptr,
                    true,
                )
            }
            Arith::Shift { view, value } => {
                let left = self.bits(left);
                let left = self.conv(left, view);
                let left = self.conv(left, value);
                let bits = value.bits(self.env.pointer_bits);
                let right = self.conv(right, Scalar::U64);
                let symbol = if op == HirBinaryOp::Shl { "<<" } else { ">>" };
                let signed = matches!(value, Scalar::Int { signed: true, .. });
                let overflow = if signed && op != HirBinaryOp::Shl {
                    // An arithmetic shift past the width leaves the sign.
                    "if v < 0 { -1 } else { 0 }".to_string()
                } else {
                    "0".to_string()
                };
                let text = match right.literal {
                    Some(count) if (count as u64) < u64::from(bits) => {
                        format!("{} {symbol} {count}", left.operand())
                    }
                    _ => format!(
                        "{{ let (v, n) = ({}, {}); if n >= {bits} {{ {overflow} }} else {{ v {symbol} n }} }}",
                        left.text, right.text
                    ),
                };
                R::new(text, value, false)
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
                let text = if ty.is_int() {
                    let method = match op {
                        HirBinaryOp::Add => Some("wrapping_add"),
                        HirBinaryOp::Sub => Some("wrapping_sub"),
                        HirBinaryOp::Mul => Some("wrapping_mul"),
                        HirBinaryOp::Div => Some("wrapping_div"),
                        HirBinaryOp::Mod => Some("wrapping_rem"),
                        _ => None,
                    };
                    match method {
                        Some(method) => {
                            format!("{}.{method}({})", left.operand(), right.text)
                        }
                        None => {
                            format!("{} {} {}", left.operand(), bit_symbol(op), right.operand())
                        }
                    }
                } else {
                    let symbol = match op {
                        HirBinaryOp::Add => "+",
                        HirBinaryOp::Sub => "-",
                        HirBinaryOp::Mul => "*",
                        HirBinaryOp::Div => "/",
                        HirBinaryOp::Mod => "%",
                        other => bit_symbol(other),
                    };
                    format!("{} {symbol} {}", left.operand(), right.operand())
                };
                R::new(text, ty, false)
            }
        }
    }

    fn call(&mut self, expr: &HirExpr) -> R {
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
            // A call through a pointer with no prototype: C's default
            // argument promotions decide what each argument is passed as.
            let callee = self.expr(&args[0]);
            let callee = self.conv(callee, Scalar::Ptr { stride: 1 });
            let mut types = Vec::new();
            let mut printed = Vec::new();
            for arg in &args[1..] {
                let value = self.expr(arg);
                let passed = default_promotion(value.ty);
                let value = self.conv(value, passed);
                types.push(rust_type(passed));
                printed.push(value.text);
            }
            return R::new(
                format!(
                    "::core::mem::transmute::<*mut u8, unsafe extern \"C\" fn({}) -> {}>({})({})",
                    types.join(", "),
                    rust_type(call_ty),
                    callee.text,
                    printed.join(", ")
                ),
                call_ty,
                true,
            );
        }
        let (params, ret, variadic) = if *target == self.function.name {
            let fixed = self
                .function
                .variadic_fixed_arity
                .unwrap_or(self.function.params.len());
            let params = self
                .function
                .params
                .iter()
                .take(fixed)
                .map(|param| self.env.scalar(&param.ty))
                .collect::<Vec<_>>();
            (params, self.ret, false)
        } else {
            match self.prepared.callees.get(target) {
                Some(callee) => {
                    let fixed = if callee.variadic {
                        callee.fixed.min(callee.params.len())
                    } else {
                        callee.params.len()
                    };
                    (
                        callee.params[..fixed].to_vec(),
                        Some(callee.ret),
                        callee.variadic,
                    )
                }
                None => (Vec::new(), Some(call_ty), true),
            }
        };
        let mut printed = Vec::with_capacity(args.len());
        for (index, arg) in args.iter().enumerate() {
            let value = self.expr(arg);
            let value = match params.get(index) {
                Some(param) => self.conv(value, *param),
                None if variadic => {
                    let passed = default_promotion(value.ty);
                    self.conv(value, passed)
                }
                None => value,
            };
            printed.push(value.text);
        }
        let text = format!("{}({})", ident(target), printed.join(", "));
        R::new(text, ret.unwrap_or(Scalar::U64), true)
    }

    // ---- conversions ----

    /// A float or small aggregate as the unsigned integer with its bits.
    fn bits(&mut self, value: R) -> R {
        let Some(ty) = bits_view(value.ty) else {
            return value;
        };
        let text = match value.ty {
            Scalar::Float { bits: 32 } => format!("{}.to_bits()", value.operand()),
            Scalar::Float { bits: 64 } => format!("{}.to_bits()", value.operand()),
            Scalar::Float { .. } => format!("({} as f64).to_bits()", value.operand()),
            _ => format!(
                "::core::mem::transmute::<{}, {}>({})",
                rust_type(value.ty),
                rust_type(ty),
                value.text
            ),
        };
        R::new(text, ty, true)
    }

    fn conv(&mut self, value: R, to: Scalar) -> R {
        if value.ty == to {
            return value;
        }
        let target = rust_type(to);
        match (value.ty, to) {
            (Scalar::Ptr { .. }, Scalar::Ptr { .. }) => R { ty: to, ..value },
            (Scalar::Int { bits, signed }, Scalar::Float { bits: to_bits })
                if value.literal.is_some() =>
            {
                let exact = wrap_constant(value.literal.unwrap_or_default(), bits, signed);
                float_literal(FloatBits::of_int(exact, to_bits), to)
            }
            (Scalar::Int { .. }, Scalar::Int { .. }) if value.literal.is_some() => {
                literal(value.literal.unwrap_or_default(), to)
            }
            (from, Scalar::Bool) => {
                if let Some(constant) = value.literal {
                    return R::new((constant != 0).to_string(), Scalar::Bool, true);
                }
                let text = match from {
                    Scalar::Ptr { .. } => format!("!{}.is_null()", value.operand()),
                    Scalar::Float { .. } => format!("{} != 0.0", value.operand()),
                    Scalar::Agg { size } => format!("{} != [0u8; {size}]", value.operand()),
                    _ => format!("{} != 0", value.operand()),
                };
                R::new(text, Scalar::Bool, false)
            }
            (Scalar::Bool, Scalar::Int { .. }) => {
                R::new(format!("{} as {target}", value.operand()), to, false)
            }
            (Scalar::Bool, _) => {
                let as_int = self.conv(
                    value,
                    Scalar::Int {
                        bits: 8,
                        signed: false,
                    },
                );
                self.conv(as_int, to)
            }
            (
                Scalar::Int { .. } | Scalar::Float { .. },
                Scalar::Int { .. } | Scalar::Float { .. },
            ) => R::new(format!("{} as {target}", value.operand()), to, false),
            (Scalar::Ptr { .. }, Scalar::Int { .. } | Scalar::Float { .. }) => R::new(
                format!("{} as usize as {target}", value.operand()),
                to,
                false,
            ),
            (Scalar::Int { .. }, Scalar::Ptr { .. }) => R::new(
                format!("({} as usize as *mut u8)", value.operand()),
                to,
                true,
            ),
            (Scalar::Float { .. }, Scalar::Ptr { .. }) => {
                let as_int = self.conv(value, Scalar::U64);
                self.conv(as_int, to)
            }
            (Scalar::Agg { .. }, _) | (_, Scalar::Agg { .. }) => R::new(
                format!(
                    "::core::mem::transmute_copy::<{}, {target}>(&{})",
                    rust_type(value.ty),
                    value.operand()
                ),
                to,
                true,
            ),
        }
    }
}

/// Plan the labeled blocks and loops every statement list needs for its
/// gotos, or `None` when some goto cannot be spelled that way.
fn plan_gotos(body: &[Stmt]) -> Option<GotoPlan> {
    let mut lists: Vec<&[Stmt]> = Vec::new();
    collect_lists(body, &mut lists);
    // Gotos inside a `for` header have nowhere to go in Rust.
    let mut header_jump = false;
    for_each_stmt(body, &mut |stmt| {
        if let Stmt::Loop {
            kind: LoopKind::For { init, update, .. },
            ..
        } = stmt
        {
            for part in [init, update] {
                for_each_stmt(part, &mut |inner| {
                    header_jump |= matches!(inner, Stmt::Goto(_) | Stmt::Label(_));
                });
            }
        }
    });
    if header_jump {
        return None;
    }
    let mut plan: GotoPlan = HashMap::new();
    for list in &lists {
        let mut intervals: Vec<Interval> = Vec::new();
        for (index, stmt) in list.iter().enumerate() {
            let Stmt::Label(label) = stmt else {
                continue;
            };
            let mut forward_start = None;
            let mut backward_end = None;
            let mut total = 0;
            for (position, element) in list.iter().enumerate() {
                let count = count_gotos(element, label);
                if count == 0 {
                    continue;
                }
                total += count;
                if position < index {
                    forward_start.get_or_insert(position);
                } else {
                    backward_end = Some(position);
                }
            }
            // Every goto to this label must sit inside this list.
            let mut everywhere = 0;
            for_each_stmt(body, &mut |stmt| {
                everywhere += usize::from(matches!(stmt, Stmt::Goto(target) if target == label));
            });
            if everywhere != total {
                return None;
            }
            if let Some(start) = forward_start {
                intervals.push(Interval {
                    label: label.clone(),
                    backward: false,
                    start,
                    end: index - 1,
                });
            }
            if let Some(end) = backward_end {
                intervals.push(Interval {
                    label: label.clone(),
                    backward: true,
                    start: index,
                    end,
                });
            }
        }
        if intervals.is_empty() {
            continue;
        }
        if !nest(&mut intervals) {
            return None;
        }
        plan.insert(list.as_ptr(), intervals);
    }
    Some(plan)
}

/// Make `intervals` nest by moving the ends each may move: a forward block's
/// start earlier, a backward loop's end later. `false` when two cannot be
/// made to nest (a jump into a loop from before it).
fn nest(intervals: &mut [Interval]) -> bool {
    for _ in 0..intervals.len() * intervals.len() + 1 {
        let mut changed = false;
        for a in 0..intervals.len() {
            for b in 0..intervals.len() {
                if a == b {
                    continue;
                }
                let (x, y) = (intervals[a].clone(), intervals[b].clone());
                // Crossing: x starts first, y starts inside x and ends after it.
                if !(x.start < y.start && y.start <= x.end && x.end < y.end) {
                    continue;
                }
                if !x.backward && !y.backward {
                    // Two blocks: the later-ending one starts earlier.
                    intervals[b].start = x.start;
                } else if x.backward && y.backward {
                    // Two loops: the earlier-starting one ends later.
                    intervals[a].end = y.end;
                } else if x.backward {
                    // Loop, then a block starting inside it: the block starts
                    // before the loop.
                    intervals[b].start = x.start;
                } else {
                    // Block, then a loop starting inside it: neither end that
                    // would have to move can.
                    return false;
                }
                changed = true;
            }
        }
        if !changed {
            return true;
        }
    }
    false
}

fn count_gotos(stmt: &Stmt, label: &str) -> usize {
    let mut count = 0;
    for_each_stmt(std::slice::from_ref(stmt), &mut |inner| {
        count += usize::from(matches!(inner, Stmt::Goto(target) if target == label));
    });
    count
}

fn collect_lists<'s>(body: &'s [Stmt], out: &mut Vec<&'s [Stmt]>) {
    out.push(body);
    for stmt in body {
        match stmt {
            Stmt::If {
                then_body,
                else_body,
                ..
            } => {
                collect_lists(then_body, out);
                collect_lists(else_body, out);
            }
            Stmt::Loop { body, .. } => collect_lists(body, out),
            Stmt::Switch { cases, default, .. } => {
                for case in cases {
                    collect_lists(&case.body, out);
                }
                if let Some(default) = default {
                    collect_lists(default, out);
                }
            }
            Stmt::Block(body) => collect_lists(body, out),
            _ => {}
        }
    }
}

fn interval_label(interval: &Interval) -> String {
    let prefix = if interval.backward { "b" } else { "g" };
    format!("'{prefix}_{}", label_suffix(&interval.label))
}

fn label_suffix(label: &str) -> String {
    label
        .chars()
        .map(|ch| if ch.is_ascii_alphanumeric() { ch } else { '_' })
        .collect()
}

fn load(address: &str, ty: Scalar) -> R {
    match ty {
        // A byte that is not 0 or 1 is a valid C `bool` load and undefined
        // behavior as a Rust `bool`: read the byte.
        Scalar::Bool => R::new(
            format!("({address}.cast::<u8>().read_unaligned() != 0)"),
            ty,
            true,
        ),
        _ => R::new(
            format!("{address}.cast::<{}>().read_unaligned()", rust_type(ty)),
            ty,
            true,
        ),
    }
}

fn store(address: &str, ty: Scalar, value: &str) -> String {
    match ty {
        Scalar::Bool => format!("{address}.cast::<u8>().write_unaligned(({value}) as u8);"),
        _ => format!(
            "{address}.cast::<{}>().write_unaligned({value});",
            rust_type(ty)
        ),
    }
}

/// Rust spelling of a representation.
fn rust_type(value: Scalar) -> String {
    match value {
        Scalar::Bool => "bool".into(),
        Scalar::Int { bits, signed } => format!("{}{bits}", if signed { "i" } else { "u" }),
        Scalar::Float { bits: 32 } => "f32".into(),
        // x87 extended precision has no Rust type; f64 is the nearest.
        Scalar::Float { .. } => "f64".into(),
        Scalar::Ptr { .. } => "*mut u8".into(),
        Scalar::Agg { size } => format!("[u8; {size}]"),
    }
}

fn zero(value: Scalar) -> String {
    match value {
        Scalar::Bool => "false".into(),
        Scalar::Ptr { .. } => "::core::ptr::null_mut()".into(),
        Scalar::Agg { size } => format!("[0u8; {size}]"),
        Scalar::Float { .. } => format!("0.0{}", rust_type(value)),
        Scalar::Int { .. } => format!("0{}", rust_type(value)),
    }
}

/// `value` as a typed literal.
fn literal(value: i64, ty: Scalar) -> R {
    match ty {
        Scalar::Int { bits, signed } => {
            let wrapped = wrap_constant(value, bits, signed);
            R {
                text: format!("{wrapped}{}", rust_type(ty)),
                ty,
                atomic: wrapped >= 0,
                literal: Some(wrapped as i64),
            }
        }
        Scalar::Float { bits } => float_literal(FloatBits::of_const(value, bits), ty),
        Scalar::Bool => R::new((value != 0).to_string(), ty, true),
        Scalar::Ptr { .. } => R::new(format!("(0x{:x}usize as *mut u8)", value as u64), ty, true),
        Scalar::Agg { size } => R::new(format!("[0u8; {size}]"), ty, true),
    }
}

/// The float constant `value` as a literal of type `ty` (`1.0_f32`,
/// `f64::INFINITY`, `f32::from_bits(0x7fc00000)` for a NaN, keeping its
/// payload).
fn float_literal(value: FloatBits, ty: Scalar) -> R {
    let name = if value.single { "f32" } else { "f64" };
    let text = match value.decimal() {
        Some(decimal) => format!("{decimal}_{name}"),
        None if value.is_nan() => format!("{name}::from_bits(0x{:x})", value.raw),
        None if value.is_negative() => format!("{name}::NEG_INFINITY"),
        None => format!("{name}::INFINITY"),
    };
    R {
        // `-1.0_f32` is a negation, not an operand: `-1.0_f32.abs()` is
        // `-(1.0_f32.abs())`.
        atomic: !text.starts_with('-'),
        text,
        ty,
        literal: None,
    }
}

/// A `match` pattern for a case value of a tag of type `ty`.
fn pattern_literal(value: i64, ty: Scalar) -> String {
    match ty {
        Scalar::Int { bits, signed } => wrap_constant(value, bits, signed).to_string(),
        _ => value.to_string(),
    }
}

fn switch_type(tag: Scalar) -> Scalar {
    match tag {
        Scalar::Int { .. } | Scalar::Bool => promote(tag),
        _ => Scalar::U64,
    }
}

/// What C passes a value of this type as to a function without a prototype
/// for it (or in a variadic tail): narrow integers as `int`, `float` as
/// `double`.
fn default_promotion(value: Scalar) -> Scalar {
    match value {
        Scalar::Bool => Scalar::I32,
        Scalar::Int { bits, .. } if bits < 32 => Scalar::I32,
        Scalar::Float { bits: 32 } => Scalar::Float { bits: 64 },
        other => other,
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

fn bit_symbol(op: HirBinaryOp) -> &'static str {
    match op {
        HirBinaryOp::And => "&",
        HirBinaryOp::Or => "|",
        _ => "^",
    }
}

fn is_true_constant(expr: &HirExpr) -> bool {
    matches!(expr, HirExpr::Const(value, _) if *value != 0)
}

/// A Rust identifier for a C one: keywords become raw identifiers, and the
/// few names a raw identifier cannot be get a trailing underscore.
pub(crate) fn ident(name: &str) -> String {
    const KEYWORDS: &[&str] = &[
        "as", "async", "await", "box", "break", "const", "continue", "dyn", "else", "enum",
        "extern", "false", "fn", "for", "gen", "if", "impl", "in", "let", "loop", "macro", "match",
        "mod", "move", "mut", "priv", "pub", "ref", "return", "static", "struct", "trait", "true",
        "try", "type", "typeof", "unsafe", "unsized", "use", "virtual", "where", "while", "yield",
        "abstract", "become", "do", "final", "override",
    ];
    const NOT_RAW: &[&str] = &["self", "Self", "super", "crate", "_"];
    if NOT_RAW.contains(&name) {
        format!("{name}_")
    } else if KEYWORDS.contains(&name) {
        format!("r#{name}")
    } else {
        name.to_string()
    }
}

/// A Rust byte-string literal for `bytes`, which carry their own terminator.
fn rust_bytes(bytes: &[u8]) -> String {
    let mut out = String::from("b\"");
    for byte in bytes.iter().copied() {
        match byte {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            b'\n' => out.push_str("\\n"),
            b'\t' => out.push_str("\\t"),
            b'\r' => out.push_str("\\r"),
            0 => out.push_str("\\0"),
            b' '..=b'~' => out.push(byte as char),
            other => out.push_str(&format!("\\x{other:02x}")),
        }
    }
    out.push('"');
    out
}
