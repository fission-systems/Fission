//! The Python emitter.
//!
//! Python integers have no width and Python has no pointers, no `goto`, no
//! labeled `break` and no fall-through. The print stays exact by spelling C's
//! semantics through the `fission_rt` runtime (`python_rt.py`), and readable by
//! spelling them only where they change a value:
//!
//! - a value is kept *in range* for its C type wherever a reader sees it
//!   (assignment, argument, store, return); `+ - * & | ^ <<` are congruent
//!   modulo 2^n, so a chain of them is wrapped once (`s32((n + 1) * 3)`),
//!   while `/ % >>`, comparisons and widening conversions wrap their operands
//!   first;
//! - raw memory is the runtime's `mem` with a named width (`mem.u32[p + 8]`);
//! - a construct Python cannot spell where it stands becomes the `flatten.rs`
//!   state machine.
//!
//! None of these duplicates or reorders an evaluation (ADR 0011): every call,
//! load and store in the tree appears once in the text, in the order the C
//! print has it. Python is never executed by Fission (ADR 0021).

use super::super::{HirExpr, HirFunction, HirLValue, HirUnaryOp, MlilPreviewOptions, NirType};
use super::PYTHON_RUNTIME_API;
use super::common::{self, Prepared};
use super::common::{decode_string_literal, for_each_expr, for_each_expr_in_function};
use super::flatten::{Exit, Machine, flatten, has_goto};
use super::types::{Arith, Scalar, TypeEnv, arith, bits_view, promote, wrap_constant};
use super::walk::{Case, LoopKind, Out, ScopeId, Stmt, for_each_stmt, lower};
use fission_midend_core::ir::{HirBinaryOp, is_string_literal_name};
use fission_midend_core::labels::is_transfer_through_pointer;
use std::collections::{BTreeMap, HashMap, HashSet};

/// The marker on a `return` the C function does not have.
const SYNTHETIC_RETURN_MARKER: &str = "# fission: no value in C";

/// A function this emitter will not print because CPython would reject the
/// text (nesting past the interpreter's limits).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PythonLimitExceeded(pub &'static str);

/// Print `hir_tree` (after presentation) as Python.
pub(super) fn render(
    hir_tree: &HirFunction,
    options: &MlilPreviewOptions,
) -> Result<String, PythonLimitExceeded> {
    let prepared = common::prepare(hir_tree, options);
    let text = PyEmitter::new(&prepared, options).function(false);
    match over_limit(&text) {
        None => Ok(text),
        Some(Limit::Expression) => Err(PythonLimitExceeded(EXPRESSION_TOO_DEEP)),
        Some(Limit::Blocks) => {
            // The state machine has a fixed block depth.
            let text = PyEmitter::new(&prepared, options).function(true);
            match over_limit(&text) {
                None => Ok(text),
                Some(Limit::Blocks) => Err(PythonLimitExceeded(BLOCKS_TOO_DEEP)),
                Some(Limit::Expression) => Err(PythonLimitExceeded(EXPRESSION_TOO_DEEP)),
            }
        }
    }
}

/// CPython rejects more than 100 indentation levels.
const MAX_INDENT_LEVELS: usize = 90;
/// CPython's compiler rejects more than 20 statically nested loops.
const MAX_LOOP_NESTING: usize = 18;
/// CPython's tokenizer rejects more than 200 nested parentheses.
const MAX_PAREN_DEPTH: usize = 150;

const BLOCKS_TOO_DEEP: &str = "python: block nesting exceeds CPython's limit";
const EXPRESSION_TOO_DEEP: &str = "python: expression nesting exceeds CPython's limit";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Limit {
    Blocks,
    Expression,
}

/// Which of CPython's nesting limits `text` (this emitter's output) passes,
/// with a margin; block nesting is reported first, since the state machine
/// can fix it.
fn over_limit(text: &str) -> Option<Limit> {
    let mut loops: Vec<usize> = Vec::new();
    let mut deepest_loops = 0;
    let mut deepest_indent = 0;
    let mut deepest_paren = 0;
    for line in text.lines() {
        let code = line.trim_start_matches(' ');
        if code.is_empty() || code.starts_with('#') {
            continue;
        }
        let level = (line.len() - code.len()) / 4;
        deepest_indent = deepest_indent.max(level);
        while loops.last().is_some_and(|open| *open >= level) {
            loops.pop();
        }
        if code.starts_with("while ") || code.starts_with("for ") {
            loops.push(level);
            deepest_loops = deepest_loops.max(loops.len());
        }
        deepest_paren = deepest_paren.max(paren_depth(code));
    }
    if deepest_indent > MAX_INDENT_LEVELS || deepest_loops > MAX_LOOP_NESTING {
        Some(Limit::Blocks)
    } else if deepest_paren > MAX_PAREN_DEPTH {
        Some(Limit::Expression)
    } else {
        None
    }
}

/// The deepest bracket nesting in one printed line, outside string literals
/// and comments (the emitter prints no bracket that spans lines).
fn paren_depth(code: &str) -> usize {
    let mut depth = 0usize;
    let mut deepest = 0;
    let mut chars = code.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => {
                // Skip to the closing quote, past escaped characters.
                while let Some(inner) = chars.next() {
                    match inner {
                        '\\' => {
                            chars.next();
                        }
                        '"' => break,
                        _ => {}
                    }
                }
            }
            '#' => break,
            '(' | '[' | '{' => {
                depth += 1;
                deepest = deepest.max(depth);
            }
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    deepest
}

/// Python operator precedence, loosest first (an operand of an operator at
/// level `L` is parenthesized when its own level is below `L`).
mod prec {
    pub(super) const COND: u8 = 2;
    pub(super) const OR: u8 = 3;
    pub(super) const AND: u8 = 4;
    pub(super) const NOT: u8 = 5;
    pub(super) const CMP: u8 = 6;
    pub(super) const BOR: u8 = 7;
    pub(super) const BXOR: u8 = 8;
    pub(super) const BAND: u8 = 9;
    pub(super) const SHIFT: u8 = 10;
    pub(super) const ADD: u8 = 11;
    pub(super) const MUL: u8 = 12;
    pub(super) const UNARY: u8 = 13;
    pub(super) const ATOM: u8 = 100;
}

/// One printed expression.
#[derive(Clone, Debug)]
struct V {
    text: String,
    ty: Scalar,
    /// The precedence of the outermost operator in `text`.
    prec: u8,
    literal: Option<i64>,
    /// The value of a float constant (never used as a truth value: `-0.0`).
    float_const: Option<f64>,
    /// Holds a value in range for `ty` (false: congruent modulo 2^n only, or
    /// an `f32` result not yet rounded).
    exact: bool,
}

impl V {
    fn new(text: String, ty: Scalar, prec: u8, exact: bool) -> Self {
        Self {
            text,
            ty,
            prec,
            literal: None,
            float_const: None,
            exact,
        }
    }

    fn atom(text: String, ty: Scalar) -> Self {
        Self::new(text, ty, prec::ATOM, true)
    }

    /// `text` as an operand that needs at least precedence `min`.
    fn at(&self, min: u8) -> String {
        if self.prec >= min {
            self.text.clone()
        } else {
            format!("({})", self.text)
        }
    }
}

struct PyEmitter<'a> {
    prepared: &'a Prepared,
    env: &'a TypeEnv,
    function: &'a HirFunction,
    options: &'a MlilPreviewOptions,
    out: Out,
    ret: Option<Scalar>,
    /// Parameters and locals that live in a frame slot: their address is
    /// taken, or they are aggregates accessed by field or index.
    in_memory: HashSet<String>,
    /// Field names read or written on the line being printed.
    notes: Vec<String>,
    /// The last `_a<n>` temporary used.
    temps: usize,
    /// How each loop and switch exit is spelled.
    plan: ControlPlan,
    /// The scopes printed as Python loops, innermost last.
    py_loops: Vec<ScopeId>,
}

impl<'a> PyEmitter<'a> {
    fn new(prepared: &'a Prepared, options: &'a MlilPreviewOptions) -> Self {
        let function = &prepared.function;
        let ret = (!common::is_c_void(function)).then(|| match &function.return_type {
            NirType::Unknown => Scalar::U64,
            other => prepared.env.scalar(other),
        });
        Self {
            prepared,
            env: &prepared.env,
            function,
            options,
            out: Out::default(),
            ret,
            in_memory: HashSet::new(),
            notes: Vec::new(),
            temps: 0,
            plan: ControlPlan::default(),
            py_loops: Vec::new(),
        }
    }

    /// The whole printed function; `force_machine` prints the body as the
    /// state machine even where the structured form would do.
    fn function(&mut self, force_machine: bool) -> String {
        let function = self.function;
        let mut out = String::new();
        out.push_str(&format!(
            "# Python rendering (fission). Requires fission_rt api {PYTHON_RUNTIME_API}: \
             fission_cli runtime python --out .\n"
        ));
        out.push_str("from fission_rt import *\n");
        out.push_str(&format!(
            "# target: ptr_bits={} {}\n",
            self.env.pointer_bits,
            if self.options.is_big_endian {
                "big-endian"
            } else {
                "little-endian"
            }
        ));
        let name = ident(&function.name);
        if self.prepared.declaration_only {
            out.push_str(&format!(
                "# {name}: parameters unknown; declared, not defined\n"
            ));
            return out;
        }

        let lowered = lower(&function.body);
        self.in_memory = self.memory_resident(&lowered.body);
        let plan = plan_control(&lowered.body);
        // Python has no `goto` and no labeled loops: a body that needs either
        // is the state machine, which duplicates nothing.
        let machine = (force_machine || plan.is_none() || has_goto(&lowered.body))
            .then(|| flatten(&lowered.body));
        self.plan = plan.unwrap_or_default();
        self.out.indent();
        for param in &function.params {
            if self.in_memory.contains(&param.name) {
                // The value arrives in a Python variable; move it to a slot.
                let ty = self.env.scalar(&param.ty);
                let temp = self.temp();
                self.out.line(&format!(
                    "{temp} = frame.slot({})",
                    self.slot_size(&param.ty)
                ));
                let name = ident(&param.name);
                self.out.line(&store_text(&temp, ty, &name));
                self.out.line(&format!("{name} = {temp}"));
            }
        }
        for local in &function.locals {
            if self.in_memory.contains(&local.name) {
                self.out.line(&format!(
                    "{} = frame.slot({})",
                    ident(&local.name),
                    self.slot_size(&local.ty)
                ));
                continue;
            }
            let ty = self.env.scalar(&local.ty);
            let note = if is_x87(&local.ty) { X87_NOTE } else { "" };
            self.out.line(&format!(
                "{}: {} = {}{note}",
                ident(&local.name),
                type_name(ty),
                zero(ty)
            ));
        }
        for local in &function.locals {
            if let Some(initializer) = &local.initializer {
                self.assign(&HirLValue::Var(local.name.clone()), initializer);
            }
        }
        let terminated = match &machine {
            Some(machine) => {
                self.machine(machine);
                true
            }
            None => {
                self.list(&lowered.body);
                terminates(&lowered.body)
            }
        };
        if !terminated && let Some(ret) = self.ret {
            self.out
                .line(&format!("return {}  {SYNTHETIC_RETURN_MARKER}", zero(ret)));
        }
        self.out.dedent();
        let body = std::mem::take(&mut self.out).finish();

        out.push_str(&self.externs());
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
                    "{}: {}",
                    ident(&param.name),
                    type_name(self.env.scalar(&param.ty))
                )
            })
            .collect();
        if function.variadic_fixed_arity.is_some() {
            params.push("*va".into());
        }
        let ret_text = self.ret.map(type_name).unwrap_or_else(|| "None".into());
        out.push_str(&format!(
            "\ndef {name}({}) -> {ret_text}:\n",
            params.join(", ")
        ));
        if body.trim().is_empty() {
            out.push_str("    pass\n");
        } else {
            out.push_str(&body);
        }
        out
    }

    /// `# extern` lines for every symbol used but not defined here, then a
    /// `define(...)` for each one whose address the loader knows.
    fn externs(&self) -> String {
        let mut out = String::new();
        for (name, callee) in &self.prepared.callees {
            if matches!(name.as_str(), "__carry" | "__scarry" | "__sborrow") {
                continue;
            }
            let fixed = if callee.variadic {
                callee.fixed.min(callee.params.len())
            } else {
                callee.params.len()
            };
            let mut params: Vec<String> = callee.params[..fixed]
                .iter()
                .enumerate()
                .map(|(index, ty)| format!("a{index}: {}", type_name(*ty)))
                .collect();
            if callee.variadic {
                params.push("*va".into());
            }
            out.push_str(&format!(
                "# extern def {}({}) -> {}\n",
                ident(name),
                params.join(", "),
                type_name(callee.ret)
            ));
        }
        for (name, ty) in &self.prepared.globals {
            out.push_str(&format!(
                "# extern {}: {}\n",
                ident(name),
                type_name(self.env.scalar(ty))
            ));
        }
        let mut addresses: HashMap<&str, u64> = HashMap::new();
        for (address, name) in &self.options.global_names {
            let entry = addresses.entry(name.as_str()).or_insert(*address);
            *entry = (*entry).min(*address);
        }
        let mut defined: BTreeMap<&str, u64> = BTreeMap::new();
        for name in self
            .prepared
            .callees
            .keys()
            .chain(self.prepared.globals.keys())
        {
            if let Some(address) = addresses.get(name.as_str()) {
                defined.insert(name.as_str(), *address);
            }
        }
        for (name, address) in defined {
            out.push_str(&format!("define({}, 0x{address:x})\n", py_str(name)));
        }
        out
    }

    /// The parameters and locals that must live in memory (spec §4): every
    /// one whose address is taken, and every aggregate accessed by field or
    /// index.
    fn memory_resident(&self, body: &[Stmt]) -> HashSet<String> {
        let function = self.function;
        let declared: HashSet<&str> = function
            .params
            .iter()
            .chain(&function.locals)
            .map(|binding| binding.name.as_str())
            .collect();
        let is_aggregate = |name: &str| {
            self.env
                .var_type(name)
                .is_some_and(|ty| matches!(self.env.scalar(ty), Scalar::Agg { .. }))
        };
        let mut out = HashSet::new();
        let mut visit = |expr: &HirExpr| match expr {
            HirExpr::AddressOfLocal(name) if declared.contains(name.as_str()) => {
                out.insert(name.clone());
            }
            HirExpr::FieldAccess { base, .. } | HirExpr::Index { base, .. } => {
                if let HirExpr::Var(name) = &**base
                    && declared.contains(name.as_str())
                    && is_aggregate(name)
                {
                    out.insert(name.clone());
                }
            }
            _ => {}
        };
        for_each_expr_in_function(function, &mut visit);
        // A store into a field or element of an aggregate local needs its
        // storage too, even when nothing reads that field back.
        for_each_stmt(body, &mut |stmt| {
            if let Stmt::Assign {
                lhs: HirLValue::FieldAccess { base, .. } | HirLValue::Index { base, .. },
                ..
            } = stmt
                && let HirExpr::Var(name) = &**base
                && declared.contains(name.as_str())
                && is_aggregate(name)
            {
                out.insert(name.clone());
            }
        });
        out
    }

    fn slot_size(&self, ty: &NirType) -> u32 {
        self.env
            .size_of(ty)
            .unwrap_or(self.env.pointer_bits / 8)
            .max(1)
    }

    /// A fresh `_a<n>` name.
    fn temp(&mut self) -> String {
        self.temps += 1;
        format!("_a{}", self.temps)
    }

    /// Print a statement line, with the field names it touched as a comment.
    fn line(&mut self, text: &str) {
        if self.notes.is_empty() {
            self.out.line(text);
        } else {
            let notes = std::mem::take(&mut self.notes).join(", ");
            self.out.line(&format!("{text}  # {notes}"));
        }
    }

    /// Whether a variable is a global (storage at a defined address).
    fn is_global(&self, name: &str) -> bool {
        self.prepared.globals.contains_key(name)
    }

    /// Whether evaluating `expr` in Python calls something or reads memory,
    /// so its order against another such expression is observable.
    fn reads_or_calls(&self, expr: &HirExpr) -> bool {
        let mut found = false;
        for_each_expr(expr, &mut |inner| {
            found |= match inner {
                HirExpr::Call { .. }
                | HirExpr::Load { .. }
                | HirExpr::Index { .. }
                | HirExpr::FieldAccess { .. }
                | HirExpr::AggregateCopy { .. } => true,
                HirExpr::Var(name) => self.in_memory.contains(name) || self.is_global(name),
                _ => false,
            };
        });
        found
    }

    /// Whether computing the address an lvalue stores to calls something or
    /// reads memory (the store itself does not count).
    fn address_reads_or_calls(&self, lhs: &HirLValue) -> bool {
        // A global base, or a pointer local that lives in a slot, is read
        // from memory to form the address; an aggregate in a slot is its own
        // address (`s.f`), and a plain local reads nothing.
        let base_reads = |base: &HirExpr| match base {
            HirExpr::Var(name) => {
                self.is_global(name) || self.in_memory.contains(name) && self.env.of(base).is_ptr()
            }
            other => self.reads_or_calls(other),
        };
        match lhs {
            HirLValue::Var(_) => false,
            HirLValue::Deref { ptr, .. } => self.reads_or_calls(ptr),
            HirLValue::Index { base, index, .. } => base_reads(base) || self.reads_or_calls(index),
            HirLValue::FieldAccess { base, .. } => base_reads(base),
        }
    }

    // ---- statements ----

    fn list(&mut self, stmts: &[Stmt]) {
        for stmt in stmts {
            self.stmt(stmt);
        }
    }

    /// An indented suite; Python needs `pass` in an empty one.
    fn suite(&mut self, stmts: &[Stmt]) {
        self.out.indent();
        if self.prints_nothing(stmts) {
            self.out.line("pass");
        } else {
            self.list(stmts);
        }
        self.out.dedent();
    }

    fn stmt(&mut self, stmt: &Stmt) {
        match stmt {
            Stmt::Assign { lhs, rhs } => self.assign(lhs, rhs),
            Stmt::Expr(expr) => {
                let value = self.expr(expr);
                self.line(&value.text);
            }
            Stmt::VaStart { va_list, .. } => self.va_start(va_list),
            Stmt::Return(value) => self.return_(value.as_ref()),
            Stmt::If {
                cond,
                then_body,
                else_body,
            } => self.if_(cond, then_body, else_body, false),
            Stmt::Block(body) => self.list(body),
            Stmt::Label(_) => {}
            Stmt::StrayJump(what) => self.out.line(&format!(
                "# fission: the C print has a `{what}` outside any loop or switch here"
            )),
            Stmt::Loop { id, kind, body } => self.loop_(*id, kind, body),
            Stmt::Switch {
                id,
                expr,
                cases,
                default,
            } => self.switch(*id, expr, cases, default.as_deref()),
            Stmt::Break(id) => {
                // A `break` at the end of a case: the `match` ends there.
                if !self.plan.is_silent_break(*id) {
                    self.jump(*id, "break");
                }
            }
            Stmt::Continue(id) => self.jump(*id, "continue"),
            // Only the state machine prints a body with a `goto`; its blocks
            // hold none.
            Stmt::Goto(label) => self.out.line(&format!(
                "# fission: goto {label} outside the state machine"
            )),
        }
    }

    /// Whether `stmts` prints no Python statement (so a suite needs `pass`).
    fn prints_nothing(&self, stmts: &[Stmt]) -> bool {
        stmts.iter().all(|stmt| match stmt {
            Stmt::Label(_) => true,
            Stmt::Block(body) => self.prints_nothing(body),
            Stmt::Break(id) => self.plan.is_silent_break(*id),
            _ => false,
        })
    }

    /// `break` / `continue` of scope `target`: directly when it is the
    /// innermost Python loop, else through the flag of the loop in between.
    fn jump(&mut self, target: ScopeId, word: &str) {
        let flagged = self.py_loops.last().is_some_and(|inner| {
            *inner != target
                && self
                    .plan
                    .flags
                    .get(inner)
                    .is_some_and(|(to, _)| *to == target)
        });
        if flagged {
            self.out.line(&format!("{} = True", flag_name(target)));
            self.out.line("break");
        } else {
            self.out.line(word);
        }
    }

    /// Print `print` as a Python loop for scope `id`, with the flag that
    /// carries an exit of the enclosing scope out of it.
    fn as_python_loop(&mut self, id: ScopeId, print: impl FnOnce(&mut Self)) {
        let flag = self.plan.flags.get(&id).copied();
        if let Some((target, _)) = flag {
            self.out.line(&format!("{} = False", flag_name(target)));
        }
        self.py_loops.push(id);
        print(self);
        self.py_loops.pop();
        if let Some((target, jump)) = flag {
            self.out.line(&format!("if {}:", flag_name(target)));
            self.out.indent();
            self.out.line(match jump {
                Jump::Break => "break",
                Jump::Continue => "continue",
            });
            self.out.dedent();
        }
    }

    /// `not cond` as a Python condition.
    fn negated(&mut self, cond: &HirExpr) -> V {
        let value = self.expr(cond);
        self.falsity(value)
    }

    fn loop_(&mut self, id: ScopeId, kind: &LoopKind, body: &[Stmt]) {
        if let LoopKind::For { init, .. } = kind {
            self.list(init);
        }
        let first = format!("_first{}", id + 1);
        let continued = self.plan.continued.contains(&id);
        self.as_python_loop(id, |this| match kind {
            LoopKind::While(cond) | LoopKind::DoWhile(cond) if is_true_constant(cond) => {
                this.out.line("while True:");
                this.suite(body);
            }
            LoopKind::While(cond) => {
                let cond = this.expr(cond);
                let cond = this.truth(cond);
                this.line(&format!("while {}:", cond.text));
                this.suite(body);
            }
            LoopKind::DoWhile(cond) if continued => {
                // The flag lets `continue` reach the condition without
                // printing it twice.
                this.out.line(&format!("{first} = True"));
                this.out.line("while True:");
                this.out.indent();
                let stop = this.negated(cond);
                this.line(&format!("if not {first} and {}:", stop.at(prec::AND + 1)));
                this.out.indent();
                this.out.line("break");
                this.out.dedent();
                this.out.line(&format!("{first} = False"));
                this.list(body);
                this.out.dedent();
            }
            LoopKind::DoWhile(cond) => {
                this.out.line("while True:");
                this.out.indent();
                this.list(body);
                let stop = this.negated(cond);
                this.line(&format!("if {}:", stop.text));
                this.out.indent();
                this.out.line("break");
                this.out.dedent();
                this.out.dedent();
            }
            LoopKind::For { cond, update, .. } => {
                let cond = cond.as_ref().filter(|cond| !is_true_constant(cond));
                if update.is_empty() || !continued {
                    match cond {
                        Some(cond) => {
                            let cond = this.expr(cond);
                            let cond = this.truth(cond);
                            this.line(&format!("while {}:", cond.text));
                        }
                        None => this.out.line("while True:"),
                    }
                    this.out.indent();
                    if this.prints_nothing(body) && this.prints_nothing(update) {
                        this.out.line("pass");
                    }
                    this.list(body);
                    this.list(update);
                    this.out.dedent();
                    return;
                }
                // `continue` must still run the update: the update and the
                // condition head the loop, the update skipped the first time.
                this.out.line(&format!("{first} = True"));
                this.out.line("while True:");
                this.out.indent();
                this.out.line(&format!("if not {first}:"));
                this.suite(update);
                this.out.line(&format!("{first} = False"));
                if let Some(cond) = cond {
                    let stop = this.negated(cond);
                    this.line(&format!("if {}:", stop.text));
                    this.out.indent();
                    this.out.line("break");
                    this.out.dedent();
                }
                this.list(body);
                this.out.dedent();
            }
        });
    }

    /// The body as basic blocks dispatched on `_state`; each block's
    /// statements in order, each condition evaluated once.
    fn machine(&mut self, machine: &Machine) {
        self.out.line("_state = 0");
        self.out.line("while True:");
        self.out.indent();
        self.out.line("match _state:");
        self.out.indent();
        for (index, block) in machine.blocks.iter().enumerate() {
            self.out.line(&format!("case {index}:"));
            self.out.indent();
            self.list(&block.stmts);
            match &block.exit {
                Exit::Jump(target) => self.out.line(&format!("_state = {target}")),
                Exit::Branch {
                    cond,
                    then_block,
                    else_block,
                } => {
                    let cond = self.expr(cond);
                    let cond = self.truth(cond);
                    self.line(&format!(
                        "_state = {then_block} if {} else {else_block}",
                        cond.at(prec::OR)
                    ));
                }
                Exit::Switch {
                    expr,
                    cases,
                    default,
                } => {
                    let tag = self.expr(expr);
                    let tag_ty = switch_type(tag.ty);
                    let tag = self.value_as(tag, tag_ty);
                    self.line(&format!("match {}:", tag.text));
                    self.out.indent();
                    for (values, target) in cases {
                        if values.is_empty() {
                            continue;
                        }
                        let pattern = values
                            .iter()
                            .map(|value| case_literal(*value, tag_ty))
                            .collect::<Vec<_>>()
                            .join(" | ");
                        self.out.line(&format!("case {pattern}:"));
                        self.out.indent();
                        self.out.line(&format!("_state = {target}"));
                        self.out.dedent();
                    }
                    self.out.line("case _:");
                    self.out.indent();
                    self.out.line(&format!("_state = {default}"));
                    self.out.dedent();
                    self.out.dedent();
                }
                Exit::Return(value) => self.return_(value.as_ref()),
                Exit::FallOff => match self.ret {
                    Some(ret) => self
                        .out
                        .line(&format!("return {}  {SYNTHETIC_RETURN_MARKER}", zero(ret))),
                    None => self.out.line("return"),
                },
            }
            self.out.dedent();
        }
        self.out.dedent();
        self.out.dedent();
    }

    fn switch(&mut self, id: ScopeId, expr: &HirExpr, cases: &[Case], default: Option<&[Stmt]>) {
        let tag = self.expr(expr);
        let tag_ty = switch_type(tag.ty);
        let tag = self.value_as(tag, tag_ty);
        let entry = format!("_sw{}", id + 1);
        let subject = if self.reads_or_calls(expr) {
            self.line(&format!("{entry} = {}", tag.text));
            entry.clone()
        } else {
            tag.text
        };
        let pattern = |values: &[i64]| -> String {
            if values.is_empty() {
                return "_ if False".into();
            }
            values
                .iter()
                .map(|value| case_literal(*value, tag_ty))
                .collect::<Vec<_>>()
                .join(" | ")
        };
        if cases.iter().any(|case| case.falls_through) {
            self.line(&format!("match {subject}:"));
            self.out.indent();
            // Cases that fall through: the `match` only picks the entry
            // clause; from there each clause runs in order until one leaves.
            for (index, case) in cases.iter().enumerate() {
                self.out.line(&format!("case {}:", pattern(&case.values)));
                self.out.indent();
                self.out.line(&format!("{entry} = {index}"));
                self.out.dedent();
            }
            self.out.line("case _:");
            self.out.indent();
            self.out.line(&format!("{entry} = {}", cases.len()));
            self.out.dedent();
            self.out.dedent();
            let clauses = cases.len() + usize::from(default.is_some());
            self.as_python_loop(id, |this| {
                this.out.line("while True:");
                this.out.indent();
                for (index, case) in cases.iter().enumerate() {
                    this.out.line(&format!("if {entry} <= {index}:"));
                    this.out.indent();
                    let leaves = !case.falls_through && index + 1 < clauses;
                    if this.prints_nothing(&case.body) && !leaves {
                        this.out.line("pass");
                    }
                    this.list(&case.body);
                    if leaves {
                        this.out.line("break");
                    }
                    this.out.dedent();
                }
                if let Some(default) = default {
                    this.out.line(&format!("if {entry} <= {}:", cases.len()));
                    this.suite(default);
                }
                this.out.line("break");
                this.out.dedent();
            });
            return;
        }
        let wrapped = self.plan.wrapped.contains(&id);
        let print_match = |this: &mut Self| {
            this.line(&format!("match {subject}:"));
            this.out.indent();
            for case in cases {
                this.out.line(&format!("case {}:", pattern(&case.values)));
                this.suite(&case.body);
            }
            this.out.line("case _:");
            this.suite(default.unwrap_or_default());
            this.out.dedent();
        };
        if wrapped {
            // A `break` from the middle of a case: a one-shot loop gives it
            // something to leave.
            self.as_python_loop(id, |this| {
                this.out.line("while True:");
                this.out.indent();
                print_match(this);
                this.out.line("break");
                this.out.dedent();
            });
        } else {
            print_match(self);
        }
    }

    fn if_(&mut self, cond: &HirExpr, then_body: &[Stmt], else_body: &[Stmt], chained: bool) {
        let cond = self.expr(cond);
        let cond = self.truth(cond);
        let keyword = if chained { "elif" } else { "if" };
        self.line(&format!("{keyword} {}:", cond.text));
        self.suite(then_body);
        match else_body {
            [] => {}
            [
                Stmt::If {
                    cond,
                    then_body,
                    else_body,
                },
            ] => self.if_(cond, then_body, else_body, true),
            _ => {
                self.out.line("else:");
                self.suite(else_body);
            }
        }
    }

    fn assign(&mut self, lhs: &HirLValue, rhs: &HirExpr) {
        if let HirLValue::Var(name) = lhs
            && !self.in_memory.contains(name)
            && !self.is_global(name)
        {
            let ty = self
                .env
                .var_type(name)
                .map(|ty| self.env.scalar(ty))
                .unwrap_or_else(|| self.env.word());
            let value = self.expr(rhs);
            let value = self.value_as(value, ty);
            self.line(&format!("{} = {}", ident(name), value.text));
            return;
        }
        // The tree computes the address before the value; Python evaluates
        // a subscript store's value first, so bind the address when both
        // sides can observe the order.
        let bind = self.address_reads_or_calls(lhs) && self.reads_or_calls(rhs);
        let Some((address, ty)) = self.address_of_lvalue(lhs) else {
            // A field of a value that is not in memory: C stores into a
            // temporary copy, which nothing reads.
            let value = self.expr(rhs);
            self.line(&value.text);
            return;
        };
        let address = if bind {
            let temp = self.temp();
            self.line(&format!("{temp} = {}", address.text));
            temp
        } else {
            address.text
        };
        let value = self.expr(rhs);
        let value = self.value_as(value, ty);
        let text = store_text(&address, ty, &value.text);
        self.line(&text);
    }

    fn va_start(&mut self, va_list: &HirExpr) {
        match va_list {
            HirExpr::Var(name) if !self.in_memory.contains(name) && !self.is_global(name) => {
                self.line(&format!("{} = va_start(va)", ident(name)));
            }
            other => {
                let place = self.expr(other);
                self.line(&format!(
                    "va_start(va)  # fission: the va_list is in memory at {}",
                    place.text
                ));
            }
        }
    }

    fn return_(&mut self, value: Option<&HirExpr>) {
        match (value, self.ret) {
            (Some(value), Some(ret)) => {
                let value = self.expr(value);
                let value = self.value_as(value, ret);
                self.line(&format!("return {}", value.text));
            }
            (None, Some(ret)) => self
                .out
                .line(&format!("return {}  {SYNTHETIC_RETURN_MARKER}", zero(ret))),
            (Some(value), None) => {
                let value = self.expr(value);
                self.line(&value.text);
                self.out.line("return");
            }
            (None, None) => self.out.line("return"),
        }
    }

    // ---- places ----

    /// The address an lvalue stores to, and the stored type; `None` for a
    /// field or element of an aggregate value that is not in memory.
    fn address_of_lvalue(&mut self, lhs: &HirLValue) -> Option<(V, Scalar)> {
        match lhs {
            HirLValue::Var(name) => {
                let ty = self
                    .env
                    .var_type(name)
                    .map(|ty| self.env.scalar(ty))
                    .unwrap_or_else(|| self.env.word());
                Some((self.var_address(name), ty))
            }
            HirLValue::Deref { ptr, ty } => {
                let ty = self.env.scalar(ty);
                let ptr = self.expr(ptr);
                Some((self.conv(ptr, BYTE_PTR), ty))
            }
            HirLValue::Index {
                base,
                index,
                elem_ty,
            } => {
                let address = self.element_address(base, index, elem_ty)?;
                Some((address, self.env.scalar(elem_ty)))
            }
            HirLValue::FieldAccess {
                base,
                field_name,
                offset,
                ty,
            } => {
                let address = self.field_address(base, field_name, *offset)?;
                Some((address, self.env.scalar(ty)))
            }
        }
    }

    /// The address of a variable that lives in memory.
    fn var_address(&self, name: &str) -> V {
        if self.in_memory.contains(name) {
            V::atom(ident(name), BYTE_PTR)
        } else {
            V::atom(format!("addr({})", py_str(name)), BYTE_PTR)
        }
    }

    /// The address of an aggregate-valued expression that names memory.
    fn place(&mut self, expr: &HirExpr) -> Option<V> {
        match expr {
            HirExpr::Var(name) if self.in_memory.contains(name) || self.is_global(name) => {
                Some(self.var_address(name))
            }
            HirExpr::Load { ptr, .. } | HirExpr::AggregateCopy { src: ptr, .. } => {
                let ptr = self.expr(ptr);
                Some(self.conv(ptr, BYTE_PTR))
            }
            HirExpr::FieldAccess {
                base,
                field_name,
                offset,
                ..
            } => self.field_address(base, field_name, *offset),
            HirExpr::Index {
                base,
                index,
                elem_ty,
            } => self.element_address(base, index, elem_ty),
            _ => None,
        }
    }

    /// `base + offset`, from a pointer or from an aggregate in memory; the
    /// field name goes to the line's comment.
    fn field_address(&mut self, base: &HirExpr, field_name: &str, offset: u32) -> Option<V> {
        let (pointer, separator) = if self.env.of(base).is_ptr() {
            let pointer = self.expr(base);
            (self.conv(pointer, BYTE_PTR), "->")
        } else {
            (self.place(base)?, ".")
        };
        if !field_name.is_empty() {
            self.notes.push(format!("{separator}{field_name}"));
        }
        Some(add_offset(pointer, i64::from(offset)))
    }

    /// `base + index * stride`, from a pointer or an array in memory.
    fn element_address(&mut self, base: &HirExpr, index: &HirExpr, elem_ty: &NirType) -> Option<V> {
        let stride = self.slot_size(elem_ty);
        let pointer = if self.env.of(base).is_ptr() {
            let pointer = self.expr(base);
            self.conv(pointer, BYTE_PTR)
        } else {
            self.place(base)?
        };
        let index = self.expr(index);
        let index = self.conv(index, Scalar::I64);
        Some(self.step(pointer, index, stride, false))
    }

    /// `pointer ± count * stride` (the count already an integer).
    fn step(&mut self, pointer: V, count: V, stride: u32, negate: bool) -> V {
        if let Some(count) = count.literal {
            let bytes = count.wrapping_mul(i64::from(stride));
            return add_offset(pointer, if negate { bytes.wrapping_neg() } else { bytes });
        }
        let scaled = if stride == 1 {
            count
        } else {
            V::new(
                format!("{} * {stride}", count.at(prec::MUL)),
                count.ty,
                prec::MUL,
                false,
            )
        };
        let symbol = if negate { "-" } else { "+" };
        V::new(
            format!(
                "{} {symbol} {}",
                pointer.at(prec::ADD),
                scaled.at(prec::ADD + 1)
            ),
            BYTE_PTR,
            prec::ADD,
            false,
        )
    }

    /// A sized read at `address`.
    fn read_at(&mut self, address: V, ty: Scalar) -> V {
        match ty {
            Scalar::Agg { size } => V::atom(format!("mem.read({}, {size})", address.text), ty),
            _ => V::atom(format!("mem.{}[{}]", view_name(ty), address.text), ty),
        }
    }

    // ---- expressions ----

    fn expr(&mut self, expr: &HirExpr) -> V {
        match expr {
            // A string literal the global recovery spelled as a name reads
            // as its address, as in the C print.
            HirExpr::Var(name) if is_string_literal_name(name) => {
                self.expr(&HirExpr::AddressOfGlobal(name.clone()))
            }
            HirExpr::Var(name) if self.in_memory.contains(name) || self.is_global(name) => {
                let address = self.var_address(name);
                self.read_at(address, self.env.of(expr))
            }
            // A function named as a value is its address.
            HirExpr::Var(name)
                if self.prepared.callees.contains_key(name) || *name == self.function.name =>
            {
                V::atom(format!("addr({})", py_str(name)), self.env.of(expr))
            }
            HirExpr::Var(name) => V::atom(ident(name), self.env.of(expr)),
            HirExpr::AddressOfLocal(name) if self.in_memory.contains(name) => {
                V::atom(ident(name), self.env.of(expr))
            }
            HirExpr::AddressOfLocal(name) | HirExpr::AddressOfGlobal(name) => {
                let text = match decode_string_literal(name) {
                    Some(bytes) => format!("cstr({})", py_bytes(&bytes)),
                    None => format!("addr({})", py_str(name)),
                };
                V::atom(text, self.env.of(expr))
            }
            HirExpr::Const(value, _) => literal(*value, self.env.of(expr)),
            HirExpr::Cast { ty, expr: inner } => {
                let value = self.expr(inner);
                self.conv(value, self.env.scalar(ty))
            }
            HirExpr::Unary {
                op, expr: inner, ..
            } => self.unary(*op, inner),
            HirExpr::Binary { op, lhs, rhs, .. } => self.binary(*op, lhs, rhs),
            HirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ..
            } => {
                let ty = self.env.of(expr);
                let cond = self.expr(cond);
                let cond = self.truth(cond);
                let then_value = self.expr(then_expr);
                let then_value = self.value_as(then_value, ty);
                let else_value = self.expr(else_expr);
                let else_value = self.value_as(else_value, ty);
                V::new(
                    format!(
                        "{} if {} else {}",
                        then_value.at(prec::OR),
                        cond.at(prec::OR),
                        else_value.at(prec::COND)
                    ),
                    ty,
                    prec::COND,
                    true,
                )
            }
            HirExpr::Call { .. } => self.call(expr),
            HirExpr::Load { ptr, ty } => {
                let ty = self.env.scalar(ty);
                let ptr = self.expr(ptr);
                let ptr = self.conv(ptr, BYTE_PTR);
                self.read_at(ptr, ty)
            }
            HirExpr::AggregateCopy { src, size } => {
                let src = self.expr(src);
                let src = self.conv(src, BYTE_PTR);
                self.read_at(src, Scalar::Agg { size: *size })
            }
            HirExpr::PtrOffset { base, offset } => {
                let base = self.expr(base);
                let base = self.conv(base, BYTE_PTR);
                add_offset(base, *offset)
            }
            HirExpr::FieldAccess {
                base,
                field_name,
                offset,
                ty,
            } => {
                let ty = self.env.scalar(ty);
                match self.field_address(base, field_name, *offset) {
                    Some(address) => self.read_at(address, ty),
                    None => {
                        let value = self.expr(base);
                        bytes_field(
                            &value,
                            &offset.to_string(),
                            ty,
                            self.env.pointer_bits,
                            self.options.is_big_endian,
                        )
                    }
                }
            }
            HirExpr::Index {
                base,
                index,
                elem_ty,
            } => {
                let ty = self.env.scalar(elem_ty);
                match self.element_address(base, index, elem_ty) {
                    Some(address) => self.read_at(address, ty),
                    None => {
                        let value = self.expr(base);
                        let stride = self.slot_size(elem_ty);
                        let index = self.expr(index);
                        let index = self.value_as(index, Scalar::I64);
                        let at = format!("{} * {stride}", index.at(prec::MUL));
                        bytes_field(
                            &value,
                            &at,
                            ty,
                            self.env.pointer_bits,
                            self.options.is_big_endian,
                        )
                    }
                }
            }
        }
    }

    fn unary(&mut self, op: HirUnaryOp, inner: &HirExpr) -> V {
        let value = self.expr(inner);
        match op {
            HirUnaryOp::Not => self.falsity(value),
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
                let symbol = if op == HirUnaryOp::Neg { "-" } else { "~" };
                if ty.is_float() {
                    let value = self.exact(value);
                    return V::new(
                        format!("{symbol}{}", value.at(prec::UNARY)),
                        ty,
                        prec::UNARY,
                        true,
                    );
                }
                V::new(
                    format!("{symbol}{}", value.at(prec::UNARY)),
                    ty,
                    prec::UNARY,
                    false,
                )
            }
        }
    }

    fn binary(&mut self, op: HirBinaryOp, lhs: &HirExpr, rhs: &HirExpr) -> V {
        let left = self.expr(lhs);
        let right = self.expr(rhs);
        match arith(op, left.ty, right.ty) {
            Arith::Logical => {
                let left = self.truth(left);
                let right = self.truth(right);
                let (symbol, level) = if op == HirBinaryOp::LogicalAnd {
                    ("and", prec::AND)
                } else {
                    ("or", prec::OR)
                };
                V::new(
                    format!("{} {symbol} {}", left.at(level), right.at(level + 1)),
                    Scalar::Bool,
                    level,
                    true,
                )
            }
            Arith::Compare(ty) => {
                let left = self.value_as(left, ty);
                let right = self.value_as(right, ty);
                V::new(
                    format!(
                        "{} {} {}",
                        left.at(prec::CMP + 1),
                        compare_symbol(op),
                        right.at(prec::CMP + 1)
                    ),
                    Scalar::Bool,
                    prec::CMP,
                    true,
                )
            }
            Arith::PtrStep { ptr, ptr_on_left } => {
                let Scalar::Ptr { stride } = ptr else {
                    unreachable!("a pointer step steps a pointer")
                };
                let negate = op == HirBinaryOp::Sub;
                if ptr_on_left {
                    let pointer = self.conv(left, ptr);
                    let count = self.conv(right, Scalar::I64);
                    let stepped = self.step(pointer, count, stride, negate);
                    V { ty: ptr, ..stepped }
                } else {
                    // `count + pointer`: keep the operands' order.
                    let count = self.conv(left, Scalar::I64);
                    let pointer = self.conv(right, ptr);
                    let scaled = if let Some(constant) = count.literal {
                        literal(constant.wrapping_mul(i64::from(stride)), Scalar::I64)
                    } else if stride == 1 {
                        count
                    } else {
                        V::new(
                            format!("{} * {stride}", count.at(prec::MUL)),
                            Scalar::I64,
                            prec::MUL,
                            false,
                        )
                    };
                    V::new(
                        format!("{} + {}", scaled.at(prec::ADD), pointer.at(prec::ADD + 1)),
                        ptr,
                        prec::ADD,
                        false,
                    )
                }
            }
            Arith::Shift { view, value } => self.shift(op, left, right, view, value),
            Arith::Plain(ty) => self.plain(op, left, right, ty),
        }
    }

    /// `left << right` / `>>`: the left operand is read as `view`, widened to
    /// `value`; the count keeps its own type.
    fn shift(&mut self, op: HirBinaryOp, left: V, right: V, view: Scalar, value: Scalar) -> V {
        let bits = value.bits(self.env.pointer_bits);
        let left = self.bits(left);
        let left = self.conv(left, view);
        let left = if op == HirBinaryOp::Shl {
            self.conv(left, value)
        } else {
            let left = self.exact(left);
            let left = self.conv(left, value);
            self.exact(left)
        };
        let count = self.exact(right);
        match count.literal {
            Some(n) if (0..i64::from(bits)).contains(&n) => {
                let symbol = if op == HirBinaryOp::Shl { "<<" } else { ">>" };
                V::new(
                    format!("{} {symbol} {n}", left.at(prec::SHIFT)),
                    value,
                    prec::SHIFT,
                    op != HirBinaryOp::Shl,
                )
            }
            _ => {
                let helper = match op {
                    HirBinaryOp::Shl => "shl",
                    HirBinaryOp::Shr => "shr",
                    _ => "sar",
                };
                // `shl` returns the unsigned bits; a signed `value` is only
                // congruent until wrapped.
                let exact =
                    op != HirBinaryOp::Shl || !matches!(value, Scalar::Int { signed: true, .. });
                V::new(
                    format!("{helper}({}, {}, {bits})", left.text, count.text),
                    value,
                    prec::ATOM,
                    exact,
                )
            }
        }
    }

    /// Ordinary arithmetic in `ty`.
    fn plain(&mut self, op: HirBinaryOp, left: V, right: V, ty: Scalar) -> V {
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
        if !ty.is_int() {
            return self.float_arith(op, left, right, ty);
        }
        let signed = matches!(ty, Scalar::Int { signed: true, .. });
        match op {
            HirBinaryOp::Add | HirBinaryOp::Sub | HirBinaryOp::Mul => {
                let (symbol, level) = match op {
                    HirBinaryOp::Add => ("+", prec::ADD),
                    HirBinaryOp::Sub => ("-", prec::ADD),
                    _ => ("*", prec::MUL),
                };
                V::new(
                    format!("{} {symbol} {}", left.at(level), right.at(level + 1)),
                    ty,
                    level,
                    false,
                )
            }
            HirBinaryOp::And | HirBinaryOp::Or | HirBinaryOp::Xor => {
                let (symbol, level) = match op {
                    HirBinaryOp::And => ("&", prec::BAND),
                    HirBinaryOp::Or => ("|", prec::BOR),
                    _ => ("^", prec::BXOR),
                };
                // Bitwise results of in-range operands stay in range.
                let exact = left.exact && right.exact;
                V::new(
                    format!("{} {symbol} {}", left.at(level), right.at(level + 1)),
                    ty,
                    level,
                    exact,
                )
            }
            HirBinaryOp::Div | HirBinaryOp::Mod => {
                let left = self.exact(left);
                let right = self.exact(right);
                if signed {
                    let helper = if op == HirBinaryOp::Div {
                        "sdiv"
                    } else {
                        "smod"
                    };
                    // Only `MIN / -1` leaves the range.
                    let exact = op == HirBinaryOp::Mod
                        || right.literal.is_some_and(|divisor| divisor != -1);
                    V::new(
                        format!("{helper}({}, {})", left.text, right.text),
                        ty,
                        prec::ATOM,
                        exact,
                    )
                } else {
                    let symbol = if op == HirBinaryOp::Div { "//" } else { "%" };
                    V::new(
                        format!(
                            "{} {symbol} {}",
                            left.at(prec::MUL),
                            right.at(prec::MUL + 1)
                        ),
                        ty,
                        prec::MUL,
                        true,
                    )
                }
            }
            // `arith` classifies every other operator before `Plain`.
            _ => unreachable!("{op:?} is not plain integer arithmetic"),
        }
    }

    fn float_arith(&mut self, op: HirBinaryOp, left: V, right: V, ty: Scalar) -> V {
        let left = self.exact(left);
        let right = self.exact(right);
        let rounded = !matches!(ty, Scalar::Float { bits: 32 });
        // Python raises on a zero divisor where IEEE gives inf or NaN; only a
        // nonzero constant divisor can use `/`.
        if op == HirBinaryOp::Div && !right.float_const.is_some_and(|divisor| divisor != 0.0) {
            return V::new(
                format!("fdiv({}, {})", left.text, right.text),
                ty,
                prec::ATOM,
                rounded,
            );
        }
        let (symbol, level) = match op {
            HirBinaryOp::Add => ("+", prec::ADD),
            HirBinaryOp::Sub => ("-", prec::ADD),
            HirBinaryOp::Mul => ("*", prec::MUL),
            _ => ("/", prec::MUL),
        };
        V::new(
            format!("{} {symbol} {}", left.at(level), right.at(level + 1)),
            ty,
            level,
            rounded,
        )
    }

    fn call(&mut self, expr: &HirExpr) -> V {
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
        if is_transfer_through_pointer(target) && !args.is_empty() {
            // A call through a pointer has no prototype: C's default argument
            // promotions decide what each argument is passed as.
            let callee = self.expr(&args[0]);
            let callee = self.conv(callee, BYTE_PTR);
            let mut printed = vec![callee.text];
            for arg in &args[1..] {
                let value = self.expr(arg);
                let passed = default_promotion(value.ty);
                printed.push(self.value_as(value, passed).text);
            }
            return V::atom(format!("icall({})", printed.join(", ")), call_ty);
        }
        if args.len() == 2 && matches!(target.as_str(), "__carry" | "__scarry" | "__sborrow") {
            let lhs = self.expr(&args[0]);
            let rhs = self.expr(&args[1]);
            let bits = lhs.ty.bits(self.env.pointer_bits);
            let helper = match target.as_str() {
                "__carry" => "carry",
                "__scarry" => "scarry",
                "__sborrow" => "sborrow",
                _ => unreachable!(),
            };
            let lhs_text = self.exact(lhs).text;
            let rhs_text = self.exact(rhs).text;
            return V::atom(
                format!("{helper}({lhs_text}, {rhs_text}, {bits})"),
                Scalar::Bool,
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
            (
                params,
                self.ret,
                self.function.variadic_fixed_arity.is_some(),
            )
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
                Some(param) => self.value_as(value, *param),
                None if variadic => {
                    let passed = default_promotion(value.ty);
                    self.value_as(value, passed)
                }
                None => self.exact(value),
            };
            printed.push(value.text);
        }
        V::atom(
            format!("{}({})", ident(target), printed.join(", ")),
            ret.unwrap_or(Scalar::U64),
        )
    }

    // ---- conversions ----

    /// A float or small aggregate as the unsigned integer with its bits.
    fn bits(&mut self, value: V) -> V {
        let Some(ty) = bits_view(value.ty) else {
            return value;
        };
        let value = self.exact(value);
        let text = match value.ty {
            Scalar::Float { bits: 32 } => format!("f32_bits({})", value.text),
            // An x87 value is held as an f64, so its bits are the f64's.
            Scalar::Float { .. } => format!("f64_bits({})", value.text),
            _ => format!(
                "int.from_bytes({}, \"{}\")",
                value.text,
                if self.options.is_big_endian {
                    "big"
                } else {
                    "little"
                }
            ),
        };
        V::atom(text, ty)
    }

    /// `value` converted to `to` and held in range: what an assignment,
    /// argument, store, return or comparison operand sees.
    fn value_as(&mut self, value: V, to: Scalar) -> V {
        let value = self.conv(value, to);
        self.exact(value)
    }

    /// `value` wrapped into range for its own type, if it is not already.
    fn exact(&mut self, value: V) -> V {
        if value.exact {
            return value;
        }
        match wrapper(value.ty) {
            Some(wrap) => V {
                text: format!("{wrap}({})", value.text),
                prec: prec::ATOM,
                exact: true,
                ..value
            },
            None => V {
                exact: true,
                ..value
            },
        }
    }

    /// `value` as C converts it to `to`. Integer conversions only re-read
    /// the bits: the result may be congruent rather than in range, and is
    /// wrapped when something needs its exact value.
    fn conv(&mut self, value: V, to: Scalar) -> V {
        if value.ty == to {
            return value;
        }
        let pointer_bits = self.env.pointer_bits;
        match (value.ty, to) {
            (Scalar::Int { .. } | Scalar::Bool, Scalar::Int { .. }) if value.literal.is_some() => {
                literal(value.literal.unwrap_or_default(), to)
            }
            (from @ (Scalar::Int { .. } | Scalar::Bool), Scalar::Float { bits })
                if value.literal.is_some() =>
            {
                let constant = value.literal.unwrap_or_default();
                let unsigned = matches!(from, Scalar::Int { signed: false, .. });
                // C converts the integer's value, rounding once to the target.
                let number = match (bits, unsigned) {
                    (32, true) => f64::from(constant as u64 as f32),
                    (32, false) => f64::from(constant as f32),
                    (_, true) => constant as u64 as f64,
                    (_, false) => constant as f64,
                };
                float_literal(number, to)
            }
            (_, Scalar::Bool) => self.truth(value),
            (Scalar::Bool, Scalar::Int { .. } | Scalar::Ptr { .. }) => {
                V::atom(format!("int({})", value.text), to)
            }
            (
                from @ (Scalar::Int { .. } | Scalar::Ptr { .. }),
                Scalar::Int { .. } | Scalar::Ptr { .. },
            ) => {
                let from_bits = from.bits(pointer_bits);
                let to_bits = to.bits(pointer_bits);
                let value = if !value.exact && to_bits > from_bits {
                    self.exact(value)
                } else {
                    value
                };
                let from_signed = matches!(from, Scalar::Int { signed: true, .. });
                let to_signed = matches!(to, Scalar::Int { signed: true, .. });
                let in_range = value.exact
                    && match (from_signed, to_signed) {
                        (true, false) => false,
                        (false, true) => to_bits > from_bits,
                        _ => to_bits >= from_bits,
                    };
                V {
                    ty: to,
                    exact: in_range,
                    literal: None,
                    ..value
                }
            }
            (Scalar::Int { .. } | Scalar::Ptr { .. }, Scalar::Float { bits }) => {
                let value = self.exact(value);
                // `f32(x)` rounds the integer once, as C does.
                let helper = if bits == 32 { "f32" } else { "float" };
                V::atom(format!("{helper}({})", value.text), to)
            }
            (Scalar::Float { bits: from_bits }, Scalar::Float { bits: to_bits }) => {
                // A widening conversion sees the value C held: an f32
                // result is rounded before it becomes a double.
                let value = if to_bits > from_bits {
                    self.exact(value)
                } else {
                    value
                };
                V {
                    ty: to,
                    exact: value.exact && !matches!(to, Scalar::Float { bits: 32 }),
                    ..value
                }
            }
            (Scalar::Float { .. }, Scalar::Int { bits, signed }) => {
                let value = self.exact(value);
                V::atom(
                    format!("ftoi({}, {bits}, {})", value.text, py_bool(signed)),
                    to,
                )
            }
            (
                from @ (Scalar::Bool
                | Scalar::Int { .. }
                | Scalar::Ptr { .. }
                | Scalar::Float { bits: 32 | 64 }),
                Scalar::Agg { size },
            ) => self.scalar_to_bytes(value, from, size),
            (
                Scalar::Agg { size },
                Scalar::Int { .. } | Scalar::Ptr { .. } | Scalar::Float { bits: 32 | 64 },
            ) => self.bytes_to_scalar(&value, size, to),
            _ => V { ty: to, ..value },
        }
    }

    fn byte_order(&self) -> &'static str {
        if self.options.is_big_endian {
            "big"
        } else {
            "little"
        }
    }

    /// The bytes C's bit copy of a scalar into an aggregate holds: the
    /// scalar's own bytes in target order, cut or zero-padded to `size`.
    fn scalar_to_bytes(&mut self, value: V, from: Scalar, size: u32) -> V {
        let width = from.bits(self.env.pointer_bits).div_ceil(8).max(1);
        let unsigned = match from {
            Scalar::Float { bits: 32 } => {
                let value = self.exact(value);
                V::atom(
                    format!("f32_bits({})", value.text),
                    Scalar::Int {
                        bits: 32,
                        signed: false,
                    },
                )
            }
            Scalar::Float { .. } => {
                let value = self.exact(value);
                V::atom(format!("f64_bits({})", value.text), Scalar::U64)
            }
            _ => self.value_as(
                value,
                Scalar::Int {
                    bits: width * 8,
                    signed: false,
                },
            ),
        };
        // `0.to_bytes` is a SyntaxError: a number takes parentheses.
        let receiver = if unsigned.literal.is_some() {
            format!("({})", unsigned.text)
        } else {
            unsigned.at(prec::ATOM)
        };
        let mut text = format!("{receiver}.to_bytes({width}, \"{}\")", self.byte_order());
        if size < width {
            text.push_str(&format!("[0:{size}]"));
        } else if size > width {
            text = format!("{text} + bytes({})", size - width);
        }
        let prec = if size > width { prec::ADD } else { prec::ATOM };
        V::new(text, Scalar::Agg { size }, prec, true)
    }

    /// The scalar C's bit copy reads from the first bytes of an aggregate.
    fn bytes_to_scalar(&self, value: &V, size: u32, to: Scalar) -> V {
        let width = to.bits(self.env.pointer_bits).div_ceil(8).max(1);
        let slice = if size >= width {
            format!("{}[0:{width}]", value.at(prec::ATOM))
        } else {
            format!("({} + bytes({}))", value.at(prec::ADD), width - size)
        };
        let order = self.byte_order();
        let text = match to {
            Scalar::Int { signed: true, .. } => {
                format!("int.from_bytes({slice}, \"{order}\", signed=True)")
            }
            Scalar::Float { bits: 32 } => {
                format!("f32_from_bits(int.from_bytes({slice}, \"{order}\"))")
            }
            Scalar::Float { .. } => {
                format!("f64_from_bits(int.from_bytes({slice}, \"{order}\"))")
            }
            _ => format!("int.from_bytes({slice}, \"{order}\")"),
        };
        V::atom(text, to)
    }

    /// `value` as a Python condition.
    fn truth(&mut self, value: V) -> V {
        self.test(value, false)
    }

    /// `!value` as a Python condition.
    fn falsity(&mut self, value: V) -> V {
        self.test(value, true)
    }

    fn test(&mut self, value: V, negate: bool) -> V {
        if let Some(constant) = value.literal {
            return V::atom(py_bool((constant != 0) != negate).into(), Scalar::Bool);
        }
        if value.ty == Scalar::Bool {
            if !negate {
                return value;
            }
            return V::new(
                format!("not {}", value.at(prec::UNARY)),
                Scalar::Bool,
                prec::NOT,
                true,
            );
        }
        let value = self.exact(value);
        let symbol = if negate { "==" } else { "!=" };
        let text = match value.ty {
            Scalar::Float { .. } => format!("{} {symbol} 0.0", value.at(prec::CMP + 1)),
            Scalar::Agg { .. } if negate => {
                return V::new(
                    format!("not any({})", value.text),
                    Scalar::Bool,
                    prec::NOT,
                    true,
                );
            }
            Scalar::Agg { .. } => return V::atom(format!("any({})", value.text), Scalar::Bool),
            _ => format!("{} {symbol} 0", value.at(prec::CMP + 1)),
        };
        V::new(text, Scalar::Bool, prec::CMP, true)
    }
}

/// Whether `stmts` cannot finish normally, so no `return` must follow.
fn terminates(stmts: &[Stmt]) -> bool {
    match stmts.last() {
        Some(Stmt::Return(_)) => true,
        Some(Stmt::Block(body)) => terminates(body),
        Some(Stmt::If {
            then_body,
            else_body,
            ..
        }) => !else_body.is_empty() && terminates(then_body) && terminates(else_body),
        _ => false,
    }
}

/// How the structured print spells each loop and switch exit (spec §5).
#[derive(Default)]
struct ControlPlan {
    /// Every switch.
    switches: HashSet<ScopeId>,
    /// Switches printed inside a one-shot `while True:`: a `break` leaves
    /// them from the middle of a case, or their cases fall through.
    wrapped: HashSet<ScopeId>,
    /// A Python loop whose body leaves the scope around it, and how: it sets
    /// `_brk<scope>`, breaks, and the jump is repeated right after it.
    flags: HashMap<ScopeId, (ScopeId, Jump)>,
    /// Loops a `continue` targets.
    continued: HashSet<ScopeId>,
}

impl ControlPlan {
    /// A `break` of a switch that is not wrapped: by construction it ends a
    /// case, where the `match` ends anyway.
    fn is_silent_break(&self, id: ScopeId) -> bool {
        self.switches.contains(&id) && !self.wrapped.contains(&id)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Jump {
    Break,
    Continue,
}

/// The flag that carries an exit of `scope` out of an inner Python loop.
fn flag_name(scope: ScopeId) -> String {
    format!("_brk{}", scope + 1)
}

/// True when some `break` / `continue` of `body` cannot be spelled with
/// Python's loops and one flag: it must cross two or more Python loops, or
/// one loop leaves its parent both ways. Such a function prints as the
/// state machine.
pub(super) fn needs_state_machine(body: &[Stmt]) -> bool {
    plan_control(body).is_none()
}

fn plan_control(body: &[Stmt]) -> Option<ControlPlan> {
    let mut plan = ControlPlan::default();
    for_each_stmt(body, &mut |stmt| {
        if let Stmt::Switch {
            id, cases, default, ..
        } = stmt
        {
            plan.switches.insert(*id);
            let mid_case_break = cases
                .iter()
                .map(|case| case.body.as_slice())
                .chain(default.as_deref())
                .any(|body| breaks_before_the_end(body, *id, true));
            if mid_case_break || cases.iter().any(|case| case.falls_through) {
                plan.wrapped.insert(*id);
            }
        }
    });
    let mut stack = Vec::new();
    plan_exits(body, &mut plan, &mut stack).then_some(plan)
}

/// Whether `body` breaks switch `id` anywhere but its last statement (when
/// `at_end`, the body ends the case).
fn breaks_before_the_end(body: &[Stmt], id: ScopeId, at_end: bool) -> bool {
    body.iter().enumerate().any(|(index, stmt)| {
        let last = at_end && index + 1 == body.len();
        match stmt {
            Stmt::Break(target) => *target == id && !last,
            Stmt::If {
                then_body,
                else_body,
                ..
            } => {
                breaks_before_the_end(then_body, id, last)
                    || breaks_before_the_end(else_body, id, last)
            }
            Stmt::Block(inner) => breaks_before_the_end(inner, id, last),
            // A loop or switch inside names its own scope in a `break`.
            _ => false,
        }
    })
}

fn plan_exits(body: &[Stmt], plan: &mut ControlPlan, stack: &mut Vec<ScopeId>) -> bool {
    body.iter().all(|stmt| match stmt {
        Stmt::If {
            then_body,
            else_body,
            ..
        } => plan_exits(then_body, plan, stack) && plan_exits(else_body, plan, stack),
        Stmt::Block(inner) => plan_exits(inner, plan, stack),
        Stmt::Loop { id, kind, body } => {
            let init_ok = match kind {
                LoopKind::For { init, .. } => plan_exits(init, plan, stack),
                _ => true,
            };
            stack.push(*id);
            let body_ok = plan_exits(body, plan, stack)
                && match kind {
                    LoopKind::For { update, .. } => plan_exits(update, plan, stack),
                    _ => true,
                };
            stack.pop();
            init_ok && body_ok
        }
        Stmt::Switch {
            id, cases, default, ..
        } => {
            let wrapped = plan.wrapped.contains(id);
            if wrapped {
                stack.push(*id);
            }
            let ok = cases
                .iter()
                .map(|case| case.body.as_slice())
                .chain(default.as_deref())
                .all(|body| plan_exits(body, plan, stack));
            if wrapped {
                stack.pop();
            }
            ok
        }
        Stmt::Break(target) | Stmt::Continue(target) => {
            let jump = if matches!(stmt, Stmt::Break(_)) {
                Jump::Break
            } else {
                plan.continued.insert(*target);
                Jump::Continue
            };
            if jump == Jump::Break && plan.is_silent_break(*target) {
                return true;
            }
            let Some(position) = stack.iter().rposition(|scope| scope == target) else {
                return false;
            };
            match stack.len() - 1 - position {
                0 => true,
                1 => {
                    let inner = stack[stack.len() - 1];
                    match plan.flags.get(&inner) {
                        None => {
                            plan.flags.insert(inner, (*target, jump));
                            true
                        }
                        Some(existing) => *existing == (*target, jump),
                    }
                }
                _ => false,
            }
        }
        _ => true,
    })
}

fn is_true_constant(expr: &HirExpr) -> bool {
    matches!(expr, HirExpr::Const(value, _) if *value != 0)
}

/// A case value as a pattern for a tag of type `ty`.
fn case_literal(value: i64, ty: Scalar) -> String {
    match ty {
        Scalar::Int { bits, signed } => int_text(wrap_constant(value, bits, signed)),
        _ => value.to_string(),
    }
}

/// The type a switch compares in: C promotes an integer tag.
fn switch_type(tag: Scalar) -> Scalar {
    match tag {
        Scalar::Int { .. } | Scalar::Bool => promote(tag),
        _ => Scalar::U64,
    }
}

/// The annotation for a C representation (a runtime name).
fn type_name(value: Scalar) -> String {
    match value {
        Scalar::Bool => "bool".into(),
        Scalar::Int { bits, signed } => format!("{}{bits}", if signed { "s" } else { "u" }),
        Scalar::Float { bits } => format!("f{bits}"),
        Scalar::Ptr { .. } => "ptr".into(),
        Scalar::Agg { .. } => "bytes".into(),
    }
}

/// A pointer to bytes: the type addresses are computed in.
const BYTE_PTR: Scalar = Scalar::Ptr { stride: 1 };

/// `pointer + offset` in bytes.
fn add_offset(pointer: V, offset: i64) -> V {
    if offset == 0 {
        return pointer;
    }
    let (symbol, magnitude) = if offset < 0 {
        ("-", i128::from(offset).unsigned_abs() as i128)
    } else {
        ("+", i128::from(offset))
    };
    V::new(
        format!("{} {symbol} {}", pointer.at(prec::ADD), int_text(magnitude)),
        BYTE_PTR,
        prec::ADD,
        false,
    )
}

/// The `mem` view that reads and writes a value of type `ty`.
fn view_name(ty: Scalar) -> String {
    match ty {
        Scalar::Ptr { .. } => "ptr".into(),
        other => type_name(other),
    }
}

/// The statement that stores `value` (already of type `ty`) at `address`.
fn store_text(address: &str, ty: Scalar, value: &str) -> String {
    match ty {
        Scalar::Agg { .. } => format!("mem.write({address}, {value})"),
        _ => format!("mem.{}[{address}] = {value}", view_name(ty)),
    }
}

/// A value of type `ty` read from the bytes of an aggregate value that is
/// not in memory, at byte offset `at` (a Python expression).
fn bytes_field(value: &V, at: &str, ty: Scalar, pointer_bits: u32, big_endian: bool) -> V {
    let order = if big_endian { "big" } else { "little" };
    let bytes = value.at(prec::ATOM);
    let size = match ty {
        Scalar::Bool => 1,
        Scalar::Int { bits, .. } | Scalar::Float { bits } => bits.div_ceil(8),
        Scalar::Ptr { .. } => pointer_bits / 8,
        Scalar::Agg { size } => size,
    };
    let slice = format!("{bytes}[{at}:{at} + {size}]");
    let unsigned = format!("int.from_bytes({slice}, \"{order}\")");
    let text = match ty {
        Scalar::Bool => format!("{bytes}[{at}] != 0"),
        Scalar::Int { signed, .. } => {
            format!(
                "int.from_bytes({slice}, \"{order}\", signed={})",
                py_bool(signed)
            )
        }
        Scalar::Float { bits: 32 } => format!("f32_from_bits({unsigned})"),
        Scalar::Float { .. } => format!("f64_from_bits({unsigned})"),
        Scalar::Ptr { .. } => unsigned,
        Scalar::Agg { .. } => slice,
    };
    let prec = if matches!(ty, Scalar::Bool) {
        prec::CMP
    } else {
        prec::ATOM
    };
    V::new(text, ty, prec, true)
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

/// A Python string literal for a symbol name.
fn py_str(text: &str) -> String {
    let mut out = String::from("\"");
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            ' '..='~' => out.push(ch),
            ch if (ch as u32) < 0x100 => out.push_str(&format!("\\x{:02x}", ch as u32)),
            ch if (ch as u32) < 0x10000 => out.push_str(&format!("\\u{:04x}", ch as u32)),
            ch => out.push_str(&format!("\\U{:08x}", ch as u32)),
        }
    }
    out.push('"');
    out
}

/// A Python bytes literal for `bytes`, which carry their own terminator.
/// NUL is always `\x00`: Python reads `\0` followed by a digit as octal.
fn py_bytes(bytes: &[u8]) -> String {
    let mut out = String::from("b\"");
    for byte in bytes.iter().copied() {
        match byte {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            b'\n' => out.push_str("\\n"),
            b'\t' => out.push_str("\\t"),
            b'\r' => out.push_str("\\r"),
            b' '..=b'~' => out.push(byte as char),
            other => out.push_str(&format!("\\x{other:02x}")),
        }
    }
    out.push('"');
    out
}

/// The runtime function that wraps a value into range for `value`.
fn wrapper(value: Scalar) -> Option<String> {
    match value {
        Scalar::Int { bits, signed } => Some(format!("{}{bits}", if signed { "s" } else { "u" })),
        Scalar::Ptr { .. } => Some("ptr".into()),
        Scalar::Float { bits: 32 } => Some("f32".into()),
        _ => None,
    }
}

fn zero(value: Scalar) -> String {
    match value {
        Scalar::Bool => "False".into(),
        Scalar::Float { .. } => "0.0".into(),
        Scalar::Agg { size } => format!("bytes({size})"),
        Scalar::Int { .. } | Scalar::Ptr { .. } => "0".into(),
    }
}

/// The note on an x87 value, which the runtime holds as an f64.
const X87_NOTE: &str = "  # x87 80-bit held as f64";

fn is_x87(ty: &NirType) -> bool {
    matches!(ty, NirType::Float { bits } if *bits > 64)
}

fn py_bool(value: bool) -> &'static str {
    if value { "True" } else { "False" }
}

/// `value` as a literal of type `ty`, already in range.
fn literal(value: i64, ty: Scalar) -> V {
    let level = |negative: bool| if negative { prec::UNARY } else { prec::ATOM };
    match ty {
        Scalar::Int { bits, signed } => {
            let wrapped = wrap_constant(value, bits, signed);
            V {
                text: int_text(wrapped),
                ty,
                prec: level(wrapped < 0),
                literal: Some(wrapped as i64),
                float_const: None,
                exact: true,
            }
        }
        // The HIR carries a float constant as its IEEE bits.
        Scalar::Float { bits: 32 } => float_literal(f64::from(f32::from_bits(value as u32)), ty),
        Scalar::Float { bits: 64 } => float_literal(f64::from_bits(value as u64), ty),
        // The C print does not decode wider constants: it prints the
        // integer value as `(long double)value`, and so does this print.
        Scalar::Float { .. } => float_literal(value as f64, ty),
        Scalar::Bool => V::atom(py_bool(value != 0).into(), ty),
        Scalar::Ptr { .. } => V::atom(format!("0x{:x}", value as u64), ty),
        Scalar::Agg { size } => V::atom(format!("bytes({size})"), ty),
    }
}

/// A float constant of type `ty` whose value `number` that type holds
/// exactly.
fn float_literal(number: f64, ty: Scalar) -> V {
    let level = if number.is_sign_negative() {
        prec::UNARY
    } else {
        prec::ATOM
    };
    let text = if number.is_nan() {
        format!("f64_from_bits(0x{:x})", number.to_bits())
    } else if number.is_infinite() {
        let sign = if number < 0.0 { "-" } else { "" };
        format!("{sign}float(\"inf\")")
    } else if let Scalar::Float { bits: 32 } = ty {
        // The shortest decimal that names the f32; when Python's f64 reading
        // of it is not the f32 itself, `f32()` rounds it there.
        let short = format!("{:?}", number as f32);
        match short.parse::<f64>() {
            Ok(read) if read == number => short,
            Ok(read) if read as f32 == number as f32 => format!("f32({short})"),
            _ => format!("f32({number:?})"),
        }
    } else {
        format!("{number:?}")
    };
    let prec = if text.starts_with("f32(") || text.starts_with("f64_") {
        prec::ATOM
    } else {
        level
    };
    V {
        text,
        ty,
        prec,
        literal: None,
        float_const: Some(number),
        exact: true,
    }
}

/// Decimal for small magnitudes, hex for wide bit patterns.
fn int_text(value: i128) -> String {
    if value.unsigned_abs() >= 0x10000 && value > 0 {
        format!("0x{value:x}")
    } else {
        value.to_string()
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

/// Names the printed code itself relies on: Python keywords and soft
/// keywords, the builtins the print calls, and every runtime name.
const RESERVED: &[&str] = &[
    // keywords
    "False",
    "None",
    "True",
    "and",
    "as",
    "assert",
    "async",
    "await",
    "break",
    "class",
    "continue",
    "def",
    "del",
    "elif",
    "else",
    "except",
    "finally",
    "for",
    "from",
    "global",
    "if",
    "import",
    "in",
    "is",
    "lambda",
    "nonlocal",
    "not",
    "or",
    "pass",
    "raise",
    "return",
    "try",
    "while",
    "with",
    "yield",
    "match",
    "case",
    "type",
    "_",
    // builtins the print uses
    "any",
    "bool",
    "bytes",
    "float",
    "int",
    // runtime names
    "API",
    "u8",
    "u16",
    "u32",
    "u64",
    "u128",
    "s8",
    "s16",
    "s32",
    "s64",
    "s128",
    "ptr",
    "f32",
    "f64",
    "f80",
    "sdiv",
    "smod",
    "shl",
    "shr",
    "sar",
    "fdiv",
    "fmod",
    "ftoi",
    "f32_bits",
    "f32_from_bits",
    "f64_bits",
    "f64_from_bits",
    "Unmapped",
    "Memory",
    "mem",
    "frame",
    "define",
    "addr",
    "cstr",
    "register",
    "icall",
    "va_start",
];

/// Every public name in CPython's `builtins` (3.13): a C name that matches
/// one would otherwise call the builtin when the program never binds it.
const BUILTINS: &[&str] = &[
    "ArithmeticError",
    "AssertionError",
    "AttributeError",
    "BaseException",
    "BaseExceptionGroup",
    "BlockingIOError",
    "BrokenPipeError",
    "BufferError",
    "BytesWarning",
    "ChildProcessError",
    "ConnectionAbortedError",
    "ConnectionError",
    "ConnectionRefusedError",
    "ConnectionResetError",
    "DeprecationWarning",
    "EOFError",
    "Ellipsis",
    "EncodingWarning",
    "EnvironmentError",
    "Exception",
    "ExceptionGroup",
    "False",
    "FileExistsError",
    "FileNotFoundError",
    "FloatingPointError",
    "FutureWarning",
    "GeneratorExit",
    "IOError",
    "ImportError",
    "ImportWarning",
    "IndentationError",
    "IndexError",
    "InterruptedError",
    "IsADirectoryError",
    "KeyError",
    "KeyboardInterrupt",
    "LookupError",
    "MemoryError",
    "ModuleNotFoundError",
    "NameError",
    "None",
    "NotADirectoryError",
    "NotImplemented",
    "NotImplementedError",
    "OSError",
    "OverflowError",
    "PendingDeprecationWarning",
    "PermissionError",
    "ProcessLookupError",
    "PythonFinalizationError",
    "RecursionError",
    "ReferenceError",
    "ResourceWarning",
    "RuntimeError",
    "RuntimeWarning",
    "StopAsyncIteration",
    "StopIteration",
    "SyntaxError",
    "SyntaxWarning",
    "SystemError",
    "SystemExit",
    "TabError",
    "TimeoutError",
    "True",
    "TypeError",
    "UnboundLocalError",
    "UnicodeDecodeError",
    "UnicodeEncodeError",
    "UnicodeError",
    "UnicodeTranslateError",
    "UnicodeWarning",
    "UserWarning",
    "ValueError",
    "Warning",
    "ZeroDivisionError",
    "abs",
    "aiter",
    "all",
    "anext",
    "any",
    "ascii",
    "bin",
    "bool",
    "breakpoint",
    "bytearray",
    "bytes",
    "callable",
    "chr",
    "classmethod",
    "compile",
    "complex",
    "copyright",
    "credits",
    "delattr",
    "dict",
    "dir",
    "divmod",
    "enumerate",
    "eval",
    "exec",
    "exit",
    "filter",
    "float",
    "format",
    "frozenset",
    "getattr",
    "globals",
    "hasattr",
    "hash",
    "help",
    "hex",
    "id",
    "input",
    "int",
    "isinstance",
    "issubclass",
    "iter",
    "len",
    "license",
    "list",
    "locals",
    "map",
    "max",
    "memoryview",
    "min",
    "next",
    "object",
    "oct",
    "open",
    "ord",
    "pow",
    "print",
    "property",
    "quit",
    "range",
    "repr",
    "reversed",
    "round",
    "set",
    "setattr",
    "slice",
    "sorted",
    "staticmethod",
    "str",
    "sum",
    "super",
    "tuple",
    "type",
    "vars",
    "zip",
];

/// A Python identifier for a C one: a keyword, a builtin, a runtime name, or
/// one shaped like an emitter temporary, gets a trailing underscore.
pub(crate) fn ident(name: &str) -> String {
    if RESERVED.contains(&name) || BUILTINS.contains(&name) || is_temporary_name(name) {
        format!("{name}_")
    } else {
        name.to_string()
    }
}

/// `_a<n>`, `_first<n>`, `_brk<n>`, `_sw<n>`, `_state`: the emitter's own.
fn is_temporary_name(name: &str) -> bool {
    if name == "_state" {
        return true;
    }
    ["_a", "_first", "_brk", "_sw"].iter().any(|prefix| {
        name.strip_prefix(prefix)
            .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
    })
}
