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

use super::super::{HirExpr, HirFunction, HirLValue, MlilPreviewOptions, NirType};
use super::PYTHON_RUNTIME_API;
use super::common::{self, Prepared};
use super::types::{Arith, Scalar, TypeEnv, arith, wrap_constant};
use super::walk::{Out, Stmt, lower};
use fission_midend_core::ir::HirBinaryOp;
use std::collections::{BTreeMap, HashMap};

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
    let mut emitter = PyEmitter::new(&prepared, options);
    Ok(emitter.function())
}

/// One printed expression.
#[derive(Clone, Debug)]
struct V {
    text: String,
    ty: Scalar,
    /// Needs no parentheses as an operand.
    atomic: bool,
    literal: Option<i64>,
    /// Holds a value in range for `ty` (false: congruent modulo 2^n only, or
    /// an `f32` result not yet rounded).
    exact: bool,
}

impl V {
    fn new(text: String, ty: Scalar, atomic: bool, exact: bool) -> Self {
        Self {
            text,
            ty,
            atomic,
            literal: None,
            exact,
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

struct PyEmitter<'a> {
    prepared: &'a Prepared,
    env: &'a TypeEnv,
    function: &'a HirFunction,
    options: &'a MlilPreviewOptions,
    out: Out,
    ret: Option<Scalar>,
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
        }
    }

    fn function(&mut self) -> String {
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
        self.out.indent();
        for local in &function.locals {
            let ty = self.env.scalar(&local.ty);
            self.out.line(&format!(
                "{}: {} = {}",
                ident(&local.name),
                type_name(ty),
                zero(ty)
            ));
        }
        for local in &function.locals {
            if let Some(initializer) = &local.initializer {
                let ty = self.env.scalar(&local.ty);
                let value = self.expr(initializer);
                let value = self.value_as(value, ty);
                self.out
                    .line(&format!("{} = {}", ident(&local.name), value.text));
            }
        }
        self.list(&lowered.body);
        if !terminates(&lowered.body)
            && let Some(ret) = self.ret
        {
            self.out
                .line(&format!("return {}  {SYNTHETIC_RETURN_MARKER}", zero(ret)));
        }
        self.out.dedent();
        let body = std::mem::take(&mut self.out).finish();

        out.push_str(&self.externs());
        let params: Vec<String> = function
            .params
            .iter()
            .map(|param| {
                format!(
                    "{}: {}",
                    ident(&param.name),
                    type_name(self.env.scalar(&param.ty))
                )
            })
            .collect();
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
            out.push_str(&format!("define({name:?}, 0x{address:x})\n"));
        }
        out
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
        if prints_nothing(stmts) {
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
                self.out.line(&value.text);
            }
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
            Stmt::VaStart { .. }
            | Stmt::Loop { .. }
            | Stmt::Switch { .. }
            | Stmt::Break(_)
            | Stmt::Continue(_)
            | Stmt::Goto(_) => self.out.line("pass  # fission: not printed yet"),
        }
    }

    fn if_(&mut self, cond: &HirExpr, then_body: &[Stmt], else_body: &[Stmt], chained: bool) {
        let cond = self.expr(cond);
        let cond = self.truth(cond);
        let keyword = if chained { "elif" } else { "if" };
        self.out.line(&format!("{keyword} {}:", cond.text));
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
        match lhs {
            HirLValue::Var(name) => {
                let ty = self
                    .env
                    .var_type(name)
                    .map(|ty| self.env.scalar(ty))
                    .unwrap_or_else(|| self.env.word());
                let value = self.expr(rhs);
                let value = self.value_as(value, ty);
                self.out.line(&format!("{} = {}", ident(name), value.text));
            }
            _ => {
                let value = self.expr(rhs);
                self.out.line(&format!(
                    "pass  # fission: store not printed yet: {}",
                    value.text
                ));
            }
        }
    }

    fn return_(&mut self, value: Option<&HirExpr>) {
        match (value, self.ret) {
            (Some(value), Some(ret)) => {
                let value = self.expr(value);
                let value = self.value_as(value, ret);
                self.out.line(&format!("return {}", value.text));
            }
            (None, Some(ret)) => self
                .out
                .line(&format!("return {}  {SYNTHETIC_RETURN_MARKER}", zero(ret))),
            (Some(value), None) => {
                let value = self.expr(value);
                self.out.line(&value.text);
                self.out.line("return");
            }
            (None, None) => self.out.line("return"),
        }
    }

    // ---- expressions ----

    fn expr(&mut self, expr: &HirExpr) -> V {
        match expr {
            HirExpr::Var(name) => V::new(ident(name), self.env.of(expr), true, true),
            HirExpr::Const(value, _) => literal(*value, self.env.of(expr)),
            HirExpr::Binary { op, lhs, rhs, .. } => self.binary(*op, lhs, rhs),
            HirExpr::Call { .. } => self.call(expr),
            other => V::new(
                "None  # fission: not printed yet".into(),
                self.env.of(other),
                true,
                true,
            ),
        }
    }

    fn binary(&mut self, op: HirBinaryOp, lhs: &HirExpr, rhs: &HirExpr) -> V {
        let left = self.expr(lhs);
        let right = self.expr(rhs);
        match arith(op, left.ty, right.ty) {
            Arith::Compare(ty) => {
                let left = self.value_as(left, ty);
                let right = self.value_as(right, ty);
                V::new(
                    format!(
                        "{} {} {}",
                        left.operand(),
                        compare_symbol(op),
                        right.operand()
                    ),
                    Scalar::Bool,
                    false,
                    true,
                )
            }
            _ => V::new(
                "None  # fission: not printed yet".into(),
                self.env.binary_type(op, left.ty, right.ty),
                true,
                true,
            ),
        }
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
        let (params, ret) = if *target == self.function.name {
            let params = self
                .function
                .params
                .iter()
                .map(|param| self.env.scalar(&param.ty))
                .collect::<Vec<_>>();
            (params, self.ret)
        } else {
            match self.prepared.callees.get(target) {
                Some(callee) => (callee.params.clone(), Some(callee.ret)),
                None => (Vec::new(), Some(call_ty)),
            }
        };
        let mut printed = Vec::with_capacity(args.len());
        for (index, arg) in args.iter().enumerate() {
            let value = self.expr(arg);
            let value = match params.get(index) {
                Some(param) => self.value_as(value, *param),
                None => self.exact(value),
            };
            printed.push(value.text);
        }
        V::new(
            format!("{}({})", ident(target), printed.join(", ")),
            ret.unwrap_or(Scalar::U64),
            true,
            true,
        )
    }

    // ---- conversions ----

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
                atomic: true,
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
            (Scalar::Int { .. } | Scalar::Bool, Scalar::Int { .. } | Scalar::Float { .. })
                if value.literal.is_some() =>
            {
                literal(value.literal.unwrap_or_default(), to)
            }
            (_, Scalar::Bool) => self.truth(value),
            (Scalar::Bool, Scalar::Int { .. } | Scalar::Ptr { .. }) => {
                V::new(format!("int({})", value.text), to, true, true)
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
            (Scalar::Int { .. } | Scalar::Ptr { .. }, Scalar::Float { .. }) => {
                let value = self.exact(value);
                V::new(format!("float({})", value.text), to, true, true)
            }
            (Scalar::Float { .. }, Scalar::Float { .. }) => V {
                ty: to,
                exact: matches!(to, Scalar::Float { bits } if bits != 32),
                ..value
            },
            (Scalar::Float { .. }, Scalar::Int { bits, signed }) => V::new(
                format!("ftoi({}, {bits}, {})", value.text, py_bool(signed)),
                to,
                true,
                true,
            ),
            _ => V { ty: to, ..value },
        }
    }

    /// `value` as a Python condition.
    fn truth(&mut self, value: V) -> V {
        if value.ty == Scalar::Bool {
            return value;
        }
        if let Some(constant) = value.literal {
            return V::new(py_bool(constant != 0).into(), Scalar::Bool, true, true);
        }
        let value = self.exact(value);
        let text = match value.ty {
            Scalar::Float { .. } => format!("{} != 0.0", value.operand()),
            Scalar::Agg { .. } => format!("any({})", value.text),
            _ => format!("{} != 0", value.operand()),
        };
        V::new(text, Scalar::Bool, false, true)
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

/// Whether `stmts` prints no Python statement (so a suite needs `pass`).
fn prints_nothing(stmts: &[Stmt]) -> bool {
    stmts.iter().all(|stmt| match stmt {
        Stmt::Label(_) => true,
        Stmt::Block(body) => prints_nothing(body),
        _ => false,
    })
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

fn py_bool(value: bool) -> &'static str {
    if value { "True" } else { "False" }
}

/// `value` as a literal of type `ty`, already in range.
fn literal(value: i64, ty: Scalar) -> V {
    match ty {
        Scalar::Int { bits, signed } => {
            let wrapped = wrap_constant(value, bits, signed);
            V {
                text: int_text(wrapped),
                ty,
                atomic: wrapped >= 0,
                literal: Some(wrapped as i64),
                exact: true,
            }
        }
        Scalar::Float { .. } => V::new(format!("{}.0", value), ty, value >= 0, true),
        Scalar::Bool => V::new(py_bool(value != 0).into(), ty, true, true),
        Scalar::Ptr { .. } => V::new(format!("0x{:x}", value as u64), ty, true, true),
        Scalar::Agg { size } => V::new(format!("bytes({size})"), ty, true, true),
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

/// A Python identifier for a C one: a name the print or the runtime needs,
/// or one shaped like an emitter temporary, gets a trailing underscore.
pub(crate) fn ident(name: &str) -> String {
    if RESERVED.contains(&name) || is_temporary_name(name) {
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
