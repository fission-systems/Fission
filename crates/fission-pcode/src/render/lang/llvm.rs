//! Experimental LLVM IR emitter (ADR 0037).
//!
//! It prints the same final HIR tree as the C/Go/Rust/Python emitters, in
//! textual LLVM IR. The output is a syntax-only view: the recovered types and
//! memory model are approximations, so `llvm-as`/`opt -passes=verify` can
//! check that the module is well formed but not that it matches the binary.
//!
//! Lowering choices:
//!
//! - every parameter and local is an `alloca` in the entry block; reads and
//!   writes of variables become `load`/`store`, which keeps loops and address
//!   taken locals simple and does not need SSA construction;
//! - control flow is the `flatten.rs` basic-block machine, one LLVM basic
//!   block per machine block;
//! - `?:` and `&&`/`||` preserve short-circuit evaluation by branching instead
//!   of evaluating both arms eagerly (`select` would duplicate calls/loads and
//!   change side effects);
//! - raw memory is a byte-addressed opaque-pointer memory: loads and stores
//!   name their width and assume no alignment, pointer steps are
//!   `getelementptr i8`, and pointer <-> integer conversions are explicit
//!   `ptrtoint`/`inttoptr`;
//! - all arithmetic is wrapping (no `nsw`/`nuw`), so LLVM's optimizer is not
//!   handed undefined-behavior assumptions the C print does not make;
//! - shifts are guarded for counts >= the width, matching the other emitters'
//!   p-code semantics rather than C's undefined shift behavior;
//! - `va_start` lowers to a declared external `fission_va_start(ptr)` helper
//!   (like the Go/Rust emitters), never a version-mangled LLVM intrinsic.
//!
//! Nothing is duplicated or reordered: each call, load and store appears once,
//! in the order the C print has it.
//!
//! The emitter fails closed: a construct it cannot write without producing an
//! invalid module or a different program refuses the whole function
//! ([`Unsupported`]) with a reason beginning `llvm-ir:`.
//!
//! Version policy (ADR 0037): the module header names the dialect
//! [`LLVM_IR_DIALECT`] and the lowest LLVM major version that parses it
//! ([`LLVM_IR_MINIMUM_LLVM`], opaque pointers). Only the common subset in the
//! ADR is emitted, and the external version-matrix script checks the text
//! with each supported toolchain; the emitter never detects or adapts to a
//! local LLVM version, so output stays deterministic.

use super::super::{HirExpr, HirFunction, HirLValue, HirUnaryOp, MlilPreviewOptions, NirType};
use super::common::{self, Prepared, decode_string_literal};
use super::flatten::{Exit, flatten};
use super::types::{Arith, Scalar, TypeEnv, arith, bits_view, promote, wrap_constant};
use super::walk::{Stmt, lower};
use fission_midend_core::ir::{HirBinaryOp, string_literal_width};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// Why a function cannot be printed as LLVM IR without changing what it does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Unsupported(pub(super) &'static str);

/// Dialect name in the emitted module header (ADR 0037).
pub(crate) const LLVM_IR_DIALECT: &str = "opaque-ptr-v1";
/// Lowest LLVM major version that parses this dialect (opaque pointers).
pub(crate) const LLVM_IR_MINIMUM_LLVM: u32 = 15;

/// Print `hir_tree` (after presentation) as textual LLVM IR.
pub(super) fn render(
    hir_tree: &HirFunction,
    options: &MlilPreviewOptions,
) -> Result<String, Unsupported> {
    let prepared = common::prepare(hir_tree, options);
    let emitter = LlvmEmitter::new(&prepared);
    match emitter.refusal {
        Some(reason) => Err(Unsupported(reason)),
        None => Ok(emitter.module()),
    }
}

#[derive(Clone)]
struct Value {
    operand: String,
    ty: Scalar,
}

impl Value {
    fn new(operand: impl Into<String>, ty: Scalar) -> Self {
        Self {
            operand: operand.into(),
            ty,
        }
    }
}

struct Block {
    label: String,
    lines: Vec<String>,
    terminated: bool,
}

/// A callee's declaration.
struct Signature {
    params: Vec<Scalar>,
    ret: Scalar,
    variadic: bool,
}

struct LlvmEmitter<'a> {
    prepared: &'a Prepared,
    env: &'a TypeEnv,
    function: &'a HirFunction,
    /// Original variable name -> LLVM local identifier (without `%`).
    locals: HashMap<String, String>,
    /// Original global name -> LLVM global identifier (without `@`).
    globals: BTreeMap<String, String>,
    global_types: BTreeMap<String, Scalar>,
    /// String-literal names -> `@` identifier (without `@`).
    strings: BTreeMap<String, String>,
    string_bytes: BTreeMap<String, Vec<u8>>,
    /// Call target name -> `@` identifier (without `@`).
    functions: BTreeMap<String, String>,
    blocks: Vec<Block>,
    current: usize,
    next_temp: u32,
    next_expr_block: u32,
    used_va_start_extern: bool,
    /// Callee name -> the declaration every one of its call sites fits.
    signatures: BTreeMap<String, Signature>,
    /// Stack arrays recovered from debug information -> element size. The C
    /// print declares them as arrays, so their name is their address.
    arrays: HashMap<String, u32>,
    /// Parameters past the fixed arity, which nothing defines.
    unbound: HashSet<String>,
    /// Whether the function has an 80-bit float, whose recovered size (10) is
    /// not the step the C print takes over it.
    has_x87: bool,
    /// `alloca`s for temporaries, placed in the entry block.
    entry_slots: Vec<String>,
    /// The first reason this function has to be refused.
    refusal: Option<&'static str>,
}

impl<'a> LlvmEmitter<'a> {
    fn new(prepared: &'a Prepared) -> Self {
        let function = &prepared.function;
        let env = &prepared.env;

        let mut locals = HashMap::new();
        let mut used_locals = HashSet::new();
        for binding in function.params.iter().chain(&function.locals) {
            if locals.contains_key(&binding.name) {
                continue;
            }
            let id = unique_ident("v", &binding.name, &mut used_locals);
            locals.insert(binding.name.clone(), id);
        }

        let mut functions = BTreeMap::new();
        let mut used_functions = HashSet::new();
        let mut function_names: BTreeSet<String> = prepared.callees.keys().cloned().collect();
        function_names.insert(function.name.clone());
        for name in function_names {
            let id = unique_ident("fn", &name, &mut used_functions);
            functions.insert(name, id);
        }

        let mut globals = BTreeMap::new();
        let mut global_types = BTreeMap::new();
        let mut used_globals = HashSet::new();
        let mut global_names: BTreeSet<String> = prepared.globals.keys().cloned().collect();
        // Every free variable the body names, so a name prepare left out still
        // gets a declaration the verifier accepts. A function's name is its
        // own symbol, not a variable.
        common::for_each_expr_in_function(function, &mut |expr| match expr {
            HirExpr::Var(name) if !locals.contains_key(name) && !functions.contains_key(name) => {
                global_names.insert(name.clone());
            }
            HirExpr::AddressOfGlobal(name) if !functions.contains_key(name) => {
                global_names.insert(name.clone());
            }
            _ => {}
        });
        for name in global_names {
            if fission_midend_core::ir::is_string_literal_name(&name) {
                continue;
            }
            let id = unique_ident("g", &name, &mut used_globals);
            globals.insert(name.clone(), id);
            let scalar = prepared
                .globals
                .get(&name)
                .or_else(|| env.var_type(&name))
                .map(|ty| env.scalar(ty))
                .unwrap_or_else(|| env.word());
            global_types.insert(name, scalar);
        }

        let mut refusal = None;
        let odd_float =
            |ty: &NirType| matches!(ty, NirType::Float { bits } if !matches!(bits, 32 | 64 | 80));
        if common::function_has_type(function, &odd_float)
            || prepared.globals.values().any(odd_float)
        {
            refusal = Some("llvm-ir: a floating-point width other than 32, 64 or 80 bits");
        }

        let mut strings = BTreeMap::new();
        let mut string_bytes = BTreeMap::new();
        let mut literal_names = BTreeSet::new();
        common::for_each_expr_in_function(function, &mut |expr| match expr {
            HirExpr::AddressOfGlobal(name) | HirExpr::Var(name)
                if fission_midend_core::ir::is_string_literal_name(name) =>
            {
                literal_names.insert(name.clone());
            }
            _ => {}
        });
        let mut used_strings = HashSet::new();
        for name in literal_names {
            if function.is_big_endian
                && string_literal_width(&name).is_some_and(|width| width.unit_bits() > 8)
            {
                // The decoded code units are little-endian.
                refusal.get_or_insert("llvm-ir: a wide string literal on a big-endian target");
            }
            let bytes = decode_string_literal(&name).unwrap_or_else(|| {
                refusal.get_or_insert("llvm-ir: a string literal that does not decode");
                Vec::new()
            });
            let id = unique_ident("s", &name, &mut used_strings);
            strings.insert(name.clone(), id);
            string_bytes.insert(name, bytes);
        }

        let arrays = function
            .locals
            .iter()
            .filter(|binding| {
                binding
                    .surface_type_name
                    .as_deref()
                    .is_some_and(|name| name.trim_end().ends_with(']'))
            })
            .filter_map(|binding| {
                let NirType::Aggregate { fields, .. } = &binding.ty else {
                    return None;
                };
                let stride = fields.first().and_then(|field| env.size_of(&field.ty));
                Some((binding.name.clone(), stride.unwrap_or(1).max(1)))
            })
            .collect();
        let unbound = function
            .variadic_fixed_arity
            .map(|fixed| {
                function
                    .params
                    .iter()
                    .skip(fixed)
                    .map(|param| param.name.clone())
                    .collect()
            })
            .unwrap_or_default();

        let mut emitter = Self {
            prepared,
            env,
            function,
            locals,
            globals,
            global_types,
            strings,
            string_bytes,
            functions,
            blocks: Vec::new(),
            current: 0,
            next_temp: 0,
            next_expr_block: 0,
            used_va_start_extern: false,
            signatures: BTreeMap::new(),
            arrays,
            unbound,
            has_x87: common::function_has_type(function, &|ty| {
                matches!(ty, NirType::Float { bits: 80 })
            }),
            entry_slots: Vec::new(),
            refusal,
        };
        emitter.declare_callees();
        emitter.emit_function();
        emitter
    }

    // ---- callee declarations ----

    /// One declaration per callee that no call site loses bits against. The
    /// shared prototype is read off the first call site, which a wider or
    /// differently classed later argument would be converted down to; only a
    /// prototype from signature data is authoritative about its parameters.
    fn declare_callees(&mut self) {
        let prepared = self.prepared;
        let mut sites: Vec<(String, Vec<Scalar>, Scalar)> = Vec::new();
        common::for_each_expr_in_function(&prepared.function, &mut |expr| {
            let HirExpr::Call {
                target, args, ty, ..
            } = expr
            else {
                return;
            };
            if prepared.callees.contains_key(target) {
                let args = args.iter().map(|arg| self.argument_type(arg)).collect();
                sites.push((target.clone(), args, self.call_type(ty)));
            }
        });
        let pointer_bits = self.pointer_bits();
        for (name, args, ret) in sites {
            let callee = &prepared.callees[&name];
            let fixed = if callee.variadic {
                callee.fixed.min(callee.params.len())
            } else {
                callee.params.len()
            };
            let Some(signature) = self.signatures.get_mut(&name) else {
                let params = if callee.from_signature_data {
                    callee.params[..fixed].to_vec()
                } else {
                    args[..fixed.min(args.len())].to_vec()
                };
                self.signatures.insert(
                    name,
                    Signature {
                        params,
                        ret,
                        variadic: callee.variadic,
                    },
                );
                continue;
            };
            let mut params_fit = true;
            if !callee.from_signature_data {
                for (param, arg) in signature.params.iter_mut().zip(&args) {
                    match join(*param, *arg, pointer_bits) {
                        Some(joined) => *param = joined,
                        None => params_fit = false,
                    }
                }
            }
            // A return register holds one format: two float widths are not a
            // truncation of each other.
            let floats = signature.ret.is_float() || ret.is_float();
            let ret_fits = match join(signature.ret, ret, pointer_bits) {
                Some(joined) if !floats || signature.ret == ret => {
                    signature.ret = joined;
                    true
                }
                _ => false,
            };
            if !params_fit {
                self.refuse("llvm-ir: call sites of one function pass different argument classes");
            }
            if !ret_fits {
                self.refuse("llvm-ir: call sites of one function read different result classes");
            }
        }
    }

    /// The type an argument is passed with.
    fn argument_type(&self, arg: &HirExpr) -> Scalar {
        match arg {
            HirExpr::Var(name) if let Some(&stride) = self.arrays.get(name) => {
                Scalar::Ptr { stride }
            }
            HirExpr::Var(name) if self.is_function(name) => Scalar::Ptr { stride: 1 },
            other => self.env.of(other),
        }
    }

    fn call_type(&self, ty: &NirType) -> Scalar {
        match ty {
            NirType::Unknown => Scalar::U64,
            other => self.env.scalar(other),
        }
    }

    /// Whether `name` read as a value is a function rather than a variable.
    fn is_function(&self, name: &str) -> bool {
        !self.locals.contains_key(name) && self.functions.contains_key(name)
    }

    fn refuse(&mut self, reason: &'static str) {
        self.refusal.get_or_insert(reason);
    }

    /// An `x87` value is stored in 10 bytes but laid out in 12 or 16, so a
    /// step over one by its recovered size lands in the wrong place.
    fn check_stride(&mut self, stride: u32) {
        if stride == 10 && self.has_x87 {
            self.refuse("llvm-ir: pointer arithmetic over an 80-bit float");
        }
    }

    /// The representation of one load or store of `ty` through a pointer.
    fn access_type(&mut self, ty: &NirType) -> Scalar {
        let scalar = self.env.scalar(ty);
        if let (NirType::Int { bits, .. }, Scalar::Int { bits: rounded, .. }) = (ty, scalar)
            && bits.div_ceil(8) * 8 != rounded
        {
            self.refuse("llvm-ir: a memory access of a width no integer type here has");
        }
        scalar
    }

    // ---- identifiers / types ----

    fn pointer_bits(&self) -> u32 {
        self.env.pointer_bits
    }

    fn ret_scalar(&self) -> Option<Scalar> {
        if common::is_c_void(self.function) {
            None
        } else {
            Some(match &self.function.return_type {
                NirType::Unknown => Scalar::U64,
                other => self.env.scalar(other),
            })
        }
    }

    fn local_ident(&self, name: &str) -> String {
        self.locals
            .get(name)
            .cloned()
            .unwrap_or_else(|| format!("v.{}", sanitize_ident(name)))
    }

    fn global_ident(&self, name: &str) -> String {
        if let Some(id) = self.strings.get(name) {
            return id.clone();
        }
        if let Some(id) = self.functions.get(name) {
            return id.clone();
        }
        self.globals
            .get(name)
            .cloned()
            .unwrap_or_else(|| format!("g.{}", sanitize_ident(name)))
    }

    fn function_ident(&self, name: &str) -> String {
        self.functions
            .get(name)
            .cloned()
            .unwrap_or_else(|| format!("fn.{}", sanitize_ident(name)))
    }

    // ---- blocks / instructions ----

    fn fresh_temp(&mut self) -> String {
        let name = format!("%t{}", self.next_temp);
        self.next_temp += 1;
        name
    }

    fn fresh_expr_label(&mut self) -> String {
        let name = format!("x{}", self.next_expr_block);
        self.next_expr_block += 1;
        name
    }

    /// A temporary stack slot, allocated once in the entry block however often
    /// the code that uses it runs.
    fn temp_slot(&mut self, ty: Scalar) -> String {
        let slot = self.fresh_temp();
        self.entry_slots
            .push(format!("{slot} = alloca {}", llvm_type(ty)));
        slot
    }

    fn push_block(&mut self, label: impl Into<String>) {
        self.blocks.push(Block {
            label: label.into(),
            lines: Vec::new(),
            terminated: false,
        });
        self.current = self.blocks.len() - 1;
    }

    fn emit(&mut self, line: impl Into<String>) {
        let block = &mut self.blocks[self.current];
        debug_assert!(!block.terminated, "instruction after terminator");
        block.lines.push(line.into());
    }

    fn terminate(&mut self, line: impl Into<String>) {
        let block = &mut self.blocks[self.current];
        debug_assert!(!block.terminated, "double terminator");
        block.lines.push(line.into());
        block.terminated = true;
    }

    fn current_label(&self) -> String {
        self.blocks[self.current].label.clone()
    }

    /// Emit an instruction that defines a fresh temporary of `ty`.
    fn inst(&mut self, ty: Scalar, rhs: impl AsRef<str>) -> Value {
        let name = self.fresh_temp();
        self.emit(format!("{name} = {}", rhs.as_ref()));
        Value::new(name, ty)
    }

    // ---- module ----

    fn module(&self) -> String {
        let mut out = String::new();
        out.push_str("; Fission experimental LLVM IR output (ADR 0037).\n");
        out.push_str(
            "; Syntax-only view of the final HIR tree; not a semantic-equivalence claim.\n",
        );
        out.push_str(&format!(
            "; fission llvm-ir dialect: {LLVM_IR_DIALECT} (minimum LLVM {LLVM_IR_MINIMUM_LLVM}, opaque pointers)\n"
        ));
        out.push_str("source_filename = \"fission\"\n");
        let endian = if self.function.is_big_endian {
            "E"
        } else {
            "e"
        };
        let bits = self.pointer_bits();
        out.push_str(&format!(
            "target datalayout = \"{endian}-p:{bits}:{bits}\"\n\n"
        ));

        // String literals.
        for (name, id) in &self.strings {
            let bytes = self
                .string_bytes
                .get(name)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            out.push_str(&format!(
                "@{id} = private unnamed_addr constant [{} x i8] {}  ; {}\n",
                bytes.len(),
                bytes_constant(bytes),
                comment_text(name)
            ));
        }
        // File-scope objects.
        for (name, id) in &self.globals {
            let ty = self
                .global_types
                .get(name)
                .copied()
                .unwrap_or_else(|| self.env.word());
            out.push_str(&format!(
                "@{id} = external global {}  ; {}\n",
                llvm_type(ty),
                comment_text(name)
            ));
        }
        if !self.globals.is_empty() || !self.strings.is_empty() {
            out.push('\n');
        }

        // Callee declarations, sorted by original name.
        for (name, signature) in &self.signatures {
            let id = self.function_ident(name);
            out.push_str(&format!(
                "declare {} @{}({})  ; {}\n",
                llvm_type(signature.ret),
                id,
                parameter_list(&signature.params, signature.variadic),
                comment_text(name)
            ));
        }
        if self.used_va_start_extern {
            out.push_str("declare void @fission_va_start(ptr)\n");
        }

        out.push('\n');
        out.push_str(&self.function_text());
        out
    }

    fn function_text(&self) -> String {
        let mut out = String::new();
        let name = self.function_ident(&self.function.name);
        let ret = self.ret_scalar();
        let ret_text = ret
            .map(|ty| llvm_type(ty))
            .unwrap_or_else(|| "void".to_string());
        let fixed = self
            .function
            .variadic_fixed_arity
            .unwrap_or(self.function.params.len())
            .min(self.function.params.len());
        let variadic = self.function.variadic_fixed_arity.is_some();

        if self.prepared.declaration_only {
            out.push_str(&format!(
                "declare {ret_text} @{name}(...) ; parameters unknown; declared, not defined\n"
            ));
            return out;
        }

        let mut params = Vec::new();
        for (index, param) in self.function.params.iter().take(fixed).enumerate() {
            let ty = self.env.scalar(&param.ty);
            params.push(format!("{} %a{}", llvm_type(ty), index));
        }
        if variadic {
            params.push("...".into());
        }
        out.push_str(&format!(
            "define {ret_text} @{name}({}) {{\n",
            params.join(", ")
        ));
        for block in &self.blocks {
            out.push_str(&format!("{}:\n", block.label));
            for line in &block.lines {
                out.push_str("  ");
                out.push_str(line);
                out.push('\n');
            }
        }
        out.push_str("}\n");
        out
    }

    fn emit_function(&mut self) {
        if self.prepared.declaration_only {
            return;
        }
        let fixed = self
            .function
            .variadic_fixed_arity
            .unwrap_or(self.function.params.len())
            .min(self.function.params.len());
        self.push_block("entry");

        // Allocas for parameters and locals, all in the entry block.
        let mut seen = HashSet::new();
        let mut bindings: Vec<(String, Scalar, bool)> = Vec::new();
        for param in self.function.params.iter().take(fixed) {
            let scalar = self.env.scalar(&param.ty);
            bindings.push((param.name.clone(), scalar, true));
        }
        for local in &self.function.locals {
            let scalar = self.env.scalar(&local.ty);
            bindings.push((local.name.clone(), scalar, false));
        }
        for (name, scalar, _) in &bindings {
            if !seen.insert(name.clone()) {
                continue;
            }
            let id = self.local_ident(name);
            if !self.prepared.declaration_only {
                self.emit(format!("%{id} = alloca {}", llvm_type(*scalar)));
            }
        }
        // Store incoming parameters into their slots.
        for (index, param) in self.function.params.iter().take(fixed).enumerate() {
            let scalar = self.env.scalar(&param.ty);
            let id = self.local_ident(&param.name);
            self.emit(format!("store {} %a{index}, ptr %{id}", llvm_type(scalar)));
        }
        // Local initializers run before the body, as in the other emitters.
        for local in &self.function.locals {
            if let Some(initializer) = &local.initializer {
                let scalar = self.env.scalar(&local.ty);
                let value = self.expr(initializer);
                let value = self.conv(value, scalar);
                let id = self.local_ident(&local.name);
                self.emit(format!(
                    "store {} {}, ptr %{id}",
                    llvm_type(scalar),
                    value.operand
                ));
            }
        }
        self.terminate("br label %bb0");

        let lowered = lower(&self.function.body);
        let machine = flatten(&lowered.body);
        for (index, block) in machine.blocks.iter().enumerate() {
            self.push_block(format!("bb{index}"));
            for stmt in &block.stmts {
                self.leaf(stmt);
            }
            self.exit(&block.exit);
        }
        let slots = std::mem::take(&mut self.entry_slots);
        self.blocks[0].lines.splice(0..0, slots);
    }

    fn exit(&mut self, exit: &Exit) {
        match exit {
            Exit::Jump(target) => self.terminate(format!("br label %bb{target}")),
            Exit::Branch {
                cond,
                then_block,
                else_block,
            } => {
                let cond = self.expr(cond);
                let cond = self.cond_i1(cond);
                self.terminate(format!(
                    "br i1 {cond}, label %bb{then_block}, label %bb{else_block}"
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
                let bits = match tag_ty {
                    Scalar::Int { bits, .. } => bits,
                    _ => 64,
                };
                let mut seen = HashMap::new();
                let mut entries = Vec::new();
                for (values, target) in cases {
                    for value in values {
                        let text = const_int_text(*value, bits);
                        match seen.insert(text.clone(), *target) {
                            None => entries.push(format!("i{bits} {text}, label %bb{target}")),
                            Some(other) if other != *target => {
                                self.refuse("llvm-ir: two switch cases have one value");
                            }
                            Some(_) => {}
                        }
                    }
                }
                if entries.is_empty() {
                    self.terminate(format!("br label %bb{default}"));
                } else {
                    self.terminate(format!(
                        "switch i{bits} {}, label %bb{default} [ {} ]",
                        tag.operand,
                        entries.join(" ")
                    ));
                }
            }
            Exit::Return(value) => self.return_(value.as_ref()),
            Exit::FallOff => self.return_(None),
        }
    }

    fn leaf(&mut self, stmt: &Stmt) {
        match stmt {
            Stmt::Assign { lhs, rhs } => self.assign(lhs, rhs),
            Stmt::Expr(expr) => self.discard(expr),
            Stmt::VaStart { va_list, .. } => {
                let ap = self.expr(va_list);
                let ap = self.conv(ap, Scalar::Ptr { stride: 1 });
                // The helper is a declared external symbol like the Go/Rust
                // emitters' `fission_va_start`; this avoids LLVM's
                // version-mangled va_start intrinsic names.
                self.used_va_start_extern = true;
                self.emit(format!("call void @fission_va_start(ptr {})", ap.operand));
            }
            Stmt::StrayJump(_) => self.refuse("llvm-ir: a jump with no destination"),
            _ => {}
        }
    }

    /// Evaluate `expr` for its effects only.
    fn discard(&mut self, expr: &HirExpr) {
        if matches!(expr, HirExpr::Call { .. }) {
            let _ = self.call(expr, false);
        } else {
            let _ = self.expr(expr);
        }
    }

    // ---- statements ----

    fn assign(&mut self, lhs: &HirLValue, rhs: &HirExpr) {
        match lhs {
            HirLValue::Var(name) => {
                if self.is_function(name) || self.arrays.contains_key(name) {
                    self.refuse("llvm-ir: an assignment to a function or array name");
                }
                let scalar = self
                    .env
                    .var_type(name)
                    .map(|ty| self.env.scalar(ty))
                    .unwrap_or_else(|| self.env.word());
                let value = self.expr(rhs);
                let value = self.conv(value, scalar);
                let address = self.var_address(name);
                self.emit(format!(
                    "store {} {}, ptr {}",
                    llvm_type(scalar),
                    value.operand,
                    address.operand
                ));
            }
            other => {
                let (address, scalar) = self.address_of_lvalue(other);
                let value = self.expr(rhs);
                let value = self.conv(value, scalar);
                self.emit(format!(
                    "store {} {}, ptr {}, align 1",
                    llvm_type(scalar),
                    value.operand,
                    address.operand
                ));
            }
        }
    }

    fn return_(&mut self, value: Option<&HirExpr>) {
        match (value, self.ret_scalar()) {
            (Some(value), Some(ret)) => {
                let value = self.expr(value);
                let value = self.conv(value, ret);
                self.terminate(format!("ret {} {}", llvm_type(ret), value.operand));
            }
            (None, Some(ret)) => {
                let zero = zero_value(ret);
                self.terminate(format!("ret {} {zero}", llvm_type(ret)));
            }
            (Some(value), None) => {
                self.discard(value);
                self.terminate("ret void");
            }
            (None, None) => self.terminate("ret void"),
        }
    }

    fn address_of_lvalue(&mut self, lhs: &HirLValue) -> (Value, Scalar) {
        match lhs {
            HirLValue::Var(name) => (
                self.var_address(name),
                self.env
                    .var_type(name)
                    .map(|ty| self.env.scalar(ty))
                    .unwrap_or_else(|| self.env.word()),
            ),
            HirLValue::Deref { ptr, ty } => {
                let scalar = self.access_type(ty);
                let ptr = self.expr(ptr);
                let ptr = self.conv(ptr, Scalar::Ptr { stride: 1 });
                (ptr, scalar)
            }
            HirLValue::Index {
                base,
                index,
                elem_ty,
            } => {
                let scalar = self.access_type(elem_ty);
                let address = self.element_address(base, index, elem_ty);
                (address, scalar)
            }
            HirLValue::FieldAccess {
                base, offset, ty, ..
            } => {
                let scalar = self.access_type(ty);
                let size = self.env.scalar_size(scalar);
                let address = self.field_address(base, *offset, size, true);
                (address, scalar)
            }
        }
    }

    // ---- places ----

    /// The storage `name` names, typed as raw bytes.
    fn var_address(&mut self, name: &str) -> Value {
        if !self.locals.contains_key(name) {
            return self.symbol_address(name);
        }
        if self.unbound.contains(name) {
            self.refuse("llvm-ir: a parameter past the fixed arity has no value");
        }
        Value::new(
            format!("%{}", self.local_ident(name)),
            Scalar::Ptr { stride: 1 },
        )
    }

    /// The address of a file-scope object, string literal or function.
    fn symbol_address(&self, name: &str) -> Value {
        let id = self.global_ident(name);
        Value::new(format!("@{id}"), Scalar::Ptr { stride: 1 })
    }

    /// Load a `ty` from `ptr`. `raw` marks a recovered address, about whose
    /// alignment nothing is known.
    fn load_value(&mut self, ptr: &Value, ty: Scalar, raw: bool) -> Value {
        let align = if raw { ", align 1" } else { "" };
        if ty == Scalar::Bool {
            let raw = self.inst(
                Scalar::Int {
                    bits: 8,
                    signed: false,
                },
                format!("load i8, ptr {}{align}", ptr.operand),
            );
            return self.conv(raw, Scalar::Bool);
        }
        self.inst(
            ty,
            format!("load {}, ptr {}{align}", llvm_type(ty), ptr.operand),
        )
    }

    fn element_address(&mut self, base: &HirExpr, index: &HirExpr, elem_ty: &NirType) -> Value {
        let stride = self.env.size_of(elem_ty).unwrap_or(self.pointer_bits() / 8);
        self.check_stride(stride);
        let base = self.expr(base);
        let base = self.conv(base, Scalar::Ptr { stride });
        let index = self.expr(index);
        let index = self.conv(index, Scalar::I64);
        let offset = if stride == 1 {
            index
        } else {
            self.inst(Scalar::I64, format!("mul i64 {}, {stride}", index.operand))
        };
        if offset.operand == "0" {
            base
        } else {
            self.inst(
                Scalar::Ptr { stride: 1 },
                format!(
                    "getelementptr i8, ptr {}, i64 {}",
                    base.operand, offset.operand
                ),
            )
        }
    }

    /// The address of the `size`-byte field at `offset` of `base`, which is a
    /// pointer (`->`) or an object (`.`).
    fn field_address(&mut self, base: &HirExpr, offset: u32, size: u32, write: bool) -> Value {
        let end = offset.saturating_add(size);
        let base_ty = self.env.of(base);
        let pointer = if base_ty.is_ptr() {
            let value = self.expr(base);
            self.conv(value, Scalar::Ptr { stride: 1 })
        } else if let Some(object) = self.object_address(base, end, write) {
            object
        } else if !write && matches!(base_ty, Scalar::Agg { size } if end <= size) {
            // A field of a value with no address (a call's result): read it
            // from a copy.
            let value = self.expr(base);
            let slot = self.temp_slot(value.ty);
            self.emit(format!(
                "store {} {}, ptr {slot}",
                llvm_type(value.ty),
                value.operand
            ));
            Value::new(slot, Scalar::Ptr { stride: 1 })
        } else {
            self.refuse(if write {
                "llvm-ir: a field write into a value that has no address"
            } else {
                "llvm-ir: a field of a value that is neither a pointer nor an object"
            });
            Value::new("null", Scalar::Ptr { stride: 1 })
        };
        if offset == 0 {
            pointer
        } else {
            self.inst(
                Scalar::Ptr { stride: 1 },
                format!("getelementptr i8, ptr {}, i64 {offset}", pointer.operand),
            )
        }
    }

    /// The address of the object `base` names, when it names one that holds at
    /// least `end` bytes. Copying it instead would lose every store to it.
    fn object_address(&mut self, base: &HirExpr, end: u32, write: bool) -> Option<Value> {
        let aggregate = matches!(self.env.of(base), Scalar::Agg { .. });
        match base {
            HirExpr::Var(name)
                if !fission_midend_core::ir::is_string_literal_name(name)
                    && !self.is_function(name)
                    && end <= self.env.scalar_size(self.env.of(base)) =>
            {
                Some(self.var_address(name))
            }
            HirExpr::Index {
                base,
                index,
                elem_ty,
            } if aggregate => Some(self.element_address(base, index, elem_ty)),
            HirExpr::Load { ptr: address, .. } | HirExpr::AggregateCopy { src: address, .. }
                if aggregate =>
            {
                let value = self.expr(address);
                Some(self.conv(value, Scalar::Ptr { stride: 1 }))
            }
            HirExpr::FieldAccess {
                base: outer,
                offset,
                ..
            } if aggregate => {
                let size = self.env.scalar_size(self.env.of(base));
                Some(self.field_address(outer, *offset, size, write))
            }
            _ => None,
        }
    }

    // ---- expressions ----

    fn expr(&mut self, expr: &HirExpr) -> Value {
        match expr {
            HirExpr::Var(name) if fission_midend_core::ir::is_string_literal_name(name) => {
                let mut address = self.symbol_address(name);
                address.ty = self.env.of(expr);
                address
            }
            HirExpr::Var(name) if let Some(&stride) = self.arrays.get(name) => {
                let mut address = self.var_address(name);
                address.ty = Scalar::Ptr { stride };
                address
            }
            HirExpr::Var(name) if self.is_function(name) => self.symbol_address(name),
            HirExpr::Var(name) => {
                let address = self.var_address(name);
                let ty = self.env.of(expr);
                self.load_value(&address, ty, false)
            }
            HirExpr::Const(value, ty) => {
                let scalar = self.env.of(expr);
                match scalar {
                    Scalar::Ptr { .. } => {
                        let bits = self.pointer_bits();
                        self.inst(
                            scalar,
                            format!("inttoptr i{bits} {} to ptr", const_int_text(*value, bits)),
                        )
                    }
                    Scalar::Bool => Value::new(if *value != 0 { "1" } else { "0" }, scalar),
                    Scalar::Int { bits, .. } => Value::new(const_int_text(*value, bits), scalar),
                    Scalar::Float { bits } => self.float_constant(*value, bits, scalar),
                    Scalar::Agg { .. } => {
                        if *value != 0 {
                            self.refuse("llvm-ir: a non-zero aggregate constant");
                        }
                        Value::new("zeroinitializer", scalar)
                    }
                }
            }
            // An address steps by the size of what it points to, as in the C
            // print, not by one byte.
            HirExpr::AddressOfLocal(name) => {
                let mut address = self.var_address(name);
                address.ty = self.env.of(expr);
                address
            }
            HirExpr::AddressOfGlobal(name) => {
                let mut address = self.symbol_address(name);
                address.ty = self.env.of(expr);
                address
            }
            HirExpr::Cast { ty, expr: inner } => {
                let value = self.expr(inner);
                let to = self.env.scalar(ty);
                self.conv(value, to)
            }
            HirExpr::Unary {
                op, expr: inner, ..
            } => {
                let value = self.expr(inner);
                match op {
                    HirUnaryOp::Not => {
                        let value = self.conv(value, Scalar::Bool);
                        let cond = self.fresh_temp();
                        self.emit(format!("{cond} = icmp eq i8 {}, 0", value.operand));
                        self.bool_from_i1(&cond)
                    }
                    HirUnaryOp::Neg | HirUnaryOp::BitNot => {
                        let ty = promote(value.ty);
                        if matches!(ty, Scalar::Agg { size } if matches!(op, HirUnaryOp::Neg)
                            || bits_view(Scalar::Agg { size }).is_none())
                        {
                            self.refuse("llvm-ir: arithmetic on an aggregate");
                        }
                        if matches!(op, HirUnaryOp::BitNot) && !ty.is_int() {
                            let value = self.bits(value);
                            let ty = promote(value.ty);
                            let value = self.conv(value, ty);
                            return self.bit_not(value, ty);
                        }
                        let value = self.conv(value, ty);
                        if matches!(op, HirUnaryOp::BitNot) {
                            self.bit_not(value, ty)
                        } else if ty.is_float() {
                            self.inst(ty, format!("fneg {} {}", llvm_type(ty), value.operand))
                        } else {
                            let llvm = llvm_type(ty);
                            self.inst(ty, format!("sub {llvm} 0, {}", value.operand))
                        }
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
                self.select(cond, then_expr, else_expr, ty)
            }
            HirExpr::Call { .. } => self.call(expr, true),
            HirExpr::Load { ptr, ty } => {
                let scalar = self.access_type(ty);
                let ptr = self.expr(ptr);
                let ptr = self.conv(ptr, Scalar::Ptr { stride: 1 });
                self.load_value(&ptr, scalar, true)
            }
            HirExpr::PtrOffset { base, offset } => {
                let base = self.expr(base);
                let base = self.conv(base, Scalar::Ptr { stride: 1 });
                if *offset == 0 {
                    base
                } else {
                    self.inst(
                        Scalar::Ptr { stride: 1 },
                        format!("getelementptr i8, ptr {}, i64 {offset}", base.operand),
                    )
                }
            }
            HirExpr::Index {
                base,
                index,
                elem_ty,
            } => {
                let scalar = self.access_type(elem_ty);
                let address = self.element_address(base, index, elem_ty);
                self.load_value(&address, scalar, true)
            }
            HirExpr::FieldAccess {
                base, offset, ty, ..
            } => {
                let scalar = self.access_type(ty);
                let size = self.env.scalar_size(scalar);
                let address = self.field_address(base, *offset, size, false);
                self.load_value(&address, scalar, true)
            }
            HirExpr::AggregateCopy { src, size } => {
                let src = self.expr(src);
                let src = self.conv(src, Scalar::Ptr { stride: 1 });
                let scalar = Scalar::Agg { size: *size };
                self.load_value(&src, scalar, true)
            }
        }
    }

    fn bit_not(&mut self, value: Value, ty: Scalar) -> Value {
        let llvm = llvm_type(ty);
        let ones = const_int_text(-1, ty.bits(self.pointer_bits()));
        self.inst(ty, format!("xor {llvm} {}, {ones}", value.operand))
    }

    fn float_constant(&mut self, value: i64, bits: u32, scalar: Scalar) -> Value {
        match bits {
            32 => {
                let raw = value as u32 as i32;
                self.inst(scalar, format!("bitcast i32 {raw} to float"))
            }
            64 => {
                let raw = (value as u64) as i64;
                self.inst(scalar, format!("bitcast i64 {raw} to double"))
            }
            // x87 extended: the C print does not decode the bits of such a
            // constant, it prints the integer, which C converts.
            _ => self.inst(scalar, format!("sitofp i64 {value} to x86_fp80")),
        }
    }

    fn binary(&mut self, op: HirBinaryOp, lhs: &HirExpr, rhs: &HirExpr) -> Value {
        if matches!(op, HirBinaryOp::LogicalAnd | HirBinaryOp::LogicalOr) {
            return self.short_circuit(op == HirBinaryOp::LogicalAnd, lhs, rhs);
        }
        let left = self.expr(lhs);
        let right = self.expr(rhs);
        match arith(op, left.ty, right.ty) {
            Arith::Logical => unreachable!("logical handled above"),
            Arith::Compare(ty) => {
                let left = self.conv(left, ty);
                let right = self.conv(right, ty);
                let cond = self.fresh_temp();
                if ty.is_float() {
                    let predicate = match op {
                        HirBinaryOp::Ne => "une",
                        HirBinaryOp::Lt | HirBinaryOp::SLt => "olt",
                        HirBinaryOp::Le | HirBinaryOp::SLe => "ole",
                        HirBinaryOp::Gt | HirBinaryOp::SGt => "ogt",
                        HirBinaryOp::Ge | HirBinaryOp::SGe => "oge",
                        _ => "oeq",
                    };
                    self.emit(format!(
                        "{cond} = fcmp {predicate} {} {}, {}",
                        llvm_type(ty),
                        left.operand,
                        right.operand
                    ));
                } else {
                    let predicate = match op {
                        HirBinaryOp::Eq => "eq",
                        HirBinaryOp::Ne => "ne",
                        HirBinaryOp::Lt
                        | HirBinaryOp::Le
                        | HirBinaryOp::Gt
                        | HirBinaryOp::Ge
                        | HirBinaryOp::SLt
                        | HirBinaryOp::SLe
                        | HirBinaryOp::SGt
                        | HirBinaryOp::SGe => {
                            let signed = matches!(ty, Scalar::Int { signed: true, .. });
                            match (op, signed) {
                                (
                                    HirBinaryOp::Lt
                                    | HirBinaryOp::Le
                                    | HirBinaryOp::Gt
                                    | HirBinaryOp::Ge,
                                    false,
                                ) => match op {
                                    HirBinaryOp::Lt => "ult",
                                    HirBinaryOp::Le => "ule",
                                    HirBinaryOp::Gt => "ugt",
                                    _ => "uge",
                                },
                                _ => match op {
                                    HirBinaryOp::Lt | HirBinaryOp::SLt => "slt",
                                    HirBinaryOp::Le | HirBinaryOp::SLe => "sle",
                                    HirBinaryOp::Gt | HirBinaryOp::SGt => "sgt",
                                    _ => "sge",
                                },
                            }
                        }
                        _ => "eq",
                    };
                    self.emit(format!(
                        "{cond} = icmp {predicate} {} {}, {}",
                        llvm_type(ty),
                        left.operand,
                        right.operand
                    ));
                }
                self.bool_from_i1(&cond)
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
                self.check_stride(stride);
                let pointer = self.conv(pointer, ptr);
                let count = self.conv(count, Scalar::I64);
                let bytes = if stride == 1 {
                    count
                } else {
                    self.inst(Scalar::I64, format!("mul i64 {}, {stride}", count.operand))
                };
                let delta = if op == HirBinaryOp::Sub {
                    self.inst(Scalar::I64, format!("sub i64 0, {}", bytes.operand))
                } else {
                    bytes
                };
                self.inst(
                    ptr,
                    format!(
                        "getelementptr i8, ptr {}, i64 {}",
                        pointer.operand, delta.operand
                    ),
                )
            }
            Arith::Shift { view, value } => {
                if !value.is_int() {
                    self.refuse("llvm-ir: a shift of a value that is not an integer");
                }
                let left = self.bits(left);
                let left = self.conv(left, view);
                let left = self.conv(left, value);
                let right = self.conv(right, Scalar::U64);
                let bits = value.bits(self.pointer_bits());
                let llvm = llvm_type(value);
                let masked = self.inst(
                    Scalar::U64,
                    format!("and i64 {}, {}", right.operand, bits - 1),
                );
                let amount = self.conv(
                    masked,
                    Scalar::Int {
                        bits,
                        signed: false,
                    },
                );
                let opcode = match op {
                    HirBinaryOp::Shl => "shl",
                    HirBinaryOp::Shr => "lshr",
                    _ => "ashr",
                };
                let shifted = self.inst(
                    value,
                    format!("{opcode} {llvm} {}, {}", left.operand, amount.operand),
                );
                let overflow = if op == HirBinaryOp::Sar {
                    let all = self.fresh_temp();
                    self.emit(format!(
                        "{all} = ashr {llvm} {}, {}",
                        left.operand,
                        bits - 1
                    ));
                    all
                } else {
                    "0".to_string()
                };
                let big = self.fresh_temp();
                self.emit(format!("{big} = icmp uge i64 {}, {bits}", right.operand));
                self.inst(
                    value,
                    format!(
                        "select i1 {big}, {llvm} {overflow}, {llvm} {}",
                        shifted.operand
                    ),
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
                let llvm = llvm_type(ty);
                let opcode = if ty.is_float() {
                    match op {
                        HirBinaryOp::Add => "fadd",
                        HirBinaryOp::Sub => "fsub",
                        HirBinaryOp::Mul => "fmul",
                        HirBinaryOp::Div => "fdiv",
                        HirBinaryOp::Mod => "frem",
                        _ => "fadd",
                    }
                } else {
                    let signed = matches!(ty, Scalar::Int { signed: true, .. });
                    match op {
                        HirBinaryOp::Add => "add",
                        HirBinaryOp::Sub => "sub",
                        HirBinaryOp::Mul => "mul",
                        HirBinaryOp::Div => {
                            if signed {
                                "sdiv"
                            } else {
                                "udiv"
                            }
                        }
                        HirBinaryOp::Mod => {
                            if signed {
                                "srem"
                            } else {
                                "urem"
                            }
                        }
                        HirBinaryOp::And => "and",
                        HirBinaryOp::Or => "or",
                        HirBinaryOp::Xor => "xor",
                        _ => "add",
                    }
                };
                self.inst(
                    ty,
                    format!("{opcode} {llvm} {}, {}", left.operand, right.operand),
                )
            }
        }
    }

    fn short_circuit(&mut self, is_and: bool, lhs: &HirExpr, rhs: &HirExpr) -> Value {
        let left = self.expr(lhs);
        let left = self.conv(left, Scalar::Bool);
        let condition = self.cond_i1(left);
        let rhs_label = self.fresh_expr_label();
        let short_label = self.fresh_expr_label();
        let join_label = self.fresh_expr_label();
        let (then_label, else_label) = if is_and {
            (rhs_label.clone(), short_label.clone())
        } else {
            (short_label.clone(), rhs_label.clone())
        };
        self.terminate(format!(
            "br i1 {condition}, label %{then_label}, label %{else_label}"
        ));
        self.push_block(rhs_label);
        let right = self.expr(rhs);
        let right = self.conv(right, Scalar::Bool);
        let rhs_end = self.current_label();
        self.terminate(format!("br label %{join_label}"));
        self.push_block(short_label);
        let short_end = self.current_label();
        let short_value = if is_and { "0" } else { "1" };
        self.terminate(format!("br label %{join_label}"));
        self.push_block(join_label);
        let result = self.fresh_temp();
        self.emit(format!(
            "{result} = phi i8 [ {}, %{rhs_end} ], [ {short_value}, %{short_end} ]",
            right.operand
        ));
        Value::new(result, Scalar::Bool)
    }

    fn select(
        &mut self,
        cond: &HirExpr,
        then_expr: &HirExpr,
        else_expr: &HirExpr,
        ty: Scalar,
    ) -> Value {
        let cond_value = self.expr(cond);
        let condition = self.cond_i1(cond_value);
        let then_label = self.fresh_expr_label();
        let else_label = self.fresh_expr_label();
        let join_label = self.fresh_expr_label();
        self.terminate(format!(
            "br i1 {condition}, label %{then_label}, label %{else_label}"
        ));
        self.push_block(then_label);
        let then_value = self.expr(then_expr);
        let then_value = self.conv(then_value, ty);
        let then_end = self.current_label();
        self.terminate(format!("br label %{join_label}"));
        self.push_block(else_label);
        let else_value = self.expr(else_expr);
        let else_value = self.conv(else_value, ty);
        let else_end = self.current_label();
        self.terminate(format!("br label %{join_label}"));
        self.push_block(join_label);
        let result = self.fresh_temp();
        self.emit(format!(
            "{result} = phi {} [ {}, %{then_end} ], [ {}, %{else_end} ]",
            llvm_type(ty),
            then_value.operand,
            else_value.operand
        ));
        Value::new(result, ty)
    }

    /// Emit a call. `used` is false for a call made only for its effects.
    fn call(&mut self, expr: &HirExpr, used: bool) -> Value {
        let HirExpr::Call {
            target, args, ty, ..
        } = expr
        else {
            unreachable!("call() takes a call")
        };
        let call_ty = self.call_type(ty);
        let unused = Value::new(zero_value(call_ty), call_ty);
        if fission_midend_core::labels::is_transfer_through_pointer(target) {
            if args.is_empty() {
                self.refuse("llvm-ir: an indirect transfer with no target expression");
                return unused;
            }
            let callee = self.expr(&args[0]);
            let callee = self.conv(callee, Scalar::Ptr { stride: 1 });
            let mut typed = Vec::with_capacity(args.len() - 1);
            for arg in &args[1..] {
                let value = self.expr(arg);
                let passed = default_promotion(value.ty);
                let value = self.conv(value, passed);
                typed.push(format!("{} {}", llvm_type(passed), value.operand));
            }
            return self.inst(
                call_ty,
                format!(
                    "call {} {}({})",
                    llvm_type(call_ty),
                    callee.operand,
                    typed.join(", ")
                ),
            );
        }
        if self.locals.contains_key(target) {
            self.refuse("llvm-ir: a call through the name of a variable");
            return unused;
        }
        let (params, ret, variadic) = if *target == self.function.name {
            let variadic = self.function.variadic_fixed_arity.is_some();
            let fixed = self
                .function
                .variadic_fixed_arity
                .unwrap_or(self.function.params.len())
                .min(self.function.params.len());
            if args.len() < fixed || (!variadic && args.len() > fixed) {
                self.refuse("llvm-ir: a recursive call with another argument count");
            }
            let params = self
                .function
                .params
                .iter()
                .take(fixed)
                .map(|param| self.env.scalar(&param.ty))
                .collect::<Vec<_>>();
            (params, self.ret_scalar(), variadic)
        } else if let Some(signature) = self.signatures.get(target) {
            (
                signature.params.clone(),
                Some(signature.ret),
                signature.variadic,
            )
        } else {
            self.refuse("llvm-ir: a call to a function with no declaration");
            return unused;
        };
        let mut typed = Vec::with_capacity(args.len());
        for (index, arg) in args.iter().enumerate() {
            let value = self.expr(arg);
            let value = match params.get(index) {
                Some(param) => self.conv(value, *param),
                None => {
                    let passed = default_promotion(value.ty);
                    self.conv(value, passed)
                }
            };
            let llvm = llvm_type(value.ty);
            typed.push(format!("{llvm} {}", value.operand));
        }
        let id = self.function_ident(target);
        let args_text = typed.join(", ");
        let ret_text = ret.map(llvm_type).unwrap_or_else(|| "void".to_string());
        // A variadic call has to name the function type: without it the call
        // is a non-variadic one, which passes the arguments differently.
        let callee_ty = if variadic {
            format!("{ret_text} ({})", parameter_list(&params, true))
        } else {
            ret_text
        };
        let call = format!("call {callee_ty} @{id}({args_text})");
        match ret {
            Some(ret) => {
                let result = self.inst(ret, call);
                if used {
                    self.conv(result, call_ty)
                } else {
                    result
                }
            }
            None => {
                self.emit(call);
                if used {
                    self.refuse("llvm-ir: the value of a call to a void function");
                }
                unused
            }
        }
    }

    // ---- conversions ----

    fn bits(&mut self, value: Value) -> Value {
        if value.ty == (Scalar::Float { bits: 80 }) {
            // The 64-bit view below is not the 80 bits of the value.
            self.refuse("llvm-ir: a bit operation on an 80-bit float");
        }
        let Some(ty) = bits_view(value.ty) else {
            return value;
        };
        let to_bits = ty.bits(self.pointer_bits());
        match value.ty {
            Scalar::Float { bits: 32 } => {
                self.inst(ty, format!("bitcast float {} to i{to_bits}", value.operand))
            }
            Scalar::Float { bits: 64 } => self.inst(
                ty,
                format!("bitcast double {} to i{to_bits}", value.operand),
            ),
            Scalar::Float { .. } => {
                let double = self.inst(
                    Scalar::Float { bits: 64 },
                    format!("fptrunc x86_fp80 {} to double", value.operand),
                );
                self.inst(
                    ty,
                    format!("bitcast double {} to i{to_bits}", double.operand),
                )
            }
            _ => self.reinterpret(value, ty),
        }
    }

    fn reinterpret(&mut self, value: Value, to: Scalar) -> Value {
        let from_llvm = llvm_type(value.ty);
        let to_llvm = llvm_type(to);
        if from_llvm == to_llvm {
            return Value::new(value.operand, to);
        }
        // Reading a slot as another type is a copy only when both hold the
        // same bytes; otherwise it would read past the slot or drop some.
        if self.env.scalar_size(value.ty) != self.env.scalar_size(to) {
            return self.resize(value, to);
        }
        let slot = self.temp_slot(value.ty);
        self.emit(format!("store {from_llvm} {}, ptr {slot}", value.operand));
        // The slot is only as aligned as the type it was made for.
        self.inst(to, format!("load {to_llvm}, ptr {slot}, align 1"))
    }

    /// A conversion between values of different sizes, one of them an
    /// aggregate. The C print types an aggregate of 1, 2, 4, 8 or 16 bytes as
    /// an integer, so the low bits carry over and the rest are filled as C
    /// widens the source.
    fn resize(&mut self, value: Value, to: Scalar) -> Value {
        let pointer_bits = self.pointer_bits();
        let (Some(from_int), Some(to_int)) =
            (int_view(value.ty, pointer_bits), int_view(to, pointer_bits))
        else {
            self.refuse("llvm-ir: a copy between values of different sizes");
            return Value::new(zero_value(to), to);
        };
        let value = self.reinterpret(value, from_int);
        let value = self.conv(value, to_int);
        self.reinterpret(value, to)
    }

    fn bool_from_i1(&mut self, cond: &str) -> Value {
        let result = self.fresh_temp();
        self.emit(format!("{result} = zext i1 {cond} to i8"));
        Value::new(result, Scalar::Bool)
    }

    fn as_bool(&mut self, value: Value) -> Value {
        match value.ty {
            Scalar::Bool => value,
            Scalar::Int { bits, .. } => {
                let cond = self.fresh_temp();
                self.emit(format!("{cond} = icmp ne i{bits} {}, 0", value.operand));
                self.bool_from_i1(&cond)
            }
            Scalar::Ptr { .. } => {
                let cond = self.fresh_temp();
                self.emit(format!("{cond} = icmp ne ptr {}, null", value.operand));
                self.bool_from_i1(&cond)
            }
            Scalar::Float { bits } => {
                let cond = self.fresh_temp();
                let zero = zero_value(value.ty);
                self.emit(format!(
                    "{cond} = fcmp une {} {}, {zero}",
                    float_type(bits),
                    value.operand
                ));
                self.bool_from_i1(&cond)
            }
            Scalar::Agg { size } => {
                if size == 0 {
                    return Value::new("0", Scalar::Bool);
                }
                let as_int = self.reinterpret(
                    value,
                    Scalar::Int {
                        bits: size.saturating_mul(8),
                        signed: false,
                    },
                );
                self.as_bool(as_int)
            }
        }
    }

    fn cond_i1(&mut self, value: Value) -> String {
        let value = self.as_bool(value);
        let cond = self.fresh_temp();
        self.emit(format!("{cond} = icmp ne i8 {}, 0", value.operand));
        cond
    }

    fn conv(&mut self, value: Value, to: Scalar) -> Value {
        if value.ty == to {
            return value;
        }
        let pointer_bits = self.pointer_bits();
        match (value.ty, to) {
            (Scalar::Ptr { .. }, Scalar::Ptr { .. }) => Value::new(value.operand, to),
            (
                Scalar::Int {
                    bits: from_bits,
                    signed: from_signed,
                },
                Scalar::Int { bits: to_bits, .. },
            ) => {
                if from_bits == to_bits {
                    Value::new(value.operand, to)
                } else if to_bits < from_bits {
                    self.inst(
                        to,
                        format!("trunc i{from_bits} {} to i{to_bits}", value.operand),
                    )
                } else if from_signed {
                    self.inst(
                        to,
                        format!("sext i{from_bits} {} to i{to_bits}", value.operand),
                    )
                } else {
                    self.inst(
                        to,
                        format!("zext i{from_bits} {} to i{to_bits}", value.operand),
                    )
                }
            }
            (Scalar::Bool, Scalar::Int { bits: 8, .. }) => Value::new(value.operand, to),
            (Scalar::Bool, Scalar::Int { bits, .. }) => {
                self.inst(to, format!("zext i8 {} to i{bits}", value.operand))
            }
            (Scalar::Bool, Scalar::Float { .. } | Scalar::Ptr { .. }) => {
                let as_int = self.conv(
                    value,
                    Scalar::Int {
                        bits: pointer_bits,
                        signed: false,
                    },
                );
                self.conv(as_int, to)
            }
            (_, Scalar::Bool) => self.as_bool(value),
            (Scalar::Int { bits, signed }, Scalar::Float { bits: to_bits }) => {
                let op = if signed { "sitofp" } else { "uitofp" };
                self.inst(
                    to,
                    format!("{op} i{bits} {} to {}", value.operand, float_type(to_bits)),
                )
            }
            (Scalar::Float { bits: from_bits }, Scalar::Int { bits, signed }) => {
                let op = if signed { "fptosi" } else { "fptoui" };
                self.inst(
                    to,
                    format!(
                        "{op} {} {} to i{bits}",
                        float_type(from_bits),
                        value.operand
                    ),
                )
            }
            (Scalar::Float { bits: from_bits }, Scalar::Float { bits: to_bits }) => {
                if from_bits == to_bits {
                    Value::new(value.operand, to)
                } else if from_bits < to_bits {
                    self.inst(
                        to,
                        format!(
                            "fpext {} {} to {}",
                            float_type(from_bits),
                            value.operand,
                            float_type(to_bits)
                        ),
                    )
                } else {
                    self.inst(
                        to,
                        format!(
                            "fptrunc {} {} to {}",
                            float_type(from_bits),
                            value.operand,
                            float_type(to_bits)
                        ),
                    )
                }
            }
            (Scalar::Ptr { .. }, Scalar::Int { .. }) => {
                let raw = self.inst(
                    Scalar::Int {
                        bits: pointer_bits,
                        signed: false,
                    },
                    format!("ptrtoint ptr {} to i{pointer_bits}", value.operand),
                );
                self.conv(raw, to)
            }
            (Scalar::Float { .. }, Scalar::Ptr { .. })
            | (Scalar::Ptr { .. }, Scalar::Float { .. }) => {
                self.refuse("llvm-ir: a conversion between a pointer and a float");
                Value::new(zero_value(to), to)
            }
            (Scalar::Int { .. }, Scalar::Ptr { .. }) => {
                let raw = self.conv(
                    value,
                    Scalar::Int {
                        bits: pointer_bits,
                        signed: false,
                    },
                );
                self.inst(
                    to,
                    format!("inttoptr i{pointer_bits} {} to ptr", raw.operand),
                )
            }
            (Scalar::Agg { .. }, Scalar::Agg { .. })
            | (Scalar::Agg { .. }, _)
            | (_, Scalar::Agg { .. }) => self.reinterpret(value, to),
        }
    }
}

/// The integer with the same bytes as `value`, when C reads it as one.
fn int_view(value: Scalar, pointer_bits: u32) -> Option<Scalar> {
    let unsigned = |bits| Scalar::Int {
        bits,
        signed: false,
    };
    match value {
        Scalar::Int { .. } => Some(value),
        Scalar::Bool => Some(unsigned(8)),
        Scalar::Ptr { .. } => Some(unsigned(pointer_bits)),
        Scalar::Float { bits: 80 } => None,
        other => bits_view(other),
    }
}

/// The type both `a` and `b` convert to without losing bits, if there is one.
fn join(a: Scalar, b: Scalar, pointer_bits: u32) -> Option<Scalar> {
    if a == b {
        return Some(a);
    }
    // Beside another type, an aggregate C types as an integer is one.
    let integral = |value| match value {
        Scalar::Agg { .. } => bits_view(value).unwrap_or(value),
        other => other,
    };
    let (a, b) = (integral(a), integral(b));
    match (a, b) {
        _ if a == b => Some(a),
        (Scalar::Ptr { .. }, Scalar::Ptr { .. }) => Some(a),
        (Scalar::Int { bits, .. }, Scalar::Ptr { .. }) if bits <= pointer_bits => Some(b),
        (Scalar::Ptr { .. }, Scalar::Int { bits, .. }) if bits <= pointer_bits => Some(a),
        (Scalar::Bool, Scalar::Int { .. } | Scalar::Ptr { .. }) => Some(b),
        (Scalar::Int { .. } | Scalar::Ptr { .. }, Scalar::Bool) => Some(a),
        (Scalar::Int { bits: x, .. }, Scalar::Int { bits: y, .. })
        | (Scalar::Float { bits: x }, Scalar::Float { bits: y }) => Some(if y > x { b } else { a }),
        _ => None,
    }
}

fn parameter_list(params: &[Scalar], variadic: bool) -> String {
    let mut params: Vec<String> = params.iter().map(|ty| llvm_type(*ty)).collect();
    if variadic {
        params.push("...".into());
    }
    params.join(", ")
}

fn default_promotion(value: Scalar) -> Scalar {
    match value {
        Scalar::Bool => Scalar::I32,
        Scalar::Int { bits, .. } if bits < 32 => Scalar::I32,
        Scalar::Float { bits: 32 } => Scalar::Float { bits: 64 },
        other => other,
    }
}

fn switch_type(tag: Scalar) -> Scalar {
    match tag {
        Scalar::Int { .. } | Scalar::Bool => promote(tag),
        _ => Scalar::U64,
    }
}

fn llvm_type(value: Scalar) -> String {
    match value {
        Scalar::Bool => "i8".into(),
        Scalar::Int { bits, .. } => format!("i{bits}"),
        Scalar::Float { bits } => float_type(bits).into(),
        Scalar::Ptr { .. } => "ptr".into(),
        Scalar::Agg { size } => format!("[{size} x i8]"),
    }
}

fn float_type(bits: u32) -> &'static str {
    match bits {
        32 => "float",
        64 => "double",
        _ => "x86_fp80",
    }
}

fn zero_value(value: Scalar) -> String {
    match value {
        Scalar::Bool | Scalar::Int { .. } => "0".into(),
        // LLVM has no decimal spelling for an x87 constant.
        Scalar::Float { bits: 80 } => "0xK00000000000000000000".into(),
        Scalar::Float { .. } => "0.0".into(),
        Scalar::Ptr { .. } => "null".into(),
        Scalar::Agg { .. } => "zeroinitializer".into(),
    }
}

/// A signed decimal spelling of `value` truncated to `bits` (LLVM accepts
/// signed constants for unsigned integer types).
fn const_int_text(value: i64, bits: u32) -> String {
    if bits <= 64 {
        wrap_constant(value, bits, true).to_string()
    } else {
        (value as i128).to_string()
    }
}

fn sanitize_ident(name: &str) -> String {
    let mut out = String::new();
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | '$' | '-') {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        out.push_str("x");
    }
    out
}

fn unique_ident(prefix: &str, name: &str, used: &mut HashSet<String>) -> String {
    let base = format!("{prefix}.{}", sanitize_ident(name));
    if used.insert(base.clone()) {
        return base;
    }
    let mut index = 1u32;
    loop {
        let candidate = format!("{base}_{index}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
        index += 1;
    }
}

fn comment_text(name: &str) -> String {
    name.chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect()
}

fn bytes_constant(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return "zeroinitializer".into();
    }
    let mut out = String::from("c\"");
    for &byte in bytes {
        if byte.is_ascii_graphic() && !matches!(byte, b'"' | b'\\') || byte == b' ' {
            out.push(byte as char);
        } else {
            out.push_str(&format!("\\{byte:02X}"));
        }
    }
    out.push('"');
    out
}
