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
//!   name their width, pointer steps are `getelementptr i8`, and pointer
//!   <-> integer conversions are explicit `ptrtoint`/`inttoptr`;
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
use fission_midend_core::ir::HirBinaryOp;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// Dialect name in the emitted module header (ADR 0037).
pub(crate) const LLVM_IR_DIALECT: &str = "opaque-ptr-v1";
/// Lowest LLVM major version that parses this dialect (opaque pointers).
pub(crate) const LLVM_IR_MINIMUM_LLVM: u32 = 15;

/// Print `hir_tree` (after presentation) as textual LLVM IR.
pub(super) fn render(hir_tree: &HirFunction, options: &MlilPreviewOptions) -> String {
    let prepared = common::prepare(hir_tree, options);
    LlvmEmitter::new(&prepared).module()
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

        let mut globals = BTreeMap::new();
        let mut global_types = BTreeMap::new();
        let mut used_globals = HashSet::new();
        let mut global_names: BTreeSet<String> = prepared.globals.keys().cloned().collect();
        // Every free variable the body names, so a name prepare left out still
        // gets a declaration the verifier accepts.
        common::for_each_expr_in_function(function, &mut |expr| match expr {
            HirExpr::Var(name)
                if !locals.contains_key(name)
                    && !fission_midend_core::ir::is_string_literal_name(name) =>
            {
                global_names.insert(name.clone());
            }
            HirExpr::AddressOfGlobal(name)
                if !fission_midend_core::ir::is_string_literal_name(name) =>
            {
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
            let bytes = decode_string_literal(&name).unwrap_or_default();
            let id = unique_ident("s", &name, &mut used_strings);
            strings.insert(name.clone(), id);
            string_bytes.insert(name, bytes);
        }

        let mut functions = BTreeMap::new();
        let mut used_functions = HashSet::new();
        let mut function_names: BTreeSet<String> = prepared.callees.keys().cloned().collect();
        function_names.insert(function.name.clone());
        for name in function_names {
            let id = unique_ident("fn", &name, &mut used_functions);
            functions.insert(name, id);
        }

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
        };
        emitter.emit_function();
        emitter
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

    fn fresh_alloca(&mut self) -> String {
        let name = self.fresh_temp();
        name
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

    fn comment(&mut self, text: &str) {
        self.emit(format!("; {text}"));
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
        for (name, callee) in &self.prepared.callees {
            if *name == self.function.name
                || fission_midend_core::labels::is_transfer_through_pointer(name)
            {
                continue;
            }
            let id = self.function_ident(name);
            let fixed = if callee.variadic {
                callee.fixed.min(callee.params.len())
            } else {
                callee.params.len()
            };
            let mut params: Vec<String> = callee.params[..fixed]
                .iter()
                .map(|ty| llvm_type(*ty))
                .collect();
            if callee.variadic {
                params.push("...".into());
            }
            out.push_str(&format!(
                "declare {} @{}({})  ; {}\n",
                llvm_type(callee.ret),
                id,
                params.join(", "),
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
                let mut seen = HashSet::new();
                let mut entries = Vec::new();
                for (values, target) in cases {
                    for value in values {
                        let text = const_int_text(*value, bits);
                        if seen.insert(text.clone()) {
                            entries.push(format!("i{bits} {text}, label %bb{target}"));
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
            Stmt::Expr(expr) => {
                let _ = self.expr(expr);
            }
            Stmt::VaStart { va_list, .. } => {
                let ap = self.expr(va_list);
                let ap = self.conv(ap, Scalar::Ptr { stride: 1 });
                // The helper is a declared external symbol like the Go/Rust
                // emitters' `fission_va_start`; this avoids LLVM's
                // version-mangled va_start intrinsic names.
                self.used_va_start_extern = true;
                self.emit(format!("call void @fission_va_start(ptr {})", ap.operand));
            }
            Stmt::StrayJump(what) => {
                self.comment(&format!(
                    "fission: the C print has a `{what}` outside any loop or switch here"
                ));
            }
            _ => {}
        }
    }

    // ---- statements ----

    fn assign(&mut self, lhs: &HirLValue, rhs: &HirExpr) {
        match lhs {
            HirLValue::Var(name) => {
                let scalar = self
                    .env
                    .var_type(name)
                    .map(|ty| self.env.scalar(ty))
                    .unwrap_or_else(|| self.env.word());
                let value = self.expr(rhs);
                let value = self.conv(value, scalar);
                let id = self.local_ident(name);
                if self.locals.contains_key(name) {
                    self.emit(format!(
                        "store {} {}, ptr %{id}",
                        llvm_type(scalar),
                        value.operand
                    ));
                } else {
                    let gid = self.global_ident(name);
                    self.emit(format!(
                        "store {} {}, ptr @{gid}",
                        llvm_type(scalar),
                        value.operand
                    ));
                }
            }
            other => {
                let (address, scalar) = self.address_of_lvalue(other);
                let value = self.expr(rhs);
                let value = self.conv(value, scalar);
                self.emit(format!(
                    "store {} {}, ptr {}",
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
                let _ = self.expr(value);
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
                let scalar = self.env.scalar(ty);
                let ptr = self.expr(ptr);
                let ptr = self.conv(ptr, Scalar::Ptr { stride: 1 });
                (ptr, scalar)
            }
            HirLValue::Index {
                base,
                index,
                elem_ty,
            } => {
                let scalar = self.env.scalar(elem_ty);
                let address = self.element_address(base, index, elem_ty);
                (address, scalar)
            }
            HirLValue::FieldAccess {
                base, offset, ty, ..
            } => {
                let scalar = self.env.scalar(ty);
                let address = self.field_address(base, *offset);
                (address, scalar)
            }
        }
    }

    // ---- places ----

    fn var_address(&self, name: &str) -> Value {
        if self.locals.contains_key(name) {
            Value::new(
                format!("%{}", self.local_ident(name)),
                Scalar::Ptr { stride: 1 },
            )
        } else {
            let id = self.global_ident(name);
            Value::new(format!("@{id}"), Scalar::Ptr { stride: 1 })
        }
    }

    fn address_of_global(&self, name: &str) -> Value {
        let id = self.global_ident(name);
        Value::new(format!("@{id}"), Scalar::Ptr { stride: 1 })
    }

    fn load_value(&mut self, ptr: &Value, ty: Scalar) -> Value {
        if ty == Scalar::Bool {
            let raw = self.inst(
                Scalar::Int {
                    bits: 8,
                    signed: false,
                },
                format!("load i8, ptr {}", ptr.operand),
            );
            return self.conv(raw, Scalar::Bool);
        }
        self.inst(ty, format!("load {}, ptr {}", llvm_type(ty), ptr.operand))
    }

    fn element_address(&mut self, base: &HirExpr, index: &HirExpr, elem_ty: &NirType) -> Value {
        let stride = self.env.size_of(elem_ty).unwrap_or(self.pointer_bits() / 8);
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

    fn field_address(&mut self, base: &HirExpr, offset: u32) -> Value {
        let base_ty = self.env.of(base);
        let pointer = if base_ty.is_ptr() {
            let value = self.expr(base);
            self.conv(value, Scalar::Ptr { stride: 1 })
        } else if let HirExpr::Var(name) = base {
            self.var_address(name)
        } else {
            let value = self.expr(base);
            let slot = self.fresh_alloca();
            self.emit(format!("{slot} = alloca {}", llvm_type(value.ty)));
            self.emit(format!(
                "store {} {}, ptr {slot}",
                llvm_type(value.ty),
                value.operand
            ));
            Value::new(slot, Scalar::Ptr { stride: 1 })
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

    // ---- expressions ----

    fn expr(&mut self, expr: &HirExpr) -> Value {
        match expr {
            HirExpr::Var(name) if fission_midend_core::ir::is_string_literal_name(name) => {
                self.address_of_global(name)
            }
            HirExpr::Var(name) => {
                let address = self.var_address(name);
                let ty = self.env.of(expr);
                self.load_value(&address, ty)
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
                    Scalar::Agg { .. } => Value::new("zeroinitializer", scalar),
                }
            }
            HirExpr::AddressOfLocal(name) => self.var_address(name),
            HirExpr::AddressOfGlobal(name) => self.address_of_global(name),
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
            HirExpr::Call { .. } => self.call(expr),
            HirExpr::Load { ptr, ty } => {
                let ptr = self.expr(ptr);
                let ptr = self.conv(ptr, Scalar::Ptr { stride: 1 });
                let scalar = self.env.scalar(ty);
                self.load_value(&ptr, scalar)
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
                let address = self.element_address(base, index, elem_ty);
                let scalar = self.env.scalar(elem_ty);
                self.load_value(&address, scalar)
            }
            HirExpr::FieldAccess {
                base, offset, ty, ..
            } => {
                let address = self.field_address(base, *offset);
                let scalar = self.env.scalar(ty);
                self.load_value(&address, scalar)
            }
            HirExpr::AggregateCopy { src, size } => {
                let src = self.expr(src);
                let src = self.conv(src, Scalar::Ptr { stride: 1 });
                let scalar = Scalar::Agg { size: *size };
                self.load_value(&src, scalar)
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
            _ => {
                // x87 extended: the tree carries the 64-bit double bit
                // pattern; widen it to x86_fp80.
                let raw = (value as u64) as i64;
                let double = self.inst(
                    Scalar::Float { bits: 64 },
                    format!("bitcast i64 {raw} to double"),
                );
                self.inst(
                    scalar,
                    format!("fpext double {} to x86_fp80", double.operand),
                )
            }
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

    fn call(&mut self, expr: &HirExpr) -> Value {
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
                self.ret_scalar(),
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
        let mut typed = Vec::with_capacity(args.len());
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
            let llvm = llvm_type(value.ty);
            typed.push(format!("{llvm} {}", value.operand));
        }
        let id = self.function_ident(target);
        let args_text = typed.join(", ");
        match ret {
            Some(ret) => self.inst(ret, format!("call {} @{id}({args_text})", llvm_type(ret))),
            None => {
                self.emit(format!("call void @{id}({args_text})"));
                Value::new(zero_value(call_ty), call_ty)
            }
        }
    }

    // ---- conversions ----

    fn bits(&mut self, value: Value) -> Value {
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
        let slot = self.fresh_alloca();
        self.emit(format!("{slot} = alloca {from_llvm}"));
        self.emit(format!("store {from_llvm} {}, ptr {slot}", value.operand));
        self.inst(to, format!("load {to_llvm}, ptr {slot}"))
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
                self.emit(format!(
                    "{cond} = fcmp une {} {}, 0.0",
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
            (Scalar::Int { .. } | Scalar::Float { .. }, Scalar::Ptr { .. }) => {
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
            (Scalar::Ptr { .. }, Scalar::Float { .. }) => {
                let raw = self.conv(
                    value,
                    Scalar::Int {
                        bits: pointer_bits,
                        signed: false,
                    },
                );
                self.conv(raw, to)
            }
            (Scalar::Agg { .. }, Scalar::Agg { .. })
            | (Scalar::Agg { .. }, _)
            | (_, Scalar::Agg { .. }) => self.reinterpret(value, to),
        }
    }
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
