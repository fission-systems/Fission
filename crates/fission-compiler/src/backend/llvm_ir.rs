//! Backend A: Optional LLVM IR text backend (opaque-pointer LLVM IR).
//!
//! Emits deterministic LLVM IR text directly in pure Rust with **zero** LLVM
//! library bindings. Object file emission (`ArtifactKind::ObjectFile`) shells
//! out to an optional external `clang` / `llc` toolchain and reports an
//! explicit diagnostic when no external compiler is installed.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::process::Command;

use crate::diagnostic::{CompilerError, Diagnostic, Span};
use crate::semantic_ir::{
    BinOp, FnSignature, GlobalVar, IntegerModel, ScalarType, SemanticFunction, SemanticModule,
    SemanticOp, SemanticTerminator, UnOp, ValueId,
};

use super::{
    ArtifactKind, BackendCapabilities, CodegenBackend, CodegenOptions, CompilationEvidence,
    CompiledArtifact, OptLevel, VerificationLevel,
};

#[derive(Default)]
pub struct LlvmIrBackend;

impl CodegenBackend for LlvmIrBackend {
    fn name(&self) -> &'static str {
        "llvm-ir-text"
    }

    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities {
            supports_execution: false,
            supports_object_emission: find_clang().is_some(),
            supports_llvm_ir: true,
        }
    }

    fn compile(
        &self,
        module: &SemanticModule,
        options: &CodegenOptions,
    ) -> Result<CompiledArtifact, CompilerError> {
        let ir = emit_llvm_ir(module, options)?;
        match options.emit {
            ArtifactKind::LlvmIr | ArtifactKind::PcodeJson => Ok(CompiledArtifact {
                backend: self.name(),
                kind: ArtifactKind::LlvmIr,
                bytes: ir.into_bytes(),
                evidence: CompilationEvidence {
                    level: VerificationLevel::V0Structural,
                    note: "LLVM IR text emitted from V0-validated SemanticModule; run external clang/llc or differential tests for V1/V2".to_string(),
                    checked_runs: 0,
                },
            }),
            ArtifactKind::ObjectFile => {
                let bytes = compile_ir_text_to_object(&module.name, &ir, options)?;
                Ok(CompiledArtifact {
                    backend: self.name(),
                    kind: ArtifactKind::ObjectFile,
                    bytes,
                    evidence: CompilationEvidence {
                        level: VerificationLevel::V0Structural,
                        note: "object emitted via external clang from V0-validated SemanticModule"
                            .to_string(),
                        checked_runs: 0,
                    },
                })
            }
        }
    }
}

/// Emit deterministic opaque-pointer LLVM IR text for `module`.
pub fn emit_llvm_ir(
    module: &SemanticModule,
    options: &CodegenOptions,
) -> Result<String, CompilerError> {
    if module.contract.integer_model != IntegerModel::Wrapping {
        return Err(CompilerError::single(Diagnostic::error(
            "LLVM_UNSUPPORTED_INT_MODEL",
            "only IntegerModel::Wrapping is lowered by the COMP-02 LLVM IR backend",
            Span::synthetic(&module.name),
        )));
    }

    let mut out = String::new();
    writeln!(out, "; ModuleID = {:?}", module.name).expect("fmt");
    writeln!(out, "source_filename = {:?}", module.name).expect("fmt");
    if !options.target.is_empty() && options.target != "pcode-virtual" {
        writeln!(out, "target triple = {:?}", options.target).expect("fmt");
    }
    if module_needs_trap(module) {
        writeln!(out, "declare void @llvm.trap() cold noreturn nounwind").expect("fmt");
    }
    emit_globals(&mut out, module);
    writeln!(out).expect("fmt");

    let fn_sigs: BTreeMap<&str, (Vec<ScalarType>, ScalarType)> = module
        .functions
        .iter()
        .map(|f| {
            (
                f.name.as_str(),
                (f.params.iter().map(|p| p.ty).collect(), f.return_type),
            )
        })
        .collect();

    for (idx, func) in module.functions.iter().enumerate() {
        if idx > 0 {
            writeln!(out).expect("fmt");
        }
        emit_function(&mut out, func, module, &fn_sigs)?;
    }

    Ok(out)
}

fn emit_globals(out: &mut String, module: &SemanticModule) {
    for g in &module.globals {
        let len = g.total_bytes;
        let align = g.align_bytes.max(1);
        if g.is_extern {
            writeln!(
                out,
                "@{} = external global [{len} x i8], align {align}",
                g.name
            )
            .expect("fmt");
            continue;
        }
        if !g.relocs.is_empty() {
            emit_relocated_global(out, g);
            continue;
        }
        match &g.init_bytes {
            None => {
                writeln!(
                    out,
                    "@{} = global [{len} x i8] zeroinitializer, align {align}",
                    g.name
                )
                .expect("fmt");
            }
            Some(bytes) => {
                writeln!(
                    out,
                    "@{} = global [{len} x i8] {}, align {align}",
                    g.name,
                    byte_string(bytes)
                )
                .expect("fmt");
            }
        }
    }
}

fn byte_string(bytes: &[u8]) -> String {
    let mut lit = String::with_capacity(bytes.len() * 3 + 3);
    lit.push_str("c\"");
    for &b in bytes {
        let _ = write!(lit, "\\{b:02X}");
    }
    lit.push('"');
    lit
}

/// A packed struct alternating byte runs with the symbol addresses.
fn emit_relocated_global(out: &mut String, global: &GlobalVar) {
    let bytes = global.init_bytes.as_deref().unwrap_or_default();
    let mut types = Vec::new();
    let mut values = Vec::new();
    let mut cursor = 0usize;
    let push_bytes = |run: &[u8], types: &mut Vec<String>, values: &mut Vec<String>| {
        if !run.is_empty() {
            types.push(format!("[{} x i8]", run.len()));
            values.push(format!("[{} x i8] {}", run.len(), byte_string(run)));
        }
    };
    let mut relocs: Vec<_> = global.relocs.iter().collect();
    relocs.sort_by_key(|r| r.offset);
    for reloc in relocs {
        let start = reloc.offset as usize;
        push_bytes(&bytes[cursor..start], &mut types, &mut values);
        types.push("ptr".to_string());
        values.push(format!("ptr @{}", reloc.symbol));
        cursor = start + 8;
    }
    push_bytes(&bytes[cursor..], &mut types, &mut values);
    writeln!(
        out,
        "@{} = global <{{ {} }}> <{{ {} }}>, align {}",
        global.name,
        types.join(", "),
        values.join(", "),
        global.align_bytes.max(1)
    )
    .expect("fmt");
}

struct FnEmitter<'a> {
    out: &'a mut String,
    func: &'a SemanticFunction,
    structs: &'a [crate::semantic_ir::StructLayout],
    fn_sigs: &'a BTreeMap<&'a str, (Vec<ScalarType>, ScalarType)>,
    signatures: &'a [FnSignature],
    value_types: BTreeMap<ValueId, ScalarType>,
    next_tmp: usize,
}

impl<'a> FnEmitter<'a> {
    fn fresh(&mut self) -> String {
        let id = self.next_tmp;
        self.next_tmp += 1;
        format!("%t{id}")
    }

    fn emit_entry_setup(&mut self) {
        writeln!(self.out, "entry_setup:").expect("fmt");
        for (&val_id, &ty) in &self.value_types {
            if ty != ScalarType::Void {
                writeln!(self.out, "  %v{} = alloca {}", val_id.0, llvm_type(ty)).expect("fmt");
            }
        }
        self.emit_hoisted_stack_allocs();
        for (idx, param) in self.func.params.iter().enumerate() {
            let ty = llvm_type(param.ty);
            writeln!(self.out, "  store {ty} %p{idx}, ptr %v{}", param.value.0).expect("fmt");
        }
        writeln!(self.out, "  br label %bb{}", self.func.entry.0).expect("fmt");
    }

    /// Hoist `StackAlloc` / `StructAlloc` backing buffers into `entry_setup` so
    /// allocations inside loops never grow the stack frame dynamically.
    fn emit_hoisted_stack_allocs(&mut self) {
        for op in self.func.blocks.iter().flat_map(|b| b.ops.iter()) {
            match op {
                SemanticOp::StackAlloc {
                    dest,
                    elem_ty,
                    count,
                    ..
                } => {
                    let et = llvm_type(*elem_ty);
                    let decl = if *count == 1 {
                        et
                    } else {
                        format!("[{count} x {et}]")
                    };
                    writeln!(self.out, "  %stk{} = alloca {decl}", dest.0).expect("fmt");
                }
                SemanticOp::StructAlloc {
                    dest,
                    struct_id,
                    count,
                    ..
                } => {
                    let st = &self.structs[*struct_id as usize];
                    let total = u64::from(st.total_bytes).saturating_mul(*count);
                    let align = st.align_bytes.max(1);
                    writeln!(
                        self.out,
                        "  %stk{} = alloca [{total} x i8], align {align}",
                        dest.0
                    )
                    .expect("fmt");
                }
                _ => {}
            }
        }
    }

    fn emit_op(&mut self, op: &SemanticOp) -> Result<(), CompilerError> {
        match op {
            SemanticOp::Const { dest, ty, bits } => self.emit_const(*dest, *ty, *bits),
            SemanticOp::Copy { dest, ty, src } => {
                let lt = llvm_type(*ty);
                let tmp = self.fresh();
                writeln!(self.out, "  {tmp} = load {lt}, ptr %v{}", src.0).expect("fmt");
                writeln!(self.out, "  store {lt} {tmp}, ptr %v{}", dest.0).expect("fmt");
            }
            SemanticOp::Unary {
                dest,
                ty,
                kind,
                src,
            } => self.emit_unary(*dest, *ty, *kind, *src),
            SemanticOp::Binary {
                dest,
                ty,
                kind,
                lhs,
                rhs,
            } => self.emit_binary(*dest, *ty, *kind, *lhs, *rhs),
            SemanticOp::Cast {
                dest,
                from,
                to,
                src,
            } => self.emit_cast(*dest, *from, *to, *src)?,
            SemanticOp::Select {
                dest,
                ty,
                cond,
                when_true,
                when_false,
            } => self.emit_select(*dest, *ty, *cond, *when_true, *when_false),
            SemanticOp::StackAlloc { dest, .. } | SemanticOp::StructAlloc { dest, .. } => {
                writeln!(self.out, "  store ptr %stk{}, ptr %v{}", dest.0, dest.0).expect("fmt");
            }
            SemanticOp::GlobalAddr { dest, name, .. } => {
                writeln!(self.out, "  store ptr @{name}, ptr %v{}", dest.0).expect("fmt");
            }
            SemanticOp::FieldAddr {
                dest,
                base,
                byte_offset,
                ..
            } => {
                let bv = self.fresh();
                writeln!(self.out, "  {bv} = load ptr, ptr %v{}", base.0).expect("fmt");
                if *byte_offset == 0 {
                    writeln!(self.out, "  store ptr {bv}, ptr %v{}", dest.0).expect("fmt");
                } else {
                    let res = self.fresh();
                    writeln!(
                        self.out,
                        "  {res} = getelementptr i8, ptr {bv}, i64 {byte_offset}"
                    )
                    .expect("fmt");
                    writeln!(self.out, "  store ptr {res}, ptr %v{}", dest.0).expect("fmt");
                }
            }
            SemanticOp::PtrAdd {
                dest,
                base,
                index,
                stride_bytes,
                ..
            } => self.emit_ptr_add(*dest, *base, *index, *stride_bytes),
            SemanticOp::Load { dest, ty, addr } => self.emit_load(*dest, *ty, *addr),
            SemanticOp::Store { ty, addr, value } => self.emit_store(*ty, *addr, *value),
            SemanticOp::Call {
                dest,
                ret_ty,
                callee,
                args,
            } => self.emit_call(*dest, *ret_ty, callee, args)?,
            SemanticOp::FuncAddr { dest, name, .. } => {
                writeln!(self.out, "  store ptr @{name}, ptr %v{}", dest.0).expect("fmt");
            }
            SemanticOp::CallIndirect {
                dest,
                ret_ty,
                sig,
                callee,
                args,
            } => self.emit_call_indirect(*dest, *ret_ty, *sig, *callee, args)?,
        }
        Ok(())
    }

    fn emit_const(&mut self, dest: ValueId, ty: ScalarType, bits: u64) {
        let masked = ty.truncate_u64(bits);
        if ty.is_pointer() {
            if masked == 0 {
                writeln!(self.out, "  store ptr null, ptr %v{}", dest.0).expect("fmt");
            } else {
                writeln!(
                    self.out,
                    "  store ptr inttoptr (i64 {masked} to ptr), ptr %v{}",
                    dest.0
                )
                .expect("fmt");
            }
            return;
        }
        let lt = llvm_type(ty);
        writeln!(self.out, "  store {lt} {masked}, ptr %v{}", dest.0).expect("fmt");
    }

    fn emit_unary(&mut self, dest: ValueId, ty: ScalarType, kind: UnOp, src: ValueId) {
        let lt = llvm_type(ty);
        let s = self.fresh();
        let r = self.fresh();
        writeln!(self.out, "  {s} = load {lt}, ptr %v{}", src.0).expect("fmt");
        match kind {
            UnOp::Neg => writeln!(self.out, "  {r} = sub {lt} 0, {s}").expect("fmt"),
            UnOp::BitNot => {
                writeln!(self.out, "  {r} = xor {lt} {s}, {}", ty.mask_u64()).expect("fmt");
            }
            UnOp::BoolNot => writeln!(self.out, "  {r} = xor i1 {s}, true").expect("fmt"),
        }
        writeln!(self.out, "  store {lt} {r}, ptr %v{}", dest.0).expect("fmt");
    }

    fn emit_binary(
        &mut self,
        dest: ValueId,
        ty: ScalarType,
        kind: BinOp,
        lhs: ValueId,
        rhs: ValueId,
    ) {
        let op_ty = self.value_types.get(&lhs).copied().unwrap_or(ty);
        let ot = llvm_type(op_ty);
        let rt = llvm_type(ty);
        let lv = self.fresh();
        let rv = self.fresh();
        let res = self.fresh();
        writeln!(self.out, "  {lv} = load {ot}, ptr %v{}", lhs.0).expect("fmt");
        writeln!(self.out, "  {rv} = load {ot}, ptr %v{}", rhs.0).expect("fmt");
        match kind {
            BinOp::SDiv | BinOp::SRem | BinOp::UDiv | BinOp::URem => {
                let mut next = self.next_tmp;
                let mut fresh = || {
                    let id = next;
                    next += 1;
                    format!("%t{id}")
                };
                emit_guarded_div_rem(self.out, kind, op_ty, &ot, &lv, &rv, &res, &mut fresh);
                self.next_tmp = next;
            }
            BinOp::Shl | BinOp::LShr | BinOp::AShr => {
                let mask = op_ty.bits().saturating_sub(1);
                let masked = self.fresh();
                let mnem = shift_mnemonic(kind);
                writeln!(self.out, "  {masked} = and {ot} {rv}, {mask}").expect("fmt");
                writeln!(self.out, "  {res} = {mnem} {ot} {lv}, {masked}").expect("fmt");
            }
            other => {
                let mnem = simple_binop_mnemonic(other);
                writeln!(self.out, "  {res} = {mnem} {ot} {lv}, {rv}").expect("fmt");
            }
        }
        writeln!(self.out, "  store {rt} {res}, ptr %v{}", dest.0).expect("fmt");
    }

    fn emit_cast(
        &mut self,
        dest: ValueId,
        from: ScalarType,
        to: ScalarType,
        src: ValueId,
    ) -> Result<(), CompilerError> {
        if to == ScalarType::Bool && from.bits() > 1 {
            return Err(CompilerError::single(Diagnostic::error(
                "LLVM_AMBIGUOUS_BOOL_CAST",
                "narrowing multi-bit integer to bool is ambiguous; compare with `!= 0`",
                self.func.span.clone(),
            )));
        }
        let ft = llvm_type(from);
        let tt = llvm_type(to);
        let sv = self.fresh();
        writeln!(self.out, "  {sv} = load {ft}, ptr %v{}", src.0).expect("fmt");
        let cast_kind = match (from.is_pointer(), to.is_pointer()) {
            (true, true) => None,
            (true, false) => Some("ptrtoint"),
            (false, true) => Some("inttoptr"),
            (false, false) if from.bits() == to.bits() => None,
            (false, false) if to.bits() < from.bits() => Some("trunc"),
            (false, false) if from.is_signed() => Some("sext"),
            (false, false) => Some("zext"),
        };
        match cast_kind {
            None => writeln!(self.out, "  store {tt} {sv}, ptr %v{}", dest.0).expect("fmt"),
            Some(op_name) => {
                let res = self.fresh();
                writeln!(self.out, "  {res} = {op_name} {ft} {sv} to {tt}").expect("fmt");
                writeln!(self.out, "  store {tt} {res}, ptr %v{}", dest.0).expect("fmt");
            }
        }
        Ok(())
    }

    fn emit_select(
        &mut self,
        dest: ValueId,
        ty: ScalarType,
        cond: ValueId,
        when_true: ValueId,
        when_false: ValueId,
    ) {
        let lt = llvm_type(ty);
        let cv = self.fresh();
        let tv = self.fresh();
        let fv = self.fresh();
        let res = self.fresh();
        writeln!(self.out, "  {cv} = load i1, ptr %v{}", cond.0).expect("fmt");
        writeln!(self.out, "  {tv} = load {lt}, ptr %v{}", when_true.0).expect("fmt");
        writeln!(self.out, "  {fv} = load {lt}, ptr %v{}", when_false.0).expect("fmt");
        writeln!(self.out, "  {res} = select i1 {cv}, {lt} {tv}, {lt} {fv}").expect("fmt");
        writeln!(self.out, "  store {lt} {res}, ptr %v{}", dest.0).expect("fmt");
    }

    fn emit_ptr_add(&mut self, dest: ValueId, base: ValueId, index: ValueId, stride_bytes: u64) {
        let idx_ty = self
            .value_types
            .get(&index)
            .copied()
            .unwrap_or(ScalarType::I64);
        let it = llvm_type(idx_ty);
        let bv = self.fresh();
        let iv = self.fresh();
        writeln!(self.out, "  {bv} = load ptr, ptr %v{}", base.0).expect("fmt");
        writeln!(self.out, "  {iv} = load {it}, ptr %v{}", index.0).expect("fmt");
        let idx64 = if idx_ty.bits() == 64 {
            iv
        } else {
            let ext = self.fresh();
            let op_name = if idx_ty.bits() > 64 {
                "trunc"
            } else if idx_ty.is_signed() {
                "sext"
            } else {
                "zext"
            };
            writeln!(self.out, "  {ext} = {op_name} {it} {iv} to i64").expect("fmt");
            ext
        };
        let offset = if stride_bytes == 1 {
            idx64
        } else {
            let scaled = self.fresh();
            writeln!(self.out, "  {scaled} = mul i64 {idx64}, {stride_bytes}").expect("fmt");
            scaled
        };
        let res = self.fresh();
        writeln!(
            self.out,
            "  {res} = getelementptr i8, ptr {bv}, i64 {offset}"
        )
        .expect("fmt");
        writeln!(self.out, "  store ptr {res}, ptr %v{}", dest.0).expect("fmt");
    }

    fn emit_load(&mut self, dest: ValueId, ty: ScalarType, addr: ValueId) {
        let lt = llvm_type(ty);
        let pv = self.fresh();
        writeln!(self.out, "  {pv} = load ptr, ptr %v{}", addr.0).expect("fmt");
        self.emit_null_check(&pv);
        let res = self.fresh();
        writeln!(self.out, "  {res} = load {lt}, ptr {pv}").expect("fmt");
        writeln!(self.out, "  store {lt} {res}, ptr %v{}", dest.0).expect("fmt");
    }

    fn emit_store(&mut self, ty: ScalarType, addr: ValueId, value: ValueId) {
        let lt = llvm_type(ty);
        let pv = self.fresh();
        let vv = self.fresh();
        writeln!(self.out, "  {pv} = load ptr, ptr %v{}", addr.0).expect("fmt");
        self.emit_null_check(&pv);
        writeln!(self.out, "  {vv} = load {lt}, ptr %v{}", value.0).expect("fmt");
        writeln!(self.out, "  store {lt} {vv}, ptr {pv}").expect("fmt");
    }

    fn emit_null_check(&mut self, ptr_val: &str) {
        let mut next = self.next_tmp;
        let mut fresh = || {
            let id = next;
            next += 1;
            format!("%t{id}")
        };
        emit_null_trap(self.out, ptr_val, &mut fresh);
        self.next_tmp = next;
    }

    fn emit_call(
        &mut self,
        dest: Option<ValueId>,
        ret_ty: ScalarType,
        callee: &str,
        args: &[ValueId],
    ) -> Result<(), CompilerError> {
        let Some((param_tys, _)) = self.fn_sigs.get(callee) else {
            return Err(CompilerError::single(Diagnostic::error(
                "LLVM_UNKNOWN_CALLEE",
                format!("call to unknown function `{callee}`"),
                self.func.span.clone(),
            )));
        };
        let param_tys = param_tys.clone();
        self.emit_call_to(dest, ret_ty, &format!("@{callee}"), &param_tys, args);
        Ok(())
    }

    fn emit_call_indirect(
        &mut self,
        dest: Option<ValueId>,
        ret_ty: ScalarType,
        sig: u32,
        callee: ValueId,
        args: &[ValueId],
    ) -> Result<(), CompilerError> {
        let Some(signature) = self.signatures.get(sig as usize) else {
            return Err(CompilerError::single(Diagnostic::error(
                "LLVM_UNKNOWN_SIGNATURE",
                format!("indirect call uses unknown signature {sig}"),
                self.func.span.clone(),
            )));
        };
        let target = self.fresh();
        writeln!(self.out, "  {target} = load ptr, ptr %v{}", callee.0).expect("fmt");
        self.emit_null_check(&target);
        self.emit_call_to(dest, ret_ty, &target, &signature.params, args);
        Ok(())
    }

    fn emit_call_to(
        &mut self,
        dest: Option<ValueId>,
        ret_ty: ScalarType,
        target: &str,
        param_tys: &[ScalarType],
        args: &[ValueId],
    ) {
        let mut rendered_args = Vec::with_capacity(args.len());
        for (arg, &pty) in args.iter().zip(param_tys.iter()) {
            let pt = llvm_type(pty);
            let av = self.fresh();
            writeln!(self.out, "  {av} = load {pt}, ptr %v{}", arg.0).expect("fmt");
            rendered_args.push(format!("{pt} {av}"));
        }
        let rt = llvm_type(ret_ty);
        if let Some(dest) = dest {
            let res = self.fresh();
            writeln!(
                self.out,
                "  {res} = call {rt} {target}({})",
                rendered_args.join(", ")
            )
            .expect("fmt");
            writeln!(self.out, "  store {rt} {res}, ptr %v{}", dest.0).expect("fmt");
        } else {
            writeln!(
                self.out,
                "  call void {target}({})",
                rendered_args.join(", ")
            )
            .expect("fmt");
        }
    }

    fn emit_terminator(&mut self, terminator: &SemanticTerminator) {
        match terminator {
            SemanticTerminator::Jump { target } => {
                writeln!(self.out, "  br label %bb{}", target.0).expect("fmt");
            }
            SemanticTerminator::Branch {
                cond,
                then_block,
                else_block,
            } => {
                let cv = self.fresh();
                writeln!(self.out, "  {cv} = load i1, ptr %v{}", cond.0).expect("fmt");
                writeln!(
                    self.out,
                    "  br i1 {cv}, label %bb{}, label %bb{}",
                    then_block.0, else_block.0
                )
                .expect("fmt");
            }
            SemanticTerminator::Return { value: Some(val) } => {
                let rt = llvm_type(self.func.return_type);
                let rv = self.fresh();
                writeln!(self.out, "  {rv} = load {rt}, ptr %v{}", val.0).expect("fmt");
                writeln!(self.out, "  ret {rt} {rv}").expect("fmt");
            }
            SemanticTerminator::Return { value: None } => {
                writeln!(self.out, "  ret void").expect("fmt");
            }
        }
    }
}

fn shift_mnemonic(kind: BinOp) -> &'static str {
    match kind {
        BinOp::Shl => "shl",
        BinOp::LShr => "lshr",
        BinOp::AShr => "ashr",
        _ => unreachable!(),
    }
}

fn simple_binop_mnemonic(kind: BinOp) -> &'static str {
    match kind {
        BinOp::Add => "add",
        BinOp::Sub => "sub",
        BinOp::Mul => "mul",
        BinOp::And => "and",
        BinOp::Or => "or",
        BinOp::Xor => "xor",
        BinOp::Eq => "icmp eq",
        BinOp::Ne => "icmp ne",
        BinOp::SLt => "icmp slt",
        BinOp::ULt => "icmp ult",
        BinOp::SLe => "icmp sle",
        BinOp::ULe => "icmp ule",
        _ => unreachable!(),
    }
}

fn emit_function(
    out: &mut String,
    func: &SemanticFunction,
    module: &SemanticModule,
    fn_sigs: &BTreeMap<&str, (Vec<ScalarType>, ScalarType)>,
) -> Result<(), CompilerError> {
    let ret_ty = llvm_type(func.return_type);
    write!(out, "define {ret_ty} @{}(", func.name).expect("fmt");
    for (idx, param) in func.params.iter().enumerate() {
        if idx > 0 {
            write!(out, ", ").expect("fmt");
        }
        write!(out, "{} %p{}", llvm_type(param.ty), idx).expect("fmt");
    }
    writeln!(out, ") {{").expect("fmt");

    // Collect every ValueId type so every mutable slot gets an entry alloca.
    // `clang`/`opt -O2` promotes these directly to SSA via mem2reg.
    let mut value_types: BTreeMap<ValueId, ScalarType> = BTreeMap::new();
    for param in &func.params {
        value_types.insert(param.value, param.ty);
    }
    for block in &func.blocks {
        for op in &block.ops {
            if let Some((dest, ty)) = op.dest() {
                value_types.entry(dest).or_insert(ty);
            }
        }
    }

    let mut emitter = FnEmitter {
        out,
        func,
        structs: &module.structs,
        fn_sigs,
        signatures: &module.signatures,
        value_types,
        next_tmp: 0,
    };
    emitter.emit_entry_setup();
    for block in &func.blocks {
        writeln!(emitter.out, "\nbb{}:", block.id.0).expect("fmt");
        for op in &block.ops {
            emitter.emit_op(op)?;
        }
        emitter.emit_terminator(&block.terminator);
    }
    writeln!(emitter.out, "}}").expect("fmt");
    Ok(())
}

fn module_needs_trap(module: &SemanticModule) -> bool {
    module.functions.iter().any(|func| {
        func.blocks.iter().any(|block| {
            block.ops.iter().any(|op| {
                matches!(
                    op,
                    SemanticOp::Binary {
                        kind: BinOp::SDiv | BinOp::UDiv | BinOp::SRem | BinOp::URem,
                        ..
                    } | SemanticOp::Load { .. }
                        | SemanticOp::Store { .. }
                        | SemanticOp::CallIndirect { .. }
                )
            })
        })
    })
}

fn emit_null_trap(out: &mut String, ptr_val: &str, fresh: &mut impl FnMut() -> String) {
    let is_null = fresh();
    let tag = fresh().trim_start_matches('%').to_string();
    let trap_lbl = format!("null_trap_{tag}");
    let ok_lbl = format!("null_ok_{tag}");
    writeln!(out, "  {is_null} = icmp eq ptr {ptr_val}, null").expect("fmt");
    writeln!(out, "  br i1 {is_null}, label %{trap_lbl}, label %{ok_lbl}").expect("fmt");
    writeln!(out, "{trap_lbl}:").expect("fmt");
    writeln!(out, "  call void @llvm.trap()").expect("fmt");
    writeln!(out, "  unreachable").expect("fmt");
    writeln!(out, "{ok_lbl}:").expect("fmt");
}

#[allow(clippy::too_many_arguments)]
fn emit_guarded_div_rem(
    out: &mut String,
    kind: BinOp,
    op_ty: ScalarType,
    ot: &str,
    lv: &str,
    rv: &str,
    res: &str,
    fresh: &mut impl FnMut() -> String,
) {
    let is_zero = fresh();
    writeln!(out, "  {is_zero} = icmp eq {ot} {rv}, 0").expect("fmt");
    let bad = match kind {
        BinOp::SDiv | BinOp::SRem => {
            let bits = op_ty.bits().max(1);
            let min_val = 1u64 << (bits - 1);
            let neg_one = op_ty.mask_u64();
            let is_min = fresh();
            let is_neg_one = fresh();
            let is_ovf = fresh();
            let bad = fresh();
            writeln!(out, "  {is_min} = icmp eq {ot} {lv}, {min_val}").expect("fmt");
            writeln!(out, "  {is_neg_one} = icmp eq {ot} {rv}, {neg_one}").expect("fmt");
            writeln!(out, "  {is_ovf} = and i1 {is_min}, {is_neg_one}").expect("fmt");
            writeln!(out, "  {bad} = or i1 {is_zero}, {is_ovf}").expect("fmt");
            bad
        }
        _ => is_zero,
    };
    let tag = fresh().trim_start_matches('%').to_string();
    let trap_lbl = format!("div_trap_{tag}");
    let ok_lbl = format!("div_ok_{tag}");
    writeln!(out, "  br i1 {bad}, label %{trap_lbl}, label %{ok_lbl}").expect("fmt");
    writeln!(out, "{trap_lbl}:").expect("fmt");
    writeln!(out, "  call void @llvm.trap()").expect("fmt");
    writeln!(out, "  unreachable").expect("fmt");
    writeln!(out, "{ok_lbl}:").expect("fmt");
    let mnem = match kind {
        BinOp::SDiv => "sdiv",
        BinOp::UDiv => "udiv",
        BinOp::SRem => "srem",
        BinOp::URem => "urem",
        _ => unreachable!(),
    };
    writeln!(out, "  {res} = {mnem} {ot} {lv}, {rv}").expect("fmt");
}

fn llvm_type(ty: ScalarType) -> String {
    match ty {
        ScalarType::Void => "void".to_string(),
        ScalarType::Bool => "i1".to_string(),
        ScalarType::Int { bits, .. } => format!("i{bits}"),
        ScalarType::Ptr { .. } => "ptr".to_string(),
    }
}

/// Locate an optional external `clang` executable (prefers `PATH`, then
/// common Homebrew LLVM install locations).
pub fn find_clang() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("FISSION_CLANG") {
        let p = PathBuf::from(path);
        if p.is_file() {
            return Some(p);
        }
    }
    if Command::new("clang")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        return Some(PathBuf::from("clang"));
    }
    for candidate in [
        "/opt/homebrew/opt/llvm/bin/clang",
        "/usr/local/opt/llvm/bin/clang",
    ] {
        let path = PathBuf::from(candidate);
        if path.is_file() {
            return Some(path);
        }
    }
    None
}

/// Compile emitted LLVM IR text to a relocatable object file using an
/// external `clang` invocation.
pub fn compile_ir_text_to_object(
    module_name: &str,
    ir_text: &str,
    options: &CodegenOptions,
) -> Result<Vec<u8>, CompilerError> {
    let clang = find_clang().ok_or_else(|| {
        CompilerError::single(Diagnostic::error(
            "LLVM_TOOL_NOT_FOUND",
            "external `clang` not found; install LLVM or set FISSION_CLANG to emit object files",
            Span::synthetic(module_name),
        ))
    })?;
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!("fission-llvm-{}-{stamp}", std::process::id()));
    std::fs::create_dir_all(&dir).map_err(|err| {
        CompilerError::single(Diagnostic::error(
            "LLVM_IO",
            format!("cannot create temp dir: {err}"),
            Span::synthetic(module_name),
        ))
    })?;
    let ll_path = dir.join("module.ll");
    let obj_path = dir.join("module.o");
    std::fs::write(&ll_path, ir_text).map_err(|err| {
        CompilerError::single(Diagnostic::error(
            "LLVM_IO",
            format!("cannot write temporary IR file: {err}"),
            Span::synthetic(module_name),
        ))
    })?;

    let opt_flag = match options.optimization {
        OptLevel::O0 => "-O0",
        OptLevel::O1 => "-O1",
        OptLevel::O2 => "-O2",
        OptLevel::O3 => "-O3",
    };
    let mut cmd = Command::new(clang);
    cmd.arg("-x")
        .arg("ir")
        .arg("-c")
        .arg(opt_flag)
        .arg("-Wno-override-module");
    if !options.target.is_empty() && options.target != "pcode-virtual" {
        cmd.arg("-target").arg(&options.target);
    }
    cmd.arg(&ll_path).arg("-o").arg(&obj_path);

    let output = cmd.output().map_err(|err| {
        let _ = std::fs::remove_dir_all(&dir);
        CompilerError::single(Diagnostic::error(
            "LLVM_EXEC_FAILED",
            format!("failed to execute clang: {err}"),
            Span::synthetic(module_name),
        ))
    })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let _ = std::fs::remove_dir_all(&dir);
        return Err(CompilerError::single(Diagnostic::error(
            "LLVM_COMPILE_FAILED",
            format!("clang rejected emitted LLVM IR: {stderr}"),
            Span::synthetic(module_name),
        )));
    }
    let bytes = std::fs::read(&obj_path).map_err(|err| {
        let _ = std::fs::remove_dir_all(&dir);
        CompilerError::single(Diagnostic::error(
            "LLVM_IO",
            format!("cannot read compiled object file: {err}"),
            Span::synthetic(module_name),
        ))
    })?;
    let _ = std::fs::remove_dir_all(&dir);
    Ok(bytes)
}
