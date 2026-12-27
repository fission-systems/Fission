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
    BinOp, IntegerModel, ScalarType, SemanticFunction, SemanticModule, SemanticOp,
    SemanticTerminator, UnOp, ValueId,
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
        emit_function(&mut out, func, &fn_sigs)?;
    }

    Ok(out)
}

fn emit_function(
    out: &mut String,
    func: &SemanticFunction,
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

    writeln!(out, "entry_setup:").expect("fmt");
    for (&val_id, &ty) in &value_types {
        if ty == ScalarType::Void {
            continue;
        }
        writeln!(out, "  %v{} = alloca {}", val_id.0, llvm_type(ty)).expect("fmt");
    }
    // Hoist StackAlloc backing buffers into entry_setup so allocations inside
    // loops never grow the stack frame dynamically.
    for block in &func.blocks {
        for op in &block.ops {
            if let SemanticOp::StackAlloc {
                dest,
                elem_ty,
                count,
                ..
            } = op
            {
                let et = llvm_type(*elem_ty);
                if *count == 1 {
                    writeln!(out, "  %stk{} = alloca {et}", dest.0).expect("fmt");
                } else {
                    writeln!(out, "  %stk{} = alloca [{count} x {et}]", dest.0).expect("fmt");
                }
            }
        }
    }
    for (idx, param) in func.params.iter().enumerate() {
        let ty = llvm_type(param.ty);
        writeln!(out, "  store {ty} %p{idx}, ptr %v{}", param.value.0).expect("fmt");
    }
    writeln!(out, "  br label %bb{}", func.entry.0).expect("fmt");

    let mut next_tmp = 0usize;
    let mut fresh = || {
        let id = next_tmp;
        next_tmp += 1;
        format!("%t{id}")
    };

    for block in &func.blocks {
        writeln!(out, "\nbb{}:", block.id.0).expect("fmt");
        for op in &block.ops {
            match op {
                SemanticOp::Const { dest, ty, bits } => {
                    let lt = llvm_type(*ty);
                    let masked = ty.truncate_u64(*bits);
                    if ty.is_pointer() {
                        if masked == 0 {
                            writeln!(out, "  store ptr null, ptr %v{}", dest.0).expect("fmt");
                        } else {
                            writeln!(
                                out,
                                "  store ptr inttoptr (i64 {masked} to ptr), ptr %v{}",
                                dest.0
                            )
                            .expect("fmt");
                        }
                    } else {
                        writeln!(out, "  store {lt} {masked}, ptr %v{}", dest.0).expect("fmt");
                    }
                }
                SemanticOp::Copy { dest, ty, src } => {
                    let lt = llvm_type(*ty);
                    let tmp = fresh();
                    writeln!(out, "  {tmp} = load {lt}, ptr %v{}", src.0).expect("fmt");
                    writeln!(out, "  store {lt} {tmp}, ptr %v{}", dest.0).expect("fmt");
                }
                SemanticOp::Unary {
                    dest,
                    ty,
                    kind,
                    src,
                } => {
                    let lt = llvm_type(*ty);
                    let s = fresh();
                    let r = fresh();
                    writeln!(out, "  {s} = load {lt}, ptr %v{}", src.0).expect("fmt");
                    match kind {
                        UnOp::Neg => {
                            writeln!(out, "  {r} = sub {lt} 0, {s}").expect("fmt");
                        }
                        UnOp::BitNot => {
                            let all_ones = ty.mask_u64();
                            writeln!(out, "  {r} = xor {lt} {s}, {all_ones}").expect("fmt");
                        }
                        UnOp::BoolNot => {
                            writeln!(out, "  {r} = xor i1 {s}, true").expect("fmt");
                        }
                    }
                    writeln!(out, "  store {lt} {r}, ptr %v{}", dest.0).expect("fmt");
                }
                SemanticOp::Binary {
                    dest,
                    ty,
                    kind,
                    lhs,
                    rhs,
                } => {
                    let op_ty = value_types.get(lhs).copied().unwrap_or(*ty);
                    let ot = llvm_type(op_ty);
                    let rt = llvm_type(*ty);
                    let lv = fresh();
                    let rv = fresh();
                    let res = fresh();
                    writeln!(out, "  {lv} = load {ot}, ptr %v{}", lhs.0).expect("fmt");
                    writeln!(out, "  {rv} = load {ot}, ptr %v{}", rhs.0).expect("fmt");
                    match kind {
                        BinOp::Add => writeln!(out, "  {res} = add {ot} {lv}, {rv}").expect("fmt"),
                        BinOp::Sub => writeln!(out, "  {res} = sub {ot} {lv}, {rv}").expect("fmt"),
                        BinOp::Mul => writeln!(out, "  {res} = mul {ot} {lv}, {rv}").expect("fmt"),
                        BinOp::SDiv | BinOp::SRem | BinOp::UDiv | BinOp::URem => {
                            emit_guarded_div_rem(
                                out, *kind, op_ty, &ot, &lv, &rv, &res, &mut fresh,
                            );
                        }
                        BinOp::And => writeln!(out, "  {res} = and {ot} {lv}, {rv}").expect("fmt"),
                        BinOp::Or => writeln!(out, "  {res} = or {ot} {lv}, {rv}").expect("fmt"),
                        BinOp::Xor => writeln!(out, "  {res} = xor {ot} {lv}, {rv}").expect("fmt"),
                        BinOp::Shl | BinOp::LShr | BinOp::AShr => {
                            let mask = op_ty.bits().saturating_sub(1);
                            let masked = fresh();
                            let mnem = match kind {
                                BinOp::Shl => "shl",
                                BinOp::LShr => "lshr",
                                BinOp::AShr => "ashr",
                                _ => unreachable!(),
                            };
                            writeln!(out, "  {masked} = and {ot} {rv}, {mask}").expect("fmt");
                            writeln!(out, "  {res} = {mnem} {ot} {lv}, {masked}").expect("fmt");
                        }
                        BinOp::Eq => {
                            writeln!(out, "  {res} = icmp eq {ot} {lv}, {rv}").expect("fmt")
                        }
                        BinOp::Ne => {
                            writeln!(out, "  {res} = icmp ne {ot} {lv}, {rv}").expect("fmt")
                        }
                        BinOp::SLt => {
                            writeln!(out, "  {res} = icmp slt {ot} {lv}, {rv}").expect("fmt")
                        }
                        BinOp::ULt => {
                            writeln!(out, "  {res} = icmp ult {ot} {lv}, {rv}").expect("fmt")
                        }
                        BinOp::SLe => {
                            writeln!(out, "  {res} = icmp sle {ot} {lv}, {rv}").expect("fmt")
                        }
                        BinOp::ULe => {
                            writeln!(out, "  {res} = icmp ule {ot} {lv}, {rv}").expect("fmt")
                        }
                    }
                    writeln!(out, "  store {rt} {res}, ptr %v{}", dest.0).expect("fmt");
                }
                SemanticOp::Cast {
                    dest,
                    from,
                    to,
                    src,
                } => {
                    if *to == ScalarType::Bool && from.bits() > 1 {
                        return Err(CompilerError::single(Diagnostic::error(
                            "LLVM_AMBIGUOUS_BOOL_CAST",
                            "narrowing multi-bit integer to bool is ambiguous; compare with `!= 0`",
                            func.span.clone(),
                        )));
                    }
                    let ft = llvm_type(*from);
                    let tt = llvm_type(*to);
                    let sv = fresh();
                    writeln!(out, "  {sv} = load {ft}, ptr %v{}", src.0).expect("fmt");
                    if from.is_pointer() && to.is_pointer() {
                        writeln!(out, "  store ptr {sv}, ptr %v{}", dest.0).expect("fmt");
                    } else if from.is_pointer() && to.is_integer() {
                        let res = fresh();
                        writeln!(out, "  {res} = ptrtoint ptr {sv} to {tt}").expect("fmt");
                        writeln!(out, "  store {tt} {res}, ptr %v{}", dest.0).expect("fmt");
                    } else if from.is_integer() && to.is_pointer() {
                        let res = fresh();
                        writeln!(out, "  {res} = inttoptr {ft} {sv} to ptr").expect("fmt");
                        writeln!(out, "  store ptr {res}, ptr %v{}", dest.0).expect("fmt");
                    } else if from.bits() == to.bits() {
                        writeln!(out, "  store {tt} {sv}, ptr %v{}", dest.0).expect("fmt");
                    } else {
                        let res = fresh();
                        let op_name = if to.bits() < from.bits() {
                            "trunc"
                        } else if from.is_signed() {
                            "sext"
                        } else {
                            "zext"
                        };
                        writeln!(out, "  {res} = {op_name} {ft} {sv} to {tt}").expect("fmt");
                        writeln!(out, "  store {tt} {res}, ptr %v{}", dest.0).expect("fmt");
                    }
                }
                SemanticOp::Select {
                    dest,
                    ty,
                    cond,
                    when_true,
                    when_false,
                } => {
                    let lt = llvm_type(*ty);
                    let cv = fresh();
                    let tv = fresh();
                    let fv = fresh();
                    let res = fresh();
                    writeln!(out, "  {cv} = load i1, ptr %v{}", cond.0).expect("fmt");
                    writeln!(out, "  {tv} = load {lt}, ptr %v{}", when_true.0).expect("fmt");
                    writeln!(out, "  {fv} = load {lt}, ptr %v{}", when_false.0).expect("fmt");
                    writeln!(out, "  {res} = select i1 {cv}, {lt} {tv}, {lt} {fv}").expect("fmt");
                    writeln!(out, "  store {lt} {res}, ptr %v{}", dest.0).expect("fmt");
                }
                SemanticOp::StackAlloc { dest, .. } => {
                    writeln!(out, "  store ptr %stk{}, ptr %v{}", dest.0, dest.0).expect("fmt");
                }
                SemanticOp::PtrAdd {
                    dest,
                    base,
                    index,
                    stride_bytes,
                    ..
                } => {
                    let idx_ty = value_types.get(index).copied().unwrap_or(ScalarType::I64);
                    let it = llvm_type(idx_ty);
                    let bv = fresh();
                    let iv = fresh();
                    writeln!(out, "  {bv} = load ptr, ptr %v{}", base.0).expect("fmt");
                    writeln!(out, "  {iv} = load {it}, ptr %v{}", index.0).expect("fmt");
                    let idx64 = if idx_ty.bits() == 64 {
                        iv
                    } else {
                        let ext = fresh();
                        let op_name = if idx_ty.bits() > 64 {
                            "trunc"
                        } else if idx_ty.is_signed() {
                            "sext"
                        } else {
                            "zext"
                        };
                        writeln!(out, "  {ext} = {op_name} {it} {iv} to i64").expect("fmt");
                        ext
                    };
                    let offset = if *stride_bytes == 1 {
                        idx64
                    } else {
                        let scaled = fresh();
                        writeln!(out, "  {scaled} = mul i64 {idx64}, {stride_bytes}").expect("fmt");
                        scaled
                    };
                    let res = fresh();
                    writeln!(out, "  {res} = getelementptr i8, ptr {bv}, i64 {offset}")
                        .expect("fmt");
                    writeln!(out, "  store ptr {res}, ptr %v{}", dest.0).expect("fmt");
                }
                SemanticOp::Load { dest, ty, addr } => {
                    let lt = llvm_type(*ty);
                    let pv = fresh();
                    writeln!(out, "  {pv} = load ptr, ptr %v{}", addr.0).expect("fmt");
                    emit_null_trap(out, &pv, &mut fresh);
                    let res = fresh();
                    writeln!(out, "  {res} = load {lt}, ptr {pv}").expect("fmt");
                    writeln!(out, "  store {lt} {res}, ptr %v{}", dest.0).expect("fmt");
                }
                SemanticOp::Store { ty, addr, value } => {
                    let lt = llvm_type(*ty);
                    let pv = fresh();
                    let vv = fresh();
                    writeln!(out, "  {pv} = load ptr, ptr %v{}", addr.0).expect("fmt");
                    emit_null_trap(out, &pv, &mut fresh);
                    writeln!(out, "  {vv} = load {lt}, ptr %v{}", value.0).expect("fmt");
                    writeln!(out, "  store {lt} {vv}, ptr {pv}").expect("fmt");
                }
                SemanticOp::Call {
                    dest,
                    ret_ty,
                    callee,
                    args,
                } => {
                    let Some((param_tys, _)) = fn_sigs.get(callee.as_str()) else {
                        return Err(CompilerError::single(Diagnostic::error(
                            "LLVM_UNKNOWN_CALLEE",
                            format!("call to unknown function `{callee}`"),
                            func.span.clone(),
                        )));
                    };
                    let mut rendered_args = Vec::with_capacity(args.len());
                    for (arg, &pty) in args.iter().zip(param_tys.iter()) {
                        let pt = llvm_type(pty);
                        let av = fresh();
                        writeln!(out, "  {av} = load {pt}, ptr %v{}", arg.0).expect("fmt");
                        rendered_args.push(format!("{pt} {av}"));
                    }
                    let rt = llvm_type(*ret_ty);
                    if let Some(dest) = dest {
                        let res = fresh();
                        writeln!(
                            out,
                            "  {res} = call {rt} @{callee}({})",
                            rendered_args.join(", ")
                        )
                        .expect("fmt");
                        writeln!(out, "  store {rt} {res}, ptr %v{}", dest.0).expect("fmt");
                    } else {
                        writeln!(out, "  call void @{callee}({})", rendered_args.join(", "))
                            .expect("fmt");
                    }
                }
            }
        }
        match &block.terminator {
            SemanticTerminator::Jump { target } => {
                writeln!(out, "  br label %bb{}", target.0).expect("fmt");
            }
            SemanticTerminator::Branch {
                cond,
                then_block,
                else_block,
            } => {
                let cv = fresh();
                writeln!(out, "  {cv} = load i1, ptr %v{}", cond.0).expect("fmt");
                writeln!(
                    out,
                    "  br i1 {cv}, label %bb{}, label %bb{}",
                    then_block.0, else_block.0
                )
                .expect("fmt");
            }
            SemanticTerminator::Return { value } => match value {
                Some(val) => {
                    let rt = llvm_type(func.return_type);
                    let rv = fresh();
                    writeln!(out, "  {rv} = load {rt}, ptr %v{}", val.0).expect("fmt");
                    writeln!(out, "  ret {rt} {rv}").expect("fmt");
                }
                None => {
                    writeln!(out, "  ret void").expect("fmt");
                }
            },
        }
    }

    writeln!(out, "}}").expect("fmt");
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
