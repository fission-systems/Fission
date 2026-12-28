//! `fission_cli compile`: Fission-owned compiler pipeline (COMP-01/COMP-02).
//!
//! Parses a strict minimal-C scalar subset into L2 `SemanticModule`, lowers to
//! L1 `PcodeFunction` (`--emit pcode`) or opaque-pointer LLVM IR text
//! (`--emit llvm-ir`) / object file via optional external `clang` (`--emit object`),
//! or a RV64I/AArch64 ELF object from Fission's own code generator
//! (`--backend native --target riscv64|aarch64`), runs functions on the P-code
//! interpreter (`--run FN`), and checks V3 BV equivalence against another
//! source file (`--verify-against OTHER.c`).

use std::io::Write;
use std::path::Path;

use anyhow::{Context, Result, anyhow};
use fission_compiler::{
    ArtifactKind, CodegenBackend, Compiler, DEFAULT_STEP_BUDGET, ExecOutcome, InterpreterBackend,
    LlvmIrBackend, NativeBackend, OptLevel, SemanticContract, SolverCheckReport, compile_c_to_ir,
    execute_pcode, prove_equivalent_functions,
};
use serde::Serialize;

use crate::cli::args::CompileArgs;

#[derive(Debug, Serialize)]
struct CompileJsonReport {
    schema: &'static str,
    source: String,
    backend: &'static str,
    emit: &'static str,
    target: String,
    opt: &'static str,
    functions: Vec<String>,
    verification_level: String,
    verification_note: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    output_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    artifact_text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    artifact_bytes: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    run_result: Option<ExecOutcome>,
    #[serde(skip_serializing_if = "Option::is_none")]
    equivalence: Option<SolverCheckReport>,
}

pub(crate) fn run(args: &CompileArgs) -> Result<()> {
    let source = std::fs::read_to_string(&args.source)
        .with_context(|| format!("cannot read source file {}", args.source.display()))?;
    let file_label = args.source.to_string_lossy().into_owned();

    let opt = parse_opt(&args.opt)?;
    let (backend_name, emit_kind, emit_label) = resolve_backend_and_emit(args)?;
    let target = args
        .target
        .clone()
        .unwrap_or_else(|| "pcode-virtual".to_string());

    let compiler = Compiler::new()
        .contract(SemanticContract::default())
        .target(&target)
        .optimization(opt)
        .emit(emit_kind);

    let backend_box: Box<dyn CodegenBackend> = match backend_name {
        "interpreter" => Box::new(InterpreterBackend),
        "llvm" => Box::new(LlvmIrBackend),
        "native" => Box::new(NativeBackend),
        other => {
            anyhow::bail!("unknown --backend `{other}` (expected interpreter, llvm or native)")
        }
    };

    let compiled = compiler
        .compile_c(&file_label, &source, backend_box.as_ref())
        .map_err(|err| anyhow!("{err}"))?;

    let functions: Vec<String> = compiled
        .semantic
        .functions
        .iter()
        .map(|f| f.name.clone())
        .collect();

    let run_result = if let Some(fn_name) = &args.run_fn {
        let exec_args: Vec<i64> = args.run_args.iter().map(|&v| v as i64).collect();
        Some(execute_pcode(
            &compiled.pcode,
            fn_name,
            &exec_args,
            DEFAULT_STEP_BUDGET,
        ))
    } else {
        None
    };

    let equivalence = if let Some(other_path) = &args.verify_against {
        let other_src = std::fs::read_to_string(other_path)
            .with_context(|| format!("cannot read --verify-against {}", other_path.display()))?;
        let other_label = other_path.to_string_lossy().into_owned();
        let other_ir = compile_c_to_ir(&other_label, &other_src, SemanticContract::default())
            .map_err(|err| anyhow!("{err}"))?;
        let fn_name = args
            .verify_fn
            .as_deref()
            .or_else(|| compiled.semantic.functions.first().map(|f| f.name.as_str()))
            .ok_or_else(|| anyhow!("no function to verify in {}", args.source.display()))?;
        let lhs = compiled
            .semantic
            .functions
            .iter()
            .find(|f| f.name == fn_name)
            .ok_or_else(|| {
                anyhow!(
                    "function `{fn_name}` not found in {}",
                    args.source.display()
                )
            })?;
        let rhs = other_ir
            .functions
            .iter()
            .find(|f| f.name == fn_name)
            .or_else(|| {
                if args.verify_fn.is_none() && other_ir.functions.len() == 1 {
                    other_ir.functions.first()
                } else {
                    None
                }
            })
            .ok_or_else(|| anyhow!("function `{fn_name}` not found in {}", other_path.display()))?;
        Some(prove_equivalent_functions(lhs, rhs))
    } else {
        None
    };

    let mut output_path = None;
    if let Some(path) = &args.output {
        write_artifact(path, &compiled.artifact.bytes)?;
        output_path = Some(path.to_string_lossy().into_owned());
    }

    if args.json {
        let artifact_text = if args.output.is_none() && emit_kind != ArtifactKind::ObjectFile {
            Some(String::from_utf8_lossy(&compiled.artifact.bytes).into_owned())
        } else {
            None
        };
        let report = CompileJsonReport {
            schema: "fission.compile.v1",
            source: file_label,
            backend: compiled.artifact.backend,
            emit: emit_label,
            target,
            opt: opt_label(opt),
            functions,
            verification_level: format!("{:?}", compiled.artifact.evidence.level),
            verification_note: compiled.artifact.evidence.note,
            output_path,
            artifact_text,
            artifact_bytes: Some(compiled.artifact.bytes.len()),
            run_result,
            equivalence,
        };
        let mut text = serde_json::to_string_pretty(&report)?;
        text.push('\n');
        let mut stdout = std::io::stdout().lock();
        stdout.write_all(text.as_bytes())?;
        return Ok(());
    }

    let mut stdout = std::io::stdout().lock();
    if let Some(path) = output_path {
        writeln!(
            stdout,
            "compiled {} ({} function(s), backend={}, emit={}) -> {path} ({} bytes)",
            file_label,
            functions.len(),
            compiled.artifact.backend,
            emit_label,
            compiled.artifact.bytes.len()
        )?;
    } else if args.run_fn.is_none() && args.verify_against.is_none() {
        if emit_kind == ArtifactKind::ObjectFile {
            writeln!(
                stdout,
                "compiled {} to {} object bytes (pass -o FILE to write)",
                file_label,
                compiled.artifact.bytes.len()
            )?;
        } else {
            stdout.write_all(&compiled.artifact.bytes)?;
            if !compiled.artifact.bytes.ends_with(b"\n") {
                stdout.write_all(b"\n")?;
            }
        }
    }
    if let Some(result) = run_result {
        writeln!(
            stdout,
            "run {}: {:?}",
            args.run_fn.as_deref().unwrap_or("?"),
            result
        )?;
    }
    if let Some(eq) = equivalence {
        writeln!(
            stdout,
            "v3 ({}): {:?}{}",
            eq.method,
            eq.verdict,
            eq.reason
                .as_deref()
                .map_or_else(String::new, |r| format!(" ({r})"))
        )?;
        if !eq.counterexample.is_empty() {
            writeln!(stdout, "counterexample: {:?}", eq.counterexample)?;
        }
    }
    Ok(())
}

fn parse_opt(text: &str) -> Result<OptLevel> {
    match text
        .trim()
        .trim_start_matches('-')
        .to_ascii_uppercase()
        .as_str()
    {
        "O0" | "0" => Ok(OptLevel::O0),
        "O1" | "1" => Ok(OptLevel::O1),
        "O2" | "2" => Ok(OptLevel::O2),
        "O3" | "3" => Ok(OptLevel::O3),
        other => Err(anyhow!(
            "unknown optimization level `{other}` (expected O0..O3)"
        )),
    }
}

fn opt_label(opt: OptLevel) -> &'static str {
    match opt {
        OptLevel::O0 => "O0",
        OptLevel::O1 => "O1",
        OptLevel::O2 => "O2",
        OptLevel::O3 => "O3",
    }
}

fn resolve_backend_and_emit(
    args: &CompileArgs,
) -> Result<(&'static str, ArtifactKind, &'static str)> {
    let emit_raw = args.emit.as_deref().map(str::to_ascii_lowercase);
    let backend_raw = args.backend.as_deref().map(str::to_ascii_lowercase);
    match (backend_raw.as_deref(), emit_raw.as_deref()) {
        (Some("llvm"), None) | (_, Some("llvm-ir" | "llvm")) => {
            Ok(("llvm", ArtifactKind::LlvmIr, "llvm-ir"))
        }
        (Some("native"), None | Some("object" | "obj")) => {
            Ok(("native", ArtifactKind::ObjectFile, "object"))
        }
        (_, Some("object" | "obj")) => Ok(("llvm", ArtifactKind::ObjectFile, "object")),
        (Some("interpreter") | None, Some("pcode") | None) => {
            Ok(("interpreter", ArtifactKind::PcodeJson, "pcode"))
        }
        (Some(other), _) => Err(anyhow!(
            "unknown --backend `{other}` (expected interpreter, llvm or native)"
        )),
        (_, Some(other)) => Err(anyhow!(
            "unknown --emit `{other}` (expected pcode, llvm-ir or object)"
        )),
    }
}

fn write_artifact(path: &Path, bytes: &[u8]) -> Result<()> {
    std::fs::write(path, bytes).with_context(|| format!("cannot write {}", path.display()))
}
