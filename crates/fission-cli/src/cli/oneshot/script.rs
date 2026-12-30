//! Rhai `script check` / `script run` commands.

use crate::cli::args::{ScriptCmd, ScriptInvocation};
use anyhow::{Context, Result};
use fission_loader::loader::LoadedBinary;
use fission_script::{ScriptLimits, ScriptRunStatus};
use std::fs;

pub fn execute_script(invocation: ScriptInvocation) -> Result<()> {
    match invocation.cmd {
        ScriptCmd::Check { script } => {
            anyhow::ensure!(
                script.exists(),
                "script path does not exist: {}",
                script.display()
            );
            let source = fs::read_to_string(&script)
                .map_err(crate::cli::contract::mark_input_read_error)
                .with_context(|| format!("failed to read script `{}`", script.display()))?;
            fission_script::check_script(&source).map_err(|e| anyhow::anyhow!(e.to_string()))?;
            if invocation.verbose {
                eprintln!(
                    "[ok] Rhai script `{}` passes compile check",
                    script.display()
                );
            }
            Ok(())
        }
        ScriptCmd::Run {
            binary,
            script,
            json,
            emulator,
            relations,
            record_interval,
            timeout_ms,
            max_ops,
            max_output_bytes,
            max_findings,
        } => {
            anyhow::ensure!(
                binary.exists(),
                "binary path does not exist: {}",
                binary.display()
            );
            anyhow::ensure!(
                script.exists(),
                "script path does not exist: {}",
                script.display()
            );

            if invocation.verbose {
                eprintln!(
                    "[*] Running script `{}` on {}",
                    script.display(),
                    binary.display()
                );
            }

            crate::cli::unpack::refuse_model_file(&binary)?;
            let binary_data = fs::read(&binary)
                .map_err(crate::cli::contract::mark_input_read_error)
                .with_context(|| format!("failed to read binary `{}`", binary.display()))?;

            let (binary_data, unpacked_from) =
                crate::cli::unpack::unpack_for_analysis(binary_data, &binary);
            crate::cli::unpack::require_runtime_resources()?;
            let mut loaded_raw =
                LoadedBinary::from_bytes(binary_data, binary.to_string_lossy().to_string())
                    .with_context(|| format!("failed to parse binary `{}`", binary.display()))?;
            loaded_raw.unpacked_from = unpacked_from.map(std::sync::Arc::new);

            let loaded = fission_script::prepare_binary_for_script(loaded_raw);

            let source = fs::read_to_string(&script)
                .map_err(crate::cli::contract::mark_input_read_error)
                .with_context(|| format!("failed to read script `{}`", script.display()))?;

            // A script that drives a machine runs the program, which takes
            // much longer than reading its inventory -- the default budget is
            // half a second and an emulated run blows through it.
            let mut limits = ScriptLimits::default();
            if emulator {
                limits.max_runtime_ms = 30_000;
                limits.max_operations = 100_000_000;
            }
            if let Some(ms) = timeout_ms {
                limits.max_runtime_ms = ms;
            }
            if let Some(ops) = max_ops {
                limits.max_operations = ops;
            }
            if let Some(bytes) = max_output_bytes {
                limits.max_output_bytes = bytes;
            }
            if let Some(findings) = max_findings {
                limits.max_findings = findings;
            }

            let result = fission_script::run_script_with(
                &loaded,
                &source,
                &script.display().to_string(),
                limits,
                fission_script::ScriptOptions {
                    machine: emulator,
                    record_interval,
                    static_relations: relations,
                },
            );

            if json {
                println!("{}", serde_json::to_string_pretty(&result)?);
            } else {
                println!("status: {:?}", result.status);
                println!("findings: {}", result.findings.len());
                for d in &result.diagnostics {
                    eprintln!("[{}] {}", d.severity, d.message);
                }
            }

            match result.status {
                ScriptRunStatus::Ok => Ok(()),
                ScriptRunStatus::Error | ScriptRunStatus::Timeout => Err(anyhow::anyhow!(
                    "script finished with status {:?}",
                    result.status
                )),
            }
        }
    }
}
