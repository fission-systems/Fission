//! `fission_cli evidence` and the sandbox's runtime trace output.
//!
//! Parsing and printing only: capture, import and the view belong to
//! `fission-analysis-kernel`.

use crate::cli::args::{EvidenceArgs, EvidenceCommand};
use anyhow::{Context, Result};
use fission_analysis_kernel::{ImageView, import_trace, indirect_targets_view, record, store};
use fission_analysis_protocol::{
    EvidenceImport, EvidenceImportedTrace, IndirectSiteKind, IndirectTargetsView, TargetAttribution,
};
use fission_emulator::core::Emulator;
use fission_evidence::{ContentDigest, RuntimeTrace};
use fission_loader::loader::LoadedBinary;
use std::fmt::Write as _;
use std::path::Path;

pub(super) fn run_with_indirect_trace(
    emu: &mut Emulator,
    path: Option<&Path>,
    args: &[String],
    stdin: Option<&[u8]>,
    max_inst: Option<u64>,
) -> Result<()> {
    let outcome = emu.run();
    if let Some(path) = path {
        let inputs = record::inputs_digest(args, stdin, max_inst);
        let error = outcome.as_ref().err().map(|error| format!("{error:#}"));
        write_indirect_trace(emu, path, inputs, error.as_deref())?;
    }
    outcome?;
    Ok(())
}

pub(super) fn dump_run_trace(emu: &Emulator, path: Option<&Path>, partial: bool) -> Result<()> {
    let Some(path) = path else {
        return Ok(());
    };
    write_execution_trace(path, &emu.trace.entries)?;
    if partial {
        eprintln!(
            "wrote partial execution trace ({} entries) to {}",
            emu.trace.entries.len(),
            path.display()
        );
    }
    Ok(())
}

pub(super) fn write_indirect_trace(
    emulator: &Emulator,
    path: &Path,
    inputs: ContentDigest,
    error: Option<&str>,
) -> Result<()> {
    let recorder = emulator
        .observers()
        .iter()
        .find_map(|o| o.as_any().downcast_ref::<record::IndirectRecorder>())
        .context("the indirect recorder is no longer registered")?;
    let image = ImageView::new(&emulator.binary)?;
    let trace = recorder.trace(&image, inputs, record::completeness(emulator, error));
    store::write_atomically(path, trace.to_json()?.as_bytes())?;
    tracing::info!(
        "Wrote {} indirect transfers to {}",
        trace.transfers.len(),
        path.display()
    );
    Ok(())
}

/// Write `entries` as JSONL to `path`, including when the guest run faulted
/// partway through (#2954).
pub(super) fn write_execution_trace<T: serde::Serialize>(path: &Path, entries: &[T]) -> Result<()> {
    tracing::info!("Dumping execution trace to {}", path.display());
    let f = std::fs::File::create(path)
        .with_context(|| format!("Failed to create trace file {}", path.display()))?;
    let mut writer = std::io::BufWriter::new(f);
    use std::io::Write;
    for entry in entries {
        serde_json::to_writer(&mut writer, entry)?;
        writer.write_all(b"\n")?;
    }
    writer
        .flush()
        .with_context(|| format!("Failed to flush trace file {}", path.display()))?;
    Ok(())
}

fn load_binary(path: &Path) -> Result<LoadedBinary> {
    crate::cli::unpack::load_analysed(path)
}

pub(super) fn run(args: &EvidenceArgs) -> Result<()> {
    match &args.command {
        EvidenceCommand::Import {
            binary,
            traces,
            store: store_path,
        } => {
            let binary = load_binary(binary)?;
            let image = ImageView::new(&binary)?;
            let response = store::update(store_path, |ledger| -> Result<EvidenceImport> {
                let mut imported = Vec::with_capacity(traces.len());
                for path in traces {
                    let text = std::fs::read_to_string(path)
                        .map_err(crate::cli::contract::mark_input_read_error)
                        .with_context(|| format!("failed to read trace at {}", path.display()))?;
                    let trace = RuntimeTrace::from_json(&text)
                        .with_context(|| format!("failed to read trace at {}", path.display()))?;
                    let report = import_trace(&image, &trace, ledger)
                        .with_context(|| format!("cannot import {}", path.display()))?;
                    imported.push(EvidenceImportedTrace {
                        trace: path.display().to_string(),
                        run: report.run.0.to_string(),
                        added: report.added,
                        duplicate: report.duplicate,
                        unattributed_sites: report.unattributed_sites,
                        complete: report.complete,
                    });
                }
                // Only commit after all traces have been imported.
                Ok(EvidenceImport {
                    claims: ledger.len(),
                    traces: imported,
                })
            })?;
            if args.json {
                println!("{}", serde_json::to_string_pretty(&response)?);
            } else {
                for trace in &response.traces {
                    println!(
                        "{}: {} added, {} already held, {} unattributed sites{}",
                        trace.trace,
                        trace.added,
                        trace.duplicate,
                        trace.unattributed_sites,
                        if trace.complete {
                            ""
                        } else {
                            " (capture incomplete)"
                        }
                    );
                }
                println!("{}: {} claims", store_path.display(), response.claims);
            }
        }
        EvidenceCommand::Explain {
            binary,
            addr,
            store: store_path,
        } => {
            let binary = load_binary(binary)?;
            let image = ImageView::new(&binary)?;
            let ledger = store::load(store_path)?;
            let view = indirect_targets_view(&image, *addr, &ledger)?;
            if args.json {
                println!("{}", serde_json::to_string_pretty(&view)?);
            } else {
                print!("{}", render(&view));
            }
        }
    }
    Ok(())
}

fn render(view: &IndirectTargetsView) -> String {
    let mut out = String::new();
    let named = |name: &Option<String>| name.as_deref().map_or(String::new(), |n| format!(" {n}"));
    let _ = writeln!(
        out,
        "indirect targets of{} at 0x{:x}",
        named(&view.function_name),
        view.function_address
    );
    let _ = writeln!(
        out,
        "target sets are open: a target not listed here remains possible"
    );
    if let Some(why) = &view.incomplete_lift {
        let _ = writeln!(out, "WARNING: incomplete function: {why}");
    }
    if view.sites.is_empty() {
        let _ = writeln!(out, "no indirect call or jump");
    }
    for site in &view.sites {
        let kind = match site.kind {
            IndirectSiteKind::Call => "call",
            IndirectSiteKind::Jump => "jump",
        };
        let _ = writeln!(
            out,
            "\n0x{:x} indirect {kind}{}",
            site.address,
            if site.in_static_lift {
                ""
            } else {
                " (not in the static lift)"
            }
        );
        for candidate in &site.static_candidates {
            let _ = writeln!(
                out,
                "  static   0x{:x}{}",
                candidate.address,
                named(&candidate.name)
            );
        }
        if site.observed_candidates.is_empty() {
            let _ = writeln!(out, "  no observed target");
        }
        for candidate in &site.observed_candidates {
            let attribution = match candidate.attribution {
                TargetAttribution::Image => "",
                TargetAttribution::RuntimeCode => " [run-time code]",
                TargetAttribution::OtherImage => " [another image]",
                TargetAttribution::Unattributed => " [unattributed]",
            };
            let _ = writeln!(
                out,
                "  observed 0x{:x}{}{attribution}",
                candidate.address,
                named(&candidate.name)
            );
            if let Some(detail) = &candidate.detail {
                let _ = writeln!(out, "    {detail}");
            }
            for observation in &candidate.observations {
                let _ = writeln!(
                    out,
                    "    {} by {} {}, {}, run {}",
                    observation.source,
                    observation.producer,
                    observation.producer_version,
                    observation.verification,
                    observation.run.as_deref().unwrap_or("-")
                );
                let _ = writeln!(out, "      evidence {}", observation.evidence_id);
                for assumption in &observation.assumptions {
                    let _ = writeln!(out, "      assumes {assumption}");
                }
            }
        }
    }
    for excluded in &view.excluded {
        let _ = writeln!(
            out,
            "\nnot applied at 0x{:x}: {}\n  evidence {}",
            excluded.site_address, excluded.reason, excluded.evidence_id
        );
    }
    if view.other_image_claims > 0 {
        let _ = writeln!(
            out,
            "\n{} claims in the file are about other images",
            view.other_image_claims
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::write_execution_trace;

    #[test]
    fn write_execution_trace_writes_jsonl_and_flushes() {
        let dir = fission_util::tempdir::tempdir().unwrap();
        let path = dir.path().join("run.trace");
        let entries = vec![
            serde_json::json!({ "pc": 4096, "op": "mov" }),
            serde_json::json!({ "pc": 4100, "op": "store" }),
        ];
        write_execution_trace(&path, &entries).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(lines[0]).unwrap()["pc"],
            4096
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(lines[1]).unwrap()["op"],
            "store"
        );
    }
}
