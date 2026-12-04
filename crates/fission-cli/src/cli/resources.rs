//! `resources` subcommand — bundle root probes and resolved [`fission_core::PATHS`] locations.

use crate::cli::build_identity::{build_identity, long_version};
use anyhow::Result;
use fission_core::resource_roots::resource_status_snapshot;

pub fn print_resources_status(json: bool) -> Result<()> {
    let snap = resource_status_snapshot(build_identity());
    if json {
        println!("{}", serde_json::to_string_pretty(&snap)?);
        return required_resources_result();
    }

    println!("Build: fission_cli {}", long_version());
    let manifest = &snap.resource_manifest;
    let state = serde_json::to_value(manifest.state)?;
    println!(
        "Resource manifest: {}: {}",
        state.as_str().unwrap_or("?"),
        manifest.detail
    );
    if let Some(path) = &manifest.path {
        println!("  {path}");
    }
    println!();

    println!("Required resources:");
    for r in &snap.required_resources {
        let state = if r.present { "present" } else { "MISSING" };
        println!("  {}: {} ({state})", r.name, r.path);
    }
    println!();

    println!("Resource bundle candidates:");
    for r in &snap.resource_roots {
        let state = if r.exists { "exists" } else { "missing" };
        println!("  [{}] {} ({})", r.kind, r.path, state);
    }

    if !snap.signature_paths.is_empty() {
        println!("\nUser signature paths:");
        for p in &snap.signature_paths {
            let state = if p.exists { "exists" } else { "MISSING" };
            println!(
                "  {} ({}, {} FID databases)",
                p.path, state, p.fid_databases
            );
        }
    }

    println!("\nResolved resources:");
    let res = &snap.resources;
    println!("  signatures_base: {:?}", res.signatures_base);
    println!("  workspace_root: {:?}", res.workspace_root);
    println!(
        "  win32_typeinfo: {:?} (present={})",
        res.win32_typeinfo_dir, res.win32_typeinfo_present
    );
    println!("  fid_dir: {:?} (present={})", res.fid_dir, res.fid_present);
    println!(
        "  fidb_java_dir: {:?} (present={})",
        res.fidb_java_dir, res.fidb_java_present
    );
    println!(
        "  die_dir: {:?} (die_corpus_present={})",
        res.die_dir, res.die_corpus_present
    );
    println!(
        "  patterns_dir: {:?} (present={})",
        res.patterns_dir, res.patterns_present
    );
    println!(
        "  die_pe_signatures_json: {:?} (present={})",
        res.die_pe_signatures_json, res.die_pe_json_present
    );
    println!(
        "  win_api_pipe_text: {:?} (present={})",
        res.win_api_pipe_text, res.win_api_pipe_text_present
    );
    println!(
        "  generic_clib_pipe_text: {:?} (present={})",
        res.generic_clib_pipe_text, res.generic_clib_pipe_text_present
    );
    println!(
        "  generic_clib_64_pipe_text: {:?} (present={})",
        res.generic_clib_64_pipe_text, res.generic_clib_64_pipe_text_present
    );
    println!(
        "  mac_osx_pipe_text: {:?} (present={})",
        res.mac_osx_pipe_text, res.mac_osx_pipe_text_present
    );

    required_resources_result()
}

/// After the report is printed, a missing required resource fails the
/// command (exit 6 under `--contract v1`), so a health check or install
/// script that runs `resources status` sees it instead of a success.
fn required_resources_result() -> Result<()> {
    fission_core::resource_roots::require_runtime_resources().map_err(anyhow::Error::new)
}

/// One licence or notice: Fission's own, or one compiled in with the data it
/// covers.
#[derive(serde::Serialize)]
struct Notice {
    /// `LICENSE`, `NOTICE`, or `embedded:<bundle path>` for a third-party file.
    source: String,
    text: String,
}

fn notices() -> Vec<Notice> {
    let mut out = vec![
        Notice {
            source: "LICENSE".to_owned(),
            text: include_str!("../../../../LICENSE").to_owned(),
        },
        Notice {
            source: "NOTICE".to_owned(),
            text: include_str!("../../../../NOTICE").to_owned(),
        },
    ];
    for file in fission_core::resources::embedded_notice_files() {
        let text = file
            .read_to_string()
            .map(std::borrow::Cow::into_owned)
            .unwrap_or_else(|e| format!("(unreadable: {e})"));
        out.push(Notice {
            source: file.describe(),
            text,
        });
    }
    out
}

/// `resources notices`: Fission's licence and NOTICE, then the licence and
/// notice files of every third-party data set compiled into the binary.
/// A binary distributed on its own carries its attribution with it (ADR 0022).
pub fn print_resources_notices(json: bool) -> Result<()> {
    use std::io::Write as _;
    let notices = notices();
    let mut out = std::io::stdout().lock();
    if json {
        serde_json::to_writer_pretty(&mut out, &serde_json::json!({ "notices": notices }))?;
        writeln!(out)?;
        return Ok(());
    }
    for (index, notice) in notices.iter().enumerate() {
        if index > 0 {
            writeln!(out)?;
        }
        writeln!(out, "==== {} ====", notice.source)?;
        write!(out, "{}", notice.text)?;
        if !notice.text.ends_with('\n') {
            writeln!(out)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn notices_carry_fission_and_every_embedded_third_party_notice() {
        let notices = super::notices();
        let sources: Vec<_> = notices.iter().map(|n| n.source.as_str()).collect();
        assert_eq!(&sources[..2], ["LICENSE", "NOTICE"]);
        assert!(
            sources.contains(&"embedded:ghidra-data/NOTICE"),
            "{sources:?}"
        );
        assert!(
            notices[0].text.contains("Apache License"),
            "LICENSE is the Apache licence"
        );
    }
}
