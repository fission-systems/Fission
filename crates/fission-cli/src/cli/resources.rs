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
                "  {} ({}, {} FID databases, {} FLIRT signature files)",
                p.path, state, p.fid_databases, p.flirt_signatures
            );
        }
    }

    println!("\nRuntime paths:");
    println!(
        "  config_file: {}",
        snap.config_file.as_deref().unwrap_or("(none)")
    );
    println!(
        "  cache_dir: {}",
        snap.cache_dir.as_deref().unwrap_or("(none)")
    );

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
        "  functions_dir: {:?} (present={})",
        res.functions_dir, res.functions_present
    );
    println!(
        "  types_dir: {:?} (present={})",
        res.types_dir, res.types_present
    );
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
    let mut out = std::io::stdout().lock();
    out.write_all(render_notices(&notices(), json)?.as_bytes())?;
    Ok(())
}

/// The text form puts a `==== <source> ====` header before each notice and a
/// blank line between them; `--json` is `{"notices": [{source, text}]}`.
fn render_notices(notices: &[Notice], json: bool) -> Result<String> {
    if json {
        let mut text = serde_json::to_string_pretty(&serde_json::json!({ "notices": notices }))?;
        text.push('\n');
        return Ok(text);
    }
    let mut out = String::new();
    for (index, notice) in notices.iter().enumerate() {
        if index > 0 {
            out.push('\n');
        }
        out.push_str(&format!("==== {} ====\n", notice.source));
        out.push_str(&notice.text);
        if !notice.text.ends_with('\n') {
            out.push('\n');
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    #[test]
    fn notices_carry_fission_and_every_embedded_third_party_notice() {
        let notices = super::notices();
        let sources: Vec<_> = notices.iter().map(|n| n.source.as_str()).collect();
        let unlace_count = sources
            .iter()
            .filter(|source| source.starts_with("embedded:licenses/sleigh/unlace/"))
            .count();
        assert_eq!(unlace_count, 80);
        let existing: Vec<_> = sources
            .iter()
            .filter(|source| !source.starts_with("embedded:licenses/sleigh/unlace/"))
            .copied()
            .collect();
        assert_eq!(
            existing,
            [
                "LICENSE",
                "NOTICE",
                "embedded:ghidra-data/DISCLAIMER.md",
                "embedded:ghidra-data/LICENSE",
                "embedded:ghidra-data/NOTICE",
                "embedded:licenses/angr/LICENSE",
                "embedded:licenses/phnt/LICENSE",
                "embedded:licenses/retdec/LICENSE",
                "embedded:licenses/win32metadata/LICENSE",
                "embedded:signatures/die/detect-it-easy/LICENSE",
            ]
        );
        // Every text is the checked-in file, byte for byte.
        let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .expect("the crate sits two levels below the checkout");
        for notice in &notices {
            let file = match notice.source.strip_prefix("embedded:") {
                Some(rel) => repo.join("crates/fission-resources/data").join(rel),
                None => repo.join(&notice.source),
            };
            let on_disk = std::fs::read_to_string(&file)
                .unwrap_or_else(|e| panic!("{}: {e}", file.display()));
            assert_eq!(notice.text, on_disk, "{}", notice.source);
        }
    }

    #[test]
    fn notices_render_with_a_header_per_source() {
        let notices = [
            super::Notice {
                source: "LICENSE".into(),
                text: "one\n".into(),
            },
            super::Notice {
                source: "embedded:x/NOTICE".into(),
                text: "two".into(),
            },
        ];
        assert_eq!(
            super::render_notices(&notices, false).unwrap(),
            "==== LICENSE ====\none\n\n==== embedded:x/NOTICE ====\ntwo\n"
        );
        let json: serde_json::Value =
            serde_json::from_str(&super::render_notices(&notices, true).unwrap()).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"notices": [
                {"source": "LICENSE", "text": "one\n"},
                {"source": "embedded:x/NOTICE", "text": "two"},
            ]})
        );
    }
}
