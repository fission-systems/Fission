//! `resources` subcommand — bundle root probes and resolved [`fission_core::PATHS`] locations.

use crate::cli::build_identity::{build_identity, long_version};
use anyhow::Result;
use fission_core::resource_roots::{ResourceStatusSnapshot, resource_status_snapshot};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

#[derive(serde::Serialize, Debug, Clone, PartialEq, Eq)]
struct PackDigestCheck {
    path: String,
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

fn collect_fpk_files(
    dir: &Path,
    out: &mut BTreeSet<PathBuf>,
    seen: &mut BTreeSet<PathBuf>,
) -> std::io::Result<()> {
    let mut pending = vec![dir.to_owned()];
    while let Some(next) = pending.pop() {
        if !seen.insert(next.canonicalize()?) {
            continue;
        }
        collect_pack_directory(&next, &mut pending, out)?;
    }
    Ok(())
}

fn collect_pack_directory(
    dir: &Path,
    pending: &mut Vec<PathBuf>,
    out: &mut BTreeSet<PathBuf>,
) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if entry.file_type()?.is_dir() {
            pending.push(path);
        } else if path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("fpk"))
        {
            out.insert(path.canonicalize()?);
        }
    }
    Ok(())
}

fn verify_fpk_dir_digests(dirs: &[PathBuf]) -> Vec<PackDigestCheck> {
    let mut packs = BTreeSet::new();
    let mut seen = BTreeSet::new();
    let mut errors = Vec::new();
    for dir in dirs {
        if dir.is_dir()
            && let Err(err) = collect_fpk_files(dir, &mut packs, &mut seen)
        {
            errors.push(PackDigestCheck {
                path: dir.display().to_string(),
                ok: false,
                error: Some(err.to_string()),
            });
        }
    }
    packs
        .into_iter()
        .map(|path| {
            let outcome = fission_signatures::fpk::FpkReader::open(&path)
                .and_then(|reader| reader.verify_digests());
            match outcome {
                Ok(()) => PackDigestCheck {
                    path: path.display().to_string(),
                    ok: true,
                    error: None,
                },
                Err(err) => PackDigestCheck {
                    path: path.display().to_string(),
                    ok: false,
                    error: Some(err.to_string()),
                },
            }
        })
        .chain(errors)
        .collect()
}

fn verify_fpk_digests(dirs: &[PathBuf]) -> Vec<PackDigestCheck> {
    let mut checks = verify_fpk_dir_digests(dirs);
    let mut embedded: Vec<_> = fission_core::resources::embedded_files()
        .filter(|file| file.describe().to_ascii_lowercase().ends_with(".fpk"))
        .collect();
    embedded.sort_by_key(fission_core::resources::ResourceFile::describe);
    for file in embedded {
        let outcome = fission_signatures::fpk::FpkReader::open_resource(&file)
            .and_then(|reader| reader.verify_digests());
        match outcome {
            Ok(()) => checks.push(PackDigestCheck {
                path: file.describe(),
                ok: true,
                error: None,
            }),
            Err(err) => checks.push(PackDigestCheck {
                path: file.describe(),
                ok: false,
                error: Some(err.to_string()),
            }),
        }
    }
    checks
}

fn resolved_fpk_dirs(snap: &ResourceStatusSnapshot) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    for root in &snap.resource_roots {
        if root.exists {
            dirs.push(PathBuf::from(&root.path));
        }
    }
    let res = &snap.resources;
    for opt in [
        res.signatures_base.as_deref(),
        res.win32_typeinfo_dir.as_deref(),
        res.functions_dir.as_deref(),
        res.types_dir.as_deref(),
        res.patterns_dir.as_deref(),
    ] {
        if let Some(path) = opt {
            dirs.push(PathBuf::from(path));
        }
    }
    dirs
}

pub fn print_resources_status(json: bool, verify: bool) -> Result<()> {
    let snap = resource_status_snapshot(build_identity());
    let pack_checks = verify.then(|| verify_fpk_digests(&resolved_fpk_dirs(&snap)));
    let failed_packs: Vec<&PackDigestCheck> = pack_checks
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .filter(|check| !check.ok)
        .collect();
    if json {
        print_status_json(&snap, pack_checks.as_deref(), failed_packs.is_empty())?;
    } else {
        print_status_text(&snap)?;
        if let Some(checks) = &pack_checks {
            print_digest_status(checks, &failed_packs);
        }
    }
    required_resources_result()?;
    pack_digest_result(&failed_packs)
}

fn print_status_json(
    snap: &ResourceStatusSnapshot,
    checks: Option<&[PackDigestCheck]>,
    ok: bool,
) -> Result<()> {
    let Some(checks) = checks else {
        println!("{}", serde_json::to_string_pretty(snap)?);
        return Ok(());
    };
    let mut value = serde_json::to_value(snap)?;
    value["pack_digests_ok"] = ok.into();
    value["pack_digests"] = serde_json::to_value(checks)?;
    println!("{}", serde_json::to_string_pretty(&value)?);
    Ok(())
}

fn print_status_text(snap: &ResourceStatusSnapshot) -> Result<()> {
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

    print_required_resources(snap);
    print_bundle_candidates(snap);
    print_signature_paths(snap);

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
    println!(
        "  functions_dir: {:?} (present={})",
        res.functions_dir, res.functions_present
    );
    println!(
        "  types_dir: {:?} (present={})",
        res.types_dir, res.types_present
    );
    println!(
        "  patterns_dir: {:?} (present={})",
        res.patterns_dir, res.patterns_present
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

    Ok(())
}

fn print_required_resources(snap: &ResourceStatusSnapshot) {
    println!("Required resources:");
    for r in &snap.required_resources {
        let state = if r.present { "present" } else { "MISSING" };
        println!("  {}: {} ({state})", r.name, r.path);
    }
    println!();
}

fn print_bundle_candidates(snap: &ResourceStatusSnapshot) {
    println!("Resource bundle candidates:");
    for r in &snap.resource_roots {
        let state = if r.exists { "exists" } else { "missing" };
        println!("  [{}] {} ({})", r.kind, r.path, state);
    }
}

fn print_signature_paths(snap: &ResourceStatusSnapshot) {
    if snap.signature_paths.is_empty() {
        return;
    }
    println!("\nUser signature paths:");
    for p in &snap.signature_paths {
        let state = if p.exists { "exists" } else { "MISSING" };
        println!(
            "  {} ({}, {} FLIRT signature files)",
            p.path, state, p.flirt_signatures
        );
    }
}

fn print_digest_status(checks: &[PackDigestCheck], failed_packs: &[&PackDigestCheck]) {
    println!(
        "\nPack digests ({} checked, {} failed):",
        checks.len(),
        failed_packs.len()
    );
    if checks.is_empty() {
        println!("  (no .fpk packs found on disk)");
    } else if failed_packs.is_empty() {
        println!("  all ok");
    } else {
        for fail in failed_packs {
            println!(
                "  FAIL {}: {}",
                fail.path,
                fail.error.as_deref().unwrap_or("digest mismatch")
            );
        }
    }
}

fn pack_digest_result(failed: &[&PackDigestCheck]) -> Result<()> {
    if failed.is_empty() {
        return Ok(());
    }
    let summary = failed
        .iter()
        .map(|f| format!("{}: {}", f.path, f.error.as_deref().unwrap_or("corrupt")))
        .collect::<Vec<_>>()
        .join("; ");
    Err(anyhow::anyhow!(
        "{} .fpk pack(s) failed digest verification: {summary}",
        failed.len()
    ))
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
    fn verify_fpk_dir_digests_reports_flipped_payload_byte() {
        let dir = std::env::temp_dir().join(format!(
            "fission_verify_fpk_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let good_path = dir.join("good.fpk");
        let bad_path = dir.join("bad.fpk");
        let records = vec!["alpha\tbeta".to_owned(), "gamma\tdelta".to_owned()];
        let bytes = fission_signatures::fpk::pack(&records, 1);
        std::fs::write(&good_path, &bytes).expect("write good");
        let mut corrupt = bytes;
        // Header is 72 bytes; payload starts immediately after it.
        assert!(corrupt.len() > 72);
        corrupt[72] ^= 0xff;
        std::fs::write(&bad_path, &corrupt).expect("write bad");

        #[cfg(unix)]
        std::os::unix::fs::symlink(&dir, dir.join("cycle")).expect("directory cycle");
        let checks = super::verify_fpk_dir_digests(&[dir.clone(), dir.clone()]);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(checks.len(), 2, "{checks:?}");
        let good = checks
            .iter()
            .find(|c| c.path.ends_with("good.fpk"))
            .expect("good entry");
        let bad = checks
            .iter()
            .find(|c| c.path.ends_with("bad.fpk"))
            .expect("bad entry");
        assert!(good.ok, "{good:?}");
        assert!(good.error.is_none());
        assert!(!bad.ok, "{bad:?}");
        assert!(
            bad.error
                .as_deref()
                .is_some_and(|e| e.contains("sha256") || e.contains("corrupt")),
            "{bad:?}"
        );
    }

    #[test]
    fn embedded_fpk_packs_pass_digest_verification() {
        let checks = super::verify_fpk_digests(&[]);
        assert!(!checks.is_empty(), "expected embedded .fpk packs");
        let failures: Vec<_> = checks.iter().filter(|c| !c.ok).collect();
        assert!(
            failures.is_empty(),
            "embedded digest failures: {failures:?}"
        );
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
