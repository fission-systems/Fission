//! Every processor imported from Unlace has a provenance record, and every
//! licence text that record names is compiled in.
//!
//! The records are `licenses/sleigh/unlace/PROVENANCE.md` in
//! `fission-resources`, written by `scripts/sleigh/gen_unlace_provenance.py`
//! from the Unlace snapshot that `specs/MANIFEST.sha256.json` names. A new
//! imported processor without a record, a record for a processor that is no
//! longer imported, or a record naming a licence file that is not there fails
//! here.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

const UNLACE_SOURCE_PREFIX: &str = "coleleavitt/unlace@";

fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn licence_dir() -> PathBuf {
    crate_dir().join("../fission-resources/data/licenses/sleigh/unlace")
}

/// Processor directory names whose spec files the manifest records as copied
/// from the Unlace snapshot.
fn imported_processors() -> BTreeSet<String> {
    let manifest = std::fs::read_to_string(crate_dir().join("specs/MANIFEST.sha256.json"))
        .expect("read MANIFEST.sha256.json");
    let manifest: serde_json::Value = serde_json::from_str(&manifest).expect("parse manifest");
    manifest["files"]
        .as_array()
        .expect("manifest files")
        .iter()
        .filter_map(|entry| entry["source_path"].as_str())
        .filter_map(|source| source.strip_prefix(UNLACE_SOURCE_PREFIX))
        .map(|source| {
            let (_, path) = source.split_once(':').expect("snapshot:path");
            let (_, rest) = path
                .split_once("Processors/")
                .expect("a processor source path");
            rest.split('/').next().expect("processor dir").to_owned()
        })
        .collect()
}

fn compile_only_processors() -> BTreeSet<String> {
    std::fs::read_to_string(crate_dir().join("specs/compile-only-processors.txt"))
        .expect("read compile-only-processors.txt")
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_owned)
        .collect()
}

#[derive(Default)]
struct Record {
    status: String,
    licence_texts: Vec<String>,
    notice_section: bool,
    statements: usize,
}

fn provenance_records(text: &str) -> BTreeMap<String, Record> {
    let mut records = BTreeMap::new();
    let mut current: Option<String> = None;
    for line in text.lines() {
        if let Some(name) = line.strip_prefix("## ") {
            assert!(
                records.insert(name.to_owned(), Record::default()).is_none(),
                "duplicate provenance record {name}"
            );
            current = Some(name.to_owned());
            continue;
        }
        let Some(record) = current.as_ref().and_then(|name| records.get_mut(name)) else {
            continue;
        };
        if let Some(status) = line.strip_prefix("- Runtime status: ") {
            record.status = status.trim_matches('`').to_owned();
        } else if let Some(texts) = line.strip_prefix("- Licence texts: ") {
            record.licence_texts = texts
                .split(", ")
                .map(|t| t.trim_matches('`').to_owned())
                .collect();
        } else if let Some(section) = line.strip_prefix("- NOTICE section: ") {
            record.notice_section = section == "yes";
        } else if line.starts_with("  - \"") {
            record.statements += 1;
        }
    }
    records
}

#[test]
fn every_imported_processor_has_a_provenance_record() {
    let text =
        std::fs::read_to_string(licence_dir().join("PROVENANCE.md")).expect("read PROVENANCE.md");
    let records = provenance_records(&text);
    let imported = imported_processors();
    assert!(
        !imported.is_empty(),
        "no Unlace source_path in the manifest"
    );

    let recorded: BTreeSet<_> = records.keys().cloned().collect();
    let missing: Vec<_> = imported.difference(&recorded).collect();
    let stale: Vec<_> = recorded.difference(&imported).collect();
    assert!(missing.is_empty(), "imported without a record: {missing:?}");
    assert!(
        stale.is_empty(),
        "records for processors not imported: {stale:?}"
    );

    let compile_only = compile_only_processors();
    for (name, record) in &records {
        let expected = if compile_only.contains(name) {
            "registered_compile_only"
        } else {
            "executable_candidate"
        };
        assert_eq!(record.status, expected, "{name}: runtime status");
        assert_eq!(
            record.licence_texts.first().map(String::as_str),
            Some("LICENSE"),
            "{name}: Unlace's own LICENSE must head the licence texts"
        );
        for path in &record.licence_texts {
            let file = licence_dir().join(path);
            assert!(
                Path::new(&file).is_file(),
                "{name}: licence text {path} is not in licenses/sleigh/unlace"
            );
        }
        // A processor that runs must say where it came from in the snapshot
        // itself: its own licence, a NOTICE section, or a README statement.
        if expected == "executable_candidate" {
            assert!(
                record.licence_texts.len() > 1 || record.notice_section || record.statements > 0,
                "{name}: promoted without any provenance from the snapshot"
            );
        }
    }
}
