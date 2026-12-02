//! Integration tests for bounded, schema-validated `fission-project` deserialization (#1174).

use fission_loader::FunctionInfo;
use fission_loader::loader::{DataBuffer, LoadedBinary, LoadedBinaryBuilder};
use fission_project::{Project, ProjectError, ProjectLimits, SCHEMA_VERSION, Watch};

fn sample_binary(hash: &str) -> LoadedBinary {
    let mut loaded =
        LoadedBinaryBuilder::new("sample.bin".into(), DataBuffer::Heap(vec![0x90; 16]))
            .format("TEST")
            .image_base(0x400000)
            .is_64bit(true)
            .add_function(FunctionInfo {
                name: "FUN_00401230".into(),
                address: 0x401230,
                size: 16,
                ..Default::default()
            })
            .build()
            .expect("fixture");
    loaded.inner_mut().hash = hash.to_string();
    loaded
}

#[test]
fn rejects_oversized_file_before_unbounded_read() {
    let dir = fission_util::tempdir::tempdir().expect("tempdir");
    let path = dir.path().join("huge.fission.json");
    let padding = "a".repeat(2048);
    let body = format!(
        r#"{{"schema_version": {SCHEMA_VERSION}, "binary_hash": "abc", "names": {{"0x401230": "{padding}"}}}}"#
    );
    std::fs::write(&path, body).expect("write");

    let tight = ProjectLimits {
        max_file_bytes: 256,
        ..ProjectLimits::default()
    };
    let err = Project::read_with_revision_and_limits(&path, &tight)
        .expect_err("oversized file must be rejected");
    assert!(matches!(err, ProjectError::TooLarge { max_bytes: 256, .. }));
}

#[test]
fn rejects_deeply_nested_hostile_json_and_duplicate_address_keys() {
    let dir = fission_util::tempdir::tempdir().expect("tempdir");

    // 1. Deeply nested JSON exceeds depth limit before serde deserialization.
    let deep_path = dir.path().join("deep.fission.json");
    let mut deep = String::new();
    for _ in 0..80 {
        deep.push('[');
    }
    deep.push('1');
    for _ in 0..80 {
        deep.push(']');
    }
    std::fs::write(&deep_path, deep).expect("write deep");
    let err = Project::read(&deep_path).expect_err("deep nesting must fail");
    assert!(matches!(err, ProjectError::Validation { .. }));

    // 2. Duplicate parsed address key written in hex and decimal (`0x1000` == `4096`).
    let dup_key_path = dir.path().join("dup_keys.fission.json");
    std::fs::write(
        &dup_key_path,
        format!(
            r#"{{
                "schema_version": {SCHEMA_VERSION},
                "binary_hash": "abc",
                "names": {{
                    "0x1000": "first",
                    "4096": "second_overwrite"
                }}
            }}"#
        ),
    )
    .expect("write dup_keys");
    let err = Project::read(&dup_key_path).expect_err("duplicate parsed key must fail");
    assert!(matches!(err, ProjectError::Parse { .. }));
}

#[test]
fn rejects_invalid_schema_empty_hash_watchpoints_breakpoints_and_history() {
    let dir = fission_util::tempdir::tempdir().expect("tempdir");

    let cases: [(&str, &str); 6] = [
        (
            "schema_zero.fission.json",
            r#"{"schema_version": 0, "binary_hash": "abc"}"#,
        ),
        (
            "empty_hash.fission.json",
            r#"{"schema_version": 2, "binary_hash": "   "}"#,
        ),
        // Duplicate breakpoints are legacy state, deduplicated on read (see history tests).
        (
            "dup_watch.fission.json",
            r#"{
                "schema_version": 2,
                "binary_hash": "abc",
                "watchpoints": [
                    {"address": "0x2000", "size": 4},
                    {"address": 8192, "size": 8}
                ]
            }"#,
        ),
        (
            "zero_watch.fission.json",
            r#"{
                "schema_version": 2,
                "binary_hash": "abc",
                "watchpoints": [{"address": "0x2000", "size": 0}]
            }"#,
        ),
        (
            "overflow_watch.fission.json",
            r#"{
                "schema_version": 2,
                "binary_hash": "abc",
                "watchpoints": [{"address": "0xfffffffffffffff0", "size": 32}]
            }"#,
        ),
        (
            "disabled_watch.fission.json",
            r#"{
                "schema_version": 2,
                "binary_hash": "abc",
                "watchpoints": [{"address": "0x2000", "size": 4, "on_read": false, "on_write": false}]
            }"#,
        ),
    ];

    for (file_name, content) in cases {
        let path = dir.path().join(file_name);
        std::fs::write(&path, content).expect("write case");
        let err =
            Project::read(&path).expect_err(&format!("{file_name}: expected rejection, got Ok"));
        assert!(
            matches!(
                err,
                ProjectError::Validation { .. } | ProjectError::Parse { .. }
            ),
            "{file_name}: unexpected error variant {err}"
        );
    }

    // Newer schema version rejects with NewerSchema.
    let newer_path = dir.path().join("newer.fission.json");
    std::fs::write(
        &newer_path,
        format!(
            r#"{{"schema_version": {}, "binary_hash": "abc"}}"#,
            SCHEMA_VERSION + 1
        ),
    )
    .expect("write newer");
    assert!(matches!(
        Project::read(&newer_path),
        Err(ProjectError::NewerSchema { .. })
    ));

    // Invalid history cursor is rejected.
    let bad_hist_path = dir.path().join("bad_hist.fission.json");
    std::fs::write(
        &bad_hist_path,
        r#"{
            "schema_version": 2,
            "binary_hash": "abc",
            "history": { "revisions": [], "cursor": 5, "next_id": 1 }
        }"#,
    )
    .expect("write bad history");
    assert!(matches!(
        Project::read(&bad_hist_path),
        Err(ProjectError::History(_))
    ));
}

#[test]
fn invalid_project_refuses_apply_without_mutating_binary() {
    let mut binary = sample_binary("abc123");
    let mut project = Project::for_binary(&binary);
    project.set_name(0x401230, "valid_before_check");
    // Construct an invalid watchpoint (`size == 0`) directly and attempt to apply.
    project.watchpoints.push(Watch {
        address: 0x5000,
        size: 0,
        on_read: true,
        on_write: true,
    });

    let err = project
        .apply(&mut binary)
        .expect_err("invalid project must be refused before mutating binary");
    assert!(matches!(err, ProjectError::Validation { .. }));
    assert_eq!(binary.functions[0].name, "FUN_00401230");
    assert!(binary.inner().user_comments.is_empty());
}

#[test]
fn duplicate_breakpoints_in_an_existing_project_are_deduplicated_on_read() {
    let dir = fission_util::tempdir::tempdir().expect("tempdir");
    let path = dir.path().join("dup_bp.fission.json");
    std::fs::write(
        &path,
        r#"{"schema_version": 2, "binary_hash": "abc", "breakpoints": ["0x1000", "4096"]}"#,
    )
    .expect("write");
    let project = Project::read(&path).expect("reads").expect("present");
    assert_eq!(project.breakpoints, vec![0x1000]);
}
