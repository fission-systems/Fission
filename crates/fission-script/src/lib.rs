#![forbid(unsafe_code)]
#![allow(clippy::all)]

//! Rust-native embedded scripting over binary inventory (read-only).

pub mod api;
mod engine;
mod error;
mod host;
mod limits;
mod result;
mod sandbox;

#[cfg(feature = "emulator")]
pub use api::machine::MachineHost;
#[cfg(feature = "emulator")]
pub use engine::run_script_on_machine;
pub use engine::{ScriptOptions, check_script, run_script, run_script_with};
pub use error::ScriptError;
pub use limits::ScriptLimits;
pub use result::{
    LimitsEcho, SCHEMA_VERSION, ScriptDiagnostic, ScriptFinding, ScriptMeta, ScriptRunResult,
    ScriptRunStatus,
};

use fission_loader::loader::LoadedBinary;
use fission_static::analysis::discover_functions_with_runtime;

/// Run SLEIGH-backed function discovery so script `binary.functions()` aligns with automated CLI workflows.
pub fn prepare_binary_for_script(mut binary: LoadedBinary) -> LoadedBinary {
    let _ = discover_functions_with_runtime(&mut binary);
    binary
}

#[cfg(test)]
mod tests {
    use super::*;
    use fission_core::common::types::FunctionInfo;
    use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder};

    fn test_binary() -> LoadedBinary {
        LoadedBinaryBuilder::new(
            "fixture.bin".into(),
            DataBuffer::Heap(vec![0x7f, b'E', b'L', b'F', 0x90, 0x90, 0x90, 0x90]),
        )
        .format("TEST")
        .image_base(0x1000)
        .entry_point(0x1000)
        .is_64bit(false)
        .add_function(FunctionInfo {
            name: "main".into(),
            address: 0x1000,
            size: 32,
            is_export: true,
            is_import: false,
            external_library: None,
            ..Default::default()
        })
        .add_function(FunctionInfo {
            name: "puts".into(),
            address: 0x2000,
            size: 8,
            is_export: false,
            is_import: true,
            external_library: Some("libc.so".into()),
            ..Default::default()
        })
        .build()
        .expect("fixture binary")
    }

    #[test]
    fn check_script_accepts_valid_rhai() {
        assert!(check_script("let x = 1;").is_ok());
    }

    #[test]
    fn check_script_rejects_invalid_syntax() {
        assert!(check_script("let x = ").is_err());
    }

    #[test]
    fn run_script_emit_records_findings() {
        let bin = prepare_binary_for_script(test_binary());
        let src = r#"emit(#{"kind": "note", "message": "hello"});"#;
        let out = run_script(&bin, src, "inline.rhai", ScriptLimits::default());
        assert!(out.diagnostics.is_empty(), "{:?}", out.diagnostics);
        assert_eq!(out.findings.len(), 1);
        assert_eq!(out.findings[0].kind, "note");
        assert_eq!(out.findings[0].message.as_deref(), Some("hello"));
    }

    #[test]
    fn run_script_respects_max_findings() {
        let bin = prepare_binary_for_script(test_binary());
        let limits = ScriptLimits {
            max_findings: 2,
            max_runtime_ms: 2000,
            ..ScriptLimits::default()
        };
        let src = r#"
            for i in 0..10 {
                emit(#{"kind": "x"});
            }
        "#;
        let out = run_script(&bin, src, "limits.rhai", limits);
        assert_eq!(out.findings.len(), 2);
        assert!(
            out.diagnostics
                .iter()
                .any(|d| d.message.contains("max_findings")),
            "{:?}",
            out.diagnostics
        );
    }

    #[test]
    fn run_script_respects_max_operations() {
        let bin = prepare_binary_for_script(test_binary());
        let limits = ScriptLimits {
            max_operations: 800,
            max_runtime_ms: 5000,
            ..ScriptLimits::default()
        };
        let src = r#"
            let x = 0;
            while x < 100000 {
                x = x + 1;
            }
        "#;
        let out = run_script(&bin, src, "spin.rhai", limits);
        assert!(
            out.diagnostics.iter().any(|d| {
                let m = d.message.to_lowercase();
                m.contains("operations") || m.contains("maximum") || m.contains("limit")
            }),
            "{:?}",
            out.diagnostics
        );
    }

    #[test]
    fn run_script_cannot_import_a_filesystem_module() {
        let bin = prepare_binary_for_script(test_binary());
        let out = run_script(
            &bin,
            r#"import "this-module-does-not-exist" as external;"#,
            "imports.rhai",
            ScriptLimits::default(),
        );
        assert_eq!(out.status, ScriptRunStatus::Error);
        assert!(
            out.diagnostics.iter().any(|d| {
                let message = d.message.to_lowercase();
                message.contains("module") || message.contains("import")
            }),
            "filesystem import was not rejected: {:?}",
            out.diagnostics
        );
    }

    #[test]
    fn run_script_enforces_wall_clock_limit_inside_the_evaluator() {
        let bin = prepare_binary_for_script(test_binary());
        let limits = ScriptLimits {
            max_operations: 0,
            max_runtime_ms: 1,
            ..ScriptLimits::default()
        };
        let out = run_script(
            &bin,
            "let x = 0; while x < 100000000 { x += 1; }",
            "timeout.rhai",
            limits,
        );
        assert_eq!(out.status, ScriptRunStatus::Timeout, "{out:?}");
    }

    #[test]
    fn run_script_respects_max_output_bytes() {
        let bin = prepare_binary_for_script(test_binary());
        let limits = ScriptLimits {
            max_output_bytes: 200,
            ..ScriptLimits::default()
        };
        let src = r#"
            for i in 0..100 {
                emit(#{"kind": "note", "message": "payload data message"});
            }
        "#;
        let out = run_script(&bin, src, "bytes_limit.rhai", limits);
        assert!(!out.findings.is_empty());
        assert!(out.findings.len() < 100);
        assert!(
            out.diagnostics
                .iter()
                .any(|d| d.message.contains("max_output_bytes")),
            "{:?}",
            out.diagnostics
        );
    }

    #[cfg(feature = "emulator")]
    #[test]
    fn machine_launch_failure_reported_as_runtime_error() {
        let bin = test_binary();
        let limits = ScriptLimits::default();
        let src = "let x = 1;";
        let out = run_script_with(
            &bin,
            src,
            "launch_err.rhai",
            limits,
            ScriptOptions {
                machine: true,
                ..ScriptOptions::default()
            },
        );
        assert_eq!(out.status, ScriptRunStatus::Error);
        assert!(
            out.diagnostics
                .iter()
                .any(|d| d.message.starts_with("failed to initialize machine: ")),
            "diagnostics was: {:?}",
            out.diagnostics
        );
    }

    #[test]
    fn run_script_enforces_max_array_size() {
        let bin = prepare_binary_for_script(test_binary());
        let limits = ScriptLimits {
            max_operations: 1_000_000,
            max_runtime_ms: 5000,
            ..ScriptLimits::default()
        };
        let src = r#"
            let arr = [];
            for i in 0..15000 {
                arr.push(i);
            }
        "#;
        let out = run_script(&bin, src, "array_limit.rhai", limits);
        assert_eq!(out.status, ScriptRunStatus::Error);
        assert!(
            out.diagnostics.iter().any(|d| {
                let m = d.message.to_lowercase();
                m.contains("array")
                    || m.contains("size")
                    || m.contains("overflow")
                    || m.contains("too large")
            }),
            "{:?}",
            out.diagnostics
        );
    }

    #[test]
    fn sandbox_engine_configures_collection_limits() {
        let engine = crate::sandbox::new_engine_for_compile_check();
        assert_eq!(engine.max_array_size(), 10_000);
        assert_eq!(engine.max_map_size(), 10_000);
    }

    #[test]
    fn run_script_can_query_entry_point_and_read_bytes() {
        let bin = prepare_binary_for_script(test_binary());
        let src = r#"
            let ep = binary.entry_point();
            let bytes = binary.read_bytes(0, 4);
            emit(#{ kind: "binary_meta", entry_point: ep, bytes_len: bytes.len(), b0: bytes[0], b1: bytes[1] });
        "#;
        let out = run_script(&bin, src, "meta.rhai", ScriptLimits::default());
        assert_eq!(out.status, ScriptRunStatus::Ok, "{:?}", out.diagnostics);
        assert_eq!(out.findings.len(), 1);
        let d = out.findings[0].data.as_ref().expect("data");
        assert_eq!(d["entry_point"], serde_json::json!("0x1000"));
        assert_eq!(d["bytes_len"], serde_json::json!(4));
        assert_eq!(d["b0"], serde_json::json!(0x7f));
        assert_eq!(d["b1"], serde_json::json!(b'E'));
    }

    #[test]
    fn huge_max_runtime_ms_does_not_overflow_instant_deadline() {
        let bin = prepare_binary_for_script(test_binary());
        let limits = ScriptLimits {
            max_runtime_ms: u64::MAX,
            ..ScriptLimits::default()
        };
        let out = run_script(
            &bin,
            r#"emit(#{ kind: "ok" });"#,
            "huge_timeout.rhai",
            limits,
        );
        assert_eq!(out.status, ScriptRunStatus::Ok, "{:?}", out.diagnostics);
        assert_eq!(out.findings.len(), 1);
    }

    #[test]
    fn binary_read_bytes_does_not_fall_back_to_file_offsets_for_sectioned_binaries() {
        let bin = LoadedBinaryBuilder::new(
            "sectioned.elf".into(),
            DataBuffer::Heap(vec![0x7f, b'E', b'L', b'F', 1, 2, 3, 4]),
        )
        .format("ELF")
        .image_base(0x400000)
        .entry_point(0x401000)
        .add_section(fission_loader::SectionInfo {
            name: ".bss".into(),
            virtual_address: 0x402000,
            virtual_size: 0x100,
            file_offset: 0,
            file_size: 0,
            is_executable: false,
            is_readable: true,
            is_writable: true,
        })
        .build()
        .expect("sectioned fixture");

        let src = r#"
            let at_zero = binary.read_bytes(0, 4);
            let at_bss = binary.read_bytes(addr("0x402000"), 4);
            emit(#{ kind: "reads", zero_len: at_zero.len(), bss_len: at_bss.len() });
        "#;
        let out = run_script(&bin, src, "sectioned_read.rhai", ScriptLimits::default());
        assert_eq!(out.status, ScriptRunStatus::Ok, "{:?}", out.diagnostics);
        let d = out.findings[0].data.as_ref().expect("data");
        assert_eq!(d["zero_len"], serde_json::json!(0));
        assert_eq!(d["bss_len"], serde_json::json!(0));
    }
}
