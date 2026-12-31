//! The crate's integration tests, one module per former test binary.
//!
//! Every `tests/*.rs` file used to be its own test binary, each linked
//! against the whole dependency graph. Linking them one by one was most of a
//! test build's time and disk (docs/BUILD_PERFORMANCE.md). A test's name is
//! now `<file>::<test>` in the binary `integration`; nextest still runs each
//! test in a process of its own.
//!
//! Kept as a binary of its own: `compatibility` (`tests/compatibility.rs`,
//! formerly `debug_session_cli`), the `debug` session on each backend the
//! host offers. The Windows CI jobs run it by name (`--test`) and build no
//! other test binary.
//!
//! A new file here must be declared below; `every_file_is_a_module` fails
//! when one is not, so a test cannot be silently left out.

mod aarch64_csel_cli;
mod aarch64_vector_userop_cli;
mod analysis_cache_cli;
mod analysis_db_cli;
mod archive_member_cli;
mod call_and_reverse_step_cli;
mod call_argument_fixtures_cli;
mod callee_arity_cli;
mod cli_wiring_tests;
mod contract_data_schemas_cli;
mod contract_unmapped_address_cli;
mod contract_v1_cli;
mod corner_case_operators_cli;
mod crypto_search_cli;
mod debug_capabilities_cli;
mod debug_oneshot_cli;
mod debug_provider_cli;
mod decomp_arm_hard_float_param_cli;
mod decomp_arm_userop_noop_cli;
mod decomp_coldfire_ppc_cli;
mod decomp_dir_cli;
mod decomp_isa_operations_cli;
mod decomp_layout_cli;
mod decomp_m68k_sh4_cli;
mod decomp_non_executable_address_cli;
mod decomp_request_identity_cli;
mod decomp_timeout_cli;
mod decomp_void_unobserved_return_cli;
mod dense_switch_cli;
mod disasm_window_cli;
mod docs_command_drift_cli;
mod elf_local_labels_cli;
mod emu_wasm_parity_cli;
mod evidence_cli;
mod firmware_record_formats_cli;
mod float_call_result_cli;
mod functiondb_identify_cli;
mod fuzz_cli;
mod fuzz_snapshot_cli;
mod host_file_and_output_safety;
mod identify_flirt_cli;
mod ignored_flags_cli;
mod incomplete_lift_cli;
mod json_contract_cli;
mod landing_pad_registers_cli;
mod llvm_ir_cli;
mod lookup_cli;
mod loongarch_vector_element_cli;
mod mcp_cli;
mod mcu8_decomp_cli;
mod model_file_cli;
mod pcode_topology_cli;
mod plugin_api_contract_cli;
mod rare_architectures_cli;
mod rare_isa_call_cli;
mod raw_image_dynamic_cli;
mod raw_image_languages_cli;
mod repeat_prefix_loop_cli;
mod resource_manifest_cli;
mod riscv_float_cast_cli;
mod riscv_vector_config_cli;
mod runtime_cli;
mod sandbox_dynamic_cli;
mod sandbox_output_cli;
mod schema_capabilities_cli;
mod select_ground_truth_cli;
mod signature_path_cli;
mod skill_cli;
mod string_navigation_cli;
mod switch_selector_cli;
mod typedb_decomp_cli;
mod unlace_processor_smoke_cli;
mod upx_unpack_cli;
mod verify_assurance_cli;
mod verify_embed_parity_cli;
mod wide_constant_cli;
mod work_budget_cli;

/// Compare diagnostic wording without depending on miette's terminal wrapping.
fn diagnostic_words(stderr: &[u8]) -> String {
    String::from_utf8_lossy(stderr)
        .split_whitespace()
        .filter(|word| *word != "│")
        .collect::<Vec<_>>()
        .join(" ")
}

#[test]
fn diagnostic_words_ignore_miette_line_wraps() {
    let wrapped = "  × the trace was recorded for another\n  │ image: /var/folders/long/path";
    assert!(!wrapped.contains("another image"));
    assert!(diagnostic_words(wrapped.as_bytes()).contains("another image"));
    let wrapped = "  × unsupported machine\n  │ for ELF: 0xffff";
    assert!(diagnostic_words(wrapped.as_bytes()).contains("unsupported machine for ELF"));
    assert!(
        !diagnostic_words(b"unsupported machine for PE").contains("unsupported machine for ELF")
    );
}

#[test]
fn every_file_is_a_module() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/integration");
    let declared = include_str!("main.rs");
    let mut missing = Vec::new();
    for entry in std::fs::read_dir(&dir).expect("read tests/integration") {
        let path = entry.expect("directory entry").path();
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if path.extension().is_some_and(|e| e == "rs")
            && stem != "main"
            && !declared.contains(&format!("\nmod {stem};\n"))
        {
            missing.push(stem.to_string());
        }
    }
    assert!(
        missing.is_empty(),
        "tests/integration files not declared in main.rs: {missing:?}"
    );
}
