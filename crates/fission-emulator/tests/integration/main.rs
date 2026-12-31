//! The crate's integration tests, one module per former test binary.
//!
//! Every `tests/*.rs` file used to be its own test binary, each linked
//! against the whole dependency graph. Linking them one by one was most of a
//! test build's time and disk (docs/BUILD_PERFORMANCE.md). A test's name is
//! now `<file>::<test>` in the binary `integration`; nextest still runs each
//! test in a process of its own.
//!
//! Kept as binaries of their own: `compatibility` (the Linux guest ABI) sets
//! the process-wide `FISSION_LIB_PATH`, which other tests must not share, and
//! `native_differential` is run by name (`--test`) in CI.
//!
//! A new file here must be declared below; `every_file_is_a_module` fails
//! when one is not, so a test cannot be silently left out.

mod aarch64_isa_semantics;
mod arm_neon_semantics;
mod m6800_family_semantics;
mod narrow_stack;
mod parallel_packets;
mod raw_image;
mod runtime_startup_syscalls;
mod userop_free_semantics;
// Shared by `corpus_dev_sweep` and `hle_coverage_smoke`; declared once here so
// the binary loads it once (clippy::duplicate_mod).
#[path = "../common/hle_coverage.rs"]
mod hle_coverage;

mod behavior_observation_fidelity;
mod breakpoints;
mod call_stack;
mod compress_debug;
mod const_space_load;
mod context_commits;
mod context_flow;
mod corpus_dev_sweep;
mod cortex_m_system_registers;
mod coverage_fidelity;
mod cpool_handle;
mod cpuid_userop;
mod cross_isa_semantics;
mod diag_alloc_meta;
mod diag_expand_stall;
mod diag_livelock;
mod diag_sections;
mod direct_memory_observation;
mod elf32_dyn;
mod emulated_unpack;
mod evex_masked_store;
mod float_varnodes;
mod formal_pcode;
mod formal_pcode_paths;
mod formal_replay;
mod format_c;
mod from_image;
mod fuzz_support;
mod guest_faults;
mod hexagon_packet_window;
mod hle_coverage_smoke;
mod hle_runtime_guard;
mod imported_elf_oracles;
mod instruction_budget;
mod instruction_semantics;
mod interp_block_cache;
mod interpreter_golden;
mod interpreter_shadow;
mod intra_instruction_branch;
mod jvm_dalvik_machine;
mod linux_32bit_user_mode;
mod linux_guest_tasks;
mod linux_libc_compare;
mod linux_libc_files;
mod linux_mmap_validation;
mod linux_process_identity;
mod linux_signal_syscalls;
mod m68k_isa_semantics;
mod m68k_linux;
mod mcu8_semantics;
mod metrics_unit;
mod mini_dynlink_closure;
mod mos6502_semantics;
mod observe_coverage;
mod observe_indirect;
mod parisc_linux;
mod qemu_differential;
mod rdtsc_userop;
mod reference_conformance;
mod reverse_continue;
mod risc_isa_semantics;
mod riscv_oracles;
mod self_loop_fast_path;
mod shadow_prop_unit;
mod signal_delivery_point;
mod simd_register_contract;
mod smoke_concolic_branch;
mod smoke_dyn_aarch64;
mod smoke_dyn_elf;
mod smoke_linux_hello;
mod smoke_pe_exit;
mod smoke_printf_malloc;
mod snapshot_validation;
mod sparc_window_semantics;
mod srd_semantic_replay;
mod static_crt_profile;
mod superh4_semantics;
mod symbolic_control_flow;
mod symbolic_in_place;
mod taint_flow;
mod taint_through_memory;
mod threaded_runs;
mod throughput_bench;
mod translation_coverage;
mod ttd_host_files;
mod ttd_launch_manifest;
mod ttd_sessions;
mod ttd_stdin_replay;
mod ttd_sym_unit;
mod ttd_travel;
mod unanswered_dispatch_is_counted;
mod unimplemented_call_stops;
mod unimplemented_opcode_is_reported;
mod unix_syscall_abi;
mod unmodelled_data_import;
mod userop_dispatch;
mod vector_userops;
mod vex_wide_crypto_ifma;
mod watchpoints;
mod wide_integer_semantics;
mod windows_crt;
mod windows_crt_api;
mod windows_legacy_apis;
mod windows_peb_ldr;
mod windows_seh;
mod windows_threads;
mod windows_tls;
mod z80_family_semantics;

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
