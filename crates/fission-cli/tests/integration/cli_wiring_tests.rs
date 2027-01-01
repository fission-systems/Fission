//! Integration tests for CLI surface wiring added across subcommands:
//! `decomp --jobs`, `script run` limits, `raw-pcode --optimize`,
//! `resources status`, `inventory program-metadata`, `db apply-report`/`recover`,
//! `list --facts`, `whatis --facts`, `languages --registers`, `api --const`/`--struct`,
//! `sandbox --taint-range` / PE argv, and `fuzz --minidump`.

use serde_json::Value;
use std::path::PathBuf;
use std::process::{Command, Output};

const WIN_EXE: &str = "crates/fission-emulator/fixtures/win_x64_write.exe";
const DWARF5: &str = "crates/fission-loader/fixtures/x64_dwarf5_strx.elf";
const CONCOLIC: &str = "crates/fission-emulator/fixtures/x64_concolic_branch_sys.elf";
const LIST_IMPORTS_SCRIPT: &str = "crates/fission-script/examples/list_imports.rhai";

fn repo_root() -> PathBuf {
    PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
}

fn cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(args)
        .env_remove("FISSION_CONTRACT")
        .current_dir(repo_root())
        .output()
        .expect("run fission_cli")
}

fn parse_json(output: &Output) -> Value {
    let stdout = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(stdout.trim()).unwrap_or_else(|err| {
        panic!(
            "stdout is not valid JSON ({err})\nstatus: {:?}\nstdout:\n{stdout}\nstderr:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

#[test]
fn resources_status_exposes_config_file_and_cache_dir() {
    let dir = fission_util::tempdir::tempdir().expect("tempdir");
    let cfg = dir.path().join("fission.toml");
    std::fs::write(&cfg, "[decompiler]\ntimeout_ms = 5000\n").expect("write config");
    let output = Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(["resources", "status", "--json"])
        .env("FISSION_CONFIG", &cfg)
        .env_remove("FISSION_CONTRACT")
        .current_dir(repo_root())
        .output()
        .expect("run resources status");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let body = parse_json(&output);
    assert_eq!(body["config_file"], cfg.display().to_string());
    assert!(body["cache_dir"].is_string(), "{body:#}");
}

#[test]
fn planted_cwd_and_ancestor_config_files_are_ignored() {
    let dir = fission_util::tempdir::tempdir().expect("tempdir");
    let nested = dir.path().join("a").join("b").join("c");
    std::fs::create_dir_all(&nested).expect("create nested dirs");
    let planted_log = dir.path().join("planted.log");
    let planted_cfg = format!(
        "[logging]\nfile = \"{}\"\n[decompiler.work_limits]\nrender_work = 1\n",
        planted_log.display()
    );
    let ancestor_cfg = dir.path().join("a").join("fission.toml");
    let cwd_cfg = nested.join("fission.toml");
    std::fs::write(&ancestor_cfg, &planted_cfg).expect("write ancestor config");
    std::fs::write(&cwd_cfg, &planted_cfg).expect("write cwd config");

    let empty_config_home = dir.path().join("empty-config-home");
    std::fs::create_dir_all(&empty_config_home).expect("create empty config home");
    let output = Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(["resources", "status", "--json"])
        .env_remove("FISSION_CONFIG")
        .env_remove("FISSION_CONTRACT")
        .env("XDG_CONFIG_HOME", &empty_config_home)
        .current_dir(&nested)
        .output()
        .expect("run resources status");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let body = parse_json(&output);
    assert!(
        body["config_file"] != cwd_cfg.display().to_string()
            && body["config_file"] != ancestor_cfg.display().to_string(),
        "planted config must not be loaded: {body:#}"
    );
    let created_logs: Vec<_> = std::fs::read_dir(dir.path())
        .expect("read tempdir")
        .filter_map(Result::ok)
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with("planted.log")
        })
        .collect();
    assert!(
        created_logs.is_empty(),
        "planted logging.file must not create files: {created_logs:?}"
    );
}

#[test]
fn inventory_program_metadata_includes_integrity_report() {
    let out = cli(&["inventory", "program-metadata", WIN_EXE]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let body = parse_json(&out);
    assert!(body["integrity_report"]["issues"].is_array(), "{body:#}");
    assert!(body.get("reconstruction").is_none());
}

#[test]
fn inventory_program_metadata_can_include_reconstruction_under_contract_v1() {
    let out = cli(&[
        "--contract",
        "v1",
        "inventory",
        "program-metadata",
        WIN_EXE,
        "--json",
        "--reconstruction",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let body = parse_json(&out);
    let ledger = &body["data"]["reconstruction"];
    let digest = ledger["loaded_bytes_sha256"]
        .as_str()
        .expect("image SHA-256");
    assert_eq!(digest.len(), 64);
    let functions = ledger["functions"].as_array().expect("function evidence");
    assert!(!functions.is_empty());
    assert!(
        functions
            .iter()
            .all(|row| row["verification_status"] == "unverified")
    );
}

#[test]
fn languages_registers_includes_register_tables() {
    let out = cli(&["languages", "--processor", "x86", "--registers", "--json"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let rows = parse_json(&out);
    let arr = rows.as_array().expect("languages array");
    let x64 = arr
        .iter()
        .find(|row| row["id"] == "x86:LE:64:default")
        .expect("x86:LE:64:default");
    let regs = x64["registers"].as_array().expect("registers array");
    assert!(!regs.is_empty(), "{x64:#}");
    assert!(regs.iter().any(|r| r["name"] == "rax"), "{x64:#}");
}

#[test]
fn api_const_and_struct_lookup_bundled_corpora() {
    let resolved = cli(&["api", "GENERIC_ACCESS:0x80000000", "--const", "--json"]);
    assert!(
        resolved.status.success(),
        "{}",
        String::from_utf8_lossy(&resolved.stderr)
    );
    let body = parse_json(&resolved);
    assert_eq!(body["kind"], "constant_resolution");
    assert_eq!(body["resolved"], "GENERIC_READ");

    let by_name = cli(&["api", "GENERIC_READ", "--const", "--json"]);
    assert!(
        by_name.status.success(),
        "{}",
        String::from_utf8_lossy(&by_name.stderr)
    );
    let by_name_json = parse_json(&by_name);
    assert_eq!(by_name_json["kind"], "constant");
    assert!(
        !by_name_json["matches"].as_array().unwrap().is_empty(),
        "{by_name_json:#}"
    );

    let st = cli(&["api", "UNICODE_STRING", "--struct", "--json"]);
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stderr)
    );
    let st_json = parse_json(&st);
    assert_eq!(st_json["kind"], "struct");
    assert_eq!(st_json["bits"], 64);
    assert!(!st_json["fields"].as_array().unwrap().is_empty());
}

#[test]
fn list_and_whatis_facts_attach_control_flow_and_provenance() {
    let list_out = cli(&["list", WIN_EXE, "--facts", "--json"]);
    assert!(
        list_out.status.success(),
        "{}",
        String::from_utf8_lossy(&list_out.stderr)
    );
    let list_json = parse_json(&list_out);
    let first = &list_json.as_array().expect("array")[0];
    assert!(first["is_noreturn"].is_boolean(), "{first:#}");
    assert!(first["provenance"].is_object(), "{first:#}");
    assert!(
        first["control_flow_facts"]["labels"].is_array(),
        "{first:#}"
    );

    let addr = first["address"].as_str().expect("address string");
    let whatis_out = cli(&["whatis", WIN_EXE, "--addr", addr, "--facts", "--json"]);
    assert!(
        whatis_out.status.success(),
        "{}",
        String::from_utf8_lossy(&whatis_out.stderr)
    );
    let whatis_json = parse_json(&whatis_out);
    assert!(whatis_json["is_noreturn"].is_boolean(), "{whatis_json:#}");
    assert!(whatis_json["provenance"].is_object(), "{whatis_json:#}");
    assert!(
        whatis_json["control_flow_facts"]["labels"].is_array(),
        "{whatis_json:#}"
    );
}

#[test]
fn raw_pcode_optimize_reports_optimizer_metadata() {
    let out = cli(&[
        "raw-pcode",
        WIN_EXE,
        "--addr",
        "0x140001000",
        "--optimize",
        "--json",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let body = parse_json(&out);
    assert_eq!(body["optimized"], true);
    assert!(body["optimization_rewrites"].is_u64(), "{body:#}");
}

#[test]
fn decomp_jobs_runs_batch_and_rejects_zero() {
    let zero = cli(&["decomp", WIN_EXE, "--all", "--jobs", "0"]);
    assert!(!zero.status.success());

    let out = cli(&[
        "decomp", WIN_EXE, "--all", "--jobs", "2", "--limit", "3", "--json",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let body = parse_json(&out);
    let arr = body.as_array().expect("decomp --all --json array");
    assert!(!arr.is_empty(), "{body:#}");
}

/// `--jobs` only parallelizes a batch; with a single-function target it would
/// be parsed and ignored, so the parser rejects it.
#[test]
fn decomp_jobs_without_a_batch_selection_is_rejected() {
    // Control: the same single-function decomp succeeds without `--jobs`.
    let control = cli(&["decomp", WIN_EXE, "--addr", "0x140001000", "--json"]);
    assert!(
        control.status.success(),
        "{}",
        String::from_utf8_lossy(&control.stderr)
    );

    let out = cli(&["decomp", WIN_EXE, "--addr", "0x140001000", "--jobs", "2"]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("required arguments were not provided"),
        "{stderr}"
    );
}

#[test]
fn script_run_exposes_script_limits_flags() {
    let ok = cli(&[
        "script",
        "run",
        DWARF5,
        "--script",
        LIST_IMPORTS_SCRIPT,
        "--max-ops",
        "50000",
        "--max-output-bytes",
        "4096",
        "--max-findings",
        "100",
        "--json",
    ]);
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let body = parse_json(&ok);
    assert_eq!(body["limits"]["max_operations"], 50000);
    assert_eq!(body["limits"]["max_findings"], 100);

    // Negative control: 1 op budget is not enough for the script.
    let too_tight = cli(&[
        "script",
        "run",
        DWARF5,
        "--script",
        LIST_IMPORTS_SCRIPT,
        "--max-ops",
        "1",
        "--json",
    ]);
    assert!(!too_tight.status.success());
}

#[test]
fn db_apply_report_and_recover_work_end_to_end() {
    let dir = fission_util::tempdir::tempdir().expect("tempdir");
    let bin = dir.path().join("sample.exe");
    std::fs::copy(repo_root().join(WIN_EXE), &bin).expect("copy fixture");
    let bin_str = bin.to_str().expect("utf8");

    let named = cli(&["db", bin_str, "name", "0x140001000", "entry_fn", "--json"]);
    assert!(
        named.status.success(),
        "{}",
        String::from_utf8_lossy(&named.stderr)
    );

    let report_out = cli(&["db", bin_str, "apply-report", "--json"]);
    assert!(
        report_out.status.success(),
        "{}",
        String::from_utf8_lossy(&report_out.stderr)
    );
    let report = parse_json(&report_out);
    assert_eq!(report["names_applied"], 1);
    assert_eq!(report["total_applied"], 1);

    let project_path = dir.path().join("sample.exe.fission.json");
    let lock_path = dir.path().join("sample.exe.fission.json.lock");
    let temp_path = dir
        .path()
        .join("sample.exe.fission.json.99999.stale_owner.0.tmp");
    std::fs::write(&lock_path, "pid=99999\nowner=stale\n").expect("write stale lock");
    std::fs::write(&temp_path, "{}").expect("write abandoned temp");
    assert!(project_path.exists());

    let dry = cli(&["db", bin_str, "recover", "--dry-run", "--json"]);
    assert!(
        dry.status.success(),
        "{}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let dry_json = parse_json(&dry);
    assert_eq!(dry_json["dry_run"], true);
    assert_eq!(dry_json["removed_stale_lock"], false);
    assert!(lock_path.exists());
    assert!(temp_path.exists());

    let rec = cli(&["db", bin_str, "recover", "--remove-stale-lock", "--json"]);
    assert!(
        rec.status.success(),
        "{}",
        String::from_utf8_lossy(&rec.stderr)
    );
    let rec_json = parse_json(&rec);
    assert_eq!(rec_json["removed_stale_lock"], true);
    assert!(!lock_path.exists());
    assert!(!temp_path.exists());
}

#[test]
fn sandbox_taint_range_and_pe_args_are_accepted() {
    let taint_out = cli(&[
        "sandbox",
        CONCOLIC,
        "--stdin-mock",
        "abc",
        "--taint-range",
        "0x400000:4",
        "--max-inst",
        "200",
        "--json",
    ]);
    assert!(
        taint_out.status.success(),
        "{}",
        String::from_utf8_lossy(&taint_out.stderr)
    );
    let taint_json = parse_json(&taint_out);
    assert!(
        taint_json["behavior"]["taint"].is_object(),
        "{taint_json:#}"
    );

    // `--taint-range` and `--sym-explore` must conflict.
    let conflict = cli(&[
        "sandbox",
        CONCOLIC,
        "--sym-explore",
        "--taint-range",
        "0x400000:4",
    ]);
    assert!(!conflict.status.success());

    // PE target with trailing guest args exercises PeProcessArgs wiring.
    let pe_out = cli(&[
        "sandbox",
        WIN_EXE,
        "--max-inst",
        "500",
        "--json",
        "--",
        "arg1",
        "arg two",
    ]);
    assert!(
        pe_out.status.success(),
        "{}",
        String::from_utf8_lossy(&pe_out.stderr)
    );
}

#[test]
fn fuzz_minidump_flags_validate_conflicts_and_bad_input() {
    // Missing target still fails with exit 2.
    let none = cli(&["fuzz"]);
    assert_eq!(none.status.code(), Some(2));

    // `--minidump` conflicts with binary-only flags and `--snapshot`.
    for bad in [
        ["fuzz", "app.elf", "--minidump", "crash.dmp"].as_slice(),
        ["fuzz", "--minidump", "crash.dmp", "--snapshot", "p.snap"].as_slice(),
        ["fuzz", "--minidump", "crash.dmp", "--addr", "0x1000"].as_slice(),
        ["fuzz", "--minidump", "crash.dmp", "--stdin"].as_slice(),
    ] {
        let out = cli(bad);
        assert!(!out.status.success(), "{bad:?} unexpectedly succeeded");
    }

    // `--thread-id` requires `--minidump`.
    let req = cli(&["fuzz", "app.elf", "--thread-id", "1"]);
    assert!(!req.status.success());

    // A non-minidump file passed to `--minidump` reaches `fuzz_minidump` and fails cleanly.
    let dir = fission_util::tempdir::tempdir().expect("tempdir");
    let bogus = dir.path().join("bogus.dmp");
    std::fs::write(&bogus, b"NOT_A_MINIDUMP").expect("write bogus dmp");
    let err = cli(&[
        "fuzz",
        "--minidump",
        bogus.to_str().expect("utf8"),
        "--thread-id",
        "1",
        "--minidump-entry",
        "0x1000",
        "--minidump-arg",
        "42",
        "--filespec-path",
        "0x2000",
    ]);
    assert!(!err.status.success());
    let stderr = String::from_utf8_lossy(&err.stderr);
    assert!(
        stderr.contains("minidump") || stderr.contains("not compiled"),
        "{stderr}"
    );
}
