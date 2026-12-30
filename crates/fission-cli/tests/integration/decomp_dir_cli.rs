//! `fission_cli decomp-dir`: every program under a folder, in one process.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use fission_util::tempdir::{TempDir, tempdir};
use serde_json::Value;

const BINARIES: [&str; 3] = ["arm64/csel.so", "win/fkb.exe", "x86/typedb.so"];

fn fixture(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(name);
    std::fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

fn typedb() -> Vec<u8> {
    fixture("tests/fixtures/typedb_project_x86_64.so")
}

/// An ELF whose class byte no loader accepts. (A merely truncated ELF is not
/// a failure: `decomp` prints a unit with no functions for it.)
fn broken() -> Vec<u8> {
    let mut bytes = typedb();
    bytes[4] = 7;
    bytes
}

fn write(dir: &Path, rel: &str, bytes: &[u8]) {
    let path = dir.join(rel);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, bytes).unwrap();
}

/// Three programs of different architectures, a text file, a binary that fails
/// to load and, on unix, a symbolic link.
fn corpus() -> TempDir {
    let folder = tempdir().unwrap();
    let dir = folder.path();
    write(dir, "x86/typedb.so", &typedb());
    write(
        dir,
        "win/fkb.exe",
        &fixture("tests/fixtures/fkb_windows_x86_64.exe"),
    );
    write(
        dir,
        "arm64/csel.so",
        &fixture("../fission-sleigh/fixtures/a64_csel_select.so"),
    );
    write(dir, "notes.txt", b"just some notes\n");
    write(dir, "broken.so", &broken());
    #[cfg(unix)]
    std::os::unix::fs::symlink(dir.join("x86/typedb.so"), dir.join("link.so")).unwrap();
    folder
}

fn cli() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_fission_cli"));
    command.env("FISSION_BENCHMARK_NO_CACHE", "1");
    command
}

fn run(args: &[&str]) -> Output {
    cli().args(args).output().expect("run fission_cli")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// stderr with the error report's line wrapping undone: where it wraps depends
/// on how long the temporary paths are.
fn error_text(bytes: &[u8]) -> String {
    text(bytes)
        .replace('│', " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn ok(output: &Output) {
    assert!(
        output.status.success(),
        "{}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        text(&output.stdout),
        text(&output.stderr)
    );
}

fn str(path: &Path) -> &str {
    path.to_str().expect("utf-8 path")
}

fn decomp_dir(folder: &Path, out: &Path, extra: &[&str]) -> Output {
    let mut args = vec!["decomp-dir", str(folder), "-o", str(out)];
    args.extend_from_slice(extra);
    run(&args)
}

fn json(path: &Path) -> Value {
    let bytes = std::fs::read(path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    serde_json::from_slice(&bytes).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

fn summary(out: &Path) -> Value {
    json(&out.join("summary.json"))
}

fn rows(out: &Path) -> Vec<Value> {
    summary(out)["results"].as_array().expect("results").clone()
}

fn row(out: &Path, rel: &str) -> Value {
    rows(out)
        .into_iter()
        .find(|row| row["path"] == rel)
        .unwrap_or_else(|| panic!("no row for {rel}: {}", summary(out)))
}

fn output_of(out: &Path, rel: &str) -> PathBuf {
    out.join("files").join(format!("{rel}.c"))
}

/// Without the fields that record time.
fn timeless(mut rows: Value) -> Value {
    for row in rows.as_array_mut().expect("rows") {
        row.as_object_mut()
            .expect("row")
            .retain(|key, _| !key.ends_with("_sec") && !key.ends_with("_ms"));
    }
    rows
}

#[test]
fn each_output_equals_the_single_file_command() {
    let (folder, out) = (corpus(), tempdir().unwrap());
    ok(&decomp_dir(folder.path(), out.path(), &[]));
    for rel in BINARIES {
        let alone = out.path().join("alone.c");
        ok(&run(&[
            "--no-db",
            "decomp",
            str(&folder.path().join(rel)),
            "--project",
            "-o",
            str(&alone),
        ]));
        assert_eq!(
            text(&std::fs::read(output_of(out.path(), rel)).unwrap()),
            text(&std::fs::read(&alone).unwrap()),
            "{rel}"
        );
    }
}

/// `lib/Foo.so` and `lib/foo.so` would be one output where case is ignored.
#[test]
fn names_that_differ_only_in_case_keep_both_outputs() {
    const PAIR: [&str; 2] = ["lib/Foo.so", "lib/foo.so"];
    let (folder, out) = (tempdir().unwrap(), tempdir().unwrap());
    let dir = folder.path();
    write(dir, PAIR[0], &typedb());
    // A folder that ignores case cannot hold both; the naming has unit tests.
    if dir.join(PAIR[1]).exists() {
        return;
    }
    let csel = fixture("../fission-sleigh/fixtures/a64_csel_select.so");
    write(dir, PAIR[1], &csel);
    ok(&decomp_dir(dir, out.path(), &[]));
    let outputs = PAIR.map(|rel| row(out.path(), rel)["output"].as_str().unwrap().to_string());
    assert_ne!(outputs[0].to_lowercase(), outputs[1].to_lowercase());
    for (rel, output) in PAIR.iter().zip(&outputs) {
        let alone = out.path().join("alone.c");
        ok(&run(&[
            "--no-db",
            "decomp",
            str(&dir.join(rel)),
            "--project",
            "-o",
            str(&alone),
        ]));
        assert_eq!(
            text(&std::fs::read(out.path().join(output)).unwrap()),
            text(&std::fs::read(&alone).unwrap()),
            "{rel}"
        );
    }
    // The same names again, so the results are reused.
    let first = rows(out.path());
    ok(&decomp_dir(dir, out.path(), &[]));
    assert_eq!(rows(out.path()), first);
}

#[test]
fn json_output_equals_decomp_all_json() {
    let (folder, out) = (corpus(), tempdir().unwrap());
    let run_all = decomp_dir(folder.path(), out.path(), &["--json", "--no-stats"]);
    ok(&run_all);
    let printed: Value = serde_json::from_slice(&run_all.stdout).expect("stdout is the summary");
    assert_eq!(printed, summary(out.path()));
    for rel in BINARIES {
        let alone = out.path().join("alone.json");
        ok(&run(&[
            "--no-db",
            "decomp",
            str(&folder.path().join(rel)),
            "--all",
            "--json",
            "--no-stats",
            "-o",
            str(&alone),
        ]));
        let batched = out.path().join("files").join(format!("{rel}.json"));
        assert_eq!(timeless(json(&batched)), timeless(json(&alone)), "{rel}");
    }
}

/// Files run concurrently over one gate, so neither how many renders are
/// allowed nor which file starts first may change what is printed.
#[test]
fn outputs_do_not_depend_on_jobs_or_neighbours() {
    let folder = corpus();
    write(folder.path(), "x86/copy.so", &typedb());
    let files = [
        "arm64/csel.so",
        "win/fkb.exe",
        "x86/copy.so",
        "x86/typedb.so",
    ];
    let tree = |jobs: &str, order: &str| -> Vec<String> {
        let out = tempdir().unwrap();
        let mut command = cli();
        command.args([
            "decomp-dir",
            str(folder.path()),
            "-o",
            str(out.path()),
            "--jobs",
            jobs,
        ]);
        // Read only by a debug build, which is what the tests run.
        command.env("FISSION_DECOMP_DIR_TEST_ORDER", order);
        ok(&command.output().expect("run fission_cli"));
        files
            .iter()
            .map(|rel| text(&std::fs::read(output_of(out.path(), rel)).unwrap()))
            .collect()
    };
    let one = tree("1", "");
    assert_eq!(tree("8", ""), one);
    assert_eq!(tree("8", "reverse"), one);
    let alone = tempdir().unwrap();
    for (rel, batched) in files.iter().zip(&one) {
        let out = alone.path().join("alone.c");
        ok(&run(&[
            "--no-db",
            "decomp",
            str(&folder.path().join(rel)),
            "--project",
            "-o",
            str(&out),
        ]));
        assert_eq!(batched, &text(&std::fs::read(&out).unwrap()), "{rel}");
    }
}

#[test]
fn skipped_and_failed_files_do_not_stop_the_rest() {
    let (folder, out) = (corpus(), tempdir().unwrap());
    let output = decomp_dir(folder.path(), out.path(), &[]);
    ok(&output);
    let skipped: Vec<String> = summary(out.path())["skipped"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| format!("{} {}", entry["path"], entry["reason"]))
        .collect();
    let mut expected = vec!["\"notes.txt\" \"not a program\""];
    if cfg!(unix) {
        expected.insert(0, "\"link.so\" \"symbolic link\"");
    }
    assert_eq!(skipped, expected);

    let broken = row(out.path(), "broken.so");
    assert_eq!(broken["status"], "failed");
    assert!(broken["error"].is_string(), "{broken}");
    assert_eq!(broken["output"], Value::Null);
    assert!(!output_of(out.path(), "broken.so").exists());
    for rel in BINARIES {
        let row = row(out.path(), rel);
        assert!(row["status"] == "ok" || row["status"] == "partial", "{row}");
        assert_eq!(row["error"], Value::Null);
        assert!(row["functions_total"].as_u64().unwrap() > 0, "{row}");
        assert_eq!(row["output"], format!("files/{rel}.c"));
    }
    assert_eq!(rows(out.path()).len(), BINARIES.len() + 1);
    let stdout = text(&output.stdout);
    for line in ["broken.so", "notes.txt", "x86/typedb.so"] {
        assert!(stdout.contains(line), "{stdout}");
    }
    // No temporary file is left beside the outputs.
    let left: Vec<_> = std::fs::read_dir(out.path().join("files/x86"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(left, ["typedb.so.c"]);
}

#[test]
fn out_inside_dir_is_refused() {
    let folder = corpus();
    let out = folder.path().join("out");
    let output = decomp_dir(folder.path(), &out, &[]);
    assert!(!output.status.success());
    let stderr = error_text(&output.stderr);
    assert!(stderr.contains("inside the input directory"), "{stderr}");
    assert!(!out.exists());
}

#[test]
fn a_folder_with_no_program_succeeds() {
    let (folder, out) = (tempdir().unwrap(), tempdir().unwrap());
    write(folder.path(), "notes.txt", b"just some notes\n");
    ok(&decomp_dir(folder.path(), out.path(), &[]));
    assert!(rows(out.path()).is_empty());
    assert_eq!(summary(out.path())["skipped"].as_array().unwrap().len(), 1);
}

#[test]
fn every_binary_failing_exits_nonzero() {
    let (folder, out) = (tempdir().unwrap(), tempdir().unwrap());
    write(folder.path(), "broken.so", &broken());
    let output = decomp_dir(folder.path(), out.path(), &[]);
    assert!(!output.status.success());
    assert_eq!(row(out.path(), "broken.so")["status"], "failed");
}

#[test]
fn a_second_run_reuses_ok_results() {
    let (folder, out) = (tempdir().unwrap(), tempdir().unwrap());
    write(folder.path(), "typedb.so", &typedb());
    let output = output_of(out.path(), "typedb.so");
    let written = || std::fs::metadata(&output).unwrap().modified().unwrap();
    let go = |extra: &[&str]| {
        // Far enough apart for any file system's modification times.
        std::thread::sleep(std::time::Duration::from_millis(1100));
        ok(&decomp_dir(folder.path(), out.path(), extra));
    };

    go(&[]);
    assert_eq!(row(out.path(), "typedb.so")["status"], "ok");
    let first = written();
    go(&[]);
    assert_eq!(written(), first, "an unchanged input is not redone");
    assert_eq!(row(out.path(), "typedb.so")["status"], "ok");
    go(&["--no-warnings"]);
    let other_options = written();
    assert_ne!(other_options, first, "other options redo it");

    let mut changed = typedb();
    changed.push(0);
    write(folder.path(), "typedb.so", &changed);
    go(&["--no-warnings"]);
    let after_change = written();
    assert_ne!(after_change, other_options, "a changed input is redone");

    go(&["--no-warnings", "--force"]);
    assert_ne!(written(), after_change, "--force redoes everything");

    let forced = written();
    std::fs::remove_file(&output).unwrap();
    go(&["--no-warnings"]);
    assert_ne!(written(), forced, "a missing output is written again");
}

#[test]
fn an_output_written_for_other_content_is_not_reused() {
    let (folder, out) = (tempdir().unwrap(), tempdir().unwrap());
    let go = |bytes: Vec<u8>| {
        write(folder.path(), "program", &bytes);
        ok(&decomp_dir(folder.path(), out.path(), &[]));
        text(&std::fs::read(output_of(out.path(), "program")).unwrap())
    };
    let first = go(typedb());
    let other = go(fixture("tests/fixtures/fkb_windows_x86_64.exe"));
    assert_ne!(first, other);
    // The journal still has the `ok` row for the first content, and the output
    // path now holds what the second one printed.
    assert_eq!(go(typedb()), first);
}

#[test]
fn each_file_gets_its_own_saved_decisions() {
    let (folder, out) = (tempdir().unwrap(), tempdir().unwrap());
    let files = ["a/typedb.so", "b/typedb.so"];
    for rel in files {
        write(folder.path(), rel, &typedb());
    }
    let rename = |name: &str| {
        let decided = folder.path().join("b/typedb.so");
        ok(&run(&["db", str(&decided), "name", "0x12f0", name]));
    };
    let check = |name: &str| {
        ok(&decomp_dir(folder.path(), out.path(), &[]));
        for rel in files {
            let alone = out.path().join("alone.c");
            ok(&run(&[
                "decomp",
                str(&folder.path().join(rel)),
                "--project",
                "-o",
                str(&alone),
            ]));
            let batched = text(&std::fs::read(output_of(out.path(), rel)).unwrap());
            assert_eq!(batched, text(&std::fs::read(&alone).unwrap()), "{rel}");
            assert_eq!(batched.contains(name), rel.starts_with('b'), "{rel}");
        }
    };
    rename("renamed_by_hand");
    check("renamed_by_hand");
    // A changed decision redoes that file.
    rename("renamed_again");
    check("renamed_again");
}

/// In the fixture, how many arguments `front` takes follows from `sink`'s
/// declaration, through a cache keyed by the binary's content. Two copies with
/// different decisions must not share it.
#[test]
fn identical_files_with_different_decisions_do_not_share_facts() {
    let (folder, out) = (tempdir().unwrap(), tempdir().unwrap());
    let files = ["a/fwd.o", "b/fwd.o"];
    for rel in files {
        let object = fixture("tests/fixtures/forwarded_arity_x86_64.o");
        write(folder.path(), rel, &object);
    }
    ok(&run(&[
        "db",
        str(&folder.path().join("b/fwd.o")),
        "sig",
        "0x100000",
        "long long sink(long long a, long long b, long long c)",
    ]));
    ok(&decomp_dir(folder.path(), out.path(), &[]));
    let [plain, decided] = files.map(|rel| {
        let alone = out.path().join("alone.c");
        ok(&run(&[
            "decomp",
            str(&folder.path().join(rel)),
            "--project",
            "-o",
            str(&alone),
        ]));
        let batched = text(&std::fs::read(output_of(out.path(), rel)).unwrap());
        assert_eq!(batched, text(&std::fs::read(&alone).unwrap()), "{rel}");
        batched
    });
    assert_ne!(plain, decided, "the declaration must reach the output");
}

/// The same holds for whatever else lies beside a file: here a debug
/// companion that declares `sink`, next to one of two identical programs.
#[test]
fn identical_files_beside_different_debug_companions_do_not_share_facts() {
    let (folder, out) = (tempdir().unwrap(), tempdir().unwrap());
    let files = ["a/program", "b/program"];
    for rel in files {
        let program = fixture("tests/fixtures/forwarded_arity_x86_64.elf");
        write(folder.path(), rel, &program);
    }
    write(
        folder.path(),
        "b/forwarded_arity_x86_64.debug",
        &fixture("tests/fixtures/forwarded_arity_x86_64.debug"),
    );
    ok(&decomp_dir(folder.path(), out.path(), &[]));
    let [plain, described] = files.map(|rel| {
        let alone = out.path().join("alone.c");
        ok(&run(&[
            "--no-db",
            "decomp",
            str(&folder.path().join(rel)),
            "--project",
            "-o",
            str(&alone),
        ]));
        let batched = text(&std::fs::read(output_of(out.path(), rel)).unwrap());
        assert_eq!(batched, text(&std::fs::read(&alone).unwrap()), "{rel}");
        batched
    });
    assert_ne!(
        plain, described,
        "the debug companion must reach the output"
    );
}

#[test]
fn a_skip_that_matches_nothing_warns() {
    let (folder, out) = (corpus(), tempdir().unwrap());
    let output = decomp_dir(
        folder.path(),
        out.path(),
        &["--skip", "x86", "--skip", "no/such"],
    );
    ok(&output);
    let stderr = text(&output.stderr);
    assert!(stderr.contains("--skip no/such"), "{stderr}");
    assert!(!stderr.contains("--skip x86"), "{stderr}");
    assert!(
        rows(out.path())
            .iter()
            .all(|row| row["path"] != "x86/typedb.so")
    );
}

#[test]
fn load_flags_that_cannot_apply_to_a_folder_only_warn() {
    let (folder, out) = (tempdir().unwrap(), tempdir().unwrap());
    write(folder.path(), "typedb.so", &typedb());
    let output = run(&[
        "--language",
        "AARCH64:LE:64:v8A",
        "--arch",
        "arm64",
        "--db",
        "no-such.json",
        "decomp-dir",
        str(folder.path()),
        "-o",
        str(out.path()),
    ]);
    ok(&output);
    assert_eq!(row(out.path(), "typedb.so")["status"], "ok");
    let stderr = text(&output.stderr);
    for flag in ["--language", "--arch", "--db"] {
        assert!(
            stderr.contains(&format!("`{flag}` is accepted but ignored by `decomp-dir`")),
            "{stderr}"
        );
    }
}

#[test]
fn contract_v1_counts_results_only() {
    let (folder, out) = (corpus(), tempdir().unwrap());
    let contract = |folder: &Path, out: &Path, extra: &[&str]| {
        let mut args = vec!["--contract", "v1"];
        args.extend_from_slice(extra);
        args.extend_from_slice(&["decomp-dir", str(folder), "-o", str(out), "--json"]);
        let output = run(&args);
        let body: Value = serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|error| panic!("{error}: {}", text(&output.stderr)));
        (output.status.code(), body)
    };

    let (code, body) = contract(folder.path(), out.path(), &[]);
    assert_eq!(code, Some(0), "{body}");
    let attempted = BINARIES.len() + 1;
    assert_eq!(body["summary"]["total"], attempted);
    assert_eq!(body["summary"]["failed"], 1);
    assert_eq!(body["data"]["results"].as_array().unwrap().len(), attempted);

    let (code, body) = contract(folder.path(), out.path(), &["--fail-on-partial"]);
    assert_eq!(code, Some(4), "{body}");
    assert_eq!(body["error"]["code"], "partial_failure");

    let (none, out) = (tempdir().unwrap(), tempdir().unwrap());
    write(none.path(), "notes.txt", b"just some notes\n");
    write(none.path(), "broken.so", &broken());
    let (code, body) = contract(none.path(), out.path(), &[]);
    assert_ne!(code, Some(0), "{body}");
    assert_eq!(body["error"]["code"], "all_items_failed");
}

#[cfg(target_os = "linux")]
#[test]
fn a_failing_journal_write_stops_the_run() {
    let (folder, out) = (corpus(), tempdir().unwrap());
    std::os::unix::fs::symlink("/dev/full", out.path().join("journal.jsonl")).unwrap();
    let output = decomp_dir(folder.path(), out.path(), &[]);
    assert!(!output.status.success());
    let stdout = text(&output.stdout);
    assert!(
        !stdout.lines().any(|line| line.starts_with("ok ")),
        "{stdout}"
    );
}

fn first_address(binary: &Path) -> String {
    let output = run(&[
        "--no-db",
        "decomp",
        str(binary),
        "--all",
        "--json",
        "--no-stats",
    ]);
    ok(&output);
    let rows: Value = serde_json::from_slice(&output.stdout).expect("JSON rows");
    rows[0]["address"].as_str().expect("address").to_string()
}

/// A run over `folder` with one of the debug build's test variables set.
fn decomp_dir_with(folder: &Path, out: &Path, variable: &str, value: &str) -> Output {
    cli()
        .args(["decomp-dir", str(folder), "-o", str(out)])
        .env(variable, value)
        .output()
        .expect("run fission_cli")
}

#[test]
fn a_proven_crash_is_left_out_on_the_third_run() {
    let (folder, out) = (corpus(), tempdir().unwrap());
    let address = first_address(&folder.path().join("x86/typedb.so"));
    let go = || {
        decomp_dir_with(
            folder.path(),
            out.path(),
            "FISSION_DECOMP_DIR_TEST_ABORT",
            &format!("x86/typedb.so:{address}"),
        )
    };
    assert!(!go().status.success(), "the run dies");
    assert!(!go().status.success(), "it dies again, alone");
    let third = go();
    ok(&third);
    let printed = text(&third.stdout);
    assert!(
        printed.contains("reproduce: fission_cli decomp"),
        "{printed}"
    );

    let crashed = row(out.path(), "x86/typedb.so");
    assert_eq!(crashed["status"], "partial", "{crashed}");
    assert_eq!(crashed["crashed_functions"], serde_json::json!([address]));
    assert!(crashed["error"].is_string(), "{crashed}");
    let reproduce = crashed["reproduce"].as_array().unwrap();
    assert!(
        reproduce[0]
            .as_str()
            .unwrap()
            .contains("fission_cli decomp"),
        "{crashed}"
    );
    assert!(
        reproduce[1]
            .as_str()
            .unwrap()
            .ends_with(&format!("--addr {address}")),
        "{crashed}"
    );
    let written = text(&std::fs::read(output_of(out.path(), "x86/typedb.so")).unwrap());
    let address = address.trim_start_matches("0x");
    assert!(!written.contains(address), "{written}");
    for rel in ["arm64/csel.so", "win/fkb.exe"] {
        assert_eq!(row(out.path(), rel)["status"], "ok");
    }
}

#[test]
fn a_crashed_stage_marks_the_file_crashed() {
    let (folder, out) = (corpus(), tempdir().unwrap());
    let go = || {
        decomp_dir_with(
            folder.path(),
            out.path(),
            "FISSION_DECOMP_DIR_TEST_ABORT",
            "x86/typedb.so:discover",
        )
    };
    assert!(!go().status.success());
    assert!(!go().status.success());
    ok(&go());
    let crashed = row(out.path(), "x86/typedb.so");
    assert_eq!(crashed["status"], "crashed", "{crashed}");
    assert_eq!(crashed["output"], Value::Null);
    assert!(
        crashed["error"].as_str().unwrap().contains("discover"),
        "{crashed}"
    );
    assert_eq!(crashed["reproduce"].as_array().unwrap().len(), 1);
    assert_eq!(row(out.path(), "win/fkb.exe")["status"], "ok");
}

#[test]
fn a_suspect_that_survives_alone_is_cleared() {
    let (folder, out) = (corpus(), tempdir().unwrap());
    let address = first_address(&folder.path().join("x86/typedb.so"));
    let died = decomp_dir_with(
        folder.path(),
        out.path(),
        "FISSION_DECOMP_DIR_TEST_ABORT",
        &format!("x86/typedb.so:{address}"),
    );
    assert!(!died.status.success());
    let next = decomp_dir(folder.path(), out.path(), &[]);
    ok(&next);
    let cleared = row(out.path(), "x86/typedb.so");
    assert_eq!(cleared["status"], "ok", "{cleared}");
    assert_eq!(cleared["crashed_functions"], serde_json::json!([]));
    // What was in flight did not die alone: say so, and what it was.
    let told = summary(out.path())["not_reproduced"].clone();
    assert!(
        told.as_array()
            .unwrap()
            .contains(&serde_json::json!({ "path": "x86/typedb.so", "unit": address })),
        "{told}"
    );
    let stderr = text(&next.stderr);
    assert!(stderr.contains("fails alone"), "{stderr}");
    ok(&decomp_dir(folder.path(), out.path(), &[]));
    assert_eq!(summary(out.path())["not_reproduced"], serde_json::json!([]));
}

#[cfg(unix)]
#[test]
fn an_interrupt_condemns_nothing() {
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let (folder, out) = (corpus(), tempdir().unwrap());
    let address = first_address(&folder.path().join("x86/typedb.so"));
    let child = cli()
        .args(["decomp-dir", str(folder.path()), "-o", str(out.path())])
        .env(
            "FISSION_DECOMP_DIR_TEST_HANG",
            format!("x86/typedb.so:{address}"),
        )
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("run fission_cli");
    let wanted = u64::from_str_radix(address.trim_start_matches("0x"), 16).unwrap();
    let started = || {
        std::fs::read_to_string(out.path().join("journal.jsonl")).is_ok_and(|journal| {
            journal.lines().any(|line| {
                serde_json::from_str::<Value>(line).is_ok_and(|record| {
                    record["record"] == "start"
                        && record["file"] == "x86/typedb.so"
                        && record["unit"]["function"] == wanted
                })
            })
        })
    };
    let deadline = Instant::now() + Duration::from_secs(60);
    while !started() {
        assert!(Instant::now() < deadline, "the function never started");
        std::thread::sleep(Duration::from_millis(50));
    }
    ok(&Command::new("kill")
        .args(["-INT", &child.id().to_string()])
        .output()
        .expect("run kill"));
    let output = child.wait_with_output().expect("wait for fission_cli");
    assert_eq!(output.status.code(), Some(130));
    let stderr = text(&output.stderr);
    assert!(
        stderr.contains("x86/typedb.so") && stderr.contains(&address),
        "{stderr}"
    );
    assert!(
        stderr.lines().any(|line| {
            line.contains("reproduce: fission_cli decomp")
                && line.ends_with(&format!("--addr {address}"))
        }),
        "{stderr}"
    );

    ok(&decomp_dir(folder.path(), out.path(), &[]));
    let row = row(out.path(), "x86/typedb.so");
    assert_eq!(row["status"], "ok", "{row}");
    assert_eq!(row["crashed_functions"], serde_json::json!([]));
}

#[test]
fn an_abandoned_render_is_listed_as_still_running() {
    let (folder, out) = (tempdir().unwrap(), tempdir().unwrap());
    write(folder.path(), "typedb.so", &typedb());
    let address = first_address(&folder.path().join("typedb.so"));
    let output = cli()
        .args([
            "decomp-dir",
            str(folder.path()),
            "-o",
            str(out.path()),
            "--timeout-ms",
            "1000",
        ])
        .env(
            "FISSION_DECOMP_DIR_TEST_HANG",
            format!("typedb.so:{address}"),
        )
        .output()
        .expect("run fission_cli");
    ok(&output);
    let row = row(out.path(), "typedb.so");
    assert_eq!(row["status"], "partial", "{row}");
    assert_eq!(row["functions_timed_out"], 1);
    assert_eq!(
        summary(out.path())["still_running"],
        serde_json::json!([{ "path": "typedb.so", "address": address }])
    );
}

fn journal(out: &Path) -> Vec<Value> {
    std::fs::read_to_string(out.join("journal.jsonl"))
        .expect("journal")
        .lines()
        .map(|line| serde_json::from_str(line).expect("record"))
        .collect()
}

#[test]
fn suspects_of_one_file_are_probed_in_one_load() {
    let (folder, out) = (tempdir().unwrap(), tempdir().unwrap());
    write(folder.path(), "typedb.so", &typedb());
    ok(&decomp_dir(folder.path(), out.path(), &[]));
    // What a run killed with two renders in flight leaves behind.
    let records = journal(out.path());
    let functions: Vec<Value> = records
        .iter()
        .filter(|record| record["record"] == "start" && record["unit"]["function"].is_u64())
        .take(2)
        .cloned()
        .collect();
    assert_eq!(functions.len(), 2);
    let mut killed = vec![records[0].clone()];
    killed.extend(functions);
    let mut text = std::fs::read_to_string(out.path().join("journal.jsonl")).unwrap();
    for record in &killed {
        text.push_str(&format!("{record}\n"));
    }
    std::fs::write(out.path().join("journal.jsonl"), text).unwrap();
    let before = journal(out.path()).len();

    ok(&decomp_dir(folder.path(), out.path(), &[]));
    let solo: Vec<Value> = journal(out.path())
        .split_off(before)
        .into_iter()
        .filter(|record| record["record"] == "start" && record["solo"] == true)
        .collect();
    let runs = solo
        .iter()
        .filter(|record| record["unit"]["phase"] == "discover")
        .count();
    let rendered = solo
        .iter()
        .filter(|record| record["unit"]["function"].is_u64())
        .count();
    assert_eq!((runs, rendered), (1, 2), "{solo:?}");
    assert_eq!(row(out.path(), "typedb.so")["status"], "ok");
}

#[test]
fn a_folder_named_files_is_not_overwritten() {
    let base = tempdir().unwrap();
    write(base.path(), "files/foo", &typedb());
    write(
        base.path(),
        "files/foo.c",
        b"int main(void) { return 0; }\n",
    );
    let output = cli()
        .args(["decomp-dir", "files", "-o", "."])
        .current_dir(base.path())
        .output()
        .expect("run fission_cli");
    assert!(!output.status.success());
    assert_eq!(
        std::fs::read(base.path().join("files/foo.c")).unwrap(),
        b"int main(void) { return 0; }\n"
    );
}

/// `a` wants `files/a.c`, where the folder `a.c` needs a directory.
#[test]
fn a_file_whose_output_cannot_be_written_fails_alone() {
    let (folder, out) = (tempdir().unwrap(), tempdir().unwrap());
    write(folder.path(), "a", &typedb());
    write(
        folder.path(),
        "a.c/b",
        &fixture("tests/fixtures/fkb_windows_x86_64.exe"),
    );
    ok(&decomp_dir(folder.path(), out.path(), &[]));
    let mut failed: Vec<bool> = rows(out.path())
        .iter()
        .map(|row| row["status"] == "failed")
        .collect();
    failed.sort_unstable();
    assert_eq!(failed, [false, true], "{}", summary(out.path()));
}

#[test]
fn jobs_also_bounds_the_files_in_flight() {
    let (folder, out) = (corpus(), tempdir().unwrap());
    ok(&decomp_dir(folder.path(), out.path(), &["--jobs", "1"]));
    let mut order: Vec<String> = journal(out.path())
        .iter()
        .filter_map(|record| record["file"].as_str().or(record["path"].as_str()))
        .map(str::to_string)
        .collect();
    order.dedup();
    let mut distinct = order.clone();
    distinct.sort();
    distinct.dedup();
    assert_eq!(order.len(), distinct.len(), "interleaved: {order:?}");
}

#[test]
fn a_suspect_still_running_is_not_reported_as_cleared() {
    let (folder, out) = (tempdir().unwrap(), tempdir().unwrap());
    write(folder.path(), "typedb.so", &typedb());
    let address = first_address(&folder.path().join("typedb.so"));
    let fault = format!("typedb.so:{address}");
    let died = decomp_dir_with(
        folder.path(),
        out.path(),
        "FISSION_DECOMP_DIR_TEST_ABORT",
        &fault,
    );
    assert!(!died.status.success());

    let hung = cli()
        .args(["decomp-dir", str(folder.path()), "-o", str(out.path())])
        .args(["--timeout-ms", "1000"])
        .env("FISSION_DECOMP_DIR_TEST_HANG", &fault)
        .output()
        .expect("run fission_cli");
    ok(&hung);
    // Others that were in flight with it may well have been cleared.
    let told = summary(out.path())["not_reproduced"].clone();
    assert!(
        told.as_array()
            .unwrap()
            .iter()
            .all(|unit| unit["unit"] != address.as_str()),
        "{told}"
    );
    let stderr = text(&hung.stderr);
    assert!(
        !stderr.contains(&format!("ran alone without dying: typedb.so {address}")),
        "{stderr}"
    );
    assert_eq!(
        summary(out.path())["still_running"],
        serde_json::json!([{ "path": "typedb.so", "address": address }])
    );
}

/// The journal of a run killed while `typedb.so` was in `stage`, appended to
/// that of a run that succeeded.
fn kill_in_stage(out: &Path, stage: &str) -> usize {
    let records = journal(out);
    let mut start = records
        .iter()
        .find(|record| record["record"] == "start" && record["unit"]["phase"] == "load")
        .cloned()
        .expect("a load");
    start["unit"]["phase"] = stage.into();
    let mut text = std::fs::read_to_string(out.join("journal.jsonl")).unwrap();
    text.push_str(&format!("{}\n{start}\n", records[0]));
    std::fs::write(out.join("journal.jsonl"), text).unwrap();
    journal(out).len()
}

#[test]
fn a_suspect_stage_runs_the_file_alone_and_renders_as_usual() {
    let (folder, out) = (tempdir().unwrap(), tempdir().unwrap());
    write(folder.path(), "typedb.so", &typedb());
    ok(&decomp_dir(folder.path(), out.path(), &["--jobs", "4"]));
    let before = kill_in_stage(out.path(), "facts");

    ok(&decomp_dir(folder.path(), out.path(), &["--jobs", "4"]));
    let starts: Vec<Value> = journal(out.path())
        .split_off(before)
        .into_iter()
        .filter(|record| record["record"] == "start")
        .collect();
    assert!(!starts.is_empty(), "the file has to be run again");
    for start in &starts {
        let is_stage = start["unit"]["phase"].is_string();
        assert_eq!(start["solo"], is_stage, "{start}");
    }
}

#[test]
fn a_debug_companion_added_later_redoes_the_file() {
    let (folder, out) = (tempdir().unwrap(), tempdir().unwrap());
    write(
        folder.path(),
        "program",
        &fixture("tests/fixtures/forwarded_arity_x86_64.elf"),
    );
    ok(&decomp_dir(folder.path(), out.path(), &[]));
    let plain = text(&std::fs::read(output_of(out.path(), "program")).unwrap());
    write(
        folder.path(),
        "forwarded_arity_x86_64.debug",
        &fixture("tests/fixtures/forwarded_arity_x86_64.debug"),
    );
    ok(&decomp_dir(folder.path(), out.path(), &[]));
    let described = text(&std::fs::read(output_of(out.path(), "program")).unwrap());
    assert_ne!(plain, described);
}

#[test]
fn skip_leaves_a_file_out() {
    let (folder, out) = (corpus(), tempdir().unwrap());
    ok(&decomp_dir(
        folder.path(),
        out.path(),
        &["--skip", "x86/typedb.so"],
    ));
    assert!(
        summary(out.path())["skipped"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["path"] == "x86/typedb.so" && entry["reason"] == "--skip")
    );
    assert!(!output_of(out.path(), "x86/typedb.so").exists());
}
