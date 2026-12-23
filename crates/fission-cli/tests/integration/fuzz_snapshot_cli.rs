//! `fission_cli fuzz --snapshot`: a Windows process snapshot as the target.
//!
//! The fixture is built from source in `crates/fission-fuzz/fixtures/src`
//! (`winsnap_fixture.c`, a freestanding 32-bit DLL laid out as a snapshot);
//! nothing here is a third-party binary. The run itself needs the `fuzz`
//! cargo feature, so those tests exist only in a build that has it; the
//! argument checks do not.

use std::path::PathBuf;
use std::process::{Command, Output};

fn repo_root() -> PathBuf {
    PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
}

fn snapshot() -> String {
    repo_root()
        .join("crates/fission-fuzz/fixtures/winsnap_fixture.snap")
        .display()
        .to_string()
}

fn cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(args)
        .env_remove("FISSION_CONTRACT")
        .current_dir(repo_root())
        .output()
        .expect("run fission_cli")
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn a_target_is_required_and_a_snapshot_excludes_the_binary_flags() {
    let none = cli(&["fuzz"]);
    // Exit 2 is clap's; the handler's `unreachable!` (101) names --snapshot too.
    assert_eq!(none.status.code(), Some(2), "{}", stderr(&none));
    assert!(
        stderr(&none).contains("--snapshot"),
        "the error names the alternative: {}",
        stderr(&none)
    );

    let snap = snapshot();
    for conflicting in [
        vec!["fuzz", "app.elf", "--snapshot", &snap],
        vec!["fuzz", "--snapshot", &snap, "--addr", "0x1000"],
        vec!["fuzz", "--snapshot", &snap, "--stdin"],
        vec!["fuzz", "--snapshot", &snap, "--snapshot-at", "0x1000"],
    ] {
        let out = cli(&conflicting);
        assert!(!out.status.success(), "{conflicting:?} was accepted");
        assert!(
            stderr(&out).contains("cannot be used with"),
            "{conflicting:?}: {}",
            stderr(&out)
        );
    }
    // The snapshot-only flags are for a snapshot, not a binary.
    for flag in [["--target-module", "X.DLL"], ["--sibling-dir", "dir"]] {
        let out = cli(&["fuzz", "app.elf", flag[0], flag[1]]);
        assert!(!out.status.success(), "{flag:?} was accepted with a binary");
        assert!(
            stderr(&out).contains("cannot be used with"),
            "{flag:?}: {}",
            stderr(&out)
        );
    }
}

#[cfg(not(feature = "fuzz"))]
#[test]
fn without_the_fuzz_feature_a_snapshot_run_says_so() {
    let out = cli(&["fuzz", "--snapshot", &snapshot()]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("not compiled"), "{}", stderr(&out));
}

#[cfg(feature = "fuzz")]
mod run {
    use super::*;
    use serde_json::Value;

    fn fuzz_json(extra: &[&str]) -> (Output, Option<Value>) {
        let snap = snapshot();
        let mut args = vec![
            "fuzz",
            "--snapshot",
            &snap,
            "--seed",
            "1",
            "--execs",
            "20000",
            "--max-len",
            "32",
            "--max-inst",
            "20000",
            "--minimize-execs",
            "512",
            "--stop-on-crash",
            "--json",
        ];
        args.extend_from_slice(extra);
        let output = cli(&args);
        let body = serde_json::from_slice(&output.stdout).ok();
        (output, body)
    }

    #[test]
    fn the_report_is_the_fuzz_v1_json_and_finds_the_planted_overflow() {
        let (output, body) = fuzz_json(&[]);
        assert!(output.status.success(), "{}", stderr(&output));
        let report = body.expect("stdout is one JSON value");
        assert_eq!(report["schema"], "fission.fuzz.v1");
        assert_eq!(report["binary"], snapshot());
        assert_eq!(report["harness"]["kind"], "snapshot");
        assert_eq!(report["harness"]["entry"], 0x1c00_102a_u64);
        assert_eq!(
            report["harness"]["target_modules"],
            serde_json::json!(["WINSNAP_FIXTURE.DLL"])
        );
        let crash = &report["crashes"][0];
        assert_eq!(crash["kind"], "memory_fault");
        assert_eq!(crash["pc"], "0x1c001133");
        assert_eq!(crash["fault"]["access"], "write");
        assert_eq!(crash["fault"]["mapped"], false);
        assert_eq!(crash["reproduced"], true);
        assert!(
            crash["minimized"]["hex"]
                .as_str()
                .unwrap()
                .starts_with("465a21"),
            "{crash}"
        );
        assert_eq!(report["emulator_stops"], serde_json::json!({}));
    }

    #[test]
    fn the_same_seed_gives_the_same_report_but_timing() {
        let strip = |mut v: Value| {
            v.as_object_mut().unwrap().remove("timing");
            v
        };
        let (_, a) = fuzz_json(&[]);
        let (_, b) = fuzz_json(&[]);
        assert_eq!(strip(a.unwrap()), strip(b.unwrap()));
    }

    #[test]
    fn a_module_the_snapshot_does_not_list_is_an_error_not_a_silent_skip() {
        let (output, body) = fuzz_json(&["--target-module", "NOPE.DLL"]);
        assert!(!output.status.success());
        assert!(body.is_none(), "no report on an error");
        assert!(
            stderr(&output).contains("NOPE.DLL is not in the snapshot's module list"),
            "{}",
            stderr(&output)
        );
    }

    #[test]
    fn a_sibling_dir_that_cannot_be_read_is_an_error() {
        let (output, body) = fuzz_json(&["--sibling-dir", "no/such/dir"]);
        assert!(!output.status.success());
        assert!(body.is_none(), "no report on an error");
        assert!(
            stderr(&output).contains("no/such/dir"),
            "{}",
            stderr(&output)
        );
    }

    #[test]
    fn a_file_that_is_not_a_snapshot_is_refused() {
        let output = cli(&["fuzz", "--snapshot", "Cargo.toml", "--json"]);
        assert!(!output.status.success());
        assert!(
            stderr(&output).contains("not an FSNP v1 snapshot")
                || stderr(&output).contains("shorter than its header"),
            "{}",
            stderr(&output)
        );
    }
}
