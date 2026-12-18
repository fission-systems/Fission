//! `fission_cli runtime python` prints or writes the `fission_rt` module that
//! `decomp --lang python` output imports.

use std::path::PathBuf;
use std::process::{Command, Output};

fn cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(args)
        .env_remove("FISSION_CONTRACT")
        .output()
        .expect("run fission_cli")
}

fn module() -> &'static str {
    fission_decompiler::python_runtime_module()
}

fn stdout_json(output: &Output) -> serde_json::Value {
    let text = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(text.trim()).unwrap_or_else(|error| {
        panic!(
            "stdout is not JSON ({error}): {text}\nstderr: {}",
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("fission-runtime-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create scratch dir");
        Self(dir)
    }

    fn path(&self, file: &str) -> PathBuf {
        self.0.join(file)
    }

    fn arg(&self) -> &str {
        self.0.to_str().expect("utf-8 path")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn runtime_python_prints_the_embedded_module() {
    let output = cli(&["runtime", "python"]);
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), module());
    assert!(module().starts_with("# fission_rt api 1\n"));
}

#[test]
fn runtime_python_out_dir_writes_fission_rt_py() {
    let scratch = Scratch::new("out");
    let output = cli(&["runtime", "python", "--out", scratch.arg()]);
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let written = std::fs::read_to_string(scratch.path("fission_rt.py")).expect("fission_rt.py");
    assert_eq!(written, module());

    let file = scratch.path("x.py");
    let output = cli(&["runtime", "python", "--out", file.to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(std::fs::read_to_string(&file).unwrap(), module());
}

#[test]
fn runtime_python_refuses_to_replace_a_different_file_without_force() {
    let scratch = Scratch::new("force");
    let file = scratch.path("fission_rt.py");
    std::fs::write(&file, "# mine\n").unwrap();

    let refused = cli(&["runtime", "python", "--out", scratch.arg()]);
    assert_ne!(refused.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("--force"),
        "the refusal names --force: {}",
        String::from_utf8_lossy(&refused.stderr)
    );
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "# mine\n");

    let forced = cli(&["runtime", "python", "--out", scratch.arg(), "--force"]);
    assert_eq!(forced.status.code(), Some(0));
    assert_eq!(std::fs::read_to_string(&file).unwrap(), module());

    let same = cli(&["runtime", "python", "--out", scratch.arg(), "--json"]);
    assert_eq!(same.status.code(), Some(0));
    let report = stdout_json(&same);
    assert_eq!(report["written"], false, "{report}");
    assert_eq!(report["language"], "python");
    assert_eq!(report["api"], 1);
    assert_eq!(report["path"], file.to_str().unwrap());
}
