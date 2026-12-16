//! Test support: CPython as an external test input (`fission_core::test_inputs`).
//!
//! Printed Python is only ever *compiled* here, never executed (ADR 0021);
//! the one thing that runs is the shipped runtime module, `python_rt.py`,
//! under the runtime's own unit tests.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// `python3` when it is on `PATH` and at least 3.10; otherwise reports the
/// absent input (a panic when CI promised it) and returns `None`.
pub(crate) fn python3() -> Option<PathBuf> {
    let found = Command::new("python3")
        .args([
            "-I",
            "-c",
            "import sys; print(int(sys.version_info >= (3, 10)))",
        ])
        .output()
        .ok()
        .filter(|output| output.status.success() && output.stdout.starts_with(b"1"));
    if found.is_some() {
        Some(PathBuf::from("python3"))
    } else {
        fission_core::test_inputs::absent("python3 >= 3.10");
        None
    }
}

fn run(python: &Path, args: &[&str], stdin: &str) -> Result<String, String> {
    let mut child = Command::new(python)
        .args(args)
        .env_remove("PYTHONPATH")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("spawn python3: {error}"))?;
    child
        .stdin
        .take()
        .expect("stdin is piped")
        .write_all(stdin.as_bytes())
        .map_err(|error| format!("write stdin: {error}"))?;
    let output = child
        .wait_with_output()
        .map_err(|error| format!("wait python3: {error}"))?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        Err(String::from_utf8_lossy(&output.stderr).into_owned())
    }
}

/// Compile `code` with CPython (`compile(..., 'exec')`) without running it.
/// `Ok(())` also when `python3` is absent (after reporting it).
pub(crate) fn compile_with_cpython(code: &str) -> Result<(), String> {
    let Some(python) = python3() else {
        return Ok(());
    };
    run(
        &python,
        &[
            "-I",
            "-c",
            "import sys; compile(sys.stdin.read(), 'printed.py', 'exec')",
        ],
        code,
    )
    .map(|_| ())
}

/// Run `script` with `runtime_dir` first on `sys.path`; stdout on success,
/// stderr on failure. `None` when `python3` is absent.
pub(crate) fn run_python(script: &str, runtime_dir: &Path) -> Option<Result<String, String>> {
    let python = python3()?;
    let prefixed = format!(
        "import sys\nsys.path.insert(0, {:?})\n{script}",
        runtime_dir.display().to_string()
    );
    Some(run(&python, &["-I", "-"], &prefixed))
}
