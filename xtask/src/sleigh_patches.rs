//! `cargo xtask sleigh-patches <list|apply|replay|self-test>`.
//!
//! The SLEIGH spec deviations from upstream Ghidra live as an ordered series of patch
//! scripts (`scripts/sleigh/patches.toml`). The runner, `scripts/sleigh/patch_series.py`,
//! uses only the Python standard library; this module runs it from the source checkout of
//! this xtask and passes its exit status through.

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

/// Shown by `cargo xtask help sleigh-patches`; printing it runs nothing.
pub const HELP: &str = r#"sleigh-patches:
  sleigh-patches list
  sleigh-patches apply  [--languages DIR] [--sleigh BIN] [--only ID...]
  sleigh-patches replay [--languages DIR] [--sleigh BIN] [--base DIR]
  sleigh-patches self-test

`replay` applies the whole series to the pristine upstream snapshot in git history and
requires the checked-in specs back, each patch idempotent where it runs; it needs the full
history (`git fetch --unshallow`) and a SLEIGH compiler (SLEIGH or FISSION_SLACOMP, else
target/{quick-release,release,debug}/fission_slacomp from `cargo build --profile
quick-release -p fission-slacomp`). `apply` runs the series in order, in place, on a
languages tree (default: the checked-in one): the step when moving to a new Ghidra release.
Digests are not touched; see crates/fission-sleigh/specs/README.md, "Changing a spec"."#;

fn script() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("scripts")
        .join("sleigh")
        .join("patch_series.py")
}

pub fn run(args: &[String]) -> ExitCode {
    match Command::new("python3").arg(script()).args(args).status() {
        Ok(status) => ExitCode::from(
            status
                .code()
                .and_then(|code| u8::try_from(code).ok())
                .unwrap_or(1),
        ),
        Err(error) => {
            eprintln!("sleigh-patches: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patch_series_helper_self_tests() {
        let output = Command::new("python3")
            .arg(script())
            .arg("self-test")
            .output()
            .expect("Python 3 is required by the patch series runner");
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
