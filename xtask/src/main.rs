//! Developer tasks for the Fission workspace.
//!
//! `cargo xtask preflight` runs, on this machine, the checks the CI Fast Gate
//! would run for the current branch, with the commands CI runs. Every check
//! either calls the same script the workflow step calls or reads its value
//! from the workflow file, so a change to CI changes preflight with it; the
//! tests in `preflight` fail when the two stop matching.
//!
//! `cargo xtask cleanup` reports, and with `--apply` removes, stale build
//! directories and finished worktrees of this repository.
//!
//! `cargo xtask remote` runs one cargo command on a hosted runner instead of
//! this machine (see `remote`).
//!
//! `cargo xtask bench` runs crate microbenchmarks and records normalized results.
//!
//! `cargo xtask new <adr|proposal|crate>` writes the files those things always need and
//! registers them where CI looks; `cargo xtask install-hooks` installs a pre-push hook
//! that runs the fast checks (see `scaffold`).
//!
//! `cargo xtask sleigh-patches` runs the ordered SLEIGH spec patch series and proves that
//! it rebuilds the checked-in specs from the pristine upstream snapshot (see
//! `sleigh_patches`).
//!
//! `cargo xtask semantic-fuzz` tests the decompiler end to end with Csmith
//! programs: decompiled functions are recompiled in place of the originals
//! and the two programs' behavior is compared (see `semantic_fuzz`, ADR 0026).

mod agent_evidence;
mod args;
mod bench;
mod cleanup;
mod delivery;
mod developer;
mod evidence;
mod formal;
mod json;
mod lifecycle;
mod preflight;
mod qualification;
mod registry;
mod remote;
mod scaffold;
mod semantic_fuzz;
mod sha256;
mod sleigh_patches;
mod toml;
mod workspace;
mod xml;

use std::process::ExitCode;
use xtask::workflow;

fn main() -> ExitCode {
    registry::dispatch(&std::env::args().skip(1).collect::<Vec<_>>())
}

#[cfg(test)]
mod tests {
    /// A `[profile.*]` in `.cargo/config.toml` overrides Cargo.toml's profile
    /// of the same name key by key, without a warning. One did for months:
    /// Cargo.toml said fat LTO while every release was built with thin.
    #[test]
    fn build_profiles_are_defined_only_in_cargo_toml() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let config = std::fs::read_to_string(root.join(".cargo/config.toml"))
            .expect("read .cargo/config.toml");
        let profiles: Vec<&str> = config
            .lines()
            .map(str::trim_start)
            .filter(|line| line.starts_with("[profile"))
            .collect();
        assert!(
            profiles.is_empty(),
            "move these to Cargo.toml: {profiles:?}"
        );
    }
}
