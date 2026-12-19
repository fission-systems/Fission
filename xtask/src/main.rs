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
//! `cargo xtask semantic-fuzz` tests the decompiler end to end with Csmith
//! programs: decompiled functions are recompiled in place of the originals
//! and the two programs' behavior is compared (see `semantic_fuzz`, ADR 0026).

mod bench;
mod cleanup;
mod delivery;
mod json;
mod preflight;
mod remote;
mod scaffold;
mod semantic_fuzz;
mod workspace;

use std::process::ExitCode;
use xtask::workflow;

const USAGE: &str = "\
usage: cargo xtask preflight [--fast] [--full] [--debug | --release] [--base REF]
       cargo xtask cleanup [--apply] [--include-main-target] [--min-age-hours N]
                           [--base REF] [--no-gh] [--hints DIR | --no-hints]
       cargo xtask remote [--os linux|macos|windows] [--artifact PATH]... [--keep]
                          [--] <cargo arguments...>
       cargo xtask semantic-fuzz <run|reproduce|minimize|report|self-test> [...]
       cargo xtask bench [--list] [-p PACKAGE] [--profile PROFILE] [--repeat N] [--jobs N] [--out DIR]
       cargo xtask deps [-p PACKAGE]
       cargo xtask audit [--strict]
       cargo xtask stats
       cargo xtask codegen workspace-catalog [--check]
       cargo xtask docs check [--base REF | --anchors-only]
       cargo xtask dist <plan|pack> --target TRIPLE --binary FILE --out NEW_DIR
       cargo xtask resources <list|check|verify> [...]
       cargo xtask new adr SLUG [--title T] [--status S] [--date YYYY-MM-DD]
       cargo xtask new proposal SLUG [--title T] [--decompiler] [--date YYYY-MM-DD]
       cargo xtask new crate fission-NAME --description TEXT [--no-catalog]
       cargo xtask install-hooks [--uninstall] [--force]
       cargo xtask coverage summary --lcov FILE --threshold PERCENT [--crate NAME] [--format text|json]

preflight:

Runs the CI Fast Gate checks for the commits on this branch, with CI's own
commands (scripts/ci/*.sh, scripts/check/*.sh and the workflow files).

  --fast       skip nextest, doctests and optional-feature suites
  --full       check the whole workspace, as a workflow_dispatch run does
               (clippy uses the --workspace command main pushes run)
  --debug      test in the debug profile, where overflow checks fire (default)
  --release    test in the release profile
  --base REF   compare against REF instead of origin/main (no fetch is done)

Exit status is non-zero when any check fails; every selected check runs.

cleanup:
Lists stale build output (`target`, `target-*` in the main checkout and in
every worktree, `.claude/worktrees/*` included) and worktrees whose branch is
merged or whose PR is merged/closed. Read-only unless --apply is given.

  --apply                remove the listed candidates (printed first)
  --include-main-target  also consider the main checkout's `target/`
  --min-age-hours N      keep anything written or checked out within N
                         hours (default 24)
  --base REF             merged means contained in REF (default origin/main;
                         no fetch is done)
  --no-gh                skip the `gh pr list` lookup (ancestry only)
  --hints DIR            size DIR's entries as hints, never removed
                         (default ~/fission-benchmark); --no-hints skips it

Never removed: the main checkout, a worktree that is dirty, has commits on
no remote ref, is locked, or is a process's cwd; a build dir a process uses.

remote:
Runs `cargo <arguments>` on a GitHub-hosted runner (.github/workflows/remote.yml)
instead of this machine, and prints its output and exit status. The working
tree, uncommitted and untracked files included, is pushed as a temporary
`remote/<sha>` branch, deleted afterwards; the branch, index and stash here are
untouched. Needs `gh` signed in with permission to dispatch workflows.

  --os NAME        linux (default, ubuntu-24.04), macos (macos-15), windows
  --artifact PATH  also bring back PATH (relative to the checkout) into
                   target/remote/<run>/files; repeatable
  --keep           keep the remote/<sha> branch

Options go before the cargo arguments; everything from the first argument
that is not one of them (or after `--`) is cargo's.

  cargo xtask remote nextest run -p fission-pcode
  cargo xtask remote --os windows -- check -p fission-cli

bench:
Run workspace microbenchmarks and collect JSON, CSV and raw logs.
See `cargo xtask bench --help` and docs/BENCHMARK_MICRO.md.

deps / audit / stats / codegen:
Inspect declared workspace dependencies, architecture policy and tracked Rust
source counts; render or check the deterministic workspace catalog.
Uses the existing Python 3 toolchain; no automatic source rewrites.

docs / dist / resources / coverage:
Check documentation, plan or explicitly package an existing binary, inspect
resource pins and verify local archives, or summarize existing LCOV evidence.
No resource installation, remote dispatch or release publication.

new / install-hooks:
`new adr` takes the next ADR number and adds its row to docs/adr/README.md; `new
proposal` writes docs/proposals/<date>-<slug>.md; `new crate` writes a crate that
already follows ADR 0029 and adds it to the root Cargo.toml, docs/PROJECT_MAP.md and
docs/WORKSPACE_CATALOG.md, then runs the layout and drift checks on it. Nothing is
overwritten. `install-hooks` writes a pre-push hook (doc drift + `preflight --fast`);
`--no-verify` or FISSION_SKIP_HOOKS=1 skips it. See `xtask/scaffold.py`.

semantic-fuzz:
End-to-end semantic differential testing with Csmith (Linux). See
`cargo xtask semantic-fuzz help` and docs/SEMANTIC_FUZZ.md.";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("bench") => bench::dispatch(&args[1..]),
        Some(command @ ("deps" | "audit" | "stats" | "codegen")) => {
            workspace::run(command, &args[1..])
        }
        Some(command @ ("docs" | "dist" | "resources" | "coverage")) => {
            delivery::run(command, &args[1..])
        }
        Some("new") => scaffold::run("new", &args[1..]),
        Some("install-hooks") => scaffold::run("install-hooks", &args[1..]),
        Some("preflight") => match preflight::Options::parse(&args[1..]) {
            Ok(options) => preflight::run(&options),
            Err(message) => {
                eprintln!("error: {message}\n\n{USAGE}");
                ExitCode::from(2)
            }
        },
        Some("cleanup") => match cleanup::Options::parse(&args[1..]) {
            Ok(options) => cleanup::run(&options),
            Err(message) => {
                eprintln!("error: {message}\n\n{USAGE}");
                ExitCode::from(2)
            }
        },
        Some("remote") => match remote::Options::parse(&args[1..]) {
            Ok(options) => remote::run(&options),
            Err(message) => {
                eprintln!("error: {message}\n\n{USAGE}");
                ExitCode::from(2)
            }
        },
        Some("semantic-fuzz") => match args.get(1).map(String::as_str) {
            Some("-h" | "--help" | "help") | None => {
                println!("{}", semantic_fuzz::USAGE);
                ExitCode::SUCCESS
            }
            _ => match semantic_fuzz::Options::parse(&args[1..]) {
                Ok(options) => semantic_fuzz::run(&options),
                Err(message) => {
                    eprintln!("error: {message}\n\n{}", semantic_fuzz::USAGE);
                    ExitCode::from(2)
                }
            },
        },
        Some("-h" | "--help" | "help") => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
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
