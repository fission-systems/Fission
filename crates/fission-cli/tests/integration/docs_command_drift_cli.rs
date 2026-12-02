//! The documented command surface and the binary's cannot drift apart.
//!
//! The subcommands `fission_cli --help` prints are the truth. Every one of
//! them must be in the summary table of `docs/CLI.md`, and the table must
//! name nothing else. (That each `fission_cli ...` line in the docs names a
//! real command and real flags is checked against the parser in
//! `src/cli/skill.rs`.)
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Subcommand names from `fission_cli --help`, `help` itself excluded.
fn help_commands() -> BTreeSet<String> {
    let out = Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .arg("--help")
        .output()
        .expect("run fission_cli --help");
    assert!(out.status.success(), "{out:?}");
    let text = String::from_utf8(out.stdout).expect("utf-8 help");
    let commands: BTreeSet<String> = text
        .lines()
        .skip_while(|line| line.trim() != "Commands:")
        .skip(1)
        .take_while(|line| !line.trim().is_empty())
        .filter_map(|line| line.split_whitespace().next())
        .filter(|name| *name != "help")
        .map(str::to_string)
        .collect();
    assert!(
        commands.len() > 20,
        "parsed too few commands from --help, the parser is broken:\n{text}"
    );
    commands
}

fn read(rel: &str) -> String {
    std::fs::read_to_string(repo().join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

/// Backticked words in the `| Task | Commands |` table under `## Summary`.
fn summary_table_commands(cli_md: &str) -> BTreeSet<String> {
    let table: Vec<&str> = cli_md
        .lines()
        .skip_while(|line| !line.starts_with("| Task | Commands |"))
        .take_while(|line| line.starts_with('|'))
        .collect();
    assert!(!table.is_empty(), "docs/CLI.md lost its summary table");
    table
        .iter()
        .skip(2)
        .filter_map(|row| row.rsplit('|').nth(1))
        .flat_map(|cell| cell.split('`').skip(1).step_by(2))
        .map(str::to_string)
        .collect()
}

#[test]
fn the_reference_summary_lists_exactly_the_commands_the_binary_has() {
    let commands = help_commands();
    let documented = summary_table_commands(&read("docs/CLI.md"));
    let missing: Vec<_> = commands.difference(&documented).collect();
    let extra: Vec<_> = documented.difference(&commands).collect();
    assert!(
        missing.is_empty() && extra.is_empty(),
        "docs/CLI.md summary table is out of date.\n  \
         in --help, not in the table: {missing:?}\n  \
         in the table, not in --help: {extra:?}"
    );
}
