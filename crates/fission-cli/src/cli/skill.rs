//! `fission_cli skill`: the agent usage guide, compiled into the binary.
//!
//! The text is `crates/fission-cli/SKILL.md`, so the guide an agent reads is the one
//! that shipped with the build it is about to drive. The tests below hold the
//! guide to the CLI: every command and flag it shows must exist, so a renamed
//! flag fails here instead of in an agent's session.
//!
//! `skill --install` writes the same bytes where coding agents look for user
//! skills, offline. The directories are each tool's documented user location
//! (checked 2026-12-08):
//!
//! - Claude Code: `~/.claude/skills/<name>/SKILL.md`
//!   (<https://code.claude.com/docs/en/skills>, "Personal" scope);
//! - Codex: `$HOME/.agents/skills` (<https://developers.openai.com/codex/skills>,
//!   "USER" scope; the page lists no `~/.codex/skills`);
//! - OpenCode: `~/.config/opencode/skills` (<https://opencode.ai/docs/skills>,
//!   "Global").
//!
//! An agent counts as present when its own home directory exists: `~/.claude`,
//! `$CODEX_HOME` (default `~/.codex`), `$XDG_CONFIG_HOME/opencode` (default
//! `~/.config/opencode`). A file that differs from this build's guide is never
//! replaced without `--force`.

use crate::cli::args::SkillArgs;
use anyhow::{Context, Result};
use serde_json::{Value, json};
use std::io::Write;
use std::path::{Path, PathBuf};

/// The guide, as written in the repository.
pub const SKILL_MD: &str = include_str!("../../SKILL.md");

/// The directory the guide is installed under, inside a skills directory.
pub const INSTALL_DIR_NAME: &str = "fission";

/// The bytes `fission_cli skill` prints and `--install` writes.
fn guide_bytes() -> Vec<u8> {
    let mut bytes = SKILL_MD.as_bytes().to_vec();
    if !SKILL_MD.ends_with('\n') {
        bytes.push(b'\n');
    }
    bytes
}

pub fn run_skill(args: &SkillArgs) -> Result<()> {
    if args.install {
        return run_install(args);
    }
    let mut out = std::io::stdout().lock();
    out.write_all(&guide_bytes())?;
    Ok(())
}

/// One place the guide is installed into.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Target {
    /// `claude-code`, `codex`, `opencode`, or `None` for `--dir`.
    agent: Option<&'static str>,
    /// The skills directory; the guide goes to `<skills_dir>/fission/SKILL.md`.
    skills_dir: PathBuf,
}

/// What a target held before this run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Previous {
    Absent,
    Same,
    Differs,
}

impl Previous {
    fn as_str(self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::Same => "same",
            Self::Differs => "differs",
        }
    }
}

/// The outcome for one target (with `--dry-run`, the outcome it would have).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Status {
    Installed,
    Unchanged,
    Skipped,
}

impl Status {
    fn as_str(self) -> &'static str {
        match self {
            Self::Installed => "installed",
            Self::Unchanged => "unchanged",
            Self::Skipped => "skipped",
        }
    }
}

fn decide(previous: Previous, force: bool) -> Status {
    match previous {
        Previous::Same => Status::Unchanged,
        Previous::Absent => Status::Installed,
        Previous::Differs if force => Status::Installed,
        Previous::Differs => Status::Skipped,
    }
}

/// The environment the agent directories are resolved from, read once so the
/// resolution itself is a pure function the unit tests can drive.
struct Env {
    home: Option<PathBuf>,
    codex_home: Option<PathBuf>,
    xdg_config_home: Option<PathBuf>,
}

impl Env {
    fn from_process() -> Self {
        let var = |name: &str| {
            std::env::var_os(name)
                .filter(|value| !value.is_empty())
                .map(PathBuf::from)
        };
        Self {
            home: var("HOME").or_else(|| var("USERPROFILE")),
            codex_home: var("CODEX_HOME"),
            xdg_config_home: var("XDG_CONFIG_HOME"),
        }
    }
}

/// The supported agents found under `env`, in a fixed order. An agent is
/// present when its own configuration directory exists.
fn detected_agents(env: &Env) -> Vec<Target> {
    let Some(home) = env.home.as_deref() else {
        return Vec::new();
    };
    let config = env
        .xdg_config_home
        .clone()
        .unwrap_or_else(|| home.join(".config"));
    let codex_home = env
        .codex_home
        .clone()
        .unwrap_or_else(|| home.join(".codex"));
    let candidates = [
        (
            "claude-code",
            home.join(".claude"),
            home.join(".claude").join("skills"),
        ),
        ("codex", codex_home, home.join(".agents").join("skills")),
        (
            "opencode",
            config.join("opencode"),
            config.join("opencode").join("skills"),
        ),
    ];
    candidates
        .into_iter()
        .filter(|(_, marker, _)| marker.is_dir())
        .map(|(agent, _, skills_dir)| Target {
            agent: Some(agent),
            skills_dir,
        })
        .collect()
}

fn previous_content(path: &Path, guide: &[u8]) -> Result<Previous> {
    match std::fs::read(path) {
        Ok(existing) if existing == guide => Ok(Previous::Same),
        Ok(_) => Ok(Previous::Differs),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Previous::Absent),
        Err(error) => Err(error).with_context(|| format!("cannot read {}", path.display())),
    }
}

/// Install (or, with `dry_run`, plan) the guide into each target, returning
/// the report `--json` prints.
fn install(targets: &[Target], dry_run: bool, force: bool) -> Result<Value> {
    let guide = guide_bytes();
    let mut rows = Vec::new();
    let mut warnings = Vec::new();
    for target in targets {
        let dir = target.skills_dir.join(INSTALL_DIR_NAME);
        let path = dir.join("SKILL.md");
        let previous = match previous_content(&path, &guide) {
            Ok(previous) => previous,
            Err(error) => {
                rows.push(json!({
                    "agent": target.agent,
                    "path": path.to_string_lossy(),
                    "previous": "unknown",
                    "status": "failed",
                    "error": format!("{error:#}"),
                }));
                continue;
            }
        };
        let status = decide(previous, force);
        if status == Status::Installed && !dry_run {
            let result = std::fs::create_dir_all(&dir)
                .with_context(|| format!("cannot create {}", dir.display()))
                .and_then(|()| {
                    std::fs::write(&path, &guide)
                        .with_context(|| format!("cannot write {}", path.display()))
                });
            if let Err(error) = result {
                rows.push(json!({
                    "agent": target.agent,
                    "path": path.to_string_lossy(),
                    "previous": previous.as_str(),
                    "status": "failed",
                    "error": format!("{error:#}"),
                }));
                continue;
            }
        }
        if status == Status::Skipped {
            warnings.push(json!({
                "code": "skill_differs",
                "message": format!(
                    "{} differs from this build's guide and was left alone; pass --force to replace it",
                    path.display()
                ),
            }));
        }
        rows.push(json!({
            "agent": target.agent,
            "path": path.to_string_lossy(),
            "previous": previous.as_str(),
            "status": status.as_str(),
        }));
    }
    Ok(json!({
        "dry_run": dry_run,
        "force": force,
        "skill": "fission-cli",
        "bytes": guide.len(),
        "targets": rows,
        "warnings": warnings,
    }))
}

fn run_install(args: &SkillArgs) -> Result<()> {
    let targets = match &args.dir {
        Some(dir) => vec![Target {
            agent: None,
            skills_dir: dir.clone(),
        }],
        None => detected_agents(&Env::from_process()),
    };
    if targets.is_empty() {
        // Nothing to install into is a usage problem: the caller has to say
        // where. A clap error exits 2, which the contract reports as
        // `usage_error`.
        let mut command = crate::cli::args::canonical_clap_command();
        command.build();
        let skill = command
            .find_subcommand_mut("skill")
            .expect("skill subcommand");
        skill
            .error(
                clap::error::ErrorKind::MissingRequiredArgument,
                "no supported coding agent found in the home directory (looked for \
                 ~/.claude, ~/.codex or $CODEX_HOME, ~/.config/opencode); pass --dir DIR",
            )
            .exit();
    }
    let report = install(&targets, args.dry_run, args.force)?;
    let failed = report["targets"]
        .as_array()
        .is_some_and(|rows| rows.iter().any(|row| row["status"] == "failed"));
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        // A contract child must deliver its report to the supervisor, even
        // on partial failure; the supervisor classifies it using the rows.
        if failed && !crate::cli::contract::is_child() {
            anyhow::bail!("one or more skill install targets failed");
        }
        return Ok(());
    }
    let mut out = std::io::stdout().lock();
    for row in report["targets"].as_array().into_iter().flatten() {
        let status = match row["status"].as_str() {
            Some("skipped") => "skipped (differs)",
            Some(other) => other,
            None => "",
        };
        let agent = row["agent"].as_str().unwrap_or("dir");
        writeln!(
            out,
            "{status:<17}  {agent:<11}  {}",
            row["path"].as_str().unwrap_or_default()
        )?;
        if let Some(error) = row["error"].as_str() {
            writeln!(out, "  {error}")?;
        }
    }
    if args.dry_run {
        writeln!(out, "(dry run: nothing was written)")?;
    }
    if report["warnings"]
        .as_array()
        .is_some_and(|warnings| !warnings.is_empty())
    {
        writeln!(out, "pass --force to replace a file that differs")?;
    }
    if failed {
        anyhow::bail!("one or more skill install targets failed");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    /// Logical command lines from the guide's fenced blocks, with `\` continuations
    /// joined. Anything after a pipe, redirect or comment is not the CLI's.
    fn cli_invocations(markdown: &str) -> Vec<Vec<String>> {
        let mut lines = Vec::new();
        let mut in_fence = false;
        let mut pending = String::new();
        for raw in markdown.lines() {
            if raw.trim_start().starts_with("```") {
                in_fence = !in_fence;
                pending.clear();
                continue;
            }
            if !in_fence {
                continue;
            }
            let trimmed = raw.trim();
            if let Some(stripped) = trimmed.strip_suffix('\\') {
                pending.push_str(stripped);
                pending.push(' ');
                continue;
            }
            pending.push_str(trimmed);
            lines.push(std::mem::take(&mut pending));
        }
        let mut invocations = Vec::new();
        for line in lines {
            let words = shell_words(&line);
            // The command word is `fission_cli` or a path ending in it, not
            // a flag's value (`--cli target/release/fission_cli`).
            let Some(at) = words.iter().enumerate().position(|(i, word)| {
                let word = word.trim_start_matches("$(");
                let base = word.rsplit('/').next().unwrap_or(word);
                matches!(base, "fission_cli" | "fission_cli.exe")
                    && (i == 0 || !words[i - 1].starts_with('-'))
            }) else {
                continue;
            };
            let mut tokens = Vec::new();
            for token in &words[at + 1..] {
                if matches!(token.as_str(), "|" | ">" | ">>" | "&&" | "||" | ";")
                    || token.starts_with('#')
                {
                    break;
                }
                tokens.push(token.clone());
            }
            invocations.push(tokens);
        }
        invocations
    }

    /// Split a line into words the way a shell would for these examples:
    /// whitespace separates, and single or double quotes keep a word together
    /// (`--command 'modules --json'` is one value, not a `--json` flag).
    fn shell_words(line: &str) -> Vec<String> {
        let mut words = Vec::new();
        let mut word = String::new();
        let mut quote: Option<char> = None;
        let mut in_word = false;
        for c in line.chars() {
            match quote {
                Some(q) if c == q => quote = None,
                Some(_) => word.push(c),
                None if c == '\'' || c == '"' => {
                    quote = Some(c);
                    in_word = true;
                }
                None if c.is_whitespace() => {
                    if in_word {
                        words.push(std::mem::take(&mut word));
                        in_word = false;
                    }
                }
                None => {
                    word.push(c);
                    in_word = true;
                }
            }
        }
        if in_word {
            words.push(word);
        }
        words
    }

    fn long_flags(command: &clap::Command) -> HashSet<String> {
        command
            .get_arguments()
            .filter_map(|arg| arg.get_long().map(str::to_string))
            .collect()
    }

    /// Every `fission_cli ...` line in `markdown` checked against the real clap
    /// tree: the subcommand exists, a nested subcommand exists, and each
    /// `--flag` belongs to a command on that path (or is global). Returns one
    /// message per problem. A line whose first word is a file (`app.exe`) is
    /// the removed flat form and is reported too.
    fn invocation_errors(doc: &str, markdown: &str) -> (usize, Vec<String>) {
        let mut root = crate::cli::args::command_tree();
        root.build();
        let invocations = cli_invocations(markdown);
        let count = invocations.len();
        let mut errors = Vec::new();
        'line: for tokens in invocations {
            let shown = tokens.join(" ");
            let mut allowed = long_flags(&root);
            let mut current = root.clone();
            let mut iter = tokens.iter().peekable();
            let mut after_double_dash = false;
            let mut value_expected = false;
            while let Some(token) = iter.next() {
                if std::mem::take(&mut value_expected) {
                    continue;
                }
                if after_double_dash {
                    break;
                }
                if token == "--" {
                    after_double_dash = true;
                    continue;
                }
                if let Some(flag) = token.strip_prefix("--") {
                    let name = flag.split('=').next().unwrap_or(flag);
                    if !allowed.contains(name) {
                        errors.push(format!(
                            "{doc}: `--{name}` is not a flag of `{}` (fission_cli {shown})",
                            current.get_name()
                        ));
                        continue 'line;
                    }
                    // `--contract v1`: the value is not a subcommand. Only flags
                    // written without `=` can leave a value to skip.
                    value_expected = !flag.contains('=')
                        && current
                            .get_arguments()
                            .find(|arg| arg.get_long() == Some(name))
                            .is_some_and(|arg| arg.get_action().takes_values())
                        && current.get_name() == "fission_cli";
                    continue;
                }
                if token.starts_with('-') || token.starts_with('.') || token.starts_with('/') {
                    continue;
                }
                // A bare word: a subcommand while the current command has any,
                // otherwise a positional value (path, address, name).
                if let Some(sub) = current.find_subcommand(token) {
                    let mut sub = sub.clone();
                    sub.build();
                    allowed.extend(long_flags(&sub));
                    current = sub;
                } else if current.has_subcommands() && current.get_name() == "fission_cli" {
                    // `fission_cli <command> --help`: a placeholder.
                    if token.starts_with('<') {
                        continue 'line;
                    }
                    if token.contains('.') {
                        errors.push(format!(
                            "{doc}: `{token}` is a file, not a subcommand; the flat form was \
                             removed (fission_cli {shown})"
                        ));
                        continue 'line;
                    }
                    errors.push(format!(
                        "{doc}: `{token}` is not a fission_cli subcommand (fission_cli {shown})"
                    ));
                    continue 'line;
                }
            }
        }
        (count, errors)
    }

    #[test]
    fn every_command_and_flag_in_the_guide_exists() {
        let (count, errors) = invocation_errors("crates/fission-cli/SKILL.md", SKILL_MD);
        assert!(
            count >= 20,
            "the guide should show many invocations, parsed only {count}"
        );
        assert!(errors.is_empty(), "{}", errors.join("\n"));
    }

    /// The same check over every user-facing document that shows commands,
    /// so a removed or renamed command or flag cannot stay documented.
    #[test]
    fn every_command_and_flag_in_the_user_docs_exists() {
        const DOCS: &[(&str, &str)] = &[
            ("README.md", include_str!("../../../../README.md")),
            ("README.ko.md", include_str!("../../../../README.ko.md")),
            ("README.ja.md", include_str!("../../../../README.ja.md")),
            (
                "README.zh-CN.md",
                include_str!("../../../../README.zh-CN.md"),
            ),
            ("docs/CLI.md", include_str!("../../../../docs/CLI.md")),
            (
                "docs/EVALUATION.md",
                include_str!("../../../../docs/EVALUATION.md"),
            ),
            (
                "docs/CRACKME_WORKFLOW.md",
                include_str!("../../../../docs/CRACKME_WORKFLOW.md"),
            ),
            (
                "docs/VERIFY_REPLAY.md",
                include_str!("../../../../docs/VERIFY_REPLAY.md"),
            ),
            (
                "crates/fission-cli/AGENTS.md",
                include_str!("../../AGENTS.md"),
            ),
        ];
        let mut total = 0;
        let mut errors = Vec::new();
        for (name, text) in DOCS {
            let (count, found) = invocation_errors(name, text);
            total += count;
            errors.extend(found);
        }
        assert!(total >= 100, "parsed only {total} invocations");
        assert!(errors.is_empty(), "{}", errors.join("\n"));
    }

    /// The checker reports a missing command, a missing flag and the removed
    /// flat form.
    #[test]
    fn the_doc_checker_catches_what_it_should() {
        let md = "```sh\nfission_cli nosuch a.out\nfission_cli info a.out --nosuchflag\n\
                  fission_cli app.exe --info\nfission_cli --language x86:LE:64:default disasm b --addr 0x0\n\
                  $ ./target/release/fission_cli debug session ./t --command 'regs --json' --json\n\
                  python3 run.py --cli target/release/fission_cli --binary x\n\
                  cli=${FISSION_CLI:-./target/release/fission_cli}\n```\n";
        let (count, errors) = invocation_errors("t", md);
        assert_eq!(count, 5, "{errors:?}");
        assert_eq!(errors.len(), 3, "{errors:?}");
        assert!(errors[0].contains("`nosuch`"), "{errors:?}");
        assert!(errors[1].contains("--nosuchflag"), "{errors:?}");
        assert!(errors[2].contains("flat form"), "{errors:?}");
    }

    #[test]
    fn a_differing_file_is_replaced_only_with_force() {
        assert_eq!(decide(Previous::Absent, false), Status::Installed);
        assert_eq!(decide(Previous::Same, false), Status::Unchanged);
        assert_eq!(decide(Previous::Same, true), Status::Unchanged);
        assert_eq!(decide(Previous::Differs, false), Status::Skipped);
        assert_eq!(decide(Previous::Differs, true), Status::Installed);
    }

    /// The agent directories come from `HOME`, `CODEX_HOME` and
    /// `XDG_CONFIG_HOME`, and an agent counts only when its home exists.
    #[test]
    fn agents_are_found_by_their_home_directories() {
        let root = std::env::temp_dir().join(format!("fission-skill-unit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let home = root.join("home");
        std::fs::create_dir_all(&home).unwrap();
        let env = |codex: Option<PathBuf>, xdg: Option<PathBuf>| Env {
            home: Some(home.clone()),
            codex_home: codex,
            xdg_config_home: xdg,
        };
        let agents = |env: &Env| -> Vec<(&'static str, PathBuf)> {
            detected_agents(env)
                .into_iter()
                .map(|t| (t.agent.unwrap(), t.skills_dir))
                .collect()
        };

        assert!(agents(&env(None, None)).is_empty());
        assert!(
            detected_agents(&Env {
                home: None,
                codex_home: None,
                xdg_config_home: None
            })
            .is_empty()
        );

        std::fs::create_dir_all(home.join(".claude")).unwrap();
        std::fs::create_dir_all(home.join(".codex")).unwrap();
        std::fs::create_dir_all(home.join(".config").join("opencode")).unwrap();
        assert_eq!(
            agents(&env(None, None)),
            vec![
                ("claude-code", home.join(".claude").join("skills")),
                ("codex", home.join(".agents").join("skills")),
                (
                    "opencode",
                    home.join(".config").join("opencode").join("skills")
                ),
            ]
        );

        // A relocated Codex home and config directory are where presence is
        // read; Codex still reads user skills from ~/.agents/skills.
        let codex_home = root.join("codex-home");
        let xdg = root.join("xdg");
        assert_eq!(
            agents(&env(Some(codex_home.clone()), Some(xdg.clone()))),
            vec![("claude-code", home.join(".claude").join("skills"))]
        );
        std::fs::create_dir_all(&codex_home).unwrap();
        std::fs::create_dir_all(xdg.join("opencode")).unwrap();
        assert_eq!(
            agents(&env(Some(codex_home), Some(xdg.clone()))),
            vec![
                ("claude-code", home.join(".claude").join("skills")),
                ("codex", home.join(".agents").join("skills")),
                ("opencode", xdg.join("opencode").join("skills")),
            ]
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_guide_has_the_frontmatter_a_skill_loader_needs() {
        assert!(SKILL_MD.starts_with("---\nname: fission-cli\n"));
        let end = SKILL_MD[4..].find("\n---\n").expect("closing frontmatter");
        assert!(SKILL_MD[4..4 + end].contains("description:"));
    }

    /// The codes an agent is told to branch on must exist in the registry, so a
    /// retired or misspelled code cannot linger in the guide.
    #[test]
    fn every_error_code_the_guide_branches_on_is_registered() {
        let registered: HashSet<&str> = crate::cli::contract::ERROR_CODES
            .iter()
            .map(|info| info.code)
            .collect();
        let named = [
            "usage_error",
            "json_required",
            "input_not_found",
            "input_unsupported_format",
            "input_is_model",
            "input_not_a_model",
            "resource_root_missing",
            "function_timeout",
            "all_items_failed",
            "partial_failure",
            "function_not_found",
            "function_ambiguous",
            "address_unmapped",
            "quality_budget_exceeded",
            "provider_unavailable",
            "provider_failed",
            "unclassified",
        ];
        for code in named {
            assert!(registered.contains(code), "{code} is not registered");
            assert!(
                SKILL_MD.contains(&format!("`{code}`")),
                "the guide does not mention `{code}`"
            );
        }
    }
}
