//! `fission_cli skill`: the agent usage guide, compiled into the binary.
//!
//! The text is `skills/fission/SKILL.md`, so the guide an agent reads is the one
//! that shipped with the build it is about to drive. The tests below hold the
//! guide to the CLI: every command and flag it shows must exist, so a renamed
//! flag fails here instead of in an agent's session.

use anyhow::Result;
use std::io::Write;

/// The guide, as written in the repository.
pub const SKILL_MD: &str = include_str!("../../../../skills/fission/SKILL.md");

pub fn run_skill() -> Result<()> {
    let mut out = std::io::stdout().lock();
    out.write_all(SKILL_MD.as_bytes())?;
    if !SKILL_MD.ends_with('\n') {
        out.write_all(b"\n")?;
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
        let (count, errors) = invocation_errors("skills/fission/SKILL.md", SKILL_MD);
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
            "resource_root_missing",
            "function_timeout",
            "all_items_failed",
            "partial_failure",
            "function_not_found",
            "function_ambiguous",
            "address_unmapped",
            "quality_budget_exceeded",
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
