//! Read-only developer entry points for the existing repository tooling.

use crate::preflight::repo_root;
use std::path::Path;
use std::process::{Command, ExitCode};

const REQUIRED: &[(&str, &[&str])] = &[
    ("git", &["--version"]),
    ("cargo", &["--version"]),
    ("rustc", &["--version"]),
    ("python3", &["--version"]),
    ("bash", &["--version"]),
    ("cargo", &["nextest", "--version"]),
];

const OPTIONAL: &[(&str, &[&str])] = &[
    ("cargo", &["machete", "--version"]),
    ("cargo", &["deny", "--version"]),
    ("gh", &["--version"]),
    ("clang", &["--version"]),
    ("node", &["--version"]),
    ("actionlint", &["--version"]),
];

fn probe_output(root: &Path, program: &str, args: &[&str]) -> (String, Option<String>) {
    let label = format!("{program} {}", args.join(" "));
    match Command::new(program).args(args).current_dir(root).output() {
        Ok(output) if output.status.success() => {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            let line = stdout
                .lines()
                .chain(stderr.lines())
                .find(|line| !line.trim().is_empty())
                .unwrap_or("available")
                .to_string();
            (label, Some(line))
        }
        _ => (label, None),
    }
}

fn probe_all(root: &Path, tools: &[(&str, &[&str])]) -> Vec<(String, Option<String>)> {
    std::thread::scope(|scope| {
        let handles: Vec<_> = tools
            .iter()
            .map(|&(program, args)| scope.spawn(move || probe_output(root, program, args)))
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().expect("probe thread panicked"))
            .collect()
    })
}

fn doctor(root: &Path) -> ExitCode {
    let (required, optional) = std::thread::scope(|scope| {
        let req = scope.spawn(|| probe_all(root, REQUIRED));
        let opt = scope.spawn(|| probe_all(root, OPTIONAL));
        (
            req.join().expect("required probes panicked"),
            opt.join().expect("optional probes panicked"),
        )
    });
    println!("Required developer tools:");
    let mut ready = true;
    for (label, found) in required {
        match found {
            Some(line) => println!("OK   {label}: {line}"),
            None => {
                println!("MISS {label}");
                ready = false;
            }
        }
    }
    println!("\nOptional CI/distribution tools:");
    for (label, found) in optional {
        match found {
            Some(line) => println!("OK   {label}: {line}"),
            None => println!("MISS {label}"),
        }
    }
    println!("\nTool availability only; no build, authentication or network check.");
    if ready {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Task {
    Doctor,
    Tidy { strict_layout: bool },
    ReleaseCheck { tag: String },
    ReleaseStatus { tag: String, json: bool },
}

fn release_tag(tag: &str) -> Result<String, String> {
    if !tag.starts_with('v') || tag.len() < 2 || tag.chars().any(char::is_whitespace) {
        return Err("expected a release tag beginning with v".into());
    }
    Ok(tag.to_string())
}

fn parse(command: &str, args: &[String]) -> Result<Task, String> {
    match (command, args) {
        ("doctor", []) => Ok(Task::Doctor),
        ("tidy", []) => Ok(Task::Tidy {
            strict_layout: false,
        }),
        ("tidy", [flag]) if flag == "--strict-layout" => Ok(Task::Tidy {
            strict_layout: true,
        }),
        ("release", [sub, flag, tag]) if sub == "check" && flag == "--tag" => {
            release_tag(tag).map(|tag| Task::ReleaseCheck { tag })
        }
        ("release", [sub, flag, tag, rest @ ..]) if sub == "status" && flag == "--tag" => {
            let json = match rest {
                [] => false,
                [one] if one == "--json" => true,
                _ => return Err("usage: release status --tag vX.Y.Z [--json]".into()),
            };
            release_tag(tag).map(|tag| Task::ReleaseStatus { tag, json })
        }
        _ => Err(format!(
            "invalid {command} arguments; see cargo xtask --help"
        )),
    }
}

fn tidy_checks(strict_layout: bool) -> Vec<Vec<&'static str>> {
    let mut layout = vec!["scripts/check/crate_layout.py"];
    if strict_layout {
        layout.push("--enforce");
    }
    vec![
        vec!["scripts/check/repo_layout.py"],
        layout,
        vec!["scripts/check/phase_spec_anchors.py"],
        vec!["scripts/test/no_benchmark_fixture_refs_in_crates.py"],
        vec!["scripts/audit/unrun_tests_scan.py"],
    ]
}

fn python_check(root: &Path, args: &[&str]) -> bool {
    println!("\n==> python3 {}", args.join(" "));
    match Command::new("python3")
        .args(args)
        .current_dir(root)
        .status()
    {
        Ok(status) => status.success(),
        Err(error) => {
            eprintln!("cannot run Python check: {error}");
            false
        }
    }
}

fn tidy(root: &Path, strict_layout: bool) -> ExitCode {
    let mut passed = true;
    if !strict_layout {
        println!("Crate-layout deviations are advisory; use --strict-layout to enforce.");
    }
    for args in tidy_checks(strict_layout) {
        passed &= python_check(root, &args);
    }
    if passed {
        println!("\ntidy: all selected checks passed (not full CI)");
        ExitCode::SUCCESS
    } else {
        eprintln!("\ntidy: one or more selected checks failed");
        ExitCode::FAILURE
    }
}

pub fn dispatch(command: &str, args: &[String]) -> ExitCode {
    let task = match parse(command, args) {
        Ok(task) => task,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(2);
        }
    };
    let root = match repo_root() {
        Ok(root) => root,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(2);
        }
    };
    match task {
        Task::Doctor => doctor(&root),
        Task::Tidy { strict_layout } => tidy(&root, strict_layout),
        Task::ReleaseStatus { tag, json } => {
            // Read-only: GET requests through `gh api`; it prints the next command
            // and never dispatches a workflow, tags, merges or publishes.
            let mut args = vec!["scripts/release/release_flow.py", "status", "--tag", &tag];
            if json {
                args.push("--json");
            }
            if python_check(&root, &args) {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Task::ReleaseCheck { tag } => {
            if python_check(
                &root,
                &["scripts/release/check_identity.py", "source", "--tag", &tag],
            ) {
                println!(
                    "release source identity matches {tag}; no build or publication performed."
                );
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn developer_tasks_reject_mutating_or_unknown_options() {
        assert_eq!(parse("doctor", &[]), Ok(Task::Doctor));
        assert!(parse("doctor", &["--install".into()]).is_err());
        assert!(parse("tidy", &["--fix".into()]).is_err());
        assert!(parse("release", &["publish".into()]).is_err());
        assert_eq!(
            parse(
                "release",
                &["check".into(), "--tag".into(), "v1.2.0".into()]
            ),
            Ok(Task::ReleaseCheck {
                tag: "v1.2.0".into()
            })
        );
        assert!(parse("release", &["check".into(), "--tag".into(), "1.2.0".into()]).is_err());
        assert_eq!(
            parse(
                "release",
                &[
                    "status".into(),
                    "--tag".into(),
                    "v1.2.0".into(),
                    "--json".into()
                ]
            ),
            Ok(Task::ReleaseStatus {
                tag: "v1.2.0".into(),
                json: true
            })
        );
        assert!(
            parse(
                "release",
                &[
                    "status".into(),
                    "--tag".into(),
                    "v1.2.0".into(),
                    "--dispatch".into()
                ]
            )
            .is_err()
        );
        assert!(
            parse(
                "release",
                &["status".into(), "--tag".into(), "1.2.0".into()]
            )
            .is_err()
        );
        assert!(parse("release", &["status".into()]).is_err());
    }

    #[test]
    fn tidy_enforcement_is_explicit_and_uses_existing_checks() {
        let default = tidy_checks(false);
        let strict = tidy_checks(true);
        assert_eq!(default.len(), strict.len());
        assert_eq!(default[1], ["scripts/check/crate_layout.py"]);
        assert_eq!(strict[1], ["scripts/check/crate_layout.py", "--enforce"]);
        assert_eq!(default[0], strict[0]);
        assert_eq!(default[2..], strict[2..]);
    }
}
