//! `cargo xtask remote`: run one cargo command on a hosted runner.
//!
//! The working tree, uncommitted and untracked files included (`.gitignore`
//! respected), becomes a commit that is pushed as a temporary
//! `remote/<sha>` branch. Neither the current branch, the index nor the stash
//! changes. `.github/workflows/remote.yml` runs `cargo <args>` on it; this
//! waits for the run, prints the command's output and exit status, downloads
//! any requested paths, and deletes the branch.
//!
//! The repository is public, so hosted runners cost nothing, and a heavy test
//! run no longer loads this machine or fills its `target/`. Pushes to
//! `remote/*` start no other workflow.

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const WORKFLOW: &str = "remote.yml";
static NONCE_COUNTER: AtomicU64 = AtomicU64::new(0);
const OSES: [(&str, &str); 3] = [
    ("linux", "ubuntu-24.04"),
    ("macos", "macos-15"),
    ("windows", "windows-2025"),
];

#[derive(Debug, PartialEq, Eq)]
pub struct Options {
    /// Runner image name in `remote.yml`.
    pub os: &'static str,
    /// Paths (relative to the checkout) to bring back besides the log.
    pub artifacts: Vec<String>,
    /// Keep the `remote/<sha>` branch after the run.
    pub keep: bool,
    /// Arguments to `cargo`.
    pub cargo: Vec<String>,
}

impl Options {
    pub fn parse(args: &[String]) -> Result<Options, String> {
        let mut os = OSES[0].1;
        let mut artifacts = Vec::new();
        let mut keep = false;
        let mut rest = args.iter();
        let mut cargo = Vec::new();
        while let Some(arg) = rest.next() {
            match arg.as_str() {
                "--os" => {
                    let name = rest.next().ok_or("--os needs linux, macos or windows")?;
                    os = OSES
                        .iter()
                        .find(|(short, _)| short == name)
                        .map(|(_, image)| *image)
                        .ok_or_else(|| format!("unknown --os {name}: linux, macos or windows"))?;
                }
                "--artifact" => {
                    let path = rest.next().ok_or("--artifact needs a path")?;
                    if path.is_empty() || path.starts_with('/') || path.contains("..") {
                        return Err(format!(
                            "--artifact {path}: give a path inside the checkout"
                        ));
                    }
                    if path.chars().any(char::is_whitespace) {
                        // The workflow splits the list on whitespace: one
                        // path would come back as several.
                        return Err(format!(
                            "--artifact {path:?} contains whitespace, which the remote run would split"
                        ));
                    }
                    artifacts.push(path.clone());
                }
                "-h" | "--help" | "help" => {
                    return Err("use cargo xtask help remote for wrapper help".into());
                }
                "--keep" => keep = true,
                "--" => {
                    cargo.extend(rest.by_ref().cloned());
                }
                _ => {
                    cargo.push(arg.clone());
                    cargo.extend(rest.by_ref().cloned());
                }
            }
        }
        if cargo.is_empty() {
            return Err(
                "give the cargo arguments to run, e.g. `nextest run -p fission-pcode`".into(),
            );
        }
        if let Some(bad) = cargo.iter().find(|a| a.chars().any(char::is_whitespace)) {
            // The workflow splits the command on whitespace.
            return Err(format!(
                "argument {bad:?} contains whitespace, which the remote run would split"
            ));
        }
        Ok(Options {
            os,
            artifacts,
            keep,
            cargo,
        })
    }

    /// The `gh workflow run` arguments for `branch` and `request_id`.
    fn dispatch_args(&self, branch: &str, request_id: &str) -> Vec<String> {
        let mut args = vec![
            "workflow".to_string(),
            "run".into(),
            WORKFLOW.into(),
            "--ref".into(),
            branch.into(),
            "-f".into(),
            format!("command={}", self.cargo.join(" ")),
            "-f".into(),
            format!("os={}", self.os),
            "-f".into(),
            format!("request_id={request_id}"),
        ];
        if !self.artifacts.is_empty() {
            args.push("-f".into());
            args.push(format!("artifacts={}", self.artifacts.join(" ")));
        }
        args
    }
}

fn fnv1a_update(hash: &mut u64, bytes: &[u8]) {
    const FNV_PRIME: u64 = 0x1000_0000_01b3;
    for &b in bytes {
        *hash ^= u64::from(b);
        *hash = hash.wrapping_mul(FNV_PRIME);
    }
    *hash ^= 0xff;
    *hash = hash.wrapping_mul(FNV_PRIME);
}

fn generate_nonce() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let pid = u64::from(std::process::id());
    let seq = NONCE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut z = (nanos as u64)
        ^ ((nanos >> 64) as u64).rotate_left(17)
        ^ pid.rotate_left(31)
        ^ seq.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^= z >> 31;
    format!("{z:016x}")
}

fn make_request_id(commit: &str, options: &Options, nonce: &str) -> String {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    fnv1a_update(&mut hash, commit.as_bytes());
    fnv1a_update(&mut hash, options.os.as_bytes());
    fnv1a_update(&mut hash, &options.cargo.len().to_le_bytes());
    for arg in &options.cargo {
        fnv1a_update(&mut hash, arg.as_bytes());
    }
    fnv1a_update(&mut hash, &options.artifacts.len().to_le_bytes());
    for art in &options.artifacts {
        fnv1a_update(&mut hash, art.as_bytes());
    }
    fnv1a_update(&mut hash, nonce.as_bytes());
    format!("{hash:016x}")
}

fn remote_branch(commit: &str, request_id: &str) -> String {
    let commit_prefix = &commit[..commit.len().min(12)];
    let req_prefix = &request_id[..request_id.len().min(8)];
    format!("remote/{commit_prefix}-{req_prefix}")
}

fn find_run_jq(commit: &str, request_id: &str) -> String {
    format!(
        ".[] | select(.headSha == \"{commit}\" and .displayTitle == \"Remote run {request_id}\") | .databaseId"
    )
}

fn output(program: &str, args: &[&str], env: &[(&str, &str)]) -> Result<String, String> {
    let mut command = Command::new(program);
    command.args(args).stderr(Stdio::inherit());
    for (key, value) in env {
        command.env(key, value);
    }
    let out = command
        .output()
        .map_err(|err| format!("{program}: {err}"))?;
    if !out.status.success() {
        return Err(format!("{program} {} failed", args.join(" ")));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn status(program: &str, args: &[String]) -> Result<bool, String> {
    Command::new(program)
        .args(args)
        .status()
        .map(|s| s.success())
        .map_err(|err| format!("{program}: {err}"))
}

/// A commit of the working tree as it is, parented on HEAD, written through
/// a temporary index so the real one is untouched.
fn snapshot(root: &Path) -> Result<String, String> {
    let index = std::env::temp_dir().join(format!(
        "fission-remote-index-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let index = index.to_string_lossy().to_string();
    let root = root.to_str().ok_or("checkout path is not UTF-8")?;
    let env = [("GIT_INDEX_FILE", index.as_str())];
    let git = |args: &[&str], env: &[(&str, &str)]| {
        let mut all = vec!["-C", root];
        all.extend_from_slice(args);
        output("git", &all, env)
    };
    let result = (|| {
        git(&["read-tree", "HEAD"], &env)?;
        git(&["add", "-A", "--", "."], &env)?;
        let tree = git(&["write-tree"], &env)?;
        let head = git(&["rev-parse", "HEAD"], &[])?;
        if tree == git(&["rev-parse", "HEAD^{tree}"], &[])? {
            return Ok(head);
        }
        git(
            &[
                "commit-tree",
                &tree,
                "-p",
                &head,
                "-m",
                "cargo xtask remote: working tree",
            ],
            // A throwaway commit on a temporary branch: a fixed identity, so
            // it works where no git identity is configured (CI, fresh hosts).
            &[
                ("GIT_AUTHOR_NAME", "cargo xtask remote"),
                ("GIT_AUTHOR_EMAIL", "remote@xtask.invalid"),
                ("GIT_COMMITTER_NAME", "cargo xtask remote"),
                ("GIT_COMMITTER_EMAIL", "remote@xtask.invalid"),
            ],
        )
    })();
    let _ = std::fs::remove_file(&index);
    result
}

/// The exit status to report from the `status` file the runner wrote. Only a
/// plain `0` is success: a missing, empty, unparsable or negative value
/// (a crashed step writes none; a signed Windows code is negative) must never
/// read as a pass, and a status above 255 stays a failure.
fn exit_status(text: Option<&str>) -> u8 {
    match text.and_then(|s| s.trim().parse::<i64>().ok()) {
        Some(0) => 0,
        Some(n) if n > 0 => n.min(255) as u8,
        _ => 1,
    }
}

fn find_run(branch: &str, commit: &str, request_id: &str) -> Result<String, String> {
    let jq_filter = find_run_jq(commit, request_id);
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(90) {
        let id = output(
            "gh",
            &[
                "run",
                "list",
                "--workflow",
                WORKFLOW,
                "--branch",
                branch,
                "--limit",
                "20",
                "--json",
                "databaseId,headSha,displayTitle",
                "--jq",
                &jq_filter,
            ],
            &[],
        )?;
        if let Some(id) = id.lines().next() {
            return Ok(id.to_string());
        }
        std::thread::sleep(Duration::from_secs(3));
    }
    Err(format!(
        "no {WORKFLOW} run appeared for {branch} (request {request_id})"
    ))
}

pub fn run(options: &Options) -> ExitCode {
    match run_inner(options) {
        Ok(code) => code,
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run_inner(options: &Options) -> Result<ExitCode, String> {
    let root = PathBuf::from(output("git", &["rev-parse", "--show-toplevel"], &[])?);
    let commit = snapshot(&root)?;
    let nonce = generate_nonce();
    let request_id = make_request_id(&commit, options, &nonce);
    let branch = remote_branch(&commit, &request_id);
    eprintln!(
        "remote: {} on {} (commit {}, request {})",
        options.cargo.join(" "),
        options.os,
        &commit[..commit.len().min(12)],
        request_id
    );
    output(
        "git",
        &[
            "push",
            "--quiet",
            "origin",
            &format!("{commit}:refs/heads/{branch}"),
        ],
        &[],
    )?;
    let outcome = (|| {
        if !status("gh", &options.dispatch_args(&branch, &request_id))? {
            return Err("could not dispatch the workflow".to_string());
        }
        let id = find_run(&branch, &commit, &request_id)?;
        eprintln!("remote: run {id}");
        // Progress on stderr; the result comes from the downloaded log.
        let watch = ["run", "watch", &id, "--interval", "15", "--exit-status"].map(String::from);
        let _ = status("gh", &watch)?;
        let dir = root
            .join("target")
            .join("remote")
            .join(format!("{id}-{}", &request_id[..request_id.len().min(8)]));
        let _ = std::fs::remove_dir_all(&dir);
        let download = [
            "run",
            "download",
            &id,
            "--name",
            "remote-output",
            "--dir",
            dir.to_str().unwrap_or("target/remote"),
        ]
        .map(String::from);
        if !status("gh", &download)? {
            return Err(format!(
                "run {id} left no output; see `gh run view {id} --log`"
            ));
        }
        let log = std::fs::read_to_string(dir.join("remote.log")).unwrap_or_default();
        print!("{log}");
        let code = exit_status(std::fs::read_to_string(dir.join("status")).ok().as_deref());
        if !options.artifacts.is_empty() {
            eprintln!("remote: files in {}", dir.join("files").display());
        }
        Ok(ExitCode::from(code))
    })();
    if !options.keep {
        let _ = output(
            "git",
            &["push", "--quiet", "origin", "--delete", &branch],
            &[],
        );
    }
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Options, String> {
        Options::parse(&args.iter().map(|a| a.to_string()).collect::<Vec<_>>())
    }

    #[test]
    fn options_before_the_command_and_everything_after_it_go_to_cargo() {
        let options = parse(&[
            "--os",
            "macos",
            "--artifact",
            "target/x.json",
            "nextest",
            "run",
            "--keep",
        ])
        .unwrap();
        assert_eq!(options.os, "macos-15");
        assert_eq!(options.artifacts, ["target/x.json"]);
        // `--keep` after the command is cargo's, not ours.
        assert!(!options.keep);
        assert_eq!(options.cargo, ["nextest", "run", "--keep"]);
        let options = parse(&["--keep", "--", "--version"]).unwrap();
        assert!(options.keep);
        assert_eq!(options.cargo, ["--version"]);
    }

    #[test]
    fn bad_input_is_refused() {
        assert!(parse(&[]).is_err());
        assert!(parse(&["--help"]).is_err());
        assert!(parse(&["--os", "linux", "--help"]).is_err());
        assert!(parse(&["--keep", "-h"]).is_err());
        assert!(parse(&["--os", "solaris", "check"]).is_err());
        assert!(parse(&["--artifact", "/etc/passwd", "check"]).is_err());
        assert!(parse(&["--artifact", "../x", "check"]).is_err());
        assert!(
            parse(&["test", "a b"]).is_err(),
            "the workflow would split it"
        );
    }

    #[test]
    fn the_snapshot_holds_the_working_tree_and_leaves_the_checkout_alone() {
        let dir = std::env::temp_dir().join(format!("fission-remote-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let git = |args: &[&str]| {
            let out = Command::new("git")
                .arg("-C")
                .arg(&dir)
                .args(args)
                .env("GIT_AUTHOR_NAME", "t")
                .env("GIT_AUTHOR_EMAIL", "t@t")
                .env("GIT_COMMITTER_NAME", "t")
                .env("GIT_COMMITTER_EMAIL", "t@t")
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        git(&["init", "-q"]);
        std::fs::write(dir.join("tracked"), "one").unwrap();
        std::fs::write(dir.join(".gitignore"), "ignored\n").unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "base"]);
        let head = git(&["rev-parse", "HEAD"]);

        // A clean tree is HEAD itself.
        assert_eq!(snapshot(&dir).unwrap(), head);

        std::fs::write(dir.join("tracked"), "two").unwrap();
        std::fs::write(dir.join("untracked"), "new").unwrap();
        std::fs::write(dir.join("ignored"), "secret").unwrap();
        let status_before = git(&["status", "--porcelain"]);
        let commit = snapshot(&dir).unwrap();

        assert_ne!(commit, head);
        assert_eq!(git(&["rev-parse", &format!("{commit}^")]), head);
        assert_eq!(git(&["show", &format!("{commit}:tracked")]), "two");
        assert_eq!(git(&["show", &format!("{commit}:untracked")]), "new");
        assert!(
            git(&["ls-tree", "--name-only", &commit])
                .lines()
                .all(|f| f != "ignored")
        );
        // Branch, index and worktree as they were.
        assert_eq!(git(&["rev-parse", "HEAD"]), head);
        assert_eq!(git(&["status", "--porcelain"]), status_before);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Only a plain 0 is a pass. Positive control: the values a healthy run
    /// writes keep their meaning.
    #[test]
    fn a_status_that_is_not_a_plain_zero_is_a_failure() {
        assert_eq!(exit_status(Some("0\n")), 0);
        assert_eq!(exit_status(Some("101")), 101);
        assert_eq!(exit_status(Some(" 2 \n")), 2);
        for failing in [
            None,
            Some(""),
            Some("\n"),
            Some("ok"),
            Some("-1"),
            Some("-1073741819"),
            Some("0x0"),
            Some("0 1"),
            Some("99999999999999999999"),
        ] {
            assert_ne!(exit_status(failing), 0, "{failing:?} must not pass");
        }
        assert_eq!(exit_status(Some("256")), 255, "above a byte stays failing");
        assert_eq!(exit_status(Some("3221225477")), 255);
    }

    #[test]
    fn an_artifact_path_the_runner_would_split_is_refused() {
        let error = parse(&["--artifact", "my dir/out.json", "check"]).unwrap_err();
        assert!(error.contains("whitespace"), "{error}");
        assert!(parse(&["--artifact", "tab\tseparated", "check"]).is_err());
        // Positive control: a plain path still goes through, spaces joined by
        // the dispatch only between separate artifacts.
        let options = parse(&["--artifact", "target/a.json", "--artifact", "b", "check"]).unwrap();
        assert_eq!(options.artifacts, ["target/a.json", "b"]);
    }

    /// Whatever the inputs, the branch lives under `remote/` and is one path
    /// component deep, so a push or delete can never name a user's branch.
    #[test]
    fn the_temporary_branch_is_always_under_remote() {
        for commit in ["", "a", "0123456789abcdef0123456789abcdef01234567"] {
            for request in ["", "x", "0123456789abcdef"] {
                let branch = remote_branch(commit, request);
                assert!(branch.starts_with("remote/"), "{branch}");
                assert_eq!(branch.matches('/').count(), 1, "{branch}");
                assert!(!branch.contains(".."), "{branch}");
            }
        }
    }

    /// The claim in the module docs: neither the branch, the index nor the
    /// stash changes, and no ref is created. A file staged, then edited again,
    /// and one deleted in the work tree are the shapes that go wrong when a
    /// snapshot touches the real index.
    #[test]
    fn the_snapshot_changes_no_ref_stash_or_index() {
        let dir = std::env::temp_dir().join(format!("fission-remote-refs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let git = |args: &[&str]| {
            let out = Command::new("git")
                .arg("-C")
                .arg(&dir)
                .args(args)
                .env("GIT_AUTHOR_NAME", "someone else")
                .env("GIT_AUTHOR_EMAIL", "t@t")
                .env("GIT_COMMITTER_NAME", "someone else")
                .env("GIT_COMMITTER_EMAIL", "t@t")
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        let write = |name: &str, text: &str| std::fs::write(dir.join(name), text).unwrap();
        git(&["init", "-q"]);
        for name in ["partial", "gone", "stashed"] {
            write(name, "1");
        }
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "base"]);
        git(&["tag", "v1"]);
        write("stashed", "2");
        git(&["stash", "push", "-q"]);
        write("partial", "2");
        git(&["add", "partial"]);
        write("partial", "3");
        std::fs::remove_file(dir.join("gone")).unwrap();

        let observe = || {
            [
                git(&["for-each-ref"]),
                git(&["stash", "list"]),
                git(&["ls-files", "--stage"]),
                git(&["diff", "--cached"]),
                git(&["diff"]),
                git(&["status", "--porcelain=v2", "--branch"]),
            ]
        };
        let before = observe();
        assert!(
            !before[1].is_empty() && !before[3].is_empty() && !before[4].is_empty(),
            "positive control: a stash, a staged and an unstaged change exist"
        );
        let commit = snapshot(&dir).unwrap().trim().to_string();
        assert_eq!(observe(), before, "refs, stash and index are as they were");

        assert_eq!(git(&["show", &format!("{commit}:partial")]).trim(), "3");
        assert!(
            git(&["ls-tree", "--name-only", &commit])
                .lines()
                .all(|f| f != "gone"),
            "a deletion in the work tree is in the snapshot"
        );
        // The commit is the tool's own, not the user's identity.
        assert_eq!(
            git(&["show", "-s", "--format=%an <%ae>", &commit]).trim(),
            "cargo xtask remote <remote@xtask.invalid>"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_dispatch_names_the_branch_command_and_runner() {
        let options = parse(&[
            "--artifact",
            "a",
            "--artifact",
            "b",
            "nextest",
            "run",
            "-p",
            "fission-pcode",
        ])
        .unwrap();
        let req = "0123456789abcdef";
        let branch = remote_branch("0123456789ab", req);
        assert_eq!(branch, "remote/0123456789ab-01234567");
        assert_eq!(
            options.dispatch_args(&branch, req),
            [
                "workflow",
                "run",
                "remote.yml",
                "--ref",
                "remote/0123456789ab-01234567",
                "-f",
                "command=nextest run -p fission-pcode",
                "-f",
                "os=ubuntu-24.04",
                "-f",
                "request_id=0123456789abcdef",
                "-f",
                "artifacts=a b",
            ]
        );
    }

    #[test]
    fn same_commit_different_os_or_args_gets_distinct_request_ids_and_branches() {
        let commit = "b0df4416c123456789abcdef0123456789abcdef";
        let mac_build = parse(&["--os", "macos", "build", "--release"]).unwrap();
        let linux_test = parse(&["nextest", "run", "-p", "fission-pcode"]).unwrap();
        let linux_clippy = parse(&["clippy", "-p", "fission-pcode"]).unwrap();

        let id_mac = make_request_id(commit, &mac_build, "fixednonce");
        let id_test = make_request_id(commit, &linux_test, "fixednonce");
        let id_clippy = make_request_id(commit, &linux_clippy, "fixednonce");
        assert_ne!(id_mac, id_test);
        assert_ne!(id_test, id_clippy);
        assert_ne!(id_mac, id_clippy);

        let br_mac = remote_branch(commit, &id_mac);
        let br_test = remote_branch(commit, &id_test);
        assert_ne!(br_mac, br_test);
        assert_ne!(
            mac_build.dispatch_args(&br_mac, &id_mac),
            linux_test.dispatch_args(&br_test, &id_test)
        );

        let id_same_1 = make_request_id(commit, &mac_build, &generate_nonce());
        let id_same_2 = make_request_id(commit, &mac_build, &generate_nonce());
        assert_ne!(id_same_1, id_same_2);
    }

    #[test]
    fn find_run_jq_selects_matching_request_title_among_same_commit_runs() {
        let commit = "b0df4416c123456789abcdef0123456789abcdef";
        let req_a = "aaaa111122223333";
        let req_b = "bbbb444455556666";
        let runs_json = format!(
            r#"[
                {{"databaseId": 47246263690, "headSha": "{commit}", "displayTitle": "Remote run {req_a}"}},
                {{"databaseId": 47246299999, "headSha": "{commit}", "displayTitle": "Remote run {req_b}"}}
            ]"#
        );
        let jq_filter = find_run_jq(commit, req_b);
        let mut child = Command::new("jq")
            .args(["-r", &jq_filter])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("jq must be installed to run find_run_jq test");
        {
            use std::io::Write;
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(runs_json.as_bytes())
                .unwrap();
        }
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success());
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "47246299999");
    }
}
