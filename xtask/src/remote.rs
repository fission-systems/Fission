//! `cargo xtask remote`: run one cargo command on a hosted runner.
//!
//! The working tree, uncommitted and untracked files included (`.gitignore`
//! respected), becomes a commit that is pushed as a temporary
//! `remote/<sha>` branch. Neither the current branch, the index nor the stash
//! changes. `.github/workflows/remote.yml` runs `cargo <args>` on it; this
//! waits for the run, prints the command's output and exit status, downloads
//! any requested paths, and deletes the branch.
//!
//! Because the repository is public, the snapshot is checked first for what
//! looks like a secret (see `check_publishable`) and refused unless
//! `--allow-sensitive`.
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
    /// Publish even if the snapshot holds what looks like a secret.
    pub allow_sensitive: bool,
    /// Arguments to `cargo`.
    pub cargo: Vec<String>,
}

impl Options {
    pub fn parse(args: &[String]) -> Result<Options, String> {
        let mut os = OSES[0].1;
        let mut artifacts = Vec::new();
        let mut keep = false;
        let mut allow_sensitive = false;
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
                "--allow-sensitive" => allow_sensitive = true,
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
            allow_sensitive,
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

// ---------------------------------------------------------------------------
// What the snapshot would publish

// The pushed branch is world-readable on a public repository while the run
// lasts, and a deleted branch can stay cached. The work tree goes up as it is,
// untracked files included, so a `.env` that is not ignored, or a key pasted
// into a file, would be published. This looks only at what the snapshot
// changes against HEAD (what is already tracked is already public), and only
// for high-confidence shapes. It is a guard against accidents, not a secret
// scanner: it does not replace a `.gitignore` entry or `--allow-sensitive`
// judgment.

/// The two halves of a private-key header, kept apart so this file does not
/// contain the whole marker (it would stop itself being pushed).
const PEM_BEGIN: &str = "-----BEGIN ";
const PEM_PRIVATE: &str = "PRIVATE KEY-----";

fn alnum(c: char) -> bool {
    c.is_ascii_alphanumeric()
}

fn alnum_dash(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '-' || c == '_'
}

fn upper_digit(c: char) -> bool {
    c.is_ascii_uppercase() || c.is_ascii_digit()
}

/// Token prefix, the fewest characters of its alphabet that must follow it,
/// that alphabet, and the name reported.
const TOKENS: [(&str, usize, fn(char) -> bool, &str); 15] = [
    ("ghp_", 36, alnum, "GitHub token"),
    ("gho_", 36, alnum, "GitHub token"),
    ("ghu_", 36, alnum, "GitHub token"),
    ("ghs_", 36, alnum, "GitHub token"),
    ("ghr_", 36, alnum, "GitHub token"),
    ("github_pat_", 22, alnum_dash, "GitHub token"),
    ("AKIA", 16, upper_digit, "AWS access key id"),
    ("ASIA", 16, upper_digit, "AWS access key id"),
    ("sk-ant-", 20, alnum_dash, "Anthropic API key"),
    ("AIza", 35, alnum_dash, "Google API key"),
    ("xoxb-", 10, alnum_dash, "Slack token"),
    ("xoxp-", 10, alnum_dash, "Slack token"),
    ("xoxa-", 10, alnum_dash, "Slack token"),
    ("xoxr-", 10, alnum_dash, "Slack token"),
    ("xoxs-", 10, alnum_dash, "Slack token"),
];

/// Why a new file's name alone says "do not publish", if it does.
fn secret_file_name(path: &str) -> Option<&'static str> {
    let name = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
    if name == ".env" {
        return Some("environment file");
    }
    if let Some(rest) = name.strip_prefix(".env.") {
        let template = ["example", "sample", "template", "dist", "defaults"];
        return (!template.contains(&rest)).then_some("environment file");
    }
    if [
        ".netrc",
        ".npmrc",
        ".pypirc",
        ".git-credentials",
        "credentials.json",
    ]
    .contains(&name.as_str())
    {
        return Some("credentials file");
    }
    if ["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"].contains(&name.as_str()) {
        return Some("private key file");
    }
    [".pem", ".key", ".p12", ".pfx", ".jks", ".keystore"]
        .iter()
        .any(|suffix| name.ends_with(suffix))
        .then_some("key or certificate file")
}

/// What an added line holds that looks like a secret, if anything.
fn secret_in_line(line: &str) -> Option<&'static str> {
    if line.contains(PEM_BEGIN) && line.contains(PEM_PRIVATE) {
        return Some("private key block");
    }
    for (prefix, min, alphabet, what) in TOKENS {
        for (at, _) in line.match_indices(prefix) {
            // A prefix in the middle of a word is not a token.
            if line[..at].chars().next_back().is_some_and(alnum) {
                continue;
            }
            let run = line[at + prefix.len()..]
                .chars()
                .take_while(|&c| alphabet(c))
                .count();
            if run >= min {
                return Some(what);
            }
        }
    }
    None
}

#[derive(Debug, PartialEq, Eq)]
struct Finding {
    path: String,
    what: &'static str,
    /// Line in the new file; 0 for a finding about the file name.
    line: u64,
}

/// Where the scan of a `git diff -U0` stream stands: the file and new-file
/// line the next added line is at, and what it found so far.
#[derive(Default)]
struct DiffScan {
    path: String,
    line_no: u64,
    findings: Vec<Finding>,
}

/// The new file's first line in a hunk header `-a,b +c,d @@`: `c`.
fn hunk_start(header: &str) -> u64 {
    header
        .split_whitespace()
        .find_map(|part| part.strip_prefix('+'))
        .and_then(|range| range.split(',').next())
        .and_then(|start| start.parse().ok())
        .unwrap_or(0)
}

impl DiffScan {
    fn line(&mut self, line: &str) {
        if let Some(name) = line.strip_prefix("+++ ") {
            self.path = name.strip_prefix("b/").unwrap_or(name).to_string();
        } else if let Some(header) = line.strip_prefix("@@ ") {
            self.line_no = hunk_start(header);
        } else if let Some(added) = line.strip_prefix('+') {
            self.added(added);
        }
    }

    fn added(&mut self, text: &str) {
        let line = self.line_no;
        self.line_no += 1;
        let Some(what) = secret_in_line(text) else {
            return;
        };
        // One finding per file and kind: a key block is many lines.
        if self
            .findings
            .iter()
            .any(|f| f.path == self.path && f.what == what)
        {
            return;
        }
        self.findings.push(Finding {
            path: self.path.clone(),
            what,
            line,
        });
    }
}

/// Findings in a `git diff -U0` stream: added lines only (a removed secret is
/// not published). The value itself is never kept.
fn scan_diff(mut diff: impl std::io::BufRead) -> Vec<Finding> {
    let mut scan = DiffScan::default();
    let mut raw = Vec::new();
    while {
        raw.clear();
        matches!(diff.read_until(b'\n', &mut raw), Ok(n) if n > 0)
    } {
        scan.line(String::from_utf8_lossy(&raw).trim_end_matches(['\n', '\r']));
    }
    scan.findings
}

/// Counts and findings for the change from `head` to `commit`.
struct Publication {
    changed: usize,
    untracked: usize,
    findings: Vec<Finding>,
}

fn publication(root: &Path, head: &str, commit: &str) -> Result<Publication, String> {
    let root_str = root.to_str().ok_or("checkout path is not UTF-8")?;
    let names = |filter: Option<&str>| -> Result<Vec<String>, String> {
        let mut args = vec!["-C", root_str, "-c", "core.quotepath=off", "diff"];
        args.extend(["--name-only", "--no-renames", "-z"]);
        let filter = filter.map(|f| format!("--diff-filter={f}"));
        args.extend(filter.as_deref());
        args.extend([head, commit]);
        Ok(output("git", &args, &[])?
            .split('\0')
            .filter(|p| !p.is_empty())
            .map(str::to_string)
            .collect())
    };
    let changed = names(None)?;
    // A file added against HEAD is untracked work (or a `git add`ed new file).
    let added = names(Some("A"))?;
    let mut findings: Vec<Finding> = added
        .iter()
        .filter_map(|path| {
            secret_file_name(path).map(|what| Finding {
                path: path.clone(),
                what,
                line: 0,
            })
        })
        .collect();

    let mut diff = Command::new("git")
        .args(["-C", root_str, "-c", "core.quotepath=off", "diff"])
        .args([
            "-U0",
            "--no-color",
            "--no-ext-diff",
            "--no-renames",
            head,
            commit,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|err| format!("git: {err}"))?;
    let reader = std::io::BufReader::new(diff.stdout.take().ok_or("git diff has no stdout")?);
    findings.extend(scan_diff(reader));
    if !diff.wait().map_err(|err| format!("git: {err}"))?.success() {
        return Err("git diff of the snapshot failed".into());
    }
    Ok(Publication {
        changed: changed.len(),
        untracked: added.len(),
        findings,
    })
}

/// Refuse to publish a snapshot that holds what looks like a secret, unless
/// `allow_sensitive`. The message names the file and kind, never the value.
fn check_publishable(
    root: &Path,
    head: &str,
    commit: &str,
    allow_sensitive: bool,
) -> Result<(), String> {
    if commit == head {
        return Ok(());
    }
    let found = publication(root, head, commit)?;
    eprintln!(
        "remote: publishing {} changed file(s), {} of them new",
        found.changed, found.untracked
    );
    if found.findings.is_empty() {
        return Ok(());
    }
    let list: Vec<String> = found
        .findings
        .iter()
        .map(|f| match f.line {
            0 => format!("  {}: {}", f.path, f.what),
            line => format!("  {}:{line}: {}", f.path, f.what),
        })
        .collect();
    if allow_sensitive {
        eprintln!(
            "remote: publishing anyway (--allow-sensitive):\n{}",
            list.join("\n")
        );
        return Ok(());
    }
    Err(format!(
        "the snapshot holds what looks like a secret, and the repository is public:\n{}\n\
         Add the file to .gitignore or remove the value; pass --allow-sensitive if it is not a secret",
        list.join("\n")
    ))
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
    let head = output("git", &["rev-parse", "HEAD"], &[])?;
    check_publishable(&root, &head, &commit, options.allow_sensitive)?;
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

    // --- what the snapshot would publish -------------------------------------

    /// Values are built at run time so this file holds no token-shaped text:
    /// the guard would otherwise refuse to push it.
    fn token(prefix: &str, len: usize, fill: char) -> String {
        format!("{prefix}{}", fill.to_string().repeat(len))
    }

    #[test]
    fn secret_file_names_are_recognized_and_templates_are_not() {
        for secret in [
            ".env",
            "crates/x/.env",
            ".env.local",
            ".env.production",
            "ops/id_rsa",
            "deploy/id_ed25519",
            "certs/server.pem",
            "a/b/signing.KEY",
            "store.p12",
            "release.keystore",
            ".npmrc",
            "home/.netrc",
            "credentials.json",
        ] {
            assert!(secret_file_name(secret).is_some(), "{secret}");
        }
        for fine in [
            ".env.example",
            ".env.sample",
            ".env.template",
            "id_rsa.pub",
            "README.md",
            "environment.rs",
            "keys.rs",
            "monkey.rs",
            "src/key_store.rs",
            "docs/pem-format.md",
        ] {
            assert_eq!(secret_file_name(fine), None, "{fine}");
        }
    }

    #[test]
    fn secret_shaped_lines_are_recognized_and_ordinary_ones_are_not() {
        let github = token("ghp_", 36, 'a');
        assert_eq!(
            secret_in_line(&format!("TOKEN={github}")),
            Some("GitHub token")
        );
        assert_eq!(
            secret_in_line(&token("github_pat_", 30, 'B')),
            Some("GitHub token")
        );
        assert_eq!(
            secret_in_line(&format!("key: {}", token("AKIA", 16, 'Q'))),
            Some("AWS access key id")
        );
        assert_eq!(
            secret_in_line(&token("sk-ant-", 24, 'x')),
            Some("Anthropic API key")
        );
        assert_eq!(
            secret_in_line(&token("xoxb-", 12, '1')),
            Some("Slack token")
        );
        let pem = format!("{PEM_BEGIN}RSA {PEM_PRIVATE}");
        assert_eq!(secret_in_line(&pem), Some("private key block"));

        // Near misses: too short, wrong alphabet, mid-word, plain code.
        assert_eq!(secret_in_line(&token("ghp_", 35, 'a')), None);
        assert_eq!(secret_in_line(&token("AKIA", 16, 'q')), None, "lowercase");
        assert_eq!(secret_in_line(&format!("x{github}")), None, "mid-word");
        assert_eq!(
            secret_in_line(&format!("{PEM_BEGIN}CERTIFICATE-----")),
            None
        );
        for plain in [
            "let a = 1;",
            "// the ghp_ prefix",
            "const PREFIX: &str = \"AKIA\";",
            "fn secret_in_line() {}",
        ] {
            assert_eq!(secret_in_line(plain), None, "{plain}");
        }
    }

    #[test]
    fn a_diff_scan_reports_added_lines_with_their_line_numbers_only() {
        let github = token("ghp_", 36, 'z');
        let diff = format!(
            "diff --git a/old b/old\n--- a/old\n+++ b/old\n@@ -3 +3 @@\n-TOKEN={github}\n\
             +TOKEN=redacted\n\
             diff --git a/new.txt b/new.txt\n--- /dev/null\n+++ b/new.txt\n@@ -0,0 +1,3 @@\n\
             +first\n+second\n+TOKEN={github}\n+TOKEN={github}\n"
        );
        let found = scan_diff(diff.as_bytes());
        assert_eq!(
            found,
            vec![Finding {
                path: "new.txt".into(),
                what: "GitHub token",
                line: 3
            }],
            "a removed secret is not published; one finding per file and kind"
        );
        assert!(scan_diff(&b""[..]).is_empty());
    }

    /// A repository with `HEAD` carrying a tracked file that already holds a
    /// token, a `.gitignore`, and a clean tree.
    fn publication_repo(name: &str) -> (PathBuf, String) {
        let dir = std::env::temp_dir().join(format!("fission-{name}-{}", std::process::id()));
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
            assert!(out.status.success(), "git {args:?}");
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        git(&["init", "-q"]);
        std::fs::write(dir.join(".gitignore"), "ignored.env\n.env.ignored\n").unwrap();
        std::fs::write(dir.join("tracked.txt"), token("ghp_", 36, 'k')).unwrap();
        std::fs::write(dir.join("notes.txt"), "plain\n").unwrap();
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "base"]);
        let head = git(&["rev-parse", "HEAD"]);
        (dir, head)
    }

    #[test]
    fn a_snapshot_with_a_secret_is_refused_unless_allowed_and_never_shows_it() {
        let (dir, head) = publication_repo("publish");
        let github = token("ghp_", 36, 'n');

        // Clean tree: HEAD itself. A tracked secret already in HEAD is not new.
        assert!(check_publishable(&dir, &head, &head, false).is_ok());
        // A harmless change passes, so the refusals below are the guard's.
        std::fs::write(dir.join("notes.txt"), "plain, edited\n").unwrap();
        std::fs::write(dir.join("new.rs"), "fn main() {}\n").unwrap();
        let commit = snapshot(&dir).unwrap();
        assert!(check_publishable(&dir, &head, &commit, false).is_ok());

        // Three ways to publish one by accident.
        std::fs::write(dir.join(".env"), "A=1\n").unwrap();
        std::fs::write(dir.join("notes.txt"), format!("see {github}\n")).unwrap();
        std::fs::write(dir.join("ignored.env"), "ignored by .gitignore").unwrap();
        std::fs::write(dir.join(".env.ignored"), "ignored").unwrap();
        let commit = snapshot(&dir).unwrap();
        let error = check_publishable(&dir, &head, &commit, false).unwrap_err();
        assert!(error.contains(".env: environment file"), "{error}");
        assert!(error.contains("notes.txt:1: GitHub token"), "{error}");
        assert!(!error.contains(&github), "the value is never printed");
        assert!(
            !error.contains("ignored"),
            "ignored files are not in it: {error}"
        );
        assert!(
            !error.contains("tracked.txt"),
            "HEAD's own content is not new"
        );

        // The override publishes, and still says what it published.
        assert!(check_publishable(&dir, &head, &commit, true).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn allow_sensitive_is_an_option_before_the_command_only() {
        assert!(!parse(&["check"]).unwrap().allow_sensitive);
        assert!(
            parse(&["--allow-sensitive", "check"])
                .unwrap()
                .allow_sensitive
        );
        // After the command it is cargo's argument.
        assert!(
            !parse(&["check", "--allow-sensitive"])
                .unwrap()
                .allow_sensitive
        );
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
