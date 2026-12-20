//! Documentation, distribution, resource and coverage commands:
//! `docs check`, `dist plan|pack`, `resources list|check|verify` and
//! `coverage summary`.
//!
//! Read-only except `dist pack`, which writes a new local directory. The
//! documentation and coverage checks run the repository's own scripts.

use crate::json::Json;
use crate::sha256;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

const USAGE: &str = "usage: cargo xtask docs check [--base REF | --anchors-only]
       cargo xtask dist <plan|pack> --target TRIPLE --binary FILE --out NEW_DIR
       cargo xtask resources <list|check>
       cargo xtask resources verify NAME --archive FILE
       cargo xtask coverage summary --lcov FILE --threshold PERCENT [--crate NAME]
                                    [--format text|json] [--generate-outcome OUTCOME]";

// --- errors -----------------------------------------------------------------

/// Why a command stopped: a bad command line (exit 2, with the usage) or a
/// failure while running it (exit 1).
#[derive(Debug, PartialEq)]
enum Fail {
    Usage(String),
    Run(String),
}

impl From<String> for Fail {
    fn from(message: String) -> Self {
        Fail::Run(message)
    }
}

fn usage<T>(message: impl Into<String>) -> Result<T, Fail> {
    Err(Fail::Usage(message.into()))
}

// --- arguments --------------------------------------------------------------

/// `--name value` / `--name=value` options and positional words.
struct Args {
    options: BTreeMap<String, String>,
    positional: Vec<String>,
    switches: Vec<String>,
}

/// How one command-line word is read.
enum Word<'a> {
    Switch(&'a str),
    Valued(&'a str, Option<String>),
    Unknown,
    Positional,
}

fn classify<'a>(arg: &'a str, valued: &[&str], switches: &[&str]) -> Word<'a> {
    let (name, inline) = option_name(arg);
    if switches.contains(&name) && inline.is_none() {
        Word::Switch(name)
    } else if valued.contains(&name) {
        Word::Valued(name, inline)
    } else if arg.starts_with("--") {
        Word::Unknown
    } else {
        Word::Positional
    }
}

/// Parses `args`; `valued` take a value, `switches` do not. Repeats and
/// unknown options are errors.
fn split_args(args: &[String], valued: &[&str], switches: &[&str]) -> Result<Args, Fail> {
    let mut parsed = Args {
        options: BTreeMap::new(),
        positional: Vec::new(),
        switches: Vec::new(),
    };
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match classify(arg, valued, switches) {
            Word::Switch(name) => parsed.switches.push(name.to_string()),
            Word::Valued(name, inline) => {
                let value = inline.or_else(|| iter.next().cloned());
                let Some(value) = value else {
                    return usage(format!("{name} needs a value"));
                };
                parsed.set(name, value)?;
            }
            Word::Unknown => return usage(format!("unrecognized option {arg}")),
            Word::Positional => parsed.positional.push(arg.clone()),
        }
    }
    Ok(parsed)
}

/// `--name=value` splits into the name and its inline value.
fn option_name(arg: &str) -> (&str, Option<String>) {
    match arg.split_once('=') {
        Some((name, value)) if name.starts_with("--") => (name, Some(value.to_string())),
        _ => (arg, None),
    }
}

impl Args {
    fn set(&mut self, name: &str, value: String) -> Result<(), Fail> {
        match self.options.insert(name.to_string(), value) {
            Some(_) => usage(format!("{name} given twice")),
            None => Ok(()),
        }
    }

    fn required(&self, name: &str) -> Result<&str, Fail> {
        match self.options.get(name) {
            Some(value) => Ok(value),
            None => usage(format!("{name} is required")),
        }
    }

    fn has(&self, switch: &str) -> bool {
        self.switches.iter().any(|s| s == switch)
    }
}

// --- resources.lock ---------------------------------------------------------

#[derive(Debug, PartialEq)]
struct Resource {
    version: String,
    sha256: String,
    url: String,
    optional: bool,
}

/// `[A-Za-z0-9][A-Za-z0-9._-]*`
fn is_token(text: &str) -> bool {
    let mut chars = text.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphanumeric())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

fn is_sha256(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The host of a URL authority: `name[:port]` or `[v6][:port]`. Unbalanced
/// brackets and an empty host are malformed.
fn host_of(authority: &str) -> Option<&str> {
    let host = match authority.strip_prefix('[') {
        Some(bracketed) => {
            let (inside, after) = bracketed.split_once(']')?;
            (after.is_empty() || after.starts_with(':')).then_some(inside)?
        }
        None if authority.contains(['[', ']']) => return None,
        None => authority.split(':').next().unwrap_or_default(),
    };
    Some(host).filter(|host| !host.is_empty())
}

/// An absolute `https://` URL with a host and no credentials.
fn is_plain_https_url(url: &str) -> bool {
    let Some((scheme, rest)) = url.split_once("://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    // "@" anywhere in the authority means credentials, even an empty "@host".
    scheme.eq_ignore_ascii_case("https") && !authority.contains('@') && host_of(authority).is_some()
}

fn parse_resources(text: &str) -> Result<BTreeMap<String, Resource>, String> {
    let mut entries = BTreeMap::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let number = index + 1;
        let fields: Vec<&str> = line.split_whitespace().collect();
        let optional = match fields.as_slice() {
            [_, _, _, _] => false,
            [_, _, _, _, "optional"] => true,
            _ => return Err(format!("resources.lock:{number}: invalid fields or policy")),
        };
        let [name, version, digest, url] = fields[..4] else {
            unreachable!("length checked above")
        };
        if !is_token(name)
            || !is_token(version)
            || !is_sha256(digest)
            || !is_plain_https_url(url)
            || entries.contains_key(name)
        {
            return Err(format!(
                "resources.lock:{number}: invalid or duplicate resource"
            ));
        }
        entries.insert(
            name.to_string(),
            Resource {
                version: version.into(),
                sha256: digest.into(),
                url: url.into(),
                optional,
            },
        );
    }
    if entries.is_empty() {
        return Err("resources.lock contains no entries".into());
    }
    Ok(entries)
}

fn resources_json(entries: &BTreeMap<String, Resource>) -> Json {
    let mut out = Json::object();
    for (name, entry) in entries {
        out = out.field(
            name,
            Json::object()
                .field("optional", entry.optional)
                .field("sha256", entry.sha256.as_str())
                .field("url", entry.url.as_str())
                .field("version", entry.version.as_str()),
        );
    }
    out
}

/// Whether `archive` has the digest pinned for `name`.
fn verify_archive(
    entries: &BTreeMap<String, Resource>,
    name: &str,
    archive: &Path,
) -> Result<bool, String> {
    let entry = entries
        .get(name)
        .ok_or_else(|| format!("unknown pinned resource: {name}"))?;
    let digest = sha256::file_digest(archive).map_err(|e| format!("{}: {e}", archive.display()))?;
    Ok(digest == entry.sha256)
}

fn resources(root: &Path, args: &[String]) -> Result<u8, Fail> {
    let parsed = split_args(&args[1..], &["--archive"], &[])?;
    let action = args[0].as_str();
    let wanted = usize::from(action == "verify");
    if parsed.positional.len() != wanted || (action != "verify" && !parsed.options.is_empty()) {
        return usage(format!("unexpected arguments for resources {action}"));
    }
    let lock = std::fs::read_to_string(root.join("resources.lock"))
        .map_err(|e| format!("resources.lock: {e}"))?;
    let entries = parse_resources(&lock)?;
    match action {
        "list" => print!("{}", resources_json(&entries).render()),
        "check" => println!(
            "resources.lock: {} valid entries (format only)",
            entries.len()
        ),
        "verify" => {
            let archive = PathBuf::from(parsed.required("--archive")?);
            let name = &parsed.positional[0];
            if !verify_archive(&entries, name, &archive)? {
                return Err(Fail::Run(
                    "archive digest does not match resources.lock".into(),
                ));
            }
            println!("{name}: archive SHA-256 matches lock (not installed)");
        }
        other => return usage(format!("unknown resources action {other:?}")),
    }
    Ok(0)
}

// --- packaging --------------------------------------------------------------

#[derive(Debug, PartialEq)]
struct PackagePlan {
    target: String,
    binary: PathBuf,
    output: PathBuf,
    archive: String,
    checksum: String,
}

/// `[A-Za-z0-9_]+(-[A-Za-z0-9_]+){2,}`: a target triple, not a path or option.
fn is_target_triple(text: &str) -> bool {
    let parts: Vec<&str> = text.split('-').collect();
    parts.len() >= 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
}

/// `Path.resolve()`: the existing parent made canonical, whether or not the
/// last component exists yet.
fn resolve_new(path: &Path) -> PathBuf {
    if let Ok(real) = path.canonicalize() {
        return real;
    }
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    match (parent.canonicalize(), path.file_name()) {
        (Ok(parent), Some(name)) => parent.join(name),
        _ => path.to_path_buf(),
    }
}

fn package_plan(target: &str, binary: &Path, out: &Path) -> Result<PackagePlan, String> {
    if !is_target_triple(target) {
        return Err("expected a target triple, not a path or option".into());
    }
    let windows = target.split('-').any(|part| part == "windows");
    let expected = if windows {
        "fission_cli.exe"
    } else {
        "fission_cli"
    };
    let is_regular_file = binary
        .symlink_metadata()
        .map(|meta| meta.is_file())
        .unwrap_or(false);
    if binary.file_name().and_then(|n| n.to_str()) != Some(expected) || !is_regular_file {
        return Err(format!("expected an existing {expected} file"));
    }
    if out.symlink_metadata().is_ok() {
        return Err("output directory must not already exist".into());
    }
    let parent = match out.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if !parent.is_dir() {
        return Err("output parent must already exist".into());
    }
    let archive = format!(
        "fission-{target}{}",
        if windows { ".zip" } else { ".tar.gz" }
    );
    Ok(PackagePlan {
        target: target.into(),
        binary: resolve_new(binary),
        output: resolve_new(out),
        checksum: format!("{archive}.sha256"),
        archive,
    })
}

fn plan_json(plan: &PackagePlan) -> Json {
    Json::object()
        .field("archive", plan.archive.as_str())
        .field("binary", plan.binary.display().to_string())
        .field("checksum", plan.checksum.as_str())
        .field(
            "note",
            "Packages an existing file; does not establish its target architecture or release identity.",
        )
        .field("output", plan.output.display().to_string())
        .field("target", plan.target.as_str())
}

fn pack(root: &Path, plan: &PackagePlan) -> Result<u8, String> {
    // Claim a new directory before the canonical packaging script writes.
    std::fs::create_dir(&plan.output).map_err(|e| format!("{}: {e}", plan.output.display()))?;
    let status = Command::new("bash")
        .args(["scripts/release/package.sh", "binary", &plan.target])
        .arg(&plan.binary)
        .arg(&plan.output)
        .current_dir(root)
        .status()
        .map_err(|e| format!("scripts/release/package.sh: {e}"))?;
    if !status.success() {
        return Err(format!("scripts/release/package.sh failed ({status})"));
    }
    let archive = plan.output.join(&plan.archive);
    let actual =
        sha256::file_digest(&archive).map_err(|e| format!("{}: {e}", archive.display()))?;
    let checksum = std::fs::read_to_string(plan.output.join(&plan.checksum))
        .map_err(|e| format!("{}: {e}", plan.checksum))?;
    let fields: Vec<&str> = checksum.split_whitespace().collect();
    if fields != [actual.as_str(), plan.archive.as_str()] {
        return Err("package checksum does not match produced archive".into());
    }
    println!("verified package checksum: {}", archive.display());
    Ok(0)
}

fn dist(root: &Path, args: &[String]) -> Result<u8, Fail> {
    let parsed = split_args(&args[1..], &["--target", "--binary", "--out"], &[])?;
    if !parsed.positional.is_empty() {
        return usage("dist takes only --target, --binary and --out");
    }
    let plan = package_plan(
        parsed.required("--target")?,
        Path::new(parsed.required("--binary")?),
        Path::new(parsed.required("--out")?),
    )?;
    match args[0].as_str() {
        "plan" => {
            print!("{}", plan_json(&plan).render());
            Ok(0)
        }
        "pack" => Ok(pack(root, &plan)?),
        other => usage(format!("unknown dist action {other:?}")),
    }
}

// --- documentation and coverage ---------------------------------------------

/// The exit code of a repository script run from the checkout.
fn run_script(root: &Path, script: &str, args: &[&str]) -> Result<u8, Fail> {
    let status = Command::new("python3")
        .arg(script)
        .args(args)
        .current_dir(root)
        .status()
        .map_err(|e| format!("python3 {script}: {e}"))?;
    Ok(status
        .code()
        .and_then(|c| u8::try_from(c).ok())
        .unwrap_or(1))
}

fn docs(root: &Path, args: &[String]) -> Result<u8, Fail> {
    if args.first().map(String::as_str) != Some("check") {
        return usage("docs needs the action: check");
    }
    let parsed = split_args(&args[1..], &["--base"], &["--anchors-only"])?;
    let anchors_only = parsed.has("--anchors-only");
    if !parsed.positional.is_empty() {
        return usage("docs check takes only --base or --anchors-only");
    }
    if anchors_only && parsed.options.contains_key("--base") {
        return usage("--base and --anchors-only are mutually exclusive");
    }
    let result = run_script(root, "scripts/check/phase_spec_anchors.py", &[])?;
    if result != 0 || anchors_only {
        return Ok(result);
    }
    let base = parsed
        .options
        .get("--base")
        .map_or("origin/main", String::as_str);
    let commit = Command::new("git")
        .args(["rev-parse", "--verify", "--end-of-options"])
        .arg(format!("{base}^{{commit}}"))
        .current_dir(root)
        .output()
        .map_err(|e| format!("git rev-parse: {e}"))?;
    if !commit.status.success() {
        return Err(Fail::Run(format!("{base} does not name a commit")));
    }
    let commit = String::from_utf8_lossy(&commit.stdout).trim().to_string();
    run_script(root, "scripts/ci/check_docs.py", &["--base", &commit])
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Result<Self, String> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let path = std::env::temp_dir().join(format!("{prefix}{}-{nanos}", std::process::id()));
        std::fs::create_dir(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(Self(path))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn coverage(root: &Path, args: &[String]) -> Result<u8, Fail> {
    if args.first().map(String::as_str) != Some("summary") {
        return usage("coverage needs the action: summary");
    }
    let parsed = split_args(
        &args[1..],
        &[
            "--lcov",
            "--crate",
            "--threshold",
            "--format",
            "--generate-outcome",
        ],
        &[],
    )?;
    let format = parsed
        .options
        .get("--format")
        .map_or("text", String::as_str);
    let outcome = parsed
        .options
        .get("--generate-outcome")
        .map_or("success", String::as_str);
    if !matches!(format, "text" | "json")
        || !matches!(outcome, "success" | "failure" | "cancelled" | "skipped")
        || !parsed.positional.is_empty()
    {
        return usage(
            "--format is text or json; --generate-outcome is success, failure, cancelled or skipped",
        );
    }
    let lcov = resolve_new(Path::new(parsed.required("--lcov")?));
    let lcov = lcov.display().to_string();
    let crate_name = parsed
        .options
        .get("--crate")
        .map_or("fission-pcode", String::as_str);
    let threshold = parsed.required("--threshold")?;
    let base = [
        "--lcov",
        &lcov,
        "--target-crate",
        crate_name,
        "--threshold",
        threshold,
        "--generate-outcome",
        outcome,
        "--step-summary",
        "",
        "--github-output",
        "",
    ];
    if format == "text" {
        return run_script(root, "scripts/ci/coverage_summary.py", &base);
    }
    // The CI checker owns the schema and evidence status. Its Markdown output
    // is deliberately not mixed with JSON on stdout.
    let temp = TempDir::new("fission-coverage-")?;
    let summary = temp.0.join("summary.json");
    let summary_arg = summary.display().to_string();
    let mut arguments = base.to_vec();
    arguments.extend(["--json-out", &summary_arg]);
    let status = Command::new("python3")
        .arg("scripts/ci/coverage_summary.py")
        .args(&arguments)
        .current_dir(root)
        .stdout(Stdio::null())
        .status()
        .map_err(|e| format!("python3 scripts/ci/coverage_summary.py: {e}"))?;
    let evidence = std::fs::read_to_string(&summary)
        .map_err(|_| "coverage checker did not produce JSON evidence".to_string())?;
    print!("{evidence}");
    Ok(status
        .code()
        .and_then(|c| u8::try_from(c).ok())
        .unwrap_or(1))
}

// --- entry ------------------------------------------------------------------

fn root() -> Result<PathBuf, String> {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .ok_or_else(|| "xtask has no parent directory".to_string())?
        .canonicalize()
        .map_err(|e| format!("checkout root: {e}"))
}

pub fn run(command: &str, args: &[String]) -> ExitCode {
    let result = if args.is_empty() {
        usage(format!("{command} needs an action"))
    } else {
        root().map_err(Fail::from).and_then(|root| match command {
            "docs" => docs(&root, args),
            "dist" => dist(&root, args),
            "resources" => resources(&root, args),
            "coverage" => coverage(&root, args),
            other => usage(format!("unknown delivery command {other:?}")),
        })
    };
    match result {
        Ok(code) => ExitCode::from(code),
        Err(Fail::Usage(message)) => {
            eprintln!("delivery: {message}\n{USAGE}");
            ExitCode::from(2)
        }
        Err(Fail::Run(message)) => {
            eprintln!("delivery: {message}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("xtask-delivery-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn strings(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    fn digest() -> String {
        "a1".repeat(32)
    }

    fn row() -> String {
        format!(
            "fid fid-1 {} https://example.com/fid.tar.gz optional",
            digest()
        )
    }

    #[test]
    fn resource_policy_and_duplicates() {
        let parsed = parse_resources(&row()).unwrap();
        assert!(parsed["fid"].optional);
        assert_eq!(parsed["fid"].version, "fid-1");
        let required = row().replace(" optional", "");
        assert!(!parse_resources(&required).unwrap()["fid"].optional);
        let malformed = [
            format!("{}\n{}", row(), row()),
            format!("{} extra", row()),
            row().replace("optional", "bad"),
            row().replace("https://", "http://"),
            row().replace(&digest(), "abc"),
            row().replace(&digest(), &digest().to_uppercase()),
            row().replace("fid fid-1", "-fid fid-1"),
            row().replace("fid-1", "fid/1"),
            "fid fid-1".to_string(),
            "# only a comment".to_string(),
            String::new(),
        ];
        for text in malformed {
            assert!(parse_resources(&text).is_err(), "{text}");
        }
    }

    #[test]
    fn comments_and_blank_lines_are_skipped_and_errors_name_the_line() {
        let text = format!("# header\n\n{}\n", row());
        assert_eq!(parse_resources(&text).unwrap().len(), 1);
        let bad = format!("# header\n\n{} extra\n", row());
        assert!(
            parse_resources(&bad)
                .unwrap_err()
                .starts_with("resources.lock:3:")
        );
    }

    #[test]
    fn urls_need_https_a_host_and_no_credentials() {
        for good in [
            "https://example.com/a.tar.gz",
            "HTTPS://example.com",
            "https://example.com:8443/x?y#z",
            "https://[::1]/x",
            "https://[::1]:8443/x",
            "https://[::1]:/x",
        ] {
            assert!(is_plain_https_url(good), "{good}");
        }
        for bad in [
            "http://example.com/x",
            "https:///x",
            "https://:443/x",
            "https://user@example.com/x",
            "https://user:pass@example.com/x",
            "https://@example.com/x",
            "https:example.com/x",
            "example.com/x",
            "ftp://example.com/x",
            "https://[]/x",
            "https://[::1/archive",
            "https://::1]/x",
            "https://host]/x",
            "https://ho[st/x",
            "https://[::1]x/y",
        ] {
            assert!(!is_plain_https_url(bad), "{bad}");
        }
    }

    #[test]
    fn the_resource_listing_has_sorted_keys() {
        let text = resources_json(&parse_resources(&row()).unwrap()).render();
        let positions: Vec<usize> = ["\"optional\"", "\"sha256\"", "\"url\"", "\"version\""]
            .iter()
            .map(|key| text.find(key).unwrap())
            .collect();
        assert!(positions.windows(2).all(|pair| pair[0] < pair[1]), "{text}");
    }

    #[test]
    fn archive_hash_matches_only_the_pinned_digest() {
        let dir = unique("archive");
        let archive = dir.join("archive");
        std::fs::write(&archive, b"fixture").unwrap();
        let digest = {
            let mut hash = sha256::Sha256::new();
            hash.update(b"fixture");
            hash.finish()
        };
        let entries =
            parse_resources(&format!("fid fid-1 {digest} https://example.com/fixture")).unwrap();
        assert_eq!(verify_archive(&entries, "fid", &archive), Ok(true));
        std::fs::write(&archive, b"changed").unwrap();
        assert_eq!(verify_archive(&entries, "fid", &archive), Ok(false));
        assert!(
            verify_archive(&entries, "other", &archive).is_err(),
            "unknown name"
        );
        assert!(verify_archive(&entries, "fid", &dir.join("missing")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pack_plan_fails_closed() {
        let dir = unique("plan");
        let binary = dir.join("fission_cli");
        std::fs::write(&binary, b"fixture").unwrap();
        let out = dir.join("new");
        let plan = package_plan("aarch64-apple-darwin", &binary, &out).unwrap();
        assert_eq!(plan.archive, "fission-aarch64-apple-darwin.tar.gz");
        assert_eq!(plan.checksum, "fission-aarch64-apple-darwin.tar.gz.sha256");
        assert!(!out.exists(), "planning writes nothing");
        for target in [
            "../other",
            "--foo",
            "bad",
            "x86_64-pc-windows-msvc",
            "a--b-c",
            "a-b",
        ] {
            assert!(package_plan(target, &binary, &out).is_err(), "{target}");
        }
        let windows = dir.join("fission_cli.exe");
        std::fs::write(&windows, b"fixture").unwrap();
        let plan = package_plan("x86_64-pc-windows-msvc", &windows, &out).unwrap();
        assert_eq!(plan.archive, "fission-x86_64-pc-windows-msvc.zip");
        assert!(
            package_plan("aarch64-apple-darwin", &windows, &out).is_err(),
            "wrong name"
        );
        assert!(package_plan("aarch64-apple-darwin", &dir.join("nope"), &out).is_err());
        assert!(
            package_plan("aarch64-apple-darwin", &binary, &dir.join("a/b")).is_err(),
            "parent"
        );
        std::fs::create_dir(&out).unwrap();
        assert!(
            package_plan("aarch64-apple-darwin", &binary, &out).is_err(),
            "exists"
        );
        #[cfg(unix)]
        {
            let link = dir.join("link");
            std::fs::create_dir(&link).unwrap();
            std::os::unix::fs::symlink(&binary, link.join("fission_cli")).unwrap();
            let fresh = dir.join("fresh");
            assert!(
                package_plan("aarch64-apple-darwin", &link.join("fission_cli"), &fresh).is_err(),
                "a symlink is not the binary"
            );
            std::os::unix::fs::symlink(&fresh, dir.join("dangling")).unwrap();
            assert!(
                package_plan("aarch64-apple-darwin", &binary, &dir.join("dangling")).is_err(),
                "a dangling symlink is not a free output path"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_plan_is_canonical_json() {
        let dir = unique("planjson");
        let binary = dir.join("fission_cli");
        std::fs::write(&binary, b"x").unwrap();
        let plan = package_plan("aarch64-apple-darwin", &binary, &dir.join("new")).unwrap();
        let text = plan_json(&plan).render();
        let positions: Vec<usize> = [
            "\"archive\"",
            "\"binary\"",
            "\"checksum\"",
            "\"note\"",
            "\"output\"",
            "\"target\"",
        ]
        .iter()
        .map(|key| text.find(key).unwrap())
        .collect();
        assert!(positions.windows(2).all(|pair| pair[0] < pair[1]), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn option_parsing_is_strict() {
        let valued = ["--target", "--out"];
        let parsed = split_args(
            &strings(&["--target", "t", "--out=o", "word"]),
            &valued,
            &[],
        )
        .unwrap();
        assert_eq!(parsed.required("--target"), Ok("t"));
        assert_eq!(parsed.required("--out"), Ok("o"));
        assert_eq!(parsed.positional, ["word"]);
        assert!(is_usage(parsed.required("--binary")));
        assert!(
            split_args(&strings(&["--target"]), &valued, &[]).is_err(),
            "no value"
        );
        assert!(split_args(&strings(&["--target", "a", "--target", "b"]), &valued, &[]).is_err());
        assert!(split_args(&strings(&["--nope"]), &valued, &[]).is_err());
        let switch = split_args(&strings(&["--all"]), &[], &["--all"]).unwrap();
        assert!(switch.has("--all"));
        assert!(split_args(&strings(&["--all=1"]), &[], &["--all"]).is_err());
    }

    #[test]
    fn this_repositorys_resource_lock_is_valid() {
        let lock = std::fs::read_to_string(root().unwrap().join("resources.lock")).unwrap();
        assert!(!parse_resources(&lock).unwrap().is_empty());
    }

    fn is_usage<T: std::fmt::Debug>(result: Result<T, Fail>) -> bool {
        matches!(result, Err(Fail::Usage(_)))
    }

    #[test]
    fn docs_scope_flags_conflict() {
        let root = root().unwrap();
        let both = strings(&["check", "--anchors-only", "--base", "HEAD"]);
        assert!(is_usage(docs(&root, &both)));
        assert!(is_usage(docs(&root, &strings(&["other"]))));
    }

    #[test]
    fn a_stray_word_is_a_usage_error_before_any_check_runs() {
        let root = root().unwrap();
        let stray = strings(&["check", "--anchors-only", "unexpected"]);
        assert!(is_usage(docs(&root, &stray)));
        assert!(is_usage(docs(&root, &strings(&["check", "unexpected"]))));
    }

    #[test]
    fn a_bad_command_line_is_a_usage_error_not_a_failure() {
        let root = root().unwrap();
        for args in [
            vec!["verify", "fid"],
            vec!["verify", "--archive", "x"],
            vec!["list", "extra"],
            vec!["frobnicate"],
        ] {
            assert!(is_usage(resources(&root, &strings(&args))), "{args:?}");
        }
        let missing = strings(&["plan", "--target", "x86_64-unknown-linux-gnu"]);
        assert!(is_usage(dist(&root, &missing)));
        assert!(is_usage(dist(&root, &strings(&["plan", "--nope", "x"]))));
        assert!(is_usage(dist(&root, &strings(&["plan", "word"]))));
        // A problem with the values is a failure of the run, not of the command line.
        let bad_target = strings(&["plan", "--target", "bad", "--binary", "b", "--out", "o"]);
        assert!(matches!(dist(&root, &bad_target), Err(Fail::Run(_))));
        let unknown = strings(&["verify", "nope", "--archive", "x"]);
        assert!(matches!(resources(&root, &unknown), Err(Fail::Run(_))));
    }

    #[test]
    fn coverage_rejects_bad_choices_before_running_anything() {
        let root = root().unwrap();
        let bad_format = strings(&[
            "summary",
            "--lcov",
            "x",
            "--threshold",
            "1",
            "--format",
            "xml",
        ]);
        assert!(is_usage(coverage(&root, &bad_format)));
        let bad_outcome = strings(&[
            "summary",
            "--lcov",
            "x",
            "--threshold",
            "1",
            "--generate-outcome",
            "maybe",
        ]);
        assert!(is_usage(coverage(&root, &bad_outcome)));
        assert!(
            coverage(&root, &strings(&["summary", "--lcov", "x"])).is_err(),
            "threshold"
        );
    }
}
