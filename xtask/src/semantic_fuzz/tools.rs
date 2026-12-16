//! External tools and the provenance of a run.
//!
//! The harness pins the versions it was validated with in
//! `xtask/semantic-fuzz-tools.lock`. Every run records the versions it
//! found; a difference is a warning in the report, and an error under
//! `--strict-tools`.

use super::json::Json;
use super::process;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const LOCK_FILE: &str = "xtask/semantic-fuzz-tools.lock";

/// The first executable called `name` on `PATH`.
pub fn which(name: &str) -> Option<PathBuf> {
    if name.contains('/') {
        let path = PathBuf::from(name);
        return path.is_file().then_some(path);
    }
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths)
            .map(|dir| dir.join(name))
            .find(|candidate| candidate.is_file())
    })
}

/// Paths of the tools a run uses.
#[derive(Clone, Debug)]
pub struct Tools {
    pub csmith: PathBuf,
    /// Directory holding `csmith.h`.
    pub csmith_include: PathBuf,
    pub gcc: Option<PathBuf>,
    pub clang: Option<PathBuf>,
    pub nm: PathBuf,
    pub objcopy: PathBuf,
    pub fission: PathBuf,
    pub creduce: Option<PathBuf>,
}

impl Tools {
    pub fn locate(fission: &Path) -> Result<Tools, String> {
        let csmith = which(&env_or("CSMITH", "csmith"))
            .ok_or("Csmith is not installed (`csmith`; set CSMITH to its path)")?;
        let csmith_include = csmith_include(&csmith)
            .ok_or("csmith.h was not found (set CSMITH_INCLUDE to the directory holding it)")?;
        let nm = which("nm").ok_or("`nm` (binutils) is not installed")?;
        let objcopy = which("objcopy").ok_or("`objcopy` (binutils) is not installed")?;
        if !fission.is_file() {
            return Err(format!(
                "{} does not exist; build it (`cargo build --release -p fission-cli`) or pass --fission",
                fission.display()
            ));
        }
        Ok(Tools {
            csmith,
            csmith_include,
            gcc: which(&env_or("SEMANTIC_FUZZ_GCC", "gcc")),
            clang: which(&env_or("SEMANTIC_FUZZ_CLANG", "clang")),
            nm,
            objcopy,
            fission: fission.to_path_buf(),
            creduce: which("creduce"),
        })
    }
}

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}

pub fn csmith_include(csmith: &Path) -> Option<PathBuf> {
    if let Ok(dir) = std::env::var("CSMITH_INCLUDE") {
        let dir = PathBuf::from(dir);
        return dir.join("csmith.h").is_file().then_some(dir);
    }
    let prefix = csmith.parent()?.parent()?;
    let mut candidates = vec![prefix.join("include/csmith"), prefix.join("include")];
    if let Ok(entries) = std::fs::read_dir(prefix.join("include")) {
        let mut versioned: Vec<PathBuf> = entries
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with("csmith-"))
            })
            .collect();
        versioned.sort();
        candidates.extend(versioned);
    }
    candidates
        .into_iter()
        .find(|dir| dir.join("csmith.h").is_file())
}

/// `--version` output's version number for each tool, as the lock names them.
pub fn versions(tools: &Tools, bwrap: Option<&Path>) -> Vec<(String, String)> {
    let mut found = Vec::new();
    let mut probe = |name: &str, path: &Path, args: &[&str]| {
        let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
        let out = process::run(
            path,
            &args,
            Path::new("/"),
            Duration::from_secs(20),
            1 << 16,
        );
        let text = format!("{}{}", out.stdout_text(), out.stderr_text());
        let first = text.lines().next().unwrap_or("").trim().to_string();
        found.push((name.to_string(), version_number(&first).unwrap_or(first)));
    };
    probe("csmith", &tools.csmith, &["--version"]);
    if let Some(gcc) = &tools.gcc {
        probe("gcc", gcc, &["-dumpfullversion"]);
    }
    if let Some(clang) = &tools.clang {
        probe("clang", clang, &["--version"]);
    }
    probe("binutils", &tools.nm, &["--version"]);
    if let Some(creduce) = &tools.creduce {
        probe("creduce", creduce, &["--version"]);
    }
    if let Some(bwrap) = bwrap {
        probe("bwrap", bwrap, &["--version"]);
    }
    found
}

/// The first dotted number in a version line (`csmith 2.3.0` -> `2.3.0`).
pub fn version_number(line: &str) -> Option<String> {
    line.split(|c: char| c.is_whitespace() || c == '(' || c == ')')
        .find(|word| {
            let mut parts = word.split('.');
            parts.clone().count() >= 2
                && parts.all(|part| !part.is_empty() && part.chars().all(|c| c.is_ascii_digit()))
        })
        .map(str::to_string)
}

/// `name version` pairs from the lock file (`#` comments, blank lines).
pub fn parse_lock(text: &str) -> Vec<(String, String)> {
    text.lines()
        .map(|line| line.split('#').next().unwrap_or("").trim())
        .filter(|line| !line.is_empty())
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            Some((words.next()?.to_string(), words.next()?.to_string()))
        })
        .collect()
}

/// Lock entries whose tool was found at another version.
pub fn lock_mismatches(lock: &[(String, String)], found: &[(String, String)]) -> Vec<String> {
    lock.iter()
        .filter_map(|(name, pinned)| {
            let actual = found.iter().find(|(tool, _)| tool == name)?;
            (actual.1 != *pinned).then(|| format!("{name}: pinned {pinned}, found {}", actual.1))
        })
        .collect()
}

/// Facts about the environment a run executed in.
#[derive(Clone, Debug)]
pub struct Provenance {
    pub harness_version: &'static str,
    pub fission_commit: String,
    pub fission_tree_dirty: bool,
    pub fission_version: String,
    pub fission_sha256: String,
    pub host_arch: &'static str,
    pub host_os: &'static str,
    pub kernel: String,
    pub tools: Vec<(String, String)>,
    pub lock_mismatches: Vec<String>,
}

pub const HARNESS_VERSION: &str = "1";

impl Provenance {
    pub fn collect(repo: &Path, tools: &Tools, bwrap: Option<&Path>) -> Provenance {
        let git = |args: &[&str]| {
            let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
            process::run(
                Path::new("git"),
                &args,
                repo,
                Duration::from_secs(20),
                1 << 20,
            )
        };
        let commit = git(&["rev-parse", "HEAD"]).stdout_text().trim().to_string();
        let dirty = !git(&["status", "--porcelain", "--untracked-files=no"])
            .stdout
            .is_empty();
        let fission_version = process::run(
            &tools.fission,
            &["--version".to_string()],
            Path::new("/"),
            Duration::from_secs(30),
            1 << 16,
        )
        .stdout_text()
        .trim()
        .to_string();
        let found = versions(tools, bwrap);
        let lock = std::fs::read_to_string(repo.join(LOCK_FILE))
            .map(|text| parse_lock(&text))
            .unwrap_or_default();
        Provenance {
            harness_version: HARNESS_VERSION,
            fission_commit: if commit.is_empty() {
                "unknown".to_string()
            } else {
                commit
            },
            fission_tree_dirty: dirty,
            fission_version,
            fission_sha256: sha256(&tools.fission),
            host_arch: std::env::consts::ARCH,
            host_os: std::env::consts::OS,
            kernel: std::fs::read_to_string("/proc/sys/kernel/osrelease")
                .map(|text| text.trim().to_string())
                .unwrap_or_else(|_| "unknown".to_string()),
            lock_mismatches: lock_mismatches(&lock, &found),
            tools: found,
        }
    }

    pub fn to_json(&self) -> Json {
        Json::object()
            .field("harness_version", self.harness_version)
            .field("fission_commit", self.fission_commit.as_str())
            .field("fission_tree_dirty", self.fission_tree_dirty)
            .field("fission_version", self.fission_version.as_str())
            .field("fission_sha256", self.fission_sha256.as_str())
            .field("host_arch", self.host_arch)
            .field("host_os", self.host_os)
            .field("kernel", self.kernel.as_str())
            .field(
                "tools",
                Json::Object(
                    self.tools
                        .iter()
                        .map(|(name, version)| (name.clone(), Json::from(version.as_str())))
                        .collect(),
                ),
            )
            .field(
                "lock_mismatches",
                Json::Array(
                    self.lock_mismatches
                        .iter()
                        .map(|m| Json::from(m.as_str()))
                        .collect(),
                ),
            )
    }
}

/// `sha256sum`'s digest of a file (std has no hash of its own).
pub fn sha256(path: &Path) -> String {
    let out = process::run(
        Path::new("sha256sum"),
        &[path.display().to_string()],
        Path::new("/"),
        Duration::from_secs(60),
        1 << 16,
    );
    out.stdout_text()
        .split_whitespace()
        .next()
        .filter(|digest| digest.len() == 64)
        .unwrap_or("unknown")
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_numbers_are_found_in_version_lines() {
        assert_eq!(version_number("csmith 2.3.0").as_deref(), Some("2.3.0"));
        assert_eq!(
            version_number("Ubuntu clang version 18.1.3 (1ubuntu1)").as_deref(),
            Some("18.1.3")
        );
        assert_eq!(version_number("13.3.0").as_deref(), Some("13.3.0"));
        assert_eq!(
            version_number("GNU nm (GNU Binutils for Ubuntu) 2.42").as_deref(),
            Some("2.42")
        );
        assert_eq!(version_number("bubblewrap 0.9.0").as_deref(), Some("0.9.0"));
        assert_eq!(version_number("no version here"), None);
    }

    #[test]
    fn the_checked_in_lock_parses_and_names_every_tool() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let text = std::fs::read_to_string(root.join(LOCK_FILE)).expect("read the tools lock");
        let lock = parse_lock(&text);
        let names: Vec<&str> = lock.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(
            names,
            ["csmith", "gcc", "clang", "binutils", "creduce", "bwrap"]
        );
    }

    #[test]
    fn a_tool_at_another_version_is_a_mismatch_and_a_missing_one_is_not() {
        let lock = parse_lock("csmith 2.3.0\ngcc 13.3.0 # host\nclang 18.1.3\n");
        let found = vec![
            ("csmith".to_string(), "2.3.0".to_string()),
            ("gcc".to_string(), "14.2.0".to_string()),
        ];
        assert_eq!(
            lock_mismatches(&lock, &found),
            ["gcc: pinned 13.3.0, found 14.2.0"]
        );
    }
}
