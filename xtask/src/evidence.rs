//! What the offline evidence commands share: the report envelope, bounded and
//! checked reads, git, and the identity shapes the reports accept.
//!
//! A report is `{schema_version, kind, status, evidence, limitations}`, printed
//! with sorted keys and ASCII-only escapes (what `json.dumps(sort_keys=True,
//! indent=2)` printed before these commands were Rust).

use crate::json::{self, Json};
use crate::sha256;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::atomic::{AtomicU64, Ordering};

pub const MAX_INPUT: u64 = 32 * 1024 * 1024;
pub const MAX_ROWS: usize = 200;

/// Why evidence could not be produced. Commands that report the cause print
/// `io_error`, `command_failed` or `invalid_evidence`; the rest only say that
/// the evidence is incomplete.
#[derive(Debug, PartialEq)]
pub enum Error {
    /// A file or program could not be opened or started.
    Io(String),
    /// A program ran and failed (git, a repository script).
    Command(String),
    /// The input was read but is not what the command accepts.
    Invalid(String),
}

impl Error {
    pub fn reason(&self) -> &'static str {
        match self {
            Error::Io(_) => "io_error",
            Error::Command(_) => "command_failed",
            Error::Invalid(_) => "invalid_evidence",
        }
    }
}

impl From<String> for Error {
    fn from(message: String) -> Self {
        Error::Invalid(message)
    }
}

impl From<&str> for Error {
    fn from(message: &str) -> Self {
        Error::Invalid(message.to_string())
    }
}

impl From<Error> for String {
    fn from(error: Error) -> Self {
        match error {
            Error::Io(m) | Error::Command(m) | Error::Invalid(m) => m,
        }
    }
}

/// The checkout this xtask was built from.
pub fn root() -> Result<PathBuf, String> {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .ok_or_else(|| "xtask has no parent directory".to_string())?
        .canonicalize()
        .map_err(|error| format!("checkout root: {error}"))
}

/// `Path.resolve()`: canonical when the path exists, otherwise unchanged.
pub fn resolve(path: &Path) -> PathBuf {
    path.canonicalize().unwrap_or_else(|_| path.to_path_buf())
}

pub fn envelope(kind: &str, status: &str, evidence: Json, limitations: &[&str]) -> Json {
    Json::object()
        .field("schema_version", 1)
        .field("kind", kind)
        .field("status", status)
        .field("evidence", evidence)
        .field(
            "limitations",
            limitations
                .iter()
                .map(|s| s.to_string())
                .collect::<Vec<_>>(),
        )
}

/// Prints the report and returns its exit code.
pub fn emit(report: Json, code: u8) -> ExitCode {
    print!("{}", report.sorted().render_ascii());
    ExitCode::from(code)
}

/// Stdout of `git ARGS` run in the checkout; a failing git is an error.
pub fn git(args: &[&str]) -> Result<Vec<u8>, Error> {
    let output = Command::new("git")
        .args(args)
        .current_dir(root()?)
        .output()
        .map_err(|error| Error::Io(format!("git: {error}")))?;
    if !output.status.success() {
        return Err(Error::Command(format!(
            "git {} failed",
            args.first().unwrap_or(&"")
        )));
    }
    Ok(output.stdout)
}

pub fn git_text(args: &[&str]) -> Result<String, Error> {
    Ok(String::from_utf8(git(args)?).map_err(|_| "git output is not UTF-8")?)
}

/// `[0-9a-f]{40,64}`
pub fn is_sha(text: &str) -> bool {
    (40..=64).contains(&text.len()) && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// `[A-Za-z0-9_.-]{1,100}`
pub fn is_token(text: &str) -> bool {
    (1..=100).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// The commit `reference` names, as a full object id.
pub fn revision(reference: &str) -> Result<String, Error> {
    let spec = format!("{reference}^{{commit}}");
    let value = git_text(&["rev-parse", "--verify", "--end-of-options", &spec])?
        .trim()
        .to_string();
    if is_sha(&value) {
        Ok(value)
    } else {
        Err("invalid resolved commit".into())
    }
}

/// Whether the checkout has uncommitted or untracked changes.
pub fn checkout_is_dirty() -> Result<bool, Error> {
    Ok(!git(&["status", "--porcelain", "--untracked-files=normal"])?.is_empty())
}

fn read_bounded(path: &Path) -> Result<Vec<u8>, Error> {
    let io = |e: std::io::Error| Error::Io(format!("{}: {e}", path.display()));
    let file = std::fs::File::open(path).map_err(io)?;
    let mut raw = Vec::new();
    file.take(MAX_INPUT + 1).read_to_end(&mut raw).map_err(io)?;
    if raw.len() as u64 > MAX_INPUT {
        return Err("input exceeds 32 MiB".into());
    }
    Ok(raw)
}

/// A local evidence file: a regular file (not a link), at most 32 MiB.
pub fn read_regular(path: &Path) -> Result<Vec<u8>, Error> {
    let regular = path.symlink_metadata().is_ok_and(|meta| meta.is_file());
    if !regular {
        return Err("expected a regular local evidence file".into());
    }
    read_bounded(path)
}

/// Any readable file, at most 32 MiB.
pub fn read_input(path: &Path) -> Result<Vec<u8>, Error> {
    read_bounded(path)
}

/// UTF-8 JSON without repeated object keys.
pub fn json_unique(raw: &[u8]) -> Result<Json, String> {
    let text = std::str::from_utf8(raw).map_err(|_| "evidence is not UTF-8".to_string())?;
    let value = json::parse(text)?;
    if value.has_duplicate_keys() {
        return Err("duplicate JSON key".into());
    }
    Ok(value)
}

pub fn digest(raw: &[u8]) -> String {
    sha256::hex_digest(raw)
}

/// A `{key: count}` object from the keys, like `dict(Counter(keys))`.
pub fn tally<K: AsRef<str>>(keys: impl IntoIterator<Item = K>) -> Json {
    let mut counts: std::collections::BTreeMap<String, i64> = Default::default();
    for key in keys {
        *counts.entry(key.as_ref().to_string()).or_default() += 1;
    }
    Json::Object(counts.into_iter().map(|(k, v)| (k, Json::Int(v))).collect())
}

/// A scratch directory, removed on drop.
pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new(prefix: &str) -> Result<Self, String> {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let serial = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("{prefix}{}-{nanos}-{serial}", std::process::id()));
        std::fs::create_dir(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(Self(path))
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Whitespace as Python's `str.isspace` counts it.
pub fn is_py_space(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\u{1c}'..='\u{1f}')
}

/// Python `str.strip()` leaves nothing.
pub fn is_blank(text: &str) -> bool {
    text.chars().all(is_py_space)
}

/// `str.splitlines()`: Python also ends a line at VT, FF, FS, GS, RS, NEL,
/// LS and PS.
pub fn text_lines(text: &str) -> Vec<&str> {
    let mut lines = Vec::new();
    let mut start = 0;
    let mut chars = text.char_indices().peekable();
    while let Some((index, c)) = chars.next() {
        let boundary = matches!(
            c,
            '\n' | '\r'
                | '\u{b}'
                | '\u{c}'
                | '\u{1c}'
                | '\u{1d}'
                | '\u{1e}'
                | '\u{85}'
                | '\u{2028}'
                | '\u{2029}'
        );
        if !boundary {
            continue;
        }
        lines.push(&text[start..index]);
        start = index + c.len_utf8();
        if c == '\r' && chars.peek().is_some_and(|(_, next)| *next == '\n') {
            chars.next();
            start += 1;
        }
    }
    if start < text.len() {
        lines.push(&text[start..]);
    }
    lines
}

/// `bytes.splitlines()`: lines end at `\n`, `\r` or `\r\n`.
pub fn split_lines(raw: &[u8]) -> Vec<&[u8]> {
    let mut lines = Vec::new();
    let mut start = 0;
    let mut index = 0;
    while index < raw.len() {
        let terminator = match raw[index] {
            b'\n' => 1,
            b'\r' if raw.get(index + 1) == Some(&b'\n') => 2,
            b'\r' => 1,
            _ => {
                index += 1;
                continue;
            }
        };
        lines.push(&raw[start..index]);
        index += terminator;
        start = index;
    }
    if start < raw.len() {
        lines.push(&raw[start..]);
    }
    lines
}

/// `bytes.strip()` is empty: only space, tab, newline, CR, VT and FF.
pub fn is_blank_bytes(raw: &[u8]) -> bool {
    raw.iter()
        .all(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shapes_match_the_documented_patterns() {
        assert!(is_sha(&"a".repeat(40)));
        assert!(is_sha(&"0".repeat(64)));
        for bad in [
            &"a".repeat(39),
            &"a".repeat(65),
            &"A".repeat(40),
            &"g".repeat(40),
        ] {
            assert!(!is_sha(bad), "{bad}");
        }
        assert!(is_token("a.b_c-9"));
        assert!(is_token(&"x".repeat(100)));
        for bad in ["", "a/b", "a b", "é", &"x".repeat(101)] {
            assert!(!is_token(bad), "{bad:?}");
        }
    }

    #[test]
    fn split_lines_follows_bytes_splitlines() {
        let cases: [(&[u8], &[&[u8]]); 6] = [
            (b"", &[]),
            (b"a", &[b"a"]),
            (b"a\nb\n", &[b"a", b"b"]),
            (b"a\r\nb\rc", &[b"a", b"b", b"c"]),
            (b"\n\n", &[b"", b""]),
            (b"a\n\nb", &[b"a", b"", b"b"]),
        ];
        for (input, expected) in cases {
            assert_eq!(split_lines(input), expected, "{input:?}");
        }
    }

    #[test]
    fn blank_means_python_strip_leaves_nothing() {
        assert!(is_blank(""));
        assert!(is_blank(" \t\n\u{a0}\u{1c}"));
        assert!(!is_blank(" x "));
        assert!(is_blank_bytes(b" \x0b\x0c\r\n\t"));
        assert!(!is_blank_bytes(b" \x00 "));
    }

    #[test]
    fn duplicate_keys_are_rejected_at_any_depth() {
        assert!(json_unique(br#"{"a":1,"a":2}"#).is_err());
        assert!(json_unique(br#"{"a":[{"b":1,"b":1}]}"#).is_err());
        assert!(json_unique(br#"{"a":{"b":1},"c":{"b":1}}"#).is_ok());
        assert!(json_unique(&[0xff, 0xfe]).is_err());
    }

    #[test]
    fn a_report_prints_sorted_ascii_json() {
        let report = envelope(
            "k",
            "s",
            Json::object().field("z", "é").field("a", 1),
            &["l"],
        );
        let text = report.sorted().render_ascii();
        assert!(text.find("\"evidence\"").unwrap() < text.find("\"kind\"").unwrap());
        assert!(text.find("\"a\": 1").unwrap() < text.find("\"z\"").unwrap());
        assert!(text.contains("\\u00e9"), "{text}");
        assert!(text.is_ascii());
    }

    #[test]
    fn tallies_count_each_key() {
        let json = tally(["b", "a", "b"]);
        assert_eq!(json.get("b").and_then(Json::as_i64), Some(2));
        assert_eq!(json.get("a").and_then(Json::as_i64), Some(1));
    }
}
