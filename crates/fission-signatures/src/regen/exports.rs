//! Ghidra `.exports` symbol files to `ghidra_exports.fpk`.
//!
//! Sources are Ghidra's `Features/Base/data/symbols/{win16,win32,win64}/*.exports`
//! XML. Each file names one library and lists `<EXPORT ORDINAL=".." NAME=".."/>`
//! entries. The packed form is one pipe-text record per DLL,
//! `<dll>|<ordinal>:<name>,...`. It is a second table consulted only when the
//! RetDec ordinal table has no answer, so it is not merged into that one.
//!
//! The Python script matched two regexes over the whole file text. They are
//! written out by hand here, with Python's `\s` (Unicode white space) and
//! first-match / non-overlapping `finditer` semantics.

use std::collections::BTreeMap;
use std::path::Path;

use super::text_pack::{KIND_PIPE_TEXT, records_from_text};
use crate::fpk::{CODEC_ZSTD_ROW, RecordKey, pack_keyed};

/// Block target of the shipped `ghidra_exports.fpk`.
pub const PACK_BLOCK: usize = 65_536;

/// Python `\s` for `str` patterns: Unicode white space plus U+001C..U+001F.
fn is_py_space(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

/// Python `open(path, errors="ignore").read()`: invalid UTF-8 is dropped and
/// `\r\n` / lone `\r` become `\n` (universal newlines).
pub fn decode_ignore(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        text.push_str(chunk.valid());
    }
    if text.contains('\r') {
        text = text.replace("\r\n", "\n").replace('\r', "\n");
    }
    text
}

/// Skip `\s+` at `rest`, returning what follows; `None` if there is no white space.
fn skip_space1(rest: &str) -> Option<&str> {
    let trimmed = rest.trim_start_matches(is_py_space);
    (trimmed.len() < rest.len()).then_some(trimmed)
}

/// `"([^"]*)"` after the opening quote: the body and the text after the closing quote.
fn quoted(rest: &str) -> Option<(&str, &str)> {
    let end = rest.find('"')?;
    Some((&rest[..end], &rest[end + 1..]))
}

/// `LIBRARY_RE.search(text).group(1)`: the first `<LIBRARY\s+NAME="([^"]+)"`.
pub fn library_name(text: &str) -> Option<&str> {
    let mut from = 0;
    while let Some(at) = text[from..].find("<LIBRARY") {
        let start = from + at + "<LIBRARY".len();
        if let Some(rest) = skip_space1(&text[start..])
            && let Some(rest) = rest.strip_prefix("NAME=\"")
            && let Some((name, _)) = quoted(rest)
            && !name.is_empty()
        {
            return Some(name);
        }
        from += at + 1;
    }
    None
}

/// `EXPORT_RE.finditer(text)`: every `ORDINAL="(-?\d+)"\s+NAME="([^"]*)"`,
/// non-overlapping, as `(ordinal digits, name)`. A negative ordinal keeps its
/// `-`.
pub fn export_matches(text: &str) -> Vec<(&str, &str)> {
    const KEY: &str = "ORDINAL=\"";
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(at) = text[from..].find(KEY) {
        let start = from + at;
        let rest = &text[start + KEY.len()..];
        let digits_from = usize::from(rest.starts_with('-'));
        let digits = rest[digits_from..]
            .bytes()
            .take_while(u8::is_ascii_digit)
            .count();
        let after_digits = &rest[digits_from + digits..];
        if digits > 0
            && let Some(rest) = after_digits.strip_prefix('"')
            && let Some(rest) = skip_space1(rest)
            && let Some(rest) = rest.strip_prefix("NAME=\"")
            && let Some((name, tail)) = quoted(rest)
        {
            out.push((rest_of(text, start, digits_from + digits), name));
            from = text.len() - tail.len();
            continue;
        }
        from = start + 1;
    }
    out
}

/// The ordinal text (`-?digits`) of the match starting at `start`.
fn rest_of(text: &str, start: usize, len: usize) -> &str {
    let begin = start + "ORDINAL=\"".len();
    &text[begin..begin + len]
}

/// DLL name (lowercase) in first-seen order, then ordinal to name. Ordinals
/// sort numerically, as `sorted(table.items())` does on `int` keys.
#[derive(Debug, Default)]
pub struct Exports {
    order: Vec<String>,
    tables: BTreeMap<String, BTreeMap<Ordinal, String>>,
}

/// A non-negative decimal ordinal of any length, ordered numerically.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Ordinal(String);

impl Ordinal {
    fn new(digits: &str) -> Self {
        let trimmed = digits.trim_start_matches('0');
        Self(if trimmed.is_empty() { "0" } else { trimmed }.to_owned())
    }
}

impl Ord for Ordinal {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.0
            .len()
            .cmp(&other.0.len())
            .then_with(|| self.0.cmp(&other.0))
    }
}

impl PartialOrd for Ordinal {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Exports {
    /// Add one `.exports` file's text. Returns `false` (the script prints a
    /// warning) when it names no library.
    pub fn add_text(&mut self, text: &str) -> bool {
        let Some(library) = library_name(text) else {
            return false;
        };
        let dll = library.to_lowercase();
        if !self.tables.contains_key(&dll) {
            self.order.push(dll.clone());
        }
        let table = self.tables.entry(dll).or_default();
        for (ordinal, name) in export_matches(text) {
            // Ordinal -1 means "exported by name only"; there is nothing to key on.
            if ordinal.starts_with('-') || name.is_empty() {
                continue;
            }
            // `|` and `,` are the record separators, and `:` splits a pair.
            if name.contains(['|', ',', ':']) {
                continue;
            }
            table
                .entry(Ordinal::new(ordinal))
                .or_insert_with(|| name.to_owned());
        }
        true
    }

    /// Number of DLLs.
    pub fn dll_count(&self) -> usize {
        self.order.len()
    }

    /// Number of (dll, ordinal) pairs.
    pub fn export_count(&self) -> usize {
        self.tables.values().map(BTreeMap::len).sum()
    }

    /// One `<dll>|<ordinal>:<name>,...` record per DLL, in first-seen order.
    pub fn records(&self) -> Vec<String> {
        self.order
            .iter()
            .map(|dll| {
                let body: Vec<String> = self.tables[dll]
                    .iter()
                    .map(|(o, n)| format!("{}:{n}", o.0))
                    .collect();
                format!("{dll}|{}", body.join(","))
            })
            .collect()
    }
}

/// The `*/*.exports` files under `dir` as `(relative path, contents)`, sorted
/// by relative path like `sorted(glob(...))`. Hidden names are skipped, as
/// `glob` does.
pub fn read_dir(dir: &Path) -> std::io::Result<Vec<(String, Vec<u8>)>> {
    let visible = |n: &std::ffi::OsStr| n.to_str().is_some_and(|n| !n.starts_with('.'));
    let mut files = Vec::new();
    for sub in std::fs::read_dir(dir)? {
        let sub = sub?;
        if !visible(&sub.file_name()) || !sub.path().is_dir() {
            continue;
        }
        for entry in std::fs::read_dir(sub.path())? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if name.starts_with('.') || !name.ends_with(".exports") {
                continue;
            }
            let sub_name = sub.file_name().to_string_lossy().into_owned();
            files.push((format!("{sub_name}/{name}"), std::fs::read(entry.path())?));
        }
    }
    files.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    Ok(files)
}

/// Pack the files. Returns the image and the warnings (`no LIBRARY element`).
pub fn pack_files(files: &[(String, Vec<u8>)]) -> (Vec<u8>, Exports, Vec<String>) {
    let mut exports = Exports::default();
    let mut warnings = Vec::new();
    for (path, bytes) in files {
        if !exports.add_text(&decode_ignore(bytes)) {
            warnings.push(format!("no LIBRARY element in {path}"));
        }
    }
    let text = exports.records().join("\n");
    let image = pack_keyed(
        &records_from_text(&text),
        KIND_PIPE_TEXT,
        CODEC_ZSTD_ROW,
        RecordKey::PipeField(0),
        PACK_BLOCK,
        false,
    );
    (image, exports, warnings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fpk::FpkReader;

    #[test]
    fn library_takes_first_match_and_needs_nonempty_name() {
        assert_eq!(
            library_name(r#"<LIBRARY NAME="KERNEL32.DLL">"#),
            Some("KERNEL32.DLL")
        );
        // `\s+` accepts any run of white space, including newlines; one space is required.
        assert_eq!(library_name("<LIBRARY\n \tNAME=\"a\""), Some("a"));
        assert_eq!(library_name(r#"<LIBRARYNAME="a""#), None);
        // An empty name fails `[^"]+`; the search goes on to a later element.
        assert_eq!(
            library_name(r#"<LIBRARY NAME=""> <LIBRARY NAME="b">"#),
            Some("b")
        );
        // No closing quote: no match.
        assert_eq!(library_name(r#"<LIBRARY NAME="open"#), None);
        // Other attributes first do not match (the regex wants NAME right after).
        assert_eq!(library_name(r#"<LIBRARY SIZE="1" NAME="x">"#), None);
    }

    #[test]
    fn exports_handle_spacing_negative_and_empty_names() {
        let text = concat!(
            r#"<EXPORT ORDINAL="1" NAME="A" PURGE="0"/>"#,
            r#"<EXPORT ORDINAL="-1" NAME="B"/>"#,
            r#"<EXPORT ORDINAL="2" NAME=""/>"#,
            "<EXPORT ORDINAL=\"3\"\n\t NAME=\"C D\"/>",
            r#"<EXPORT ORDINAL="4"NAME="E"/>"#,
            r#"<EXPORT NAME="F" ORDINAL="5"/>"#,
            r#"<EXPORT ORDINAL="x" NAME="G"/>"#,
            r#"<EXPORT ORDINAL="6" NAME="H"/>"#,
        );
        assert_eq!(
            export_matches(text),
            vec![("1", "A"), ("-1", "B"), ("2", ""), ("3", "C D"), ("6", "H")]
        );
    }

    #[test]
    fn export_scan_resumes_after_a_failed_attempt_and_does_not_overlap() {
        // The first ORDINAL has no NAME; the scan must still find the second.
        let text = r#"ORDINAL="1" ORDINAL="2" NAME="X" ORDINAL="3" NAME="Y""#;
        assert_eq!(export_matches(text), vec![("2", "X"), ("3", "Y")]);
        // `-` alone is not a number.
        assert_eq!(export_matches(r#"ORDINAL="-" NAME="Z""#), vec![]);
    }

    fn file(text: &str) -> String {
        text.to_owned()
    }

    #[test]
    fn rules_skip_overwrite_and_sort() {
        let mut e = Exports::default();
        assert!(e.add_text(&file(concat!(
            r#"<LIBRARY NAME="Foo.DLL">"#,
            r#"<EXPORT ORDINAL="10" NAME="ten"/>"#,
            r#"<EXPORT ORDINAL="2" NAME="two"/>"#,
            r#"<EXPORT ORDINAL="2" NAME="again"/>"#,
            r#"<EXPORT ORDINAL="007" NAME="seven"/>"#,
            r#"<EXPORT ORDINAL="-1" NAME="byname"/>"#,
            r#"<EXPORT ORDINAL="3" NAME=""/>"#,
            r#"<EXPORT ORDINAL="4" NAME="a|b"/>"#,
            r#"<EXPORT ORDINAL="5" NAME="a,b"/>"#,
            r#"<EXPORT ORDINAL="6" NAME="a:b"/>"#,
        ))));
        // A second file for the same library (any case) adds, never overwrites.
        assert!(e.add_text(&file(concat!(
            r#"<LIBRARY NAME="FOO.dll">"#,
            r#"<EXPORT ORDINAL="2" NAME="late"/>"#,
            r#"<EXPORT ORDINAL="1" NAME="one"/>"#,
        ))));
        assert!(!e.add_text("<EXPORT ORDINAL=\"1\" NAME=\"x\"/>"));
        assert_eq!(e.records(), vec!["foo.dll|1:one,2:two,7:seven,10:ten"]);
        assert_eq!((e.dll_count(), e.export_count()), (1, 4));
    }

    #[test]
    fn decode_drops_invalid_bytes_and_translates_newlines() {
        assert_eq!(decode_ignore(b"a\xffb\r\nc\rd"), "ab\nc\nd");
    }

    #[test]
    fn pack_sorts_by_dll_and_is_zstd_row_64k() {
        let files = vec![
            (
                "win64/b.exports".to_string(),
                br#"<LIBRARY NAME="B.dll"><EXPORT ORDINAL="1" NAME="x"/>"#.to_vec(),
            ),
            ("win64/junk.exports".to_string(), b"nothing".to_vec()),
            (
                "win32/a.exports".to_string(),
                br#"<LIBRARY NAME="a.dll"><EXPORT ORDINAL="2" NAME="y"/>"#.to_vec(),
            ),
        ];
        let (image, exports, warnings) = pack_files(&files);
        assert_eq!(warnings, vec!["no LIBRARY element in win64/junk.exports"]);
        assert_eq!(exports.dll_count(), 2);
        let reader = FpkReader::from_bytes(image).unwrap();
        assert_eq!(reader.read_all().unwrap(), vec!["a.dll|2:y", "b.dll|1:x"]);
    }

    #[test]
    fn read_dir_globs_one_level_sorted_and_skips_hidden() {
        let root = std::env::temp_dir().join(format!("fpk-exports-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for (path, body) in [
            ("win64/m.exports", "1"),
            ("win32/m.exports", "2"),
            ("win32/skip.hints", "3"),
            ("win32/.hid.exports", "4"),
            (".hidden/x.exports", "5"),
            ("top.exports", "6"),
            ("win32/deep/n.exports", "7"),
        ] {
            let p = root.join(path);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, body).unwrap();
        }
        let got = read_dir(&root).unwrap();
        let names: Vec<&str> = got.iter().map(|f| f.0.as_str()).collect();
        assert_eq!(names, vec!["win32/m.exports", "win64/m.exports"]);
        let _ = std::fs::remove_dir_all(&root);
    }
}
