//! Struct layouts from System Informer's `phnt` C headers.
//!
//! Port of the retired `scripts/phnt_extract_structs.py`: a deliberately
//! narrow C struct-layout calculator that applies the MSVC algorithm (natural
//! alignment, no `#pragma pack`) once for 32-bit and once for 64-bit pointers
//! and emits the [`StructLayout`] shape of `structures.json`.
//!
//! A struct is emitted only when every field resolved against the type table
//! (the seeded primitives, `base_types.json`, typedef aliases and structs
//! computed earlier). Anything unresolved is skipped, never guessed: an
//! unknown type, a body containing `#if`, a multi-word type such as
//! `unsigned int`, a `struct TAG` member, an unparsable declarator. A struct
//! that failed is retried in up to 30 passes, so a forward reference resolves.
//!
//! The script drives everything with Python `re`; there is no regex crate
//! here, so each pattern is a hand-written scanner that reproduces the
//! pattern's match (including which alternative backtracking settles on).
//! The pattern is quoted at each scanner. Where Python semantics are modelled:
//!
//! * `\s` and `str.strip()` use Python's whitespace (Rust's plus U+001C to
//!   U+001F); `\w` is Rust's `char::is_alphanumeric` or `_`.
//! * Headers are read in text mode: invalid UTF-8 becomes U+FFFD, and `\r\n`
//!   and a lone `\r` become `\n` ([`normalize_newlines`]); `splitlines` splits
//!   on Python's line boundaries ([`py_splitlines`]).
//! * `int(dim, 0)` is [`py_int_base0`].
//!
//! Deviations that cannot matter for the pinned headers (all ASCII outside
//! comments, valid UTF-8): `\d` and `int()` accept ASCII digits only, not other
//! Unicode decimal digits; a dimension too large for 128 bits, or a size that
//! overflows 64 bits, skips the struct where Python would carry on with an
//! arbitrary-precision integer; a directory that cannot be listed gives no
//! headers, as `glob.glob` does, rather than an error; the verbose flag is
//! dropped.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::rc::Rc;

use super::struct_layout::{FieldLayout, StructLayout};

/// Why the layouts could not be computed.
#[derive(Debug, thiserror::Error)]
pub enum PhntError {
    /// A header or the base-types file could not be read.
    #[error("{path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    /// The base-types file is not a JSON array of `{name, size_32, size_64}`.
    #[error("{path}: {reason}")]
    BaseTypes { path: String, reason: String },
}

/// One entry of `base_types.json`: its sizes also serve as its alignment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaseType {
    pub name: String,
    pub size_32: i64,
    pub size_64: i64,
}

/// `(size32, align32, size64, align64)`.
#[derive(Debug, Clone, Copy)]
struct TypeInfo {
    size32: i64,
    align32: i64,
    size64: i64,
    align64: i64,
}

fn scalar(size: i64) -> TypeInfo {
    TypeInfo {
        size32: size,
        align32: size,
        size64: size,
        align64: size,
    }
}

/// The script's seeded `PRIMITIVES`: `(name, size32, align32, size64, align64)`.
const PRIMITIVES: &[(&str, i64, i64, i64, i64)] = &[
    ("VOID", 0, 1, 0, 1),
    ("void", 0, 1, 0, 1),
    ("CHAR", 1, 1, 1, 1),
    ("char", 1, 1, 1, 1),
    ("UCHAR", 1, 1, 1, 1),
    ("BYTE", 1, 1, 1, 1),
    ("BOOLEAN", 1, 1, 1, 1),
    ("INT8", 1, 1, 1, 1),
    ("UINT8", 1, 1, 1, 1),
    ("int8_t", 1, 1, 1, 1),
    ("uint8_t", 1, 1, 1, 1),
    ("WCHAR", 2, 2, 2, 2),
    ("SHORT", 2, 2, 2, 2),
    ("short", 2, 2, 2, 2),
    ("USHORT", 2, 2, 2, 2),
    ("WORD", 2, 2, 2, 2),
    ("INT16", 2, 2, 2, 2),
    ("UINT16", 2, 2, 2, 2),
    ("int16_t", 2, 2, 2, 2),
    ("uint16_t", 2, 2, 2, 2),
    ("ATOM", 2, 2, 2, 2),
    ("LANGID", 2, 2, 2, 2),
    ("RTL_ATOM", 2, 2, 2, 2),
    ("INT", 4, 4, 4, 4),
    ("int", 4, 4, 4, 4),
    ("UINT", 4, 4, 4, 4),
    ("unsigned", 4, 4, 4, 4),
    ("LONG", 4, 4, 4, 4),
    ("long", 4, 4, 4, 4),
    ("ULONG", 4, 4, 4, 4),
    ("DWORD", 4, 4, 4, 4),
    ("BOOL", 4, 4, 4, 4),
    ("FLOAT", 4, 4, 4, 4),
    ("LONG32", 4, 4, 4, 4),
    ("ULONG32", 4, 4, 4, 4),
    ("DWORD32", 4, 4, 4, 4),
    ("INT32", 4, 4, 4, 4),
    ("UINT32", 4, 4, 4, 4),
    ("int32_t", 4, 4, 4, 4),
    ("uint32_t", 4, 4, 4, 4),
    ("LCID", 4, 4, 4, 4),
    ("NTSTATUS", 4, 4, 4, 4),
    ("SECURITY_STATUS", 4, 4, 4, 4),
    ("HRESULT", 4, 4, 4, 4),
    ("KPRIORITY", 4, 4, 4, 4),
    ("ACCESS_MASK", 4, 4, 4, 4),
    ("LOGICAL", 4, 4, 4, 4),
    ("LONGLONG", 8, 8, 8, 8),
    ("ULONGLONG", 8, 8, 8, 8),
    ("LONG64", 8, 8, 8, 8),
    ("ULONG64", 8, 8, 8, 8),
    ("DWORD64", 8, 8, 8, 8),
    ("DWORDLONG", 8, 8, 8, 8),
    ("INT64", 8, 8, 8, 8),
    ("UINT64", 8, 8, 8, 8),
    ("int64_t", 8, 8, 8, 8),
    ("uint64_t", 8, 8, 8, 8),
    ("DOUBLE", 8, 8, 8, 8),
    ("double", 8, 8, 8, 8),
    ("QWORD", 8, 8, 8, 8),
    ("PVOID", 4, 4, 8, 8),
    ("LPVOID", 4, 4, 8, 8),
    ("HANDLE", 4, 4, 8, 8),
    ("SIZE_T", 4, 4, 8, 8),
    ("SSIZE_T", 4, 4, 8, 8),
    ("ULONG_PTR", 4, 4, 8, 8),
    ("LONG_PTR", 4, 4, 8, 8),
    ("DWORD_PTR", 4, 4, 8, 8),
    ("UINT_PTR", 4, 4, 8, 8),
    ("INT_PTR", 4, 4, 8, 8),
    ("KAFFINITY", 4, 4, 8, 8),
    ("WPARAM", 4, 4, 8, 8),
    ("LPARAM", 4, 4, 8, 8),
    ("LRESULT", 4, 4, 8, 8),
    ("PWSTR", 4, 4, 8, 8),
    ("PCWSTR", 4, 4, 8, 8),
    ("PSTR", 4, 4, 8, 8),
    ("PCSTR", 4, 4, 8, 8),
    ("PWCHAR", 4, 4, 8, 8),
    ("PCHAR", 4, 4, 8, 8),
    ("PUCHAR", 4, 4, 8, 8),
    ("LPSTR", 4, 4, 8, 8),
    ("LPCSTR", 4, 4, 8, 8),
    ("LPWSTR", 4, 4, 8, 8),
    ("LPCWSTR", 4, 4, 8, 8),
    ("PBOOLEAN", 4, 4, 8, 8),
    ("PWCH", 4, 4, 8, 8),
    ("LPWCH", 4, 4, 8, 8),
    ("PCH", 4, 4, 8, 8),
    ("LPCH", 4, 4, 8, 8),
    ("PLONG", 4, 4, 8, 8),
    ("PULONG", 4, 4, 8, 8),
    ("PSHORT", 4, 4, 8, 8),
    ("PUSHORT", 4, 4, 8, 8),
    ("PINT", 4, 4, 8, 8),
    ("PUINT", 4, 4, 8, 8),
    ("PBOOL", 4, 4, 8, 8),
    ("PDWORD", 4, 4, 8, 8),
    ("PWORD", 4, 4, 8, 8),
    ("PBYTE", 4, 4, 8, 8),
    ("PFLOAT", 4, 4, 8, 8),
    ("PDOUBLE", 4, 4, 8, 8),
    ("PLONGLONG", 4, 4, 8, 8),
    ("PULONGLONG", 4, 4, 8, 8),
    ("PSIZE_T", 4, 4, 8, 8),
    ("PSSIZE_T", 4, 4, 8, 8),
    ("PLARGE_INTEGER", 4, 4, 8, 8),
    ("PULARGE_INTEGER", 4, 4, 8, 8),
    ("PGUID", 4, 4, 8, 8),
    ("LPGUID", 4, 4, 8, 8),
    ("PLIST_ENTRY", 4, 4, 8, 8),
    ("PHANDLE", 4, 4, 8, 8),
    ("PACCESS_MASK", 4, 4, 8, 8),
    ("PNTSTATUS", 4, 4, 8, 8),
    ("GUID", 16, 4, 16, 4),
    ("IID", 16, 4, 16, 4),
    ("CLSID", 16, 4, 16, 4),
    ("LUID", 8, 4, 8, 4),
    ("LARGE_INTEGER", 8, 8, 8, 8),
    ("ULARGE_INTEGER", 8, 8, 8, 8),
    ("LIST_ENTRY", 8, 4, 16, 8),
    ("SINGLE_LIST_ENTRY", 4, 4, 8, 8),
    ("SLIST_ENTRY", 4, 4, 8, 8),
];

// --- Python text helpers ------------------------------------------------------

/// `str.isspace()` / regex `\s`.
fn is_space(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

/// Regex `\w`.
fn is_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// `[A-Za-z_]`.
fn is_ident_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_'
}

/// `^[A-Za-z_]\w*$` on a string with no trailing newline.
fn is_ident(s: &str) -> bool {
    let mut chars = s.chars();
    chars.next().is_some_and(is_ident_start) && chars.all(is_word)
}

/// `str.strip()`.
fn py_strip(s: &str) -> &str {
    s.trim_matches(is_space)
}

/// `str.lstrip()`.
fn py_lstrip(s: &str) -> &str {
    s.trim_start_matches(is_space)
}

/// Index of the first non-space at or after `p` (`\s*`).
fn skip_space(t: &[char], mut p: usize) -> usize {
    while t.get(p).copied().is_some_and(is_space) {
        p += 1;
    }
    p
}

fn skip_word(t: &[char], mut p: usize) -> usize {
    while t.get(p).copied().is_some_and(is_word) {
        p += 1;
    }
    p
}

fn starts_with_at(t: &[char], p: usize, lit: &str) -> bool {
    let mut at = p;
    for c in lit.chars() {
        if t.get(at) != Some(&c) {
            return false;
        }
        at += 1;
    }
    true
}

fn collect(t: &[char]) -> String {
    t.iter().collect()
}

/// Text-mode newline translation: `\r\n` and a lone `\r` become `\n`.
fn normalize_newlines(s: &str) -> String {
    s.replace("\r\n", "\n").replace('\r', "\n")
}

/// `str.splitlines()` (no line endings kept).
fn py_splitlines(s: &str) -> Vec<&str> {
    let mut lines = Vec::new();
    let mut start = 0;
    let mut chars = s.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        let is_break = matches!(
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
        if !is_break {
            continue;
        }
        lines.push(&s[start..i]);
        start = i + c.len_utf8();
        if c == '\r' && chars.peek().is_some_and(|&(_, n)| n == '\n') {
            chars.next();
            start += 1;
        }
    }
    if start < s.len() {
        lines.push(&s[start..]);
    }
    lines
}

/// Result of Python's `int(s, 0)`.
#[derive(Debug, PartialEq, Eq)]
enum PyInt {
    Value(i128),
    /// `ValueError`.
    Invalid,
    /// Valid, but beyond 128 bits.
    Huge,
}

/// `int(s, 0)` for ASCII input: optional sign, `0x`/`0o`/`0b` prefixes or
/// decimal without leading zeros (`0`, `00` allowed), single underscores
/// between digits (or right after a prefix).
fn py_int_base0(s: &str) -> PyInt {
    let s = py_strip(s);
    let (negative, body) = match s.as_bytes().first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    let lower = body.to_ascii_lowercase();
    let (radix, digits, after_prefix) = if let Some(rest) = lower.strip_prefix("0x") {
        (16, rest, true)
    } else if let Some(rest) = lower.strip_prefix("0o") {
        (8, rest, true)
    } else if let Some(rest) = lower.strip_prefix("0b") {
        (2, rest, true)
    } else {
        (10, lower.as_str(), false)
    };
    let digits = if after_prefix {
        digits.strip_prefix('_').unwrap_or(digits)
    } else {
        digits
    };
    if digits.is_empty()
        || digits.starts_with('_')
        || digits.ends_with('_')
        || digits.contains("__")
    {
        return PyInt::Invalid;
    }
    if radix == 10 && digits.starts_with('0') && digits.chars().any(|c| c != '0' && c != '_') {
        return PyInt::Invalid;
    }
    let mut value: i128 = 0;
    let mut huge = false;
    for c in digits.chars().filter(|&c| c != '_') {
        let Some(d) = c.to_digit(radix) else {
            return PyInt::Invalid;
        };
        match value
            .checked_mul(radix as i128)
            .and_then(|v| v.checked_add(d as i128))
        {
            Some(v) => value = v,
            None => huge = true,
        }
    }
    if huge {
        PyInt::Huge
    } else if negative {
        PyInt::Value(-value)
    } else {
        PyInt::Value(value)
    }
}

// --- comment and SAL stripping -------------------------------------------------

/// `re.sub(r"/\*.*?\*/", " ", text, flags=re.S)` then `re.sub(r"//[^\n]*", "", ..)`.
fn strip_comments(text: &str) -> String {
    let mut blocks = String::with_capacity(text.len());
    let mut rest = text;
    loop {
        let Some(open) = rest.find("/*") else {
            blocks.push_str(rest);
            break;
        };
        let Some(len) = rest[open + 2..].find("*/") else {
            blocks.push_str(rest);
            break;
        };
        blocks.push_str(&rest[..open]);
        blocks.push(' ');
        rest = &rest[open + 2 + len + 2..];
    }
    let mut out = String::with_capacity(blocks.len());
    let mut rest = blocks.as_str();
    while let Some(at) = rest.find("//") {
        out.push_str(&rest[..at]);
        let tail = &rest[at..];
        match tail.find('\n') {
            Some(nl) => rest = &tail[nl..],
            None => {
                rest = "";
                break;
            }
        }
    }
    out.push_str(rest);
    out
}

/// End of `_[A-Za-z0-9]+(?:_[A-Za-z0-9]+)*_(\s*\([^()]*\))?` matched at `i`.
fn sal_match(t: &[char], i: usize) -> Option<usize> {
    let alnum = |p: usize| t.get(p).is_some_and(|c| c.is_ascii_alphanumeric());
    let mut p = i + 1;
    let first = p;
    while alnum(p) {
        p += 1;
    }
    if p == first {
        return None;
    }
    // Greedily take `_[A-Za-z0-9]+` groups; the final `_` then sits after the
    // last group, or (the regex backtracks one group) right before it.
    let mut before_last_group = None;
    while t.get(p) == Some(&'_') && alnum(p + 1) {
        before_last_group = Some(p);
        p += 1;
        while alnum(p) {
            p += 1;
        }
    }
    let mut end = if t.get(p) == Some(&'_') {
        p + 1
    } else {
        before_last_group? + 1
    };
    let q = skip_space(t, end);
    if t.get(q) == Some(&'(') {
        let mut r = q + 1;
        while t.get(r).is_some_and(|&c| c != '(' && c != ')') {
            r += 1;
        }
        if t.get(r) == Some(&')') {
            end = r + 1;
        }
    }
    Some(end)
}

/// `_SAL_RE.sub(" ", text)`.
fn strip_sal(text: &str) -> String {
    let t: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < t.len() {
        if t[i] == '_'
            && let Some(end) = sal_match(&t, i)
        {
            out.push(' ');
            i = end;
            continue;
        }
        out.push(t[i]);
        i += 1;
    }
    out
}

/// `re.sub(rf"\b{word}\b", " ", text)`.
fn remove_word(text: &str, word: &str) -> String {
    let t: Vec<char> = text.chars().collect();
    let w: Vec<char> = word.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < t.len() {
        let hit = starts_with_at(&t, i, word)
            && (i == 0 || !is_word(t[i - 1]))
            && !t.get(i + w.len()).copied().is_some_and(is_word);
        if hit {
            out.push(' ');
            i += w.len();
        } else {
            out.push(t[i]);
            i += 1;
        }
    }
    out
}

/// `clean_tokens`: SAL annotations, then the `CONST`/`const`/`volatile` words.
fn clean_tokens(text: &str) -> String {
    let mut s = strip_sal(text);
    for q in ["CONST", "const", "volatile"] {
        s = remove_word(&s, q);
    }
    s
}

// --- struct blocks --------------------------------------------------------------

/// `(struct|union)\s*(_?\w+)?\s*\{`, optionally after `typedef\s+`, matched at
/// `i`: `(is_union, index after the brace)`.
fn match_head(t: &[char], i: usize, typedef: bool) -> Option<(bool, usize)> {
    let mut p = i;
    if typedef {
        if !starts_with_at(t, p, "typedef") {
            return None;
        }
        p += "typedef".len();
        let q = skip_space(t, p);
        if q == p {
            return None;
        }
        p = q;
    }
    let is_union = if starts_with_at(t, p, "struct") {
        p += "struct".len();
        false
    } else if starts_with_at(t, p, "union") {
        p += "union".len();
        true
    } else {
        return None;
    };
    p = skip_space(t, p);
    p = skip_word(t, p);
    p = skip_space(t, p);
    (t.get(p) == Some(&'{')).then_some((is_union, p + 1))
}

/// Index of the `}` closing the `{` at `open`.
fn match_brace(t: &[char], open: usize) -> Option<usize> {
    let mut depth = 0i64;
    for (j, &c) in t.iter().enumerate().skip(open) {
        if c == '{' {
            depth += 1;
        } else if c == '}' {
            depth -= 1;
            if depth == 0 {
                return Some(j);
            }
        }
    }
    None
}

struct Block {
    is_union: bool,
    body: String,
    trailer: String,
}

/// `find_top_level_struct_blocks`.
fn find_top_level_struct_blocks(text: &str) -> Vec<Block> {
    let t: Vec<char> = text.chars().collect();
    let mut blocks = Vec::new();
    let mut consumed = 0;
    let mut i = 0;
    while i < t.len() {
        if t[i] != 't' {
            i += 1;
            continue;
        }
        let Some((is_union, end)) = match_head(&t, i, true) else {
            i += 1;
            continue;
        };
        let start = i;
        i = end; // finditer resumes after the match
        if start < consumed {
            continue;
        }
        let Some(close) = match_brace(&t, end - 1) else {
            continue;
        };
        let Some(semi) = t[close..].iter().position(|&c| c == ';').map(|k| close + k) else {
            continue;
        };
        blocks.push(Block {
            is_union,
            body: collect(&t[end..close]),
            trailer: collect(&t[close + 1..semi]),
        });
        consumed = semi + 1;
    }
    blocks
}

/// `re.sub(r"\[.*?\]", "", part)`: `.` does not cross a newline.
fn remove_brackets(part: &str) -> String {
    let t: Vec<char> = part.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < t.len() {
        if t[i] == '['
            && let Some(close) = t[i + 1..]
                .iter()
                .take_while(|&&c| c != '\n')
                .position(|&c| c == ']')
        {
            i += close + 2;
            continue;
        }
        out.push(t[i]);
        i += 1;
    }
    out
}

/// `extract_typedef_names`: the non-pointer names of a typedef trailer.
fn typedef_names(trailer: &str) -> Vec<String> {
    trailer
        .split(',')
        .map(py_strip)
        .filter(|p| !p.is_empty() && !p.starts_with('*'))
        .filter_map(|p| {
            let p = remove_brackets(p);
            let p = py_strip(&p);
            is_ident(p).then(|| p.to_owned())
        })
        .collect()
}

/// `extract_pointer_typedef_names`.
fn pointer_typedef_names(trailer: &str) -> Vec<String> {
    trailer
        .split(',')
        .map(py_strip)
        .filter(|p| p.starts_with('*'))
        .filter_map(|p| {
            let name = py_strip(p.trim_start_matches('*'));
            is_ident(name).then(|| name.to_owned())
        })
        .collect()
}

/// `re.search(r"#\s*if", body)`.
fn has_conditional(body: &str) -> bool {
    let t: Vec<char> = body.chars().collect();
    t.iter()
        .enumerate()
        .any(|(i, &c)| c == '#' && starts_with_at(&t, skip_space(&t, i + 1), "if"))
}

/// `typedef\s+(?:const\s+)?IDENT\s+IDENT\s*;\s*$` (or, for a pointer alias,
/// `IDENT\s*\*\s*IDENT`) on a stripped line: `(target, alias)`.
fn match_typedef_alias(line: &str, pointer: bool) -> Option<(String, String)> {
    let t: Vec<char> = line.chars().collect();
    'with_const: for with_const in [true, false] {
        let mut p = "typedef".len();
        if !starts_with_at(&t, 0, "typedef") {
            return None;
        }
        let q = skip_space(&t, p);
        if q == p {
            return None;
        }
        p = q;
        if with_const {
            if !starts_with_at(&t, p, "const") {
                continue 'with_const;
            }
            p += "const".len();
            let q = skip_space(&t, p);
            if q == p {
                continue 'with_const;
            }
            p = q;
        }
        if !t.get(p).copied().is_some_and(is_ident_start) {
            continue 'with_const;
        }
        let first = p;
        p = skip_word(&t, p);
        let target = collect(&t[first..p]);
        if pointer {
            p = skip_space(&t, p);
            if t.get(p) != Some(&'*') {
                continue 'with_const;
            }
            p = skip_space(&t, p + 1);
        } else {
            let q = skip_space(&t, p);
            if q == p {
                continue 'with_const;
            }
            p = q;
        }
        if !t.get(p).copied().is_some_and(is_ident_start) {
            continue 'with_const;
        }
        let second = p;
        p = skip_word(&t, p);
        let alias = collect(&t[second..p]);
        p = skip_space(&t, p);
        if t.get(p) != Some(&';') {
            continue 'with_const;
        }
        if skip_space(&t, p + 1) == t.len() {
            return Some((target, alias));
        }
    }
    None
}

// --- statements and fields --------------------------------------------------------

/// `split_top_level_statements`.
fn split_top_level_statements(body: &str) -> Vec<String> {
    let mut stmts = Vec::new();
    let mut depth = 0i64;
    let mut cur = String::new();
    for c in body.chars() {
        match c {
            '{' => {
                depth += 1;
                cur.push(c);
            }
            '}' => {
                depth -= 1;
                cur.push(c);
            }
            ';' if depth == 0 => {
                let stmt = py_strip(&cur);
                if !stmt.is_empty() {
                    stmts.push(stmt.to_owned());
                }
                cur.clear();
            }
            _ => cur.push(c),
        }
    }
    let tail = py_strip(&cur);
    if !tail.is_empty() {
        stmts.push(tail.to_owned());
    }
    stmts
}

/// `\(\s*[A-Za-z_]*\s*\*\s*(\w+)\s*\)\s*\(` searched anywhere: the name.
fn funcptr_name(t: &[char]) -> Option<String> {
    for (i, &c) in t.iter().enumerate() {
        if c != '(' {
            continue;
        }
        let mut p = skip_space(t, i + 1);
        while t.get(p).copied().is_some_and(is_ident_start) {
            p += 1;
        }
        p = skip_space(t, p);
        if t.get(p) != Some(&'*') {
            continue;
        }
        p = skip_space(t, p + 1);
        let name_end = skip_word(t, p);
        if name_end == p {
            continue;
        }
        let q = skip_space(t, name_end);
        if t.get(q) != Some(&')') {
            continue;
        }
        if t.get(skip_space(t, q + 1)) == Some(&'(') {
            return Some(collect(&t[p..name_end]));
        }
    }
    None
}

/// `^([A-Za-z_][\w\s\*]*?)\s+(\w+)?\s*:\s*(\d+)\s*$`: `(base type, name)`.
fn match_bitfield(stmt: &str) -> Option<(String, Option<String>)> {
    let t: Vec<char> = stmt.chars().collect();
    let colon = t.iter().position(|&c| c == ':')?;
    let mut r = skip_space(&t, colon + 1);
    let digits = r;
    while t.get(r).is_some_and(char::is_ascii_digit) {
        r += 1;
    }
    if r == digits || skip_space(&t, r) != t.len() {
        return None;
    }
    let head = &t[..colon];
    if !head.first().copied().is_some_and(is_ident_start) {
        return None;
    }
    // Lazy group 1: the shortest prefix whose remainder is `\s+(\w+)?\s*`.
    for len in 1..=head.len() {
        if len > 1 {
            let c = head[len - 1];
            if !(is_word(c) || is_space(c) || c == '*') {
                break;
            }
        }
        let rest = &head[len..];
        let q = skip_space(rest, 0);
        if q == 0 {
            continue;
        }
        let word_end = skip_word(rest, q);
        if skip_space(rest, word_end) == rest.len() {
            let name = (word_end > q).then(|| collect(&rest[q..word_end]));
            return Some((py_strip(&collect(&head[..len])).to_owned(), name));
        }
    }
    None
}

/// `^([A-Za-z_][\w\s]*?)\s+([\*\w].*)$` (no `re.S`): `(base type, declarators)`.
fn split_field(stmt: &str) -> Option<(String, String)> {
    let t: Vec<char> = stmt.chars().collect();
    if !t.first().copied().is_some_and(is_ident_start) {
        return None;
    }
    for len in 1..=t.len() {
        if len > 1 && !(is_word(t[len - 1]) || is_space(t[len - 1])) {
            break;
        }
        if !t.get(len).copied().is_some_and(is_space) {
            continue;
        }
        let q = skip_space(&t, len);
        let Some(&c) = t.get(q) else { continue };
        if !(c == '*' || is_word(c)) {
            continue;
        }
        let tail = &t[q + 1..];
        let newlines = tail.iter().filter(|&&c| c == '\n').count();
        // `.*` stops at a newline; `$` also matches before a final one.
        if newlines == 0 || (newlines == 1 && tail.last() == Some(&'\n')) {
            return Some((collect(&t[..len]), collect(&t[q..])));
        }
    }
    None
}

/// `split_commas_top_level`.
fn split_commas_top_level(s: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut depth = 0i64;
    let mut cur = String::new();
    for c in s.chars() {
        match c {
            '(' | '[' => {
                depth += 1;
                cur.push(c);
            }
            ')' | ']' => {
                depth -= 1;
                cur.push(c);
            }
            ',' if depth == 0 => parts.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    parts.push(cur);
    parts
}

/// `^(\w+)\s*((?:\[[^\]]*\])+)$`: `(name, dims)`; dims are stripped.
fn match_array(s: &str) -> Option<(String, Vec<String>)> {
    let t: Vec<char> = s.chars().collect();
    let name_end = skip_word(&t, 0);
    if name_end == 0 {
        return None;
    }
    let mut p = skip_space(&t, name_end);
    if t.get(p) != Some(&'[') {
        return None;
    }
    let mut dims = Vec::new();
    while t.get(p) == Some(&'[') {
        let close = p + 1 + t[p + 1..].iter().position(|&c| c == ']')?;
        dims.push(py_strip(&collect(&t[p + 1..close])).to_owned());
        p = close + 1;
    }
    let at_end = p == t.len() || (p + 1 == t.len() && t[p] == '\n');
    at_end.then(|| (collect(&t[..name_end]), dims))
}

/// `(name, extra pointer depth, array dims)`.
type Declarator = (String, usize, Vec<String>);

/// `parse_declarator_list`; `None` when a declarator has no valid name.
fn parse_declarators(decl_part: &str) -> Option<Vec<Declarator>> {
    let mut results = Vec::new();
    for raw in split_commas_top_level(decl_part) {
        let mut raw = py_strip(&raw);
        if raw.is_empty() {
            continue;
        }
        let mut stars = 0;
        while let Some(rest) = raw.strip_prefix('*') {
            stars += 1;
            raw = py_lstrip(rest);
        }
        let (name, dims) = match match_array(&raw.replace(' ', "")) {
            Some((name, dims)) => (name, dims),
            None => (raw.to_owned(), Vec::new()),
        };
        let name = py_strip(&name);
        if !is_ident(name) {
            return None;
        }
        results.push((name.to_owned(), stars, dims));
    }
    Some(results)
}

// --- layout -----------------------------------------------------------------------

#[derive(Debug, Clone)]
struct LayoutField {
    name: String,
    type_name: String,
    offset: i64,
    size: i64,
}

#[derive(Debug, Clone)]
struct Layout {
    fields32: Vec<LayoutField>,
    fields64: Vec<LayoutField>,
    size32: i64,
    align32: i64,
    size64: i64,
    align64: i64,
}

/// `round_up`; `None` on overflow.
fn round_up(x: i64, a: i64) -> Option<i64> {
    if a <= 1 {
        return Some(x);
    }
    let bumped = x.checked_add(a - 1)?;
    bumped.div_euclid(a).checked_mul(a)
}

/// The running offset and strictest alignment for one pointer width.
struct Cursor {
    offset: i64,
    max_align: i64,
}

impl Cursor {
    /// Places a member of `size` and `align`; returns its offset.
    fn place(&mut self, is_union: bool, align: i64, size: i64) -> Option<i64> {
        let base = if is_union {
            0
        } else {
            round_up(self.offset, align)?
        };
        let end = base.checked_add(size)?;
        self.max_align = self.max_align.max(align);
        self.offset = if is_union { self.offset.max(end) } else { end };
        Some(base)
    }
}

fn field(name: &str, type_name: &str, offset: i64, size: i64) -> LayoutField {
    LayoutField {
        name: name.to_owned(),
        type_name: type_name.to_owned(),
        offset,
        size,
    }
}

type TypeTable = HashMap<String, TypeInfo>;

const MAX_LAYOUT_DEPTH: usize = 64;

/// `compute_layout`; `None` for anything the script does not resolve or that
/// nests deeper than [`MAX_LAYOUT_DEPTH`].
fn compute_layout(body: &str, types: &TypeTable, is_union: bool) -> Option<Layout> {
    compute_layout_depth(body, types, is_union, 0)
}

fn compute_layout_depth(
    body: &str,
    types: &TypeTable,
    is_union: bool,
    depth: usize,
) -> Option<Layout> {
    if depth >= MAX_LAYOUT_DEPTH {
        return None;
    }
    let mut c32 = Cursor {
        offset: 0,
        max_align: 1,
    };
    let mut c64 = Cursor {
        offset: 0,
        max_align: 1,
    };
    let mut fields32 = Vec::new();
    let mut fields64 = Vec::new();
    let mut bitfield_run: Option<String> = None;

    for raw in split_top_level_statements(body) {
        let stmt = py_strip(&clean_tokens(&raw)).to_owned();
        if stmt.is_empty() {
            continue;
        }
        if stmt.starts_with('#') {
            return None;
        }
        let chars: Vec<char> = stmt.chars().collect();

        // Nested struct or union.
        if let Some((sub_union, _)) = match_head(&chars, 0, false) {
            let open = chars.iter().position(|&c| c == '{')?;
            let close = match_brace(&chars, open)?;
            let sub = compute_layout_depth(
                &collect(&chars[open + 1..close]),
                types,
                sub_union,
                depth + 1,
            )?;
            let trailer = collect(&chars[close + 1..]);
            let trailer = py_strip(&trailer);
            let base32 = c32.place(is_union, sub.align32, sub.size32)?;
            let base64 = c64.place(is_union, sub.align64, sub.size64)?;
            if trailer.is_empty() {
                for f in &sub.fields32 {
                    fields32.push(field(
                        &f.name,
                        &f.type_name,
                        base32.checked_add(f.offset)?,
                        f.size,
                    ));
                }
                for f in &sub.fields64 {
                    fields64.push(field(
                        &f.name,
                        &f.type_name,
                        base64.checked_add(f.offset)?,
                        f.size,
                    ));
                }
            } else {
                fields32.push(field(trailer, "struct", base32, sub.size32));
                fields64.push(field(trailer, "struct", base64, sub.size64));
            }
            bitfield_run = None;
            continue;
        }

        // Function pointer.
        if let Some(name) = funcptr_name(&chars) {
            let ti = *types.get("PVOID")?;
            let base32 = c32.place(is_union, ti.align32, ti.size32)?;
            let base64 = c64.place(is_union, ti.align64, ti.size64)?;
            fields32.push(field(&name, "funcptr", base32, ti.size32));
            fields64.push(field(&name, "funcptr", base64, ti.size64));
            bitfield_run = None;
            continue;
        }

        // Bitfield: only the first of a run of one base type takes storage.
        if let Some((base_type, name)) = match_bitfield(&stmt) {
            let ti = *types.get(&base_type)?;
            if bitfield_run.as_deref() != Some(base_type.as_str()) {
                let base32 = c32.place(is_union, ti.align32, ti.size32)?;
                let base64 = c64.place(is_union, ti.align64, ti.size64)?;
                let name = name.as_deref().unwrap_or("_bitfield");
                fields32.push(field(name, &base_type, base32, ti.size32));
                fields64.push(field(name, &base_type, base64, ti.size64));
                bitfield_run = Some(base_type);
            }
            continue;
        }
        bitfield_run = None;

        // Regular field(s).
        let (base_raw, decl_raw) = split_field(&stmt)?;
        let base_type_name = {
            let mut collapsed = String::new();
            let mut in_space = false;
            for c in base_raw.chars() {
                if is_space(c) {
                    in_space = true;
                    continue;
                }
                if in_space {
                    collapsed.push(' ');
                    in_space = false;
                }
                collapsed.push(c);
            }
            // The regex replaced a leading run too, which `strip` removes.
            py_strip(&collapsed).to_owned()
        };
        if matches!(base_type_name.as_str(), "struct" | "union" | "enum") {
            return None;
        }
        for (name, stars, dims) in parse_declarators(py_strip(&decl_raw))? {
            let (ti, type_name) = if stars > 0 {
                (
                    *types.get("PVOID")?,
                    format!("{base_type_name}{}", " *".repeat(stars)),
                )
            } else {
                (*types.get(&base_type_name)?, base_type_name.clone())
            };
            let mut count: i128 = 1;
            let mut flexible = false;
            for d in &dims {
                if d.is_empty() {
                    flexible = true;
                    continue;
                }
                match py_int_base0(d) {
                    PyInt::Value(n) => count = count.checked_mul(n)?,
                    PyInt::Invalid => flexible = true,
                    PyInt::Huge => return None,
                }
            }
            let (size32, size64) = if flexible {
                (0, 0)
            } else {
                (
                    i64::try_from(i128::from(ti.size32).checked_mul(count)?).ok()?,
                    i64::try_from(i128::from(ti.size64).checked_mul(count)?).ok()?,
                )
            };
            let base32 = c32.place(is_union, ti.align32, size32)?;
            let base64 = c64.place(is_union, ti.align64, size64)?;
            fields32.push(field(&name, &type_name, base32, size32));
            fields64.push(field(&name, &type_name, base64, size64));
        }
    }

    Some(Layout {
        fields32,
        fields64,
        align32: c32.max_align,
        align64: c64.max_align,
        size32: round_up(c32.offset, c32.max_align)?,
        size64: round_up(c64.offset, c64.max_align)?,
    })
}

// --- driver -------------------------------------------------------------------------

struct Pending {
    names: Vec<String>,
    body: String,
    is_union: bool,
}

/// The layouts of every struct and union in `headers` (decoded header texts, in
/// the order the files are scanned), resolved against the seeded primitives,
/// then `base_types`.
pub fn extract_texts(headers: &[String], base_types: &[BaseType]) -> Vec<StructLayout> {
    let mut types: TypeTable = PRIMITIVES
        .iter()
        .map(|&(name, size32, align32, size64, align64)| {
            (
                name.to_owned(),
                TypeInfo {
                    size32,
                    align32,
                    size64,
                    align64,
                },
            )
        })
        .collect();
    for b in base_types {
        let mut ti = scalar(b.size_32);
        ti.size64 = b.size_64;
        ti.align64 = b.size_64;
        types.insert(b.name.clone(), ti);
    }
    let pvoid = types.get("PVOID").copied().unwrap_or_else(|| scalar(0));

    let mut pending: Vec<Pending> = Vec::new();
    for raw in headers {
        let text = strip_comments(raw);
        for block in find_top_level_struct_blocks(&text) {
            let names = typedef_names(&block.trailer);
            // A pointer to the type is pointer-sized even when its own layout
            // is skipped (version-conditional TEB/PEB bodies).
            for pname in pointer_typedef_names(&block.trailer) {
                types.entry(pname).or_insert(pvoid);
            }
            if has_conditional(&block.body) || names.is_empty() {
                continue;
            }
            pending.push(Pending {
                names,
                body: block.body,
                is_union: block.is_union,
            });
        }
        for line in py_splitlines(&text) {
            let line = py_strip(line);
            if let Some((target, alias)) = match_typedef_alias(line, false) {
                if !types.contains_key(&alias)
                    && let Some(&ti) = types.get(&target)
                {
                    types.insert(alias, ti);
                }
                continue;
            }
            if let Some((_, alias)) = match_typedef_alias(line, true) {
                types.entry(alias).or_insert(pvoid);
            }
        }
    }

    let mut resolved: HashMap<String, Rc<Layout>> = HashMap::new();
    let mut remaining: Vec<&Pending> = pending.iter().collect();
    for _pass in 0..30 {
        let mut progressed = false;
        let mut still = Vec::new();
        for p in remaining {
            if resolved.contains_key(&p.names[0]) {
                continue;
            }
            let Some(layout) = compute_layout(&p.body, &types, p.is_union) else {
                still.push(p);
                continue;
            };
            let layout = Rc::new(layout);
            for n in &p.names {
                resolved.insert(n.clone(), Rc::clone(&layout));
                types.insert(
                    n.clone(),
                    TypeInfo {
                        size32: layout.size32,
                        align32: layout.align32,
                        size64: layout.size64,
                        align64: layout.align64,
                    },
                );
            }
            progressed = true;
        }
        remaining = still;
        if !progressed {
            break;
        }
    }

    let mut out: Vec<StructLayout> = Vec::new();
    let mut seen: HashSet<&str> = HashSet::new();
    for p in &pending {
        let primary = p.names[0].as_str();
        let Some(layout) = resolved.get(primary) else {
            continue;
        };
        if seen.contains(primary) {
            continue;
        }
        // WOW64 thunk structs (`UNICODE_STRING64`) use a fixed pointer width.
        if primary.ends_with("32") || primary.ends_with("64") {
            continue;
        }
        seen.insert(primary);
        if layout.size64 == 0 || layout.fields64.is_empty() {
            continue;
        }
        let mut field_names: HashSet<String> = HashSet::new();
        let mut fields = Vec::with_capacity(layout.fields64.len());
        for (f64_, f32_) in layout.fields64.iter().zip(&layout.fields32) {
            let mut name = f64_.name.clone();
            let mut suffix = 2;
            while field_names.contains(&name) {
                name = format!("{}_{suffix}", f64_.name);
                suffix += 1;
            }
            field_names.insert(name.clone());
            fields.push(FieldLayout {
                name,
                type_name: f64_.type_name.clone(),
                offset_32: f32_.offset,
                offset_64: f64_.offset,
                size_32: f32_.size,
                size_64: f64_.size,
            });
        }
        out.push(StructLayout {
            name: primary.to_owned(),
            size_32: layout.size32,
            size_64: layout.size64,
            fields,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// Reads `base_types.json`: an array of `{name, size_32, size_64, ..}`.
pub fn parse_base_types(text: &str, path: &str) -> Result<Vec<BaseType>, PhntError> {
    let bad = |reason: String| PhntError::BaseTypes {
        path: path.to_owned(),
        reason,
    };
    let value: serde_json::Value = serde_json::from_str(text).map_err(|e| bad(e.to_string()))?;
    let items = value
        .as_array()
        .ok_or_else(|| bad("expected a JSON array".to_owned()))?;
    items
        .iter()
        .enumerate()
        .map(|(i, item)| {
            let name = item.get("name").and_then(|v| v.as_str());
            let size = |key: &str| item.get(key).and_then(|v| v.as_i64());
            match (name, size("size_32"), size("size_64")) {
                (Some(name), Some(size_32), Some(size_64)) => Ok(BaseType {
                    name: name.to_owned(),
                    size_32,
                    size_64,
                }),
                _ => Err(bad(format!(
                    "entry {i} needs a string name and integer size_32 and size_64"
                ))),
            }
        })
        .collect()
}

/// The `*.h` files directly under `dir`, sorted by name (`sorted(glob(..))`:
/// hidden files do not match, and an unreadable directory has no matches).
fn header_paths(dir: &Path) -> Vec<std::path::PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files: Vec<(String, std::path::PathBuf)> = entries
        .filter_map(Result::ok)
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            (name.ends_with(".h") && !name.starts_with('.')).then(|| (name, e.path()))
        })
        .collect();
    files.sort();
    files.into_iter().map(|(_, p)| p).collect()
}

/// Computes the layouts of every struct in `<include_dir>/*.h`.
pub fn extract(include_dir: &Path, base_types: &Path) -> Result<Vec<StructLayout>, PhntError> {
    let io = |path: &Path| {
        let path = path.display().to_string();
        move |source| PhntError::Io { path, source }
    };
    let base_text = std::fs::read_to_string(base_types).map_err(io(base_types))?;
    let base = parse_base_types(&base_text, &base_types.display().to_string())?;
    let mut headers = Vec::new();
    for path in header_paths(include_dir) {
        let bytes = std::fs::read(&path).map_err(io(&path))?;
        headers.push(normalize_newlines(&String::from_utf8_lossy(&bytes)));
    }
    Ok(extract_texts(&headers, &base))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(header: &str) -> Vec<StructLayout> {
        extract_texts(&[header.to_owned()], &[])
    }

    fn get<'a>(out: &'a [StructLayout], name: &str) -> &'a StructLayout {
        out.iter()
            .find(|s| s.name == name)
            .unwrap_or_else(|| panic!("{name} missing from {:?}", names(out)))
    }

    fn names(out: &[StructLayout]) -> Vec<&str> {
        out.iter().map(|s| s.name.as_str()).collect()
    }

    /// `(name, type_name, offset_32, offset_64, size_32, size_64)`.
    fn shape(s: &StructLayout) -> Vec<(&str, &str, i64, i64, i64, i64)> {
        s.fields
            .iter()
            .map(|f| {
                (
                    f.name.as_str(),
                    f.type_name.as_str(),
                    f.offset_32,
                    f.offset_64,
                    f.size_32,
                    f.size_64,
                )
            })
            .collect()
    }

    #[test]
    fn natural_alignment_runs_per_pointer_width() {
        let out = run("typedef struct _A { UCHAR a; ULONG b; USHORT c; PVOID d; } A, *PA;");
        let a = get(&out, "A");
        assert_eq!((a.size_32, a.size_64), (16, 24));
        assert_eq!(
            shape(a),
            vec![
                ("a", "UCHAR", 0, 0, 1, 1),
                ("b", "ULONG", 4, 4, 4, 4),
                ("c", "USHORT", 8, 8, 2, 2),
                ("d", "PVOID", 12, 16, 4, 8),
            ]
        );
    }

    #[test]
    fn named_nested_struct_is_one_aligned_member() {
        let out = run(
            "typedef struct _N { UCHAR tag; struct { ULONG x; UCHAR y; } inner; USHORT z; } N;",
        );
        let n = get(&out, "N");
        assert_eq!((n.size_32, n.size_64), (16, 16));
        assert_eq!(
            shape(n),
            vec![
                ("tag", "UCHAR", 0, 0, 1, 1),
                ("inner", "struct", 4, 4, 8, 8),
                ("z", "USHORT", 12, 12, 2, 2),
            ]
        );
    }

    #[test]
    fn anonymous_nested_struct_is_flattened_at_its_aligned_base() {
        let out = run("typedef struct _M { UCHAR a; struct { ULONG x; ULONG y; }; } M;");
        let m = get(&out, "M");
        assert_eq!(m.size_32, 12);
        assert_eq!(
            shape(m),
            vec![
                ("a", "UCHAR", 0, 0, 1, 1),
                ("x", "ULONG", 4, 4, 4, 4),
                ("y", "ULONG", 8, 8, 4, 4),
            ]
        );
    }

    #[test]
    fn union_members_all_start_at_zero_and_size_is_the_widest() {
        let out = run("typedef union _U { UCHAR a; ULONG b; PVOID c; } U;");
        let u = get(&out, "U");
        assert_eq!((u.size_32, u.size_64), (4, 8));
        assert_eq!(
            shape(u),
            vec![
                ("a", "UCHAR", 0, 0, 1, 1),
                ("b", "ULONG", 0, 0, 4, 4),
                ("c", "PVOID", 0, 0, 4, 8),
            ]
        );
        let out = run("typedef struct _S { UCHAR k; union { ULONG a; UCHAR b; } u; } S;");
        let s = get(&out, "S");
        assert_eq!(s.size_32, 8);
        assert_eq!(shape(s)[1], ("u", "struct", 4, 4, 4, 4));
    }

    #[test]
    fn array_fields_multiply_dimensions_and_flexible_ones_are_empty() {
        let out = run(
            "typedef struct _R { ULONG a[4]; UCHAR b[0x10]; USHORT c[2][3]; UCHAR tail[ANYSIZE_ARRAY]; UCHAR open[]; } R;",
        );
        let r = get(&out, "R");
        assert_eq!(r.size_32, 44);
        assert_eq!(
            shape(r),
            vec![
                ("a", "ULONG", 0, 0, 16, 16),
                ("b", "UCHAR", 16, 16, 16, 16),
                ("c", "USHORT", 32, 32, 12, 12),
                ("tail", "UCHAR", 44, 44, 0, 0),
                ("open", "UCHAR", 44, 44, 0, 0),
            ]
        );
    }

    #[test]
    fn struct_body_with_an_if_is_skipped_but_its_pointer_typedef_resolves() {
        let out = run(concat!(
            "typedef struct _SKIP { ULONG a;\n#if (PHNT_VERSION >= 1)\nULONG b;\n#endif\n} SKIP, *PSKIP;\n",
            "typedef struct _USER { PSKIP p; ULONG q; } USER;\n",
        ));
        assert_eq!(names(&out), vec!["USER"]);
        let u = get(&out, "USER");
        assert_eq!((u.size_32, u.size_64), (8, 16));
        assert_eq!(shape(u)[0], ("p", "PSKIP", 0, 0, 4, 8));
    }

    #[test]
    fn unknown_field_type_skips_the_struct_and_its_dependants() {
        let out = run(concat!(
            "typedef struct _BAD { UNKNOWN_T a; ULONG b; } BAD;\n",
            "typedef struct _DEP { BAD x; } DEP;\n",
            "typedef struct _OK { ULONG a; } OK;\n",
        ));
        assert_eq!(names(&out), vec!["OK"]);
    }

    #[test]
    fn forward_reference_resolves_in_a_later_pass() {
        let out = run(concat!(
            "typedef struct _OUTER { UCHAR c; INNER i; } OUTER;\n",
            "typedef struct _INNER { ULONG a; } INNER;\n",
        ));
        assert_eq!(names(&out), vec!["INNER", "OUTER"]);
        assert_eq!(get(&out, "OUTER").size_32, 8);
    }

    #[test]
    fn bitfield_run_takes_one_storage_unit_per_base_type() {
        let out = run(
            "typedef struct _BF { ULONG a : 1; ULONG b : 2; ULONG : 3; UCHAR c : 1; ULONG d; } BF;",
        );
        let bf = get(&out, "BF");
        assert_eq!(bf.size_32, 12);
        assert_eq!(
            shape(bf),
            vec![
                ("a", "ULONG", 0, 0, 4, 4),
                ("c", "UCHAR", 4, 4, 1, 1),
                ("d", "ULONG", 8, 8, 4, 4),
            ]
        );
    }

    #[test]
    fn function_pointer_member_is_pointer_sized() {
        let out = run(
            "typedef struct _FP { ULONG a; NTSTATUS (NTAPI *Callback)(PVOID x, ULONG y); } FP;",
        );
        let fp = get(&out, "FP");
        assert_eq!((fp.size_32, fp.size_64), (8, 16));
        assert_eq!(shape(fp)[1], ("Callback", "funcptr", 4, 8, 4, 8));
    }

    #[test]
    fn declarator_list_mixes_pointers_and_arrays() {
        let out = run("typedef struct _P { ULONG *p, q[2], **r; } P;");
        let p = get(&out, "P");
        assert_eq!((p.size_32, p.size_64), (16, 24));
        assert_eq!(
            shape(p),
            vec![
                ("p", "ULONG *", 0, 0, 4, 8),
                ("q", "ULONG", 4, 8, 8, 8),
                ("r", "ULONG * *", 12, 16, 4, 8),
            ]
        );
    }

    #[test]
    fn comments_and_sal_annotations_are_stripped() {
        let out = run(concat!(
            "typedef struct _C { // ULONG hidden;\n",
            "  /* ULONG gone; */ _In_ ULONG a; _Field_size_(a) PVOID b; _Out_opt_ UCHAR c; } C;\n",
        ));
        let c = get(&out, "C");
        assert_eq!((c.size_32, c.size_64), (12, 24));
        assert_eq!(
            shape(c).iter().map(|f| f.0).collect::<Vec<_>>(),
            vec!["a", "b", "c"]
        );
    }

    #[test]
    fn duplicate_field_names_get_a_numeric_suffix() {
        let out = run("typedef struct _D { struct { ULONG x; }; struct { ULONG x; }; } D;");
        let d = get(&out, "D");
        assert_eq!(
            shape(d).iter().map(|f| (f.0, f.2)).collect::<Vec<_>>(),
            vec![("x", 0), ("x_2", 4)]
        );
    }

    #[test]
    fn wow64_names_empty_and_zero_sized_structs_are_not_emitted() {
        let out = run(concat!(
            "typedef struct _W { ULONG a; } UNICODE_STRING64;\n",
            "typedef struct _W2 { ULONG a; } LIST_ENTRY32;\n",
            "typedef struct _E { } E;\n",
            "typedef struct _V { VOID a; } V;\n",
            "typedef struct _K { ULONG a; } K;\n",
        ));
        assert_eq!(names(&out), vec!["K"]);
    }

    #[test]
    fn output_is_sorted_by_name_and_a_repeated_primary_name_keeps_the_first() {
        let out = run(concat!(
            "typedef struct _Z { ULONG a; } Z;\n",
            "typedef struct _A { ULONG a; } A;\n",
            "typedef struct _Z2 { ULONG a; ULONG b; } Z;\n",
        ));
        assert_eq!(names(&out), vec!["A", "Z"]);
        assert_eq!(get(&out, "Z").fields.len(), 1);
    }

    #[test]
    fn every_typedef_name_resolves_but_only_the_first_is_emitted() {
        let out = run(concat!(
            "typedef struct _MU { ULONG a; } MULTI, *PMULTI, MULTI2;\n",
            "typedef struct _USES { MULTI2 m; PMULTI p; } USES;\n",
        ));
        assert_eq!(names(&out), vec!["MULTI", "USES"]);
        assert_eq!(get(&out, "USES").size_32, 8);
    }

    #[test]
    fn typedef_aliases_and_pointer_aliases_extend_the_type_table() {
        let out = run(concat!(
            "typedef ULONG MYLONG;\n",
            "typedef const MYLONG CMYLONG;\n",
            "typedef FOO *PFOO;\n",
            "typedef struct _AL { CMYLONG v; PFOO f; } AL;\n",
        ));
        let al = get(&out, "AL");
        assert_eq!((al.size_32, al.size_64), (8, 16));
        // An alias never replaces a name that is already known.
        let out = run("typedef UCHAR ULONG;\ntypedef struct _AL { ULONG v; } AL;");
        assert_eq!(get(&out, "AL").size_32, 4);
    }

    #[test]
    fn base_types_json_fills_in_and_overrides_the_primitives() {
        let base = vec![
            BaseType {
                name: "ULONG".into(),
                size_32: 8,
                size_64: 8,
            },
            BaseType {
                name: "MYPRIM".into(),
                size_32: 2,
                size_64: 2,
            },
        ];
        let out = extract_texts(
            &["typedef struct _O { UCHAR a; ULONG b; MYPRIM c; } O;".to_owned()],
            &base,
        );
        let o = get(&out, "O");
        assert_eq!(o.size_32, 24);
        assert_eq!(shape(o)[1], ("b", "ULONG", 8, 8, 8, 8));
        assert_eq!(shape(o)[2], ("c", "MYPRIM", 16, 16, 2, 2));
    }

    #[test]
    fn multi_word_and_tagged_member_types_skip_the_struct_as_the_script_does() {
        let out = run(concat!(
            "typedef struct _UI { unsigned int x; } UI;\n",
            "typedef struct _SP { struct _FOO *next; } SP;\n",
            "typedef struct _GOOD { unsigned x; } GOOD;\n",
        ));
        assert_eq!(names(&out), vec!["GOOD"]);
    }

    #[test]
    fn malformed_bodies_are_skipped_without_panicking() {
        let out = run(concat!(
            "typedef struct _U1 { ULONG a;\n",
            "typedef struct _U3 { ULONG a[; } U3;\n",
            "typedef struct _U4 { ULONG (a; } U4;\n",
            "typedef struct _U5 { ULONG a : ; } U5;\n",
            "typedef struct _U6 { ULONG a[99999999999999999999999999999999999999999]; } U6;\n",
            "typedef struct { ULONG a; } ;\n",
            "typedef struct _U7 { ULONG a; } U7\n",
        ));
        assert!(out.is_empty(), "{:?}", names(&out));
        assert!(run("").is_empty());
        assert!(run("typedef struct {").is_empty());
        // An unterminated comment hides nothing, as in the script.
        assert_eq!(
            names(&run("/* typedef struct _X { ULONG a; } X;")),
            vec!["X"]
        );
    }

    #[test]
    fn struct_head_has_no_word_boundary_after_the_keyword() {
        let text: Vec<char> = "typedef structure { ULONG a; } S;".chars().collect();
        assert_eq!(match_head(&text, 0, true), Some((false, 19)));
        let text: Vec<char> = "typedef  union\n_U\n{".chars().collect();
        assert_eq!(match_head(&text, 0, true), Some((true, 19)));
        let text: Vec<char> = "typedef struct A B {".chars().collect();
        assert_eq!(match_head(&text, 0, true), None);
    }

    #[test]
    fn strip_sal_follows_the_regex_backtracking() {
        assert_eq!(strip_sal("_In_opt_ ULONG x"), "  ULONG x");
        assert_eq!(strip_sal("_Inout_opt ULONG"), " opt ULONG");
        assert_eq!(strip_sal("FOO_BAR_ x"), "FOO  x");
        assert_eq!(strip_sal("_Out_writes_(n) UCHAR"), "  UCHAR");
        assert_eq!(strip_sal("_Out_writes_ (a, b) _x"), "  _x");
        assert_eq!(strip_sal("_In_ (unclosed"), "  (unclosed");
        assert_eq!(strip_sal("__x_ y"), "_  y");
        assert_eq!(strip_sal("plain"), "plain");
    }

    #[test]
    fn comments_unterminated_block_is_left_and_line_comment_keeps_the_newline() {
        assert_eq!(strip_comments("a/*x*/b//c\nd"), "a b\nd");
        assert_eq!(strip_comments("a/*/b*/c"), "a c");
        assert_eq!(strip_comments("a /* open"), "a /* open");
        assert_eq!(strip_comments("a /* x // y */ b"), "a   b");
    }

    #[test]
    fn python_int_base_zero_literals() {
        assert_eq!(py_int_base0("0x10"), PyInt::Value(16));
        assert_eq!(py_int_base0("0B11"), PyInt::Value(3));
        assert_eq!(py_int_base0("0o17"), PyInt::Value(15));
        assert_eq!(py_int_base0("1_0"), PyInt::Value(10));
        assert_eq!(py_int_base0("-3"), PyInt::Value(-3));
        assert_eq!(py_int_base0("+0x_f"), PyInt::Value(15));
        assert_eq!(py_int_base0("0"), PyInt::Value(0));
        assert_eq!(py_int_base0("0_0"), PyInt::Value(0));
        for bad in [
            "", "010", "1__0", "_1", "1_", "0x", "x", "4 4", "0b2", "MAX_PATH",
        ] {
            assert_eq!(py_int_base0(bad), PyInt::Invalid, "{bad:?}");
        }
        assert_eq!(py_int_base0(&"9".repeat(60)), PyInt::Huge);
    }

    #[test]
    fn bitfield_pattern_picks_the_shortest_base_type() {
        let bf = |s| match_bitfield(s);
        assert_eq!(
            bf("ULONG Foo : 3"),
            Some(("ULONG".into(), Some("Foo".into())))
        );
        assert_eq!(
            bf("unsigned int Foo:3"),
            Some(("unsigned int".into(), Some("Foo".into())))
        );
        assert_eq!(bf("ULONG : 3"), Some(("ULONG".into(), None)));
        assert_eq!(bf("ULONG:3"), None);
        assert_eq!(bf("ULONG a : x"), None);
        assert_eq!(bf("ULONG a : 3 4"), None);
        assert_eq!(bf("1ULONG a : 3"), None);
        assert_eq!(bf("ULONG *a : 3"), Some(("ULONG *a".into(), None)));
    }

    #[test]
    fn newlines_are_normalised_like_python_text_mode() {
        assert_eq!(normalize_newlines("a\r\nb\rc\nd\r\r\ne"), "a\nb\nc\nd\n\ne");
        let out = extract_texts(
            &[normalize_newlines(
                "typedef struct _L { // c\r\n ULONG a;\r ULONG b;\r\n} L;\r\n",
            )],
            &[],
        );
        assert_eq!(get(&out, "L").size_32, 8);
    }

    #[test]
    fn splitlines_uses_python_separators() {
        assert_eq!(
            py_splitlines("a\nb\u{b}c\u{85}d\u{2028}e\n"),
            vec!["a", "b", "c", "d", "e"]
        );
        assert_eq!(py_splitlines(""), Vec::<&str>::new());
        assert_eq!(py_splitlines("a\n\nb"), vec!["a", "", "b"]);
    }

    fn scratch(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("phnt-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn extract_reads_headers_in_name_order_and_ignores_other_files() {
        let dir = scratch("dir");
        std::fs::write(
            dir.join("a_first.h"),
            "typedef ULONG MYLONG;\r\ntypedef struct _F { MYLONG v; } F;\r\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("b_second.h"),
            "typedef struct _G { MYLONG v; F f; } G;\n",
        )
        .unwrap();
        std::fs::write(dir.join("z.txt"), "typedef struct _T { ULONG a; } T;").unwrap();
        std::fs::write(dir.join(".hidden.h"), "typedef struct _H { ULONG a; } H;").unwrap();
        let base = dir.join("base.json");
        std::fs::write(
            &base,
            r#"[{"name": "MYPRIM", "size_32": 2, "size_64": 2, "is_pointer": false}]"#,
        )
        .unwrap();
        let out = extract(&dir, &base).unwrap();
        assert_eq!(names(&out), vec!["F", "G"]);
        assert_eq!(get(&out, "G").size_32, 8);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn extract_reports_bad_base_types_and_tolerates_a_missing_directory() {
        let dir = scratch("bad");
        let base = dir.join("base.json");
        std::fs::write(&base, "{}").unwrap();
        assert!(matches!(
            extract(&dir, &base),
            Err(PhntError::BaseTypes { .. })
        ));
        std::fs::write(&base, r#"[{"name": "X"}]"#).unwrap();
        assert!(matches!(
            extract(&dir, &base),
            Err(PhntError::BaseTypes { .. })
        ));
        assert!(matches!(
            extract(&dir, &dir.join("missing.json")),
            Err(PhntError::Io { .. })
        ));
        std::fs::write(&base, "[]").unwrap();
        // The script's glob over a directory that does not exist is empty.
        assert!(extract(&dir.join("nope"), &base).unwrap().is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn rendered_output_matches_python_json_dumps() {
        let out = run("typedef struct _A { UCHAR a; } A;");
        let text = crate::regen::struct_layout::render(&out);
        assert!(text.starts_with("[\n  {\n    \"name\": \"A\",\n    \"size_32\": 1,"));
        assert!(!text.ends_with('\n'));
    }

    #[test]
    fn deeply_nested_struct_is_skipped_without_stack_overflow() {
        let depth = MAX_LAYOUT_DEPTH + 16;
        let mut src = String::from("typedef struct _DEEP { ");
        for _ in 0..depth {
            src.push_str("struct { ");
        }
        src.push_str("UCHAR x; ");
        for _ in 0..depth {
            src.push_str("} s; ");
        }
        src.push_str("} DEEP;");
        let out = run(&src);
        assert!(
            out.iter().all(|entry| entry.name != "DEEP"),
            "struct nested past MAX_LAYOUT_DEPTH should be skipped"
        );
    }
}
