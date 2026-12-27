//! angr's WDK prototype JSON to `wdk_signatures.txt`.
//!
//! Port of `scripts/angr_wdk_extract_signatures.py`. Each
//! `procedures/definitions/wdk/*.json` names a library and gives every
//! function a `proto`: a Python `repr()` string that also contains raw JSON
//! `false`/`true`/`null`. The script rewrites those three words (anywhere in
//! the string, quoted or not) and runs `ast.literal_eval`; a proto that does
//! not parse is skipped. The parser below covers what `literal_eval` accepts
//! for these inputs: dicts, lists, tuples, strings with Python escapes,
//! numbers and `True`/`False`/`None`. Sets, bytes, complex numbers and
//! surrogate escapes are not supported and make the proto unparsable. A
//! truthy `label`/`name` that is not a string (Python would print its
//! `str()`) is treated as absent; the pinned input has none.
//!
//! The text output is then packed with `pack-text` (pipe-text, zlib).
//!
//! The header names `scripts/angr_wdk_extract_signatures.py` verbatim: it is
//! output bytes, kept identical to the Python script's for parity.

use std::collections::HashSet;
use std::path::Path;

use serde_json::Value;

use crate::fpk::FpkReader;

/// A Python literal value, as far as `type_to_str` and `extract_library` look.
#[derive(Debug, Clone, PartialEq)]
pub enum Py {
    None,
    Bool(bool),
    /// An int or float; only its truthiness is ever read.
    Num {
        truthy: bool,
    },
    Str(String),
    List(Vec<Py>),
    Tuple(Vec<Py>),
    /// Insertion order; a repeated key keeps the last value, as in a Python dict.
    Dict(Vec<(Py, Py)>),
}

impl Py {
    /// `dict.get(key)` for a string key.
    pub fn get(&self, key: &str) -> Option<&Py> {
        let Py::Dict(items) = self else { return None };
        items
            .iter()
            .rev()
            .find(|(k, _)| matches!(k, Py::Str(s) if s == key))
            .map(|(_, v)| v)
    }

    /// Python truthiness.
    pub fn truthy(&self) -> bool {
        match self {
            Py::None => false,
            Py::Bool(b) => *b,
            Py::Num { truthy } => *truthy,
            Py::Str(s) => !s.is_empty(),
            Py::List(v) | Py::Tuple(v) => !v.is_empty(),
            Py::Dict(v) => !v.is_empty(),
        }
    }

    fn items(&self) -> &[Py] {
        match self {
            Py::List(v) | Py::Tuple(v) => v,
            _ => &[],
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Py::Str(s) => Some(s),
            _ => None,
        }
    }
}

/// `\w` for Python `str` patterns.
fn is_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Python `str.isspace()` characters, as used by `strip()`.
fn is_py_space(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

/// `re.sub(r"\b(false|true|null)\b", ...)` over the whole string.
pub fn fix_literal(s: &str) -> String {
    const MAP: [(&str, &str); 3] = [("false", "False"), ("true", "True"), ("null", "None")];
    let mut out = String::with_capacity(s.len());
    let mut prev: Option<char> = None;
    let mut rest = s;
    while let Some(c) = rest.chars().next() {
        let hit = MAP.iter().find(|(word, _)| {
            rest.starts_with(word)
                && !prev.is_some_and(is_word)
                && !rest[word.len()..].chars().next().is_some_and(is_word)
        });
        if let Some((word, repl)) = hit {
            out.push_str(repl);
            prev = word.chars().last();
            rest = &rest[word.len()..];
        } else {
            out.push(c);
            prev = Some(c);
            rest = &rest[c.len_utf8()..];
        }
    }
    out
}

struct Parser<'a> {
    src: &'a str,
    pos: usize,
}

const MAX_DEPTH: usize = 200;

impl Parser<'_> {
    fn rest(&self) -> &str {
        &self.src[self.pos..]
    }

    fn peek(&self) -> Option<char> {
        self.rest().chars().next()
    }

    fn bump(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += c.len_utf8();
        Some(c)
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(' ' | '\t' | '\n' | '\r' | '\x0c')) {
            self.pos += 1;
        }
    }

    fn eat(&mut self, c: char) -> bool {
        if self.peek() == Some(c) {
            self.pos += c.len_utf8();
            true
        } else {
            false
        }
    }

    fn value(&mut self, depth: usize) -> Option<Py> {
        if depth > MAX_DEPTH {
            return None;
        }
        self.skip_ws();
        match self.peek()? {
            '{' => self.dict(depth),
            '[' => {
                self.pos += 1;
                let items = self.sequence(']', depth)?;
                Some(Py::List(items.0))
            }
            '(' => {
                self.pos += 1;
                let (items, comma) = self.sequence(')', depth)?;
                // `(x)` is just `x`; `(x,)` and `()` are tuples.
                if items.len() == 1 && !comma {
                    items.into_iter().next()
                } else {
                    Some(Py::Tuple(items))
                }
            }
            '\'' | '"' => self.strings(),
            c if c.is_ascii_alphabetic() || c == '_' => self.word(),
            c if c.is_ascii_digit() || c == '.' => self.number(),
            '-' | '+' => {
                self.pos += 1;
                self.skip_ws();
                match self.number()? {
                    Py::Num { truthy } => Some(Py::Num { truthy }),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    /// Items up to `close`; also whether a comma was seen.
    fn sequence(&mut self, close: char, depth: usize) -> Option<(Vec<Py>, bool)> {
        let mut items = Vec::new();
        let mut comma = false;
        loop {
            self.skip_ws();
            if self.eat(close) {
                return Some((items, comma));
            }
            items.push(self.value(depth + 1)?);
            self.skip_ws();
            if self.eat(',') {
                comma = true;
            } else if !self.eat(close) {
                return None;
            } else {
                return Some((items, comma));
            }
        }
    }

    fn dict(&mut self, depth: usize) -> Option<Py> {
        self.pos += 1;
        let mut items: Vec<(Py, Py)> = Vec::new();
        loop {
            self.skip_ws();
            if self.eat('}') {
                return Some(Py::Dict(items));
            }
            let key = self.value(depth + 1)?;
            self.skip_ws();
            if !self.eat(':') {
                return None;
            }
            let val = self.value(depth + 1)?;
            items.push((key, val));
            self.skip_ws();
            if !self.eat(',') {
                return if self.eat('}') {
                    Some(Py::Dict(items))
                } else {
                    None
                };
            }
        }
    }

    fn word(&mut self) -> Option<Py> {
        let start = self.pos;
        // A string prefix (`r'..'`, `u'..'`) is a word followed by a quote.
        while self
            .peek()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            self.pos += 1;
        }
        let word = &self.src[start..self.pos];
        if matches!(self.peek(), Some('\'' | '"')) {
            self.pos = start;
            return self.strings();
        }
        match word {
            "True" => Some(Py::Bool(true)),
            "False" => Some(Py::Bool(false)),
            "None" => Some(Py::None),
            _ => None,
        }
    }

    fn number(&mut self) -> Option<Py> {
        let start = self.pos;
        while let Some(c) = self.peek() {
            let exp_sign = matches!(c, '+' | '-')
                && self.src[start..self.pos].ends_with(['e', 'E'])
                && !self.src[start..self.pos].starts_with("0x")
                && !self.src[start..self.pos].starts_with("0X");
            if c.is_ascii_alphanumeric() || c == '_' || c == '.' || exp_sign {
                self.pos += c.len_utf8();
            } else {
                break;
            }
        }
        let tok = &self.src[start..self.pos];
        if tok.is_empty() || tok.starts_with('_') || tok.ends_with('_') || tok.contains("__") {
            return None;
        }
        let clean: String = tok.chars().filter(|&c| c != '_').collect();
        let lower = clean.to_ascii_lowercase();
        for (prefix, radix) in [("0x", 16), ("0o", 8), ("0b", 2)] {
            if let Some(digits) = lower.strip_prefix(prefix) {
                let value = u128::from_str_radix(digits, radix);
                return match value {
                    Ok(v) => Some(Py::Num { truthy: v != 0 }),
                    Err(_) if !digits.is_empty() && digits.chars().all(|c| c.is_digit(radix)) => {
                        Some(Py::Num { truthy: true })
                    }
                    Err(_) => None,
                };
            }
        }
        if lower.bytes().all(|b| b.is_ascii_digit()) {
            // A decimal int: leading zeros are a SyntaxError unless all zero.
            let nonzero = lower.bytes().any(|b| b != b'0');
            if lower.len() > 1 && lower.starts_with('0') && nonzero {
                return None;
            }
            return Some(Py::Num { truthy: nonzero });
        }
        if lower.bytes().any(|b| b.is_ascii_alphabetic() && b != b'e') {
            return None;
        }
        let f: f64 = lower.parse().ok()?;
        Some(Py::Num { truthy: f != 0.0 })
    }

    /// One or more adjacent string literals, concatenated.
    fn strings(&mut self) -> Option<Py> {
        let mut out = String::new();
        loop {
            out.push_str(&self.string()?);
            self.skip_ws();
            match self.peek() {
                Some('\'' | '"') => {}
                Some(c) if matches!(c, 'r' | 'R' | 'u' | 'U') => {
                    let after = self.rest()[1..].chars().next();
                    if !matches!(after, Some('\'' | '"')) {
                        return Some(Py::Str(out));
                    }
                }
                _ => return Some(Py::Str(out)),
            }
        }
    }

    fn string(&mut self) -> Option<String> {
        let mut raw = false;
        loop {
            match self.peek()? {
                'r' | 'R' => raw = true,
                'u' | 'U' => {}
                _ => break,
            }
            self.pos += 1;
        }
        let quote = self.bump().filter(|c| matches!(c, '\'' | '"'))?;
        let triple = self
            .rest()
            .starts_with(quote.to_string().repeat(2).as_str());
        if triple {
            self.pos += 2;
        }
        let mut out = String::new();
        loop {
            let c = self.bump()?;
            if c == quote {
                if !triple {
                    return Some(out);
                }
                if self
                    .rest()
                    .starts_with(quote.to_string().repeat(2).as_str())
                {
                    self.pos += 2;
                    return Some(out);
                }
                out.push(c);
            } else if c == '\n' && !triple {
                return None;
            } else if c == '\\' {
                if raw {
                    out.push('\\');
                    out.push(self.bump()?);
                } else {
                    self.escape(&mut out)?;
                }
            } else {
                out.push(c);
            }
        }
    }

    fn hex(&mut self, digits: usize) -> Option<u32> {
        let value = {
            let text = self.rest().get(..digits)?;
            if !text.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            u32::from_str_radix(text, 16).ok()?
        };
        self.pos += digits;
        Some(value)
    }

    fn escape(&mut self, out: &mut String) -> Option<()> {
        let c = self.bump()?;
        match c {
            '\n' => {}
            '\\' | '\'' | '"' => out.push(c),
            'a' => out.push('\x07'),
            'b' => out.push('\x08'),
            'f' => out.push('\x0c'),
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            'v' => out.push('\x0b'),
            '0'..='7' => {
                let mut v = c.to_digit(8)?;
                for _ in 0..2 {
                    match self.peek().and_then(|d| d.to_digit(8)) {
                        Some(d) => {
                            v = v * 8 + d;
                            self.pos += 1;
                        }
                        None => break,
                    }
                }
                out.push(char::from_u32(v)?);
            }
            'x' => out.push(char::from_u32(self.hex(2)?)?),
            'u' => out.push(char::from_u32(self.hex(4)?)?),
            'U' => out.push(char::from_u32(self.hex(8)?)?),
            // `\N{...}` needs the Unicode name table.
            'N' => return None,
            // Any other escape keeps its backslash.
            other => {
                out.push('\\');
                out.push(other);
            }
        }
        Some(())
    }
}

/// `ast.literal_eval(s)`; `None` where it would raise.
pub fn parse_literal(s: &str) -> Option<Py> {
    let mut p = Parser {
        // literal_eval strips leading spaces and tabs.
        src: s.trim_start_matches([' ', '\t']),
        pos: 0,
    };
    let v = p.value(0)?;
    p.skip_ws();
    p.rest().is_empty().then_some(v)
}

/// `_NAME_RE.match(s)` for `^[A-Za-z_][A-Za-z0-9_]*$`; `$` also matches
/// before one trailing newline.
fn is_name(s: &str) -> bool {
    let body = s.strip_suffix('\n').unwrap_or(s);
    let mut chars = body.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// `t.get("label") or default`, for a string label.
fn label_or(t: &Py, default: impl FnOnce() -> String) -> String {
    match t.get("label") {
        Some(Py::Str(s)) if !s.is_empty() => s.clone(),
        _ => default(),
    }
}

fn signed_default(t: &Py, unsigned: &str, signed: &str) -> String {
    let unsigned_flag = matches!(t.get("signed"), Some(Py::Bool(false)));
    label_or(t, || {
        (if unsigned_flag { unsigned } else { signed }).to_owned()
    })
}

/// `type_to_str`: a prototype type node as C-like text.
pub fn type_to_str(t: Option<&Py>, depth: usize) -> String {
    let Some(t @ Py::Dict(_)) = t else {
        return "void".to_owned();
    };
    if depth > 12 {
        return "void".to_owned();
    }
    let Some(Py::Str(tag)) = t.get("_t") else {
        return "void".to_owned();
    };
    match tag.as_str() {
        "ptr" => format!("{} *", type_to_str(t.get("pts_to"), depth + 1)),
        "_ref" => {
            if let Some(name) = t.get("name").and_then(Py::as_str)
                && !name.is_empty()
                && is_name(name)
            {
                return name.to_owned();
            }
            match t.get("ot") {
                Some(ot) if ot.truthy() => {
                    let synthetic = Py::Dict(vec![(Py::Str("_t".to_owned()), ot.clone())]);
                    type_to_str(Some(&synthetic), depth + 1)
                }
                _ => "void".to_owned(),
            }
        }
        "int" => signed_default(t, "unsigned int", "int"),
        "char" => signed_default(t, "unsigned char", "char"),
        "short" => signed_default(t, "unsigned short", "short"),
        "llong" => signed_default(t, "unsigned long long", "long long"),
        "union" => match t.get("name").and_then(Py::as_str) {
            Some(name) if !name.is_empty() && name != "<anon>" && is_name(name) => name.to_owned(),
            _ => "ULONG".to_owned(),
        },
        // "bot" and anything unknown.
        _ => "void".to_owned(),
    }
}

/// One library's `(name, line)` entries, in the order the entries are visited
/// (`serde_json` maps are key-sorted, not in file order; the caller sorts, so
/// the output does not depend on it).
pub fn extract_library(json_text: &str) -> Result<Vec<(String, String)>, String> {
    let data: Value = serde_json::from_str(json_text).map_err(|e| e.to_string())?;
    let mut results = Vec::new();
    let Some(Value::Object(functions)) = data.get("functions") else {
        return Ok(results);
    };
    for (name, entry) in functions {
        if !is_name(name) {
            continue;
        }
        let Some(proto_str) = entry.get("proto").and_then(Value::as_str) else {
            return Err(format!("{name}: no \"proto\" string"));
        };
        let Some(proto) = parse_literal(&fix_literal(proto_str)) else {
            continue;
        };
        if !matches!(proto, Py::Dict(_)) || proto.get("_t").and_then(Py::as_str) != Some("func") {
            continue;
        }
        let ret_type = type_to_str(proto.get("returnty"), 0);
        let args = proto.get("args").map_or(&[][..], Py::items);
        let arg_names = proto.get("arg_names").map_or(&[][..], Py::items);
        if args.is_empty() {
            results.push((name.clone(), format!("{name}|{ret_type}|void")));
            continue;
        }
        let mut params = Vec::with_capacity(args.len());
        let mut seen: HashSet<String> = HashSet::new();
        for (i, arg) in args.iter().enumerate() {
            let raw = arg_names
                .get(i)
                .filter(|n| n.truthy())
                .and_then(Py::as_str)
                .map_or_else(|| format!("arg{i}"), str::to_owned);
            let mut pname: String = raw
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '_' {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();
            if !pname.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') {
                pname = format!("a_{pname}");
            }
            while seen.contains(&pname) {
                pname.push('_');
            }
            seen.insert(pname.clone());
            params.push(format!("{pname}:{}", type_to_str(Some(arg), 0)));
        }
        results.push((
            name.clone(),
            format!("{name}|{ret_type}|{}", params.join(",")),
        ));
    }
    Ok(results)
}

/// `load_existing_names` over one file's text: strip each line, drop blank
/// and `#` lines, and keep the stripped text before the first `|`.
pub fn skip_names_from_text(text: &str) -> HashSet<String> {
    let mut names = HashSet::new();
    for line in text.replace("\r\n", "\n").split(['\n', '\r']) {
        let line = line.trim_matches(is_py_space);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let name = line
            .split('|')
            .next()
            .unwrap_or(line)
            .trim_matches(is_py_space);
        if !name.is_empty() {
            names.insert(name.to_owned());
        }
    }
    names
}

/// A skip file's bytes: an `FPK1` pack (its records are the lines) or text.
pub fn skip_names_from_bytes(bytes: &[u8]) -> Result<HashSet<String>, String> {
    if bytes.starts_with(b"FPK1") {
        let reader = FpkReader::from_bytes(bytes.to_vec()).map_err(|e| e.to_string())?;
        let records = reader.read_all().map_err(|e| e.to_string())?;
        return Ok(skip_names_from_text(&records.join("\n")));
    }
    let text = std::str::from_utf8(bytes).map_err(|e| e.to_string())?;
    Ok(skip_names_from_text(text))
}

/// Names from every skip file that exists; a missing file is ignored.
pub fn load_skip_names(paths: &[impl AsRef<Path>]) -> Result<HashSet<String>, String> {
    let mut names = HashSet::new();
    for path in paths {
        let path = path.as_ref();
        if !path.exists() {
            continue;
        }
        let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        names
            .extend(skip_names_from_bytes(&bytes).map_err(|e| format!("{}: {e}", path.display()))?);
    }
    Ok(names)
}

/// The finished text and its counts.
#[derive(Debug)]
pub struct Rendered {
    pub text: String,
    pub total: usize,
    pub libraries: usize,
}

/// Merge libraries given as `(file stem, JSON text)`, in the order the files
/// sort by name, into the output text. A name is kept in the first library
/// that has it and never when `skip` has it.
pub fn render(libraries: &[(String, String)], skip: &HashSet<String>) -> Result<Rendered, String> {
    let mut by_library: Vec<(String, Vec<(String, String)>)> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for (lib, json) in libraries {
        let mut kept = Vec::new();
        for (name, line) in extract_library(json).map_err(|e| format!("{lib}: {e}"))? {
            if skip.contains(&name) || seen.contains(&name) {
                continue;
            }
            seen.insert(name.clone());
            kept.push((name, line));
        }
        if !kept.is_empty() {
            kept.sort();
            by_library.push((lib.clone(), kept));
        }
    }
    by_library.sort_by(|a, b| a.0.cmp(&b.0));

    let mut lines: Vec<String> = vec![
        "# Windows Driver Kit (WDK) kernel-mode API signatures".to_owned(),
        "# Source: angr's vendored procedures/definitions/wdk/*.json (extracted via scripts/angr_wdk_extract_signatures.py)".to_owned(),
        "# Format: name|return_type|param_name:type,...  (void = no params)".to_owned(),
        "# Arity is authoritative; type names are informational only.".to_owned(),
        String::new(),
    ];
    let mut total = 0;
    for (lib, entries) in &by_library {
        lines.push(format!(
            "# ── {lib} ({}) ─────────────────────────────────────────",
            entries.len()
        ));
        for (_name, line) in entries {
            lines.push(line.clone());
            total += 1;
        }
        lines.push(String::new());
    }
    let joined = lines.join("\n");
    let text = format!("{}\n", joined.trim_end_matches(is_py_space));
    Ok(Rendered {
        text,
        total,
        libraries: by_library.len(),
    })
}

/// Read every `*.json` directly in `dir` (Python `glob`: not dot files) in
/// file-name order and render them.
pub fn render_dir(dir: &Path, skip: &HashSet<String>) -> Result<Rendered, String> {
    let mut files: Vec<String> = Vec::new();
    for entry in std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))? {
        let entry = entry.map_err(|e| format!("{}: {e}", dir.display()))?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|n| format!("non-UTF-8 file name {n:?}"))?;
        if name.ends_with(".json") && !name.starts_with('.') {
            files.push(name);
        }
    }
    files.sort();
    let mut libraries = Vec::with_capacity(files.len());
    for name in files {
        let path = dir.join(&name);
        let text =
            std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let stem = name.strip_suffix(".json").unwrap_or(&name).to_owned();
        libraries.push((stem, text));
    }
    render(&libraries, skip)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dict_proto(args: &str, ret: &str, names: &str) -> String {
        format!("{{'_t': 'func', 'args': [{args}], 'returnty': {ret}, 'arg_names': [{names}]}}")
    }

    fn lib_json(functions: &[(&str, &str)]) -> String {
        let body: Vec<String> = functions
            .iter()
            .map(|(n, p)| {
                format!(
                    "\"{n}\": {{\"proto\": {}}}",
                    serde_json::to_string(p).unwrap()
                )
            })
            .collect();
        format!("{{\"functions\": {{{}}}}}", body.join(","))
    }

    #[test]
    fn fix_literal_rewrites_bare_words_even_inside_strings() {
        assert_eq!(
            fix_literal("{'a': false, 'b': true, 'c': null}"),
            "{'a': False, 'b': True, 'c': None}"
        );
        // Inside a quoted string too, and only on word boundaries.
        assert_eq!(fix_literal("'null'"), "'None'");
        assert_eq!(
            fix_literal("nullable truer _false false_"),
            "nullable truer _false false_"
        );
    }

    #[test]
    fn literal_parser_reads_python_values() {
        let v = parse_literal("{'a': [1, -2, 3.5, (4,)], \"b\": 'x\\ty', 'c': None, 'd': True}")
            .unwrap();
        assert!(matches!(v.get("c"), Some(Py::None)));
        assert!(matches!(v.get("d"), Some(Py::Bool(true))));
        assert!(matches!(v.get("b"), Some(Py::Str(s)) if s == "x\ty"));
        let Some(Py::List(items)) = v.get("a") else {
            panic!("list")
        };
        assert_eq!(items.len(), 4);
        assert!(matches!(&items[3], Py::Tuple(t) if t.len() == 1));
    }

    #[test]
    fn literal_parser_rejects_what_literal_eval_rejects() {
        for bad in [
            "{'a': }",
            "{'a': 1",
            "foo",
            "{'a': 'x",
            "{'a': 1} x",
            "",
            "{'a': 007}",
        ] {
            assert!(parse_literal(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn string_escapes_and_adjacent_literals() {
        let v = parse_literal("['\\x41\\u00e9\\101', 'a' \"b\", r'\\n']").unwrap();
        let Py::List(items) = v else { panic!() };
        assert!(matches!(&items[0], Py::Str(s) if s == "A\u{e9}A"));
        assert!(matches!(&items[1], Py::Str(s) if s == "ab"));
        assert!(matches!(&items[2], Py::Str(s) if s == "\\n"));
    }

    #[test]
    fn name_regex_dollar_allows_one_trailing_newline() {
        assert!(is_name("abc_1"));
        assert!(is_name("abc\n"));
        assert!(!is_name("abc\n\n"));
        assert!(!is_name("1abc"));
        assert!(!is_name(""));
        assert!(!is_name("\n"));
        assert!(!is_name("a b"));
    }

    fn ty(src: &str) -> String {
        type_to_str(parse_literal(src).as_ref(), 0)
    }

    #[test]
    fn types_render_like_the_script() {
        assert_eq!(
            ty("{'_t': 'ptr', 'pts_to': {'_t': 'ptr', 'pts_to': {'_t': 'bot'}}}"),
            "void * *"
        );
        assert_eq!(
            ty("{'_t': '_ref', 'name': 'NTSTATUS', 'ot': 'int'}"),
            "NTSTATUS"
        );
        // A name that is not an identifier falls back to the `ot` tag.
        assert_eq!(ty("{'_t': '_ref', 'name': 'a b', 'ot': 'char'}"), "char");
        assert_eq!(ty("{'_t': '_ref', 'name': 'a b', 'ot': 'short'}"), "short");
        assert_eq!(ty("{'_t': '_ref', 'name': '', 'ot': ''}"), "void");
        assert_eq!(ty("{'_t': 'int', 'signed': False}"), "unsigned int");
        assert_eq!(ty("{'_t': 'int'}"), "int");
        assert_eq!(
            ty("{'_t': 'int', 'signed': False, 'label': 'UInt32'}"),
            "UInt32"
        );
        assert_eq!(ty("{'_t': 'int', 'label': ''}"), "int");
        assert_eq!(ty("{'_t': 'llong', 'signed': False}"), "unsigned long long");
        assert_eq!(ty("{'_t': 'char', 'signed': False}"), "unsigned char");
        assert_eq!(ty("{'_t': 'short', 'signed': False}"), "unsigned short");
        assert_eq!(ty("{'_t': 'union', 'name': 'U'}"), "U");
        assert_eq!(ty("{'_t': 'union', 'name': '<anon>'}"), "ULONG");
        assert_eq!(ty("{'_t': 'union'}"), "ULONG");
        assert_eq!(ty("{'_t': 'weird'}"), "void");
        assert_eq!(ty("'not a dict'"), "void");
    }

    #[test]
    fn type_depth_limit_is_twelve() {
        // depth 0 is the outermost pointer; a pointer at depth 13 is "void".
        let mut src = String::from("{'_t': 'int'}");
        for _ in 0..13 {
            src = format!("{{'_t': 'ptr', 'pts_to': {src}}}");
        }
        // 13 pointers wrap the int; the int sits at depth 13 > 12.
        assert_eq!(ty(&src), format!("void{}", " *".repeat(13)));
        let mut src = String::from("{'_t': 'int'}");
        for _ in 0..12 {
            src = format!("{{'_t': 'ptr', 'pts_to': {src}}}");
        }
        assert_eq!(ty(&src), format!("int{}", " *".repeat(12)));
    }

    #[test]
    fn extracts_parameters_with_sanitized_unique_names() {
        let int = "{'_t': 'int'}";
        let proto = dict_proto(
            &format!("{int}, {int}, {int}, {int}, {int}, {int}"),
            "{'_t': 'bot'}",
            "'x', 'x', '1st', 'a-b', '', 'x'",
        );
        let json = lib_json(&[("Fn", &proto)]);
        let got = extract_library(&json).unwrap();
        assert_eq!(
            got,
            vec![(
                "Fn".to_owned(),
                "Fn|void|x:int,x_:int,a_1st:int,a_b:int,arg4:int,x__:int".to_owned()
            )]
        );
    }

    #[test]
    fn missing_arg_names_use_positional_fallback_and_no_args_is_void() {
        let int = "{'_t': 'int'}";
        let two =
            "{'_t': 'func', 'args': [{'_t': 'int'}, {'_t': 'int'}], 'returnty': {'_t': 'int'}}";
        let none = format!("{{'_t': 'func', 'args': [], 'returnty': {int}}}");
        let got = extract_library(&lib_json(&[("Two", two), ("None", &none)])).unwrap();
        assert!(got.contains(&("Two".to_owned(), "Two|int|arg0:int,arg1:int".to_owned())));
        assert!(got.contains(&("None".to_owned(), "None|int|void".to_owned())));
    }

    #[test]
    fn bad_names_and_bad_protos_are_skipped() {
        let ok = "{'_t': 'func', 'args': [], 'returnty': {'_t': 'bot'}}";
        let json = lib_json(&[
            ("Good", ok),
            ("bad-name", ok),
            ("Garbled", "{'_t': 'func', "),
            ("NotFunc", "{'_t': 'int'}"),
            ("NotDict", "[1, 2]"),
        ]);
        let got = extract_library(&json).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].0, "Good");
    }

    #[test]
    fn json_booleans_in_proto_are_fixed_before_parsing() {
        let proto = "{'_t': 'func', 'args': [{'_t': 'int', 'signed': false}], 'returnty': null}";
        let got = extract_library(&lib_json(&[("F", proto)])).unwrap();
        assert_eq!(got[0].1, "F|void|arg0:unsigned int");
    }

    #[test]
    fn skip_names_from_text_follow_the_script() {
        let text = "# c\n\n  Foo | x\r\nBar|y\rBaz\n   \n#Qux|z\n |q\n";
        let names = skip_names_from_text(text);
        let mut got: Vec<_> = names.iter().map(String::as_str).collect();
        got.sort();
        assert_eq!(got, ["Bar", "Baz", "Foo"]);
    }

    #[test]
    fn skip_names_from_pack_take_the_first_field() {
        let image = crate::regen::text_pack::pack_text(
            "Alpha|int|void\nBeta|int|void\n",
            crate::regen::text_pack::KIND_PIPE_TEXT,
        );
        let names = skip_names_from_bytes(&image).unwrap();
        assert!(names.contains("Alpha") && names.contains("Beta") && names.len() == 2);
        // Text that is not a pack goes through the text path.
        assert!(
            skip_names_from_bytes(b"Gamma|x\n")
                .unwrap()
                .contains("Gamma")
        );
    }

    #[test]
    fn libraries_are_sorted_deduped_across_files_and_skip_applied() {
        let ok = "{'_t': 'func', 'args': [], 'returnty': {'_t': 'bot'}}";
        let a = lib_json(&[("Zeta", ok), ("Alpha", ok), ("Shared", ok), ("Skipped", ok)]);
        let b = lib_json(&[("Shared", ok), ("Beta", ok)]);
        let empty = lib_json(&[("Skipped", ok)]);
        let skip: std::collections::HashSet<String> = ["Skipped".to_owned()].into();
        let out = render(
            &[
                ("a".to_owned(), a),
                ("b".to_owned(), b),
                ("c".to_owned(), empty),
            ],
            &skip,
        )
        .unwrap();
        // `a` comes first, so it keeps `Shared`; `c` has nothing left and is omitted.
        assert_eq!(out.libraries, 2);
        assert_eq!(out.total, 4);
        let body: Vec<&str> = out.text.lines().skip(5).collect();
        assert!(body[0].starts_with("# ── a (3) "));
        assert_eq!(body[1], "Alpha|void|void");
        assert_eq!(body[2], "Shared|void|void");
        assert_eq!(body[3], "Zeta|void|void");
        assert_eq!(body[4], "");
        assert!(body[5].starts_with("# ── b (1) "));
        assert_eq!(body[6], "Beta|void|void");
        assert!(out.text.ends_with("Beta|void|void\n"));
        assert!(
            out.text
                .starts_with("# Windows Driver Kit (WDK) kernel-mode API signatures\n")
        );
    }

    #[test]
    fn no_libraries_still_gives_the_header() {
        let out = render(&[], &Default::default()).unwrap();
        assert_eq!(out.total, 0);
        assert!(
            out.text
                .ends_with("# Arity is authoritative; type names are informational only.\n")
        );
    }

    #[test]
    fn render_dir_reads_json_in_name_order_and_ignores_the_rest() {
        let ok = "{'_t': 'func', 'args': [], 'returnty': {'_t': 'bot'}}";
        let dir = std::env::temp_dir().join(format!("wdk-render-dir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("b.json"), lib_json(&[("Dup", ok), ("OnlyB", ok)])).unwrap();
        std::fs::write(dir.join("a.json"), lib_json(&[("Dup", ok)])).unwrap();
        std::fs::write(dir.join(".hidden.json"), lib_json(&[("Hidden", ok)])).unwrap();
        std::fs::write(dir.join("notes.txt"), "Nope").unwrap();
        let out = render_dir(&dir, &HashSet::new()).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(out.text.contains("# ── a (1) "));
        assert!(out.text.contains("# ── b (1) "));
        assert!(!out.text.contains("Hidden") && !out.text.contains("Nope"));
        assert_eq!(out.total, 2);
    }

    #[test]
    fn load_skip_names_ignores_missing_files() {
        let missing = std::env::temp_dir().join("wdk-no-such-skip-file.txt");
        assert!(load_skip_names(&[missing]).unwrap().is_empty());
    }

    #[test]
    fn triple_quoted_strings_parse_embedded_quotes_and_newlines() {
        assert_eq!(parse_literal("'''a'b'''"), Some(Py::Str("a'b".into())));
        assert_eq!(
            parse_literal("{'a': '''x\ny'''}"),
            Some(Py::Dict(vec![(
                Py::Str("a".into()),
                Py::Str("x\ny".into()),
            )]))
        );
    }
}
