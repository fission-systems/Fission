//! A strict TOML reader for repository configuration (`.cargo/config.toml`).
//!
//! It covers TOML 1.0 except date-times, which are rejected as unsupported
//! rather than misread. Everything else that is malformed fails: duplicate
//! keys, redefined tables, bad escapes, trailing text, unterminated values.

use std::collections::{BTreeMap, BTreeSet};

const MAX_DEPTH: usize = 64;

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Str(String),
    Int(i64),
    Float(f64),
    Bool(bool),
    Array(Vec<Value>),
    Table(Table),
}

/// How a table came to exist, which decides what may still be added to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// Created on the way to a deeper header; a header may still define it.
    Implicit,
    /// Defined by a `[header]` (or the document root).
    Header,
    /// Created by a dotted key such as `a.b = 1`.
    Dotted,
    /// An inline table, which is complete where it is written.
    Closed,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Table {
    entries: BTreeMap<String, Value>,
    kind: Kind,
    /// Keys holding `[[x]]` element lists, which headers may extend; plain
    /// arrays may not be.
    appendable: BTreeSet<String>,
}

impl Table {
    fn new(kind: Kind) -> Self {
        Self {
            entries: BTreeMap::new(),
            kind,
            appendable: BTreeSet::new(),
        }
    }

    pub fn get(&self, key: &str) -> Option<&Value> {
        self.entries.get(key)
    }
}

impl Value {
    pub fn as_table(&self) -> Option<&Table> {
        match self {
            Value::Table(table) => Some(table),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Value::Array(values) => Some(values),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(text) => Some(text),
            _ => None,
        }
    }
}

pub fn parse(source: &str) -> Result<Table, String> {
    if let Some(at) = source
        .find('\r')
        .filter(|at| !source[at + 1..].starts_with('\n'))
    {
        return Err(format!("bare carriage return at byte {at}"));
    }
    let text = source
        .strip_prefix('\u{feff}')
        .unwrap_or(source)
        .replace("\r\n", "\n");
    Reader {
        text: &text,
        pos: 0,
    }
    .document()
}

struct Reader<'a> {
    text: &'a str,
    pos: usize,
}

type Path = Vec<String>;

impl Reader<'_> {
    fn line(&self) -> usize {
        self.text[..self.pos].matches('\n').count() + 1
    }

    fn error<T>(&self, message: &str) -> Result<T, String> {
        Err(format!("line {}: {message}", self.line()))
    }

    fn peek(&self) -> Option<char> {
        self.text[self.pos..].chars().next()
    }

    fn starts_with(&self, prefix: &str) -> bool {
        self.text[self.pos..].starts_with(prefix)
    }

    fn bump(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += c.len_utf8();
        Some(c)
    }

    fn blanks(&mut self) {
        while matches!(self.peek(), Some(' ' | '\t')) {
            self.pos += 1;
        }
    }

    fn comment(&mut self) -> Result<(), String> {
        if self.peek() != Some('#') {
            return Ok(());
        }
        while self.peek().is_some_and(|c| c != '\n') {
            let c = self.bump().unwrap_or_default();
            if c.is_control() && c != '\t' {
                return self.error("control character in a comment");
            }
        }
        Ok(())
    }

    /// Blanks, comments and line breaks (the gaps inside arrays and between
    /// statements).
    fn gap(&mut self) -> Result<(), String> {
        loop {
            self.blanks();
            self.comment()?;
            if self.peek() != Some('\n') {
                return Ok(());
            }
            self.pos += 1;
        }
    }

    /// The end of a statement: a comment, then a line break or the end.
    fn end_of_statement(&mut self) -> Result<(), String> {
        self.blanks();
        self.comment()?;
        match self.peek() {
            None => Ok(()),
            Some('\n') => {
                self.pos += 1;
                Ok(())
            }
            Some(_) => self.error("unexpected text after a statement"),
        }
    }

    fn document(&mut self) -> Result<Table, String> {
        let mut root = Table::new(Kind::Header);
        let mut current: Path = Vec::new();
        loop {
            self.gap()?;
            match self.peek() {
                None => return Ok(root),
                Some('[') => current = self.header(&mut root)?,
                Some(_) => self.assignment(&mut root, &current)?,
            }
            self.end_of_statement()?;
        }
    }

    fn header(&mut self, root: &mut Table) -> Result<Path, String> {
        let array = self.starts_with("[[");
        self.pos += if array { 2 } else { 1 };
        self.blanks();
        let path = self.key_path()?;
        self.blanks();
        self.expect_text(if array { "]]" } else { "]" })?;
        let (last, parents) = path.split_last().ok_or("empty table header")?;
        let parent = self.walk(root, parents, Kind::Implicit)?;
        match (array, parent.entries.get_mut(last)) {
            (false, None) => {
                parent
                    .entries
                    .insert(last.clone(), Value::Table(Table::new(Kind::Header)));
            }
            (false, Some(Value::Table(table))) if table.kind == Kind::Implicit => {
                table.kind = Kind::Header
            }
            (true, None) => {
                parent.appendable.insert(last.clone());
                parent.entries.insert(
                    last.clone(),
                    Value::Array(vec![Value::Table(Table::new(Kind::Header))]),
                );
            }
            (true, Some(Value::Array(items))) if parent.appendable.contains(last) => {
                items.push(Value::Table(Table::new(Kind::Header)));
            }
            _ => return self.error(&format!("`{}` is already defined", path.join("."))),
        }
        Ok(path)
    }

    fn expect_text(&mut self, text: &str) -> Result<(), String> {
        if !self.starts_with(text) {
            return self.error(&format!("expected {text:?}"));
        }
        self.pos += text.len();
        Ok(())
    }

    /// The table a path names, creating missing parents as `kind`. Passing
    /// through an array of tables selects its last element.
    fn walk<'t>(
        &self,
        start: &'t mut Table,
        path: &[String],
        kind: Kind,
    ) -> Result<&'t mut Table, String> {
        let mut table = start;
        for key in path {
            if !table.entries.contains_key(key) {
                table
                    .entries
                    .insert(key.clone(), Value::Table(Table::new(kind)));
            }
            let appendable = table.appendable.contains(key);
            table = match table.entries.get_mut(key) {
                Some(Value::Table(next)) if enterable(next.kind, kind) => next,
                Some(Value::Array(items)) if appendable && kind == Kind::Implicit => {
                    match items.last_mut() {
                        Some(Value::Table(next)) => next,
                        _ => return self.error(&format!("`{key}` is not a table")),
                    }
                }
                _ => return self.error(&format!("`{key}` is already defined")),
            };
        }
        Ok(table)
    }

    fn assignment(&mut self, root: &mut Table, current: &[String]) -> Result<(), String> {
        let keys = self.key_path()?;
        self.blanks();
        self.expect_text("=")?;
        self.blanks();
        let value = self.value(0)?;
        let table = self.walk(root, current, Kind::Implicit)?;
        self.insert(table, &keys, value)
    }

    /// `a.b.c = value` below `table`.
    fn insert(&self, table: &mut Table, keys: &[String], value: Value) -> Result<(), String> {
        let (last, parents) = keys.split_last().ok_or("empty key")?;
        let target = self.walk(table, parents, Kind::Dotted)?;
        if target.entries.contains_key(last) {
            return self.error(&format!("duplicate key `{last}`"));
        }
        target.entries.insert(last.clone(), value);
        Ok(())
    }

    fn key_path(&mut self) -> Result<Path, String> {
        let mut path = vec![self.key()?];
        loop {
            self.blanks();
            if self.peek() != Some('.') {
                return Ok(path);
            }
            self.pos += 1;
            self.blanks();
            path.push(self.key()?);
        }
    }

    fn key(&mut self) -> Result<String, String> {
        match self.peek() {
            Some('"') => self.basic_string(),
            Some('\'') => self.literal_string(),
            Some(c) if is_bare(c) => {
                let start = self.pos;
                while self.peek().is_some_and(is_bare) {
                    self.pos += 1;
                }
                Ok(self.text[start..self.pos].to_string())
            }
            _ => self.error("expected a key"),
        }
    }

    fn value(&mut self, depth: usize) -> Result<Value, String> {
        if depth > MAX_DEPTH {
            return self.error("values nest too deeply");
        }
        match self.peek() {
            Some('"') if self.starts_with("\"\"\"") => self.multiline_basic().map(Value::Str),
            Some('"') => self.basic_string().map(Value::Str),
            Some('\'') if self.starts_with("'''") => self.multiline_literal().map(Value::Str),
            Some('\'') => self.literal_string().map(Value::Str),
            Some('[') => self.array(depth),
            Some('{') => self.inline_table(depth),
            Some(_) => self.scalar(),
            None => self.error("expected a value"),
        }
    }

    fn array(&mut self, depth: usize) -> Result<Value, String> {
        self.pos += 1;
        let mut items = Vec::new();
        loop {
            self.gap()?;
            if self.peek() == Some(']') {
                self.pos += 1;
                return Ok(Value::Array(items));
            }
            items.push(self.value(depth + 1)?);
            self.gap()?;
            match self.bump() {
                Some(',') => {}
                Some(']') => return Ok(Value::Array(items)),
                _ => return self.error("expected `,` or `]` in an array"),
            }
        }
    }

    fn inline_table(&mut self, depth: usize) -> Result<Value, String> {
        self.pos += 1;
        let mut table = Table::new(Kind::Closed);
        self.blanks();
        if self.peek() == Some('}') {
            self.pos += 1;
            return Ok(Value::Table(table));
        }
        loop {
            self.blanks();
            let keys = self.key_path()?;
            self.blanks();
            self.expect_text("=")?;
            self.blanks();
            let value = self.value(depth + 1)?;
            self.insert(&mut table, &keys, value)?;
            self.blanks();
            match self.bump() {
                Some(',') => {}
                Some('}') => return Ok(Value::Table(table)),
                _ => return self.error("expected `,` or `}` in an inline table"),
            }
        }
    }

    fn basic_string(&mut self) -> Result<String, String> {
        self.pos += 1;
        let mut out = String::new();
        loop {
            match self.bump() {
                Some('"') => return Ok(out),
                Some('\\') => out.push(self.escape()?),
                Some(c) if c == '\n' || (c.is_control() && c != '\t') => {
                    return self.error("control character in a string");
                }
                Some(c) => out.push(c),
                None => return self.error("unterminated string"),
            }
        }
    }

    fn literal_string(&mut self) -> Result<String, String> {
        self.pos += 1;
        let Some(end) = self.text[self.pos..].find('\'') else {
            return self.error("unterminated string");
        };
        let body = &self.text[self.pos..self.pos + end];
        if body
            .chars()
            .any(|c| c == '\n' || (c.is_control() && c != '\t'))
        {
            return self.error("control character in a string");
        }
        self.pos += end + 1;
        Ok(body.to_string())
    }

    fn escape(&mut self) -> Result<char, String> {
        let digits = match self.bump() {
            Some('b') => return Ok('\u{8}'),
            Some('t') => return Ok('\t'),
            Some('n') => return Ok('\n'),
            Some('f') => return Ok('\u{c}'),
            Some('r') => return Ok('\r'),
            Some('"') => return Ok('"'),
            Some('\\') => return Ok('\\'),
            Some('u') => 4,
            Some('U') => 8,
            _ => return self.error("invalid escape sequence"),
        };
        let hex = self
            .text
            .get(self.pos..self.pos + digits)
            .unwrap_or_default();
        if hex.len() != digits || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return self.error("invalid unicode escape");
        }
        self.pos += digits;
        let code = u32::from_str_radix(hex, 16).unwrap_or(u32::MAX);
        char::from_u32(code).map_or_else(|| self.error("escape is not a Unicode scalar value"), Ok)
    }

    fn multiline_basic(&mut self) -> Result<String, String> {
        self.pos += 3;
        if self.peek() == Some('\n') {
            self.pos += 1;
        }
        let mut out = String::new();
        loop {
            if self.starts_with("\"\"\"") {
                return self.close_multiline(&mut out, '"');
            }
            match self.bump() {
                Some('\\') => self.multiline_escape(&mut out)?,
                Some(c) if c.is_control() && c != '\t' && c != '\n' => {
                    return self.error("control character in a string");
                }
                Some(c) => out.push(c),
                None => return self.error("unterminated string"),
            }
        }
    }

    /// A backslash inside a multi-line string: an escape, or a line-ending
    /// backslash that drops the whitespace after it.
    fn multiline_escape(&mut self, out: &mut String) -> Result<(), String> {
        let rest = &self.text[self.pos..];
        let trimmed = rest.trim_start_matches([' ', '\t']);
        if trimmed.starts_with('\n') {
            let skipped = rest.len() - trimmed.trim_start_matches([' ', '\t', '\n']).len();
            self.pos += skipped;
            return Ok(());
        }
        out.push(self.escape()?);
        Ok(())
    }

    fn multiline_literal(&mut self) -> Result<String, String> {
        self.pos += 3;
        if self.peek() == Some('\n') {
            self.pos += 1;
        }
        let mut out = String::new();
        loop {
            if self.starts_with("'''") {
                return self.close_multiline(&mut out, '\'');
            }
            match self.bump() {
                Some(c) if c.is_control() && c != '\t' && c != '\n' => {
                    return self.error("control character in a string");
                }
                Some(c) => out.push(c),
                None => return self.error("unterminated string"),
            }
        }
    }

    /// The closing run of three to five quotes: any beyond three belong to
    /// the string.
    fn close_multiline(&mut self, out: &mut String, quote: char) -> Result<String, String> {
        let run = self.text[self.pos..]
            .chars()
            .take_while(|c| *c == quote)
            .count();
        if run > 5 {
            return self.error("too many quotes in a multi-line string");
        }
        out.extend(std::iter::repeat_n(quote, run - 3));
        self.pos += run;
        Ok(std::mem::take(out))
    }

    fn scalar(&mut self) -> Result<Value, String> {
        let start = self.pos;
        while self
            .peek()
            .is_some_and(|c| !matches!(c, ' ' | '\t' | '\n' | ',' | ']' | '}' | '#'))
        {
            self.bump();
        }
        let token = &self.text[start..self.pos];
        match token {
            "true" => return Ok(Value::Bool(true)),
            "false" => return Ok(Value::Bool(false)),
            _ => {}
        }
        if token.contains(':') || is_date(token) {
            return self.error("date and time values are not supported");
        }
        number(token).map_or_else(|| self.error(&format!("invalid value {token:?}")), Ok)
    }
}

/// Whether a walk creating tables of kind `walking` may pass through an
/// existing table of kind `existing`: header paths go through anything but
/// inline tables, dotted keys only extend tables dotted keys made.
fn enterable(existing: Kind, walking: Kind) -> bool {
    match walking {
        Kind::Dotted => existing == Kind::Dotted,
        _ => existing != Kind::Closed,
    }
}

fn is_bare(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '-'
}

fn is_date(token: &str) -> bool {
    let b = token.as_bytes();
    b.len() >= 10 && b[4] == b'-' && b[7] == b'-' && b[..4].iter().all(u8::is_ascii_digit)
}

/// Digits with single underscores between them.
fn digits(text: &str, radix: u32) -> Option<String> {
    let valid = !text.is_empty()
        && !text.starts_with('_')
        && !text.ends_with('_')
        && !text.contains("__")
        && text.chars().all(|c| c == '_' || c.is_digit(radix));
    valid.then(|| text.replace('_', ""))
}

fn number(token: &str) -> Option<Value> {
    let (sign, body) = match token.as_bytes().first()? {
        b'+' => (1, &token[1..]),
        b'-' => (-1, &token[1..]),
        _ => (0, token),
    };
    for (prefix, radix) in [("0x", 16), ("0o", 8), ("0b", 2)] {
        if let Some(rest) = body.strip_prefix(prefix) {
            let value = i64::from_str_radix(&digits(rest, radix)?, radix).ok()?;
            return (sign == 0).then_some(Value::Int(value));
        }
    }
    match body {
        "inf" => {
            return Some(Value::Float(if sign < 0 {
                f64::NEG_INFINITY
            } else {
                f64::INFINITY
            }));
        }
        "nan" => return Some(Value::Float(f64::NAN)),
        _ => {}
    }
    let (integer, fraction, exponent) = split_float(body);
    let whole = digits(integer, 10)?;
    if whole.len() > 1 && whole.starts_with('0') {
        return None;
    }
    if fraction.is_none() && exponent.is_none() {
        let signed = if sign < 0 { format!("-{whole}") } else { whole };
        return signed.parse::<i64>().ok().map(Value::Int);
    }
    let mut text = whole;
    if let Some(fraction) = fraction {
        text = format!("{text}.{}", digits(fraction, 10)?);
    }
    if let Some(exponent) = exponent {
        let (esign, edigits) = match exponent.as_bytes().first()? {
            b'+' | b'-' => exponent.split_at(1),
            _ => ("", exponent),
        };
        text = format!("{text}e{esign}{}", digits(edigits, 10)?);
    }
    let value: f64 = text.parse().ok()?;
    Some(Value::Float(if sign < 0 { -value } else { value }))
}

/// `integer[.fraction][e exponent]` as three pieces.
fn split_float(body: &str) -> (&str, Option<&str>, Option<&str>) {
    let (mantissa, exponent) = match body.find(['e', 'E']) {
        Some(at) => (&body[..at], Some(&body[at + 1..])),
        None => (body, None),
    };
    match mantissa.split_once('.') {
        Some((integer, fraction)) => (integer, Some(fraction), exponent),
        None => (mantissa, None, exponent),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(text: &str) -> Table {
        parse(text).unwrap_or_else(|e| panic!("{text:?}: {e}"))
    }

    fn rejected(text: &str) {
        assert!(parse(text).is_err(), "should be rejected: {text:?}");
    }

    fn strings(value: &Value) -> Vec<&str> {
        value
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect()
    }

    #[test]
    fn reads_the_shapes_cargo_configuration_uses() {
        let root = ok(
            "# top\n[alias]\nx = \"run -p xtask --\"\n\n[target.aarch64-apple-darwin]\nrustflags = [\n  \"-C\", # inline\n  'split-debuginfo=unpacked',\n]\n\n[env]\nA = { value = \"1\", force = true }\n",
        );
        let flags = root
            .get("target")
            .unwrap()
            .as_table()
            .unwrap()
            .get("aarch64-apple-darwin")
            .unwrap();
        assert_eq!(
            strings(flags.as_table().unwrap().get("rustflags").unwrap()),
            ["-C", "split-debuginfo=unpacked"]
        );
        let env = root
            .get("env")
            .unwrap()
            .as_table()
            .unwrap()
            .get("A")
            .unwrap()
            .as_table()
            .unwrap();
        assert_eq!(env.get("force"), Some(&Value::Bool(true)));
    }

    #[test]
    fn scalars_follow_the_specification() {
        let t = ok(
            "a = 1_000\nb = 0x1F\nc = +5\nd = 1.5e2\ne = true\nf = inf\ng = 0o17\nh = -9223372036854775808\n",
        );
        assert_eq!(t.get("a"), Some(&Value::Int(1000)));
        assert_eq!(t.get("b"), Some(&Value::Int(31)));
        assert_eq!(t.get("c"), Some(&Value::Int(5)));
        assert_eq!(t.get("d"), Some(&Value::Float(150.0)));
        assert_eq!(t.get("g"), Some(&Value::Int(15)));
        assert_eq!(t.get("h"), Some(&Value::Int(i64::MIN)));
        // A sign on a prefixed integer is not allowed.
        rejected("b = -0x1F\n");
        // A non-ASCII value is an error, never a panic.
        rejected("a = é\n");
        for bad in [
            "a = 01",
            "a = 1__0",
            "a = _1",
            "a = 1_",
            "a = 1.",
            "a = .5",
            "a = 1e",
            "a = 9223372036854775808",
            "a = tru",
            "a = 0x",
            "a = 1979-05-27",
            "a = 07:32:00",
        ] {
            rejected(bad);
        }
    }

    #[test]
    fn strings_cover_every_form_and_escape() {
        let t = ok(
            "a = \"x\\ty\\u00e9\\U0001F600\\\\\"\nb = 'C:\\path'\nc = \"\"\"\nline1\nline2 \\\n    joined\"\"\"\nd = '''\nraw\\n'''\ne = \"\"\"q\"\"\"\"\nf = \"\"\"a\"b\"\"\"\n",
        );
        assert_eq!(t.get("a").unwrap().as_str(), Some("x\ty\u{e9}\u{1F600}\\"));
        assert_eq!(t.get("b").unwrap().as_str(), Some("C:\\path"));
        assert_eq!(t.get("c").unwrap().as_str(), Some("line1\nline2 joined"));
        assert_eq!(t.get("d").unwrap().as_str(), Some("raw\\n"));
        assert_eq!(t.get("e").unwrap().as_str(), Some("q\""));
        assert_eq!(t.get("f").unwrap().as_str(), Some("a\"b"));
        for bad in [
            "a = \"\\q\"",
            "a = \"\\ud800\"",
            "a = \"\\u12\"",
            "a = \"x\ny\"",
            "a = \"x",
            "a = 'x",
            "a = \"\"\"x",
            "a = '''x''''''",
            "a = \"\\x\"",
        ] {
            rejected(bad);
        }
    }

    #[test]
    fn tables_arrays_of_tables_and_dotted_keys() {
        let t =
            ok("a.b.c = 1\n[x.y]\nk = 1\n[x]\nz = 2\n[[w]]\nn = 1\n[w.sub]\nm = 2\n[[w]]\nn = 3\n");
        let w = t.get("w").unwrap().as_array().unwrap();
        assert_eq!(w.len(), 2);
        assert_eq!(
            w[0].as_table()
                .unwrap()
                .get("sub")
                .unwrap()
                .as_table()
                .unwrap()
                .get("m"),
            Some(&Value::Int(2))
        );
        assert_eq!(w[1].as_table().unwrap().get("n"), Some(&Value::Int(3)));
        let x = t.get("x").unwrap().as_table().unwrap();
        assert_eq!(x.get("z"), Some(&Value::Int(2)));
        assert!(x.get("y").is_some());
    }

    #[test]
    fn redefinitions_and_conflicts_are_rejected() {
        for bad in [
            "a = 1\na = 2\n",
            "[a]\n[a]\n",
            "a = 1\n[a]\n",
            "[a]\nb = 1\n[a.b]\n",
            "a.b = 1\n[a]\n",
            "a = {b = 1}\na.c = 2\n",
            "a = {b = 1}\n[a.c]\n",
            "a = [1]\n[[a]]\n",
            "a = [1]\n[a.b]\n",
            "[[a]]\n[a]\n",
            "a = {b = 1, b = 2}\n",
            "[a]\nb.c = 1\nb = 2\n",
            "[]\n",
            "[a\n",
            "[a] x = 1\n",
            "= 1\n",
            "a =\n",
            "a = 1 b = 2\n",
            "a = [1 2]\n",
            "a = [1,\n",
            "a = {b = 1\n",
            "a = {b = 1,}\n",
            "a b = 1\n",
        ] {
            rejected(bad);
        }
    }

    #[test]
    fn quoted_and_dotted_keys_and_comments() {
        let t = ok("\"a b\" = 1 # c\n'c.d' = 2\ne . f = 3\n[ g . \"h i\" ]\nj = []\n");
        assert_eq!(t.get("a b"), Some(&Value::Int(1)));
        assert_eq!(t.get("c.d"), Some(&Value::Int(2)));
        assert_eq!(
            t.get("e").unwrap().as_table().unwrap().get("f"),
            Some(&Value::Int(3))
        );
        let h = t
            .get("g")
            .unwrap()
            .as_table()
            .unwrap()
            .get("h i")
            .unwrap()
            .as_table()
            .unwrap();
        assert_eq!(h.get("j").unwrap().as_array().unwrap().len(), 0);
    }

    #[test]
    fn line_endings_and_marks() {
        assert!(parse("\u{feff}a = 1\r\nb = 2\r\n").is_ok());
        rejected("a = 1\rb = 2\n");
        rejected("a = \"x\u{1}\"\n");
        rejected("# \u{1}\n");
    }

    #[test]
    fn deep_nesting_fails_cleanly() {
        let open = "[".repeat(10_000);
        rejected(&format!("a = {open}"));
        let table = "{a=".repeat(10_000);
        rejected(&format!("a = {table}"));
    }
}
