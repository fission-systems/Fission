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
            if is_line_control(c) {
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
            table = self.step(table, key, kind)?;
        }
        Ok(table)
    }

    /// One level of a path below `table`, created as `kind` when missing.
    fn step<'t>(
        &self,
        table: &'t mut Table,
        key: &str,
        kind: Kind,
    ) -> Result<&'t mut Table, String> {
        let appendable = table.appendable.contains(key);
        let entry = table
            .entries
            .entry(key.to_string())
            .or_insert_with(|| Value::Table(Table::new(kind)));
        match entry {
            Value::Table(next) if enterable(next.kind, kind) => Ok(next),
            Value::Array(items) if appendable && kind == Kind::Implicit => {
                last_table(items).ok_or_else(|| format!("`{key}` is not a table"))
            }
            _ => self.error(&format!("`{key}` is already defined")),
        }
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
            Some('"') if self.starts_with("\"\"\"") => self.multiline('"', true).map(Value::Str),
            Some('"') => self.basic_string().map(Value::Str),
            Some('\'') if self.starts_with("'''") => self.multiline('\'', false).map(Value::Str),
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
        while let Some(c) = self.bump() {
            match c {
                '"' => return Ok(out),
                '\\' => out.push(self.escape()?),
                c if is_line_control(c) => return self.error("control character in a string"),
                c => out.push(c),
            }
        }
        self.error("unterminated string")
    }

    fn literal_string(&mut self) -> Result<String, String> {
        self.pos += 1;
        let Some(end) = self.text[self.pos..].find('\'') else {
            return self.error("unterminated string");
        };
        let body = &self.text[self.pos..self.pos + end];
        if body.chars().any(is_line_control) {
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

    /// A `"""` or `'''` string; only the basic form has escapes.
    fn multiline(&mut self, quote: char, escaping: bool) -> Result<String, String> {
        self.pos += 3;
        if self.peek() == Some('\n') {
            self.pos += 1;
        }
        let closing = quote.to_string().repeat(3);
        let mut out = String::new();
        while !self.starts_with(&closing) {
            let Some(c) = self.bump() else {
                return self.error("unterminated string");
            };
            self.multiline_char(c, escaping, &mut out)?;
        }
        self.close_multiline(&mut out, quote)
    }

    fn multiline_char(&mut self, c: char, escaping: bool, out: &mut String) -> Result<(), String> {
        if c == '\\' && escaping {
            return self.multiline_escape(out);
        }
        if is_block_control(c) {
            return self.error("control character in a string");
        }
        out.push(c);
        Ok(())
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
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-')
}

/// Control characters a single-line string or a comment may not hold.
fn is_line_control(c: char) -> bool {
    matches!(c, '\u{0}'..='\u{8}' | '\u{a}'..='\u{1f}' | '\u{7f}')
}

/// Control characters a multi-line string may not hold (it may hold newlines).
fn is_block_control(c: char) -> bool {
    matches!(c, '\u{0}'..='\u{8}' | '\u{b}'..='\u{1f}' | '\u{7f}')
}

fn last_table(items: &mut [Value]) -> Option<&mut Table> {
    match items.last_mut() {
        Some(Value::Table(table)) => Some(table),
        _ => None,
    }
}

/// `dddd-dd-dd` at the start: the shape of a date, which is not supported.
fn is_date(token: &str) -> bool {
    let Some(head) = token.as_bytes().get(..10) else {
        return false;
    };
    head.iter().enumerate().all(|(index, byte)| {
        if matches!(index, 4 | 7) {
            *byte == b'-'
        } else {
            byte.is_ascii_digit()
        }
    })
}

/// Digits with single underscores between them.
fn digits(text: &str, radix: u32) -> Option<String> {
    let plain = |part: &str| !part.is_empty() && part.chars().all(|c| c.is_digit(radix));
    text.split('_').all(plain).then(|| text.replace('_', ""))
}

fn number(token: &str) -> Option<Value> {
    let (negative, body) = split_sign(token);
    if let Some((radix, rest)) = radix_prefix(body) {
        return radix_integer(negative, radix, rest);
    }
    special(negative, body).or_else(|| decimal(negative, body))
}

/// The sign (`Some(true)` for `-`) and the rest.
fn split_sign(token: &str) -> (Option<bool>, &str) {
    match token.as_bytes().first() {
        Some(b'+') => (Some(false), &token[1..]),
        Some(b'-') => (Some(true), &token[1..]),
        _ => (None, token),
    }
}

fn radix_prefix(body: &str) -> Option<(u32, &str)> {
    [("0x", 16), ("0o", 8), ("0b", 2)]
        .into_iter()
        .find_map(|(prefix, radix)| body.strip_prefix(prefix).map(|rest| (radix, rest)))
}

/// `0x`, `0o` and `0b` integers take no sign.
fn radix_integer(negative: Option<bool>, radix: u32, rest: &str) -> Option<Value> {
    if negative.is_some() {
        return None;
    }
    i64::from_str_radix(&digits(rest, radix)?, radix)
        .ok()
        .map(Value::Int)
}

fn special(negative: Option<bool>, body: &str) -> Option<Value> {
    match body {
        "inf" if negative == Some(true) => Some(Value::Float(f64::NEG_INFINITY)),
        "inf" => Some(Value::Float(f64::INFINITY)),
        "nan" => Some(Value::Float(f64::NAN)),
        _ => None,
    }
}

fn decimal(negative: Option<bool>, body: &str) -> Option<Value> {
    let (integer, fraction, exponent) = split_float(body);
    let whole = digits(integer, 10)?;
    if has_leading_zero(&whole) {
        return None;
    }
    let minus = negative == Some(true);
    if fraction.is_none() && exponent.is_none() {
        return signed_integer(minus, whole);
    }
    let value: f64 = float_text(whole, fraction, exponent)?.parse().ok()?;
    Some(Value::Float(if minus { -value } else { value }))
}

fn has_leading_zero(whole: &str) -> bool {
    whole.len() > 1 && whole.starts_with('0')
}

fn signed_integer(minus: bool, whole: String) -> Option<Value> {
    let text = if minus { format!("-{whole}") } else { whole };
    text.parse::<i64>().ok().map(Value::Int)
}

/// The float in the form Rust parses, once each part is valid TOML.
fn float_text(whole: String, fraction: Option<&str>, exponent: Option<&str>) -> Option<String> {
    let mut text = whole;
    if let Some(fraction) = fraction {
        text.push('.');
        text.push_str(&digits(fraction, 10)?);
    }
    if let Some(exponent) = exponent {
        text.push('e');
        text.push_str(&exponent_digits(exponent)?);
    }
    Some(text)
}

fn exponent_digits(exponent: &str) -> Option<String> {
    let (sign, rest) = match exponent.as_bytes().first()? {
        b'+' | b'-' => exponent.split_at(1),
        _ => ("", exponent),
    };
    Some(format!("{sign}{}", digits(rest, 10)?))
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
        let seen: Vec<Option<&Value>> = ["a", "b", "c", "d", "g", "h"].map(|k| t.get(k)).to_vec();
        let expected = [
            Value::Int(1000),
            Value::Int(31),
            Value::Int(5),
            Value::Float(150.0),
            Value::Int(15),
            Value::Int(i64::MIN),
        ];
        assert_eq!(seen, expected.iter().map(Some).collect::<Vec<_>>());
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
        let seen: Vec<&str> = ["a", "b", "c", "d", "e", "f"]
            .map(|k| t.get(k).and_then(Value::as_str).unwrap())
            .to_vec();
        let expected = [
            "x\ty\u{e9}\u{1F600}\\",
            "C:\\path",
            "line1\nline2 joined",
            "raw\\n",
            "q\"",
            "a\"b",
        ];
        assert_eq!(seen, expected);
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
        let w = t.get("w").and_then(Value::as_array).unwrap();
        let sub = w[0].as_table().and_then(|e| e.get("sub"));
        let x = t.get("x").and_then(Value::as_table).unwrap();
        let seen = (
            w.len(),
            sub.and_then(Value::as_table).and_then(|s| s.get("m")),
            w[1].as_table().and_then(|e| e.get("n")),
            (x.get("z"), x.get("y").is_some()),
        );
        let expected = (
            2,
            Some(&Value::Int(2)),
            Some(&Value::Int(3)),
            (Some(&Value::Int(2)), true),
        );
        assert_eq!(seen, expected);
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
        for bad in [
            "a = \"x\u{1}\"\n",
            "# \u{1}\n",
            "a = \"\u{7f}\"\n",
            "a = '\u{7f}'\n",
            "a = '''\u{7f}'''\n",
        ] {
            rejected(bad);
        }
    }

    #[test]
    fn only_ascii_controls_are_refused_in_strings_and_comments() {
        for good in [
            "a = \"\u{85}\"\n",
            "# \u{85}\n",
            "a = \"\t\"\n",
            "a = \"\"\"\n\t\u{85}\"\"\"\n",
        ] {
            ok(good);
        }
    }

    #[test]
    fn deep_nesting_fails_cleanly() {
        let open = "[".repeat(10_000);
        rejected(&format!("a = {open}"));
        let table = "{a=".repeat(10_000);
        rejected(&format!("a = {table}"));
    }
}
