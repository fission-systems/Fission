//! A TOML 1.0 reader, written from the specification (<https://toml.io/en/v1.0.0>).
//!
//! [`parse`] turns a document into a [`Value`] tree; [`from_str`] then maps
//! that tree onto any `serde::Deserialize` type through `serde_json::Value`
//! (already a dependency), so the config structs keep their serde
//! attributes (`default`, `deny_unknown_fields`, ...).
//!
//! Supported: comments, bare/quoted/dotted keys, `[table]`, `[[array of
//! tables]]`, basic/literal and multi-line strings with all escapes,
//! decimal/hex/octal/binary integers with `_` separators, floats including
//! `inf`/`nan`, booleans, arrays and inline tables, plus the spec's
//! redefinition rules. Date-time values are recognised and rejected: no
//! Fission config field is a date, so a date can only ever be a type error.

use std::collections::BTreeMap;
use std::fmt;

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    String(String),
    Integer(i64),
    Float(f64),
    Boolean(bool),
    Array(Vec<Value>),
    Table(Table),
}

pub type Table = BTreeMap<String, Value>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    pub line: usize,
    pub column: usize,
    pub message: String,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "TOML parse error at line {}, column {}: {}",
            self.line, self.column, self.message
        )
    }
}

impl std::error::Error for Error {}

/// Parse `text` and deserialize it into `T`.
pub fn from_str<T: serde::de::DeserializeOwned>(text: &str) -> Result<T, String> {
    let table = parse(text).map_err(|e| e.to_string())?;
    let json = to_json(Value::Table(table)).map_err(|e| format!("TOML value error: {e}"))?;
    serde_json::from_value(json).map_err(|e| format!("TOML value error: {e}"))
}

fn to_json(v: Value) -> Result<serde_json::Value, String> {
    Ok(match v {
        Value::String(s) => serde_json::Value::String(s),
        Value::Integer(i) => serde_json::Value::from(i),
        Value::Float(f) => serde_json::Number::from_f64(f)
            .map(serde_json::Value::Number)
            .ok_or_else(|| format!("float {f} has no JSON form"))?,
        Value::Boolean(b) => serde_json::Value::Bool(b),
        Value::Array(a) => {
            serde_json::Value::Array(a.into_iter().map(to_json).collect::<Result<_, _>>()?)
        }
        Value::Table(t) => serde_json::Value::Object(
            t.into_iter()
                .map(|(k, v)| Ok((k, to_json(v)?)))
                .collect::<Result<_, String>>()?,
        ),
    })
}

/// How a table came to exist, which decides what may be added to it later.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Origin {
    /// `[header]` or `[[header]]`: closed to a second `[header]`.
    Header,
    /// Created implicitly by a longer header: may still get its own header.
    Implicit,
    /// Created by a dotted key: open to more dotted keys in the same table.
    Dotted,
    /// `{ ... }` or a static array: closed for good.
    Frozen,
}

/// Parse a document into its root table.
pub fn parse(text: &str) -> Result<Table, Error> {
    let mut p = Parser {
        chars: text.chars().collect(),
        pos: 0,
        line: 1,
        line_start: 0,
        origins: BTreeMap::new(),
    };
    p.document()
}

struct Parser {
    chars: Vec<char>,
    pos: usize,
    line: usize,
    line_start: usize,
    /// Origin of every table, keyed by its full path (array-of-tables
    /// elements include their index so each element is its own table).
    origins: BTreeMap<Vec<String>, Origin>,
}

type R<T> = Result<T, Error>;

impl Parser {
    fn err<T>(&self, message: impl Into<String>) -> R<T> {
        Err(Error {
            line: self.line,
            column: self.pos - self.line_start + 1,
            message: message.into(),
        })
    }

    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn peek_at(&self, n: usize) -> Option<char> {
        self.chars.get(self.pos + n).copied()
    }

    fn bump(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += 1;
        if c == '\n' {
            self.line += 1;
            self.line_start = self.pos;
        }
        Some(c)
    }

    fn eat(&mut self, c: char) -> bool {
        if self.peek() == Some(c) {
            self.bump();
            true
        } else {
            false
        }
    }

    fn starts_with(&self, s: &str) -> bool {
        s.chars()
            .enumerate()
            .all(|(i, c)| self.peek_at(i) == Some(c))
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(' ' | '\t')) {
            self.bump();
        }
    }

    fn skip_comment(&mut self) -> R<()> {
        if self.peek() == Some('#') {
            while let Some(c) = self.peek() {
                if c == '\n' || (c == '\r' && self.peek_at(1) == Some('\n')) {
                    break;
                }
                if is_control(c) && c != '\t' {
                    return self.err("control character in comment");
                }
                self.bump();
            }
        }
        Ok(())
    }

    /// Whitespace, an optional comment, then a newline or the end.
    fn end_of_line(&mut self) -> R<()> {
        self.skip_ws();
        self.skip_comment()?;
        match self.peek() {
            None => Ok(()),
            Some('\n') => {
                self.bump();
                Ok(())
            }
            Some('\r') if self.peek_at(1) == Some('\n') => {
                self.bump();
                self.bump();
                Ok(())
            }
            Some(c) => self.err(format!("expected end of line, found {c:?}")),
        }
    }

    /// Whitespace, comments and newlines (inside arrays).
    fn skip_ws_comments_newlines(&mut self) -> R<()> {
        loop {
            self.skip_ws();
            self.skip_comment()?;
            match self.peek() {
                Some('\n') => {
                    self.bump();
                }
                Some('\r') if self.peek_at(1) == Some('\n') => {
                    self.bump();
                    self.bump();
                }
                _ => return Ok(()),
            }
        }
    }

    fn document(&mut self) -> R<Table> {
        let mut root = Table::new();
        // Path of the table that key/value lines currently go into.
        let mut current: Vec<String> = Vec::new();
        loop {
            self.skip_ws();
            match self.peek() {
                None => return Ok(root),
                Some('#') | Some('\n') | Some('\r') => self.end_of_line()?,
                Some('[') => {
                    current = self.header(&mut root)?;
                    self.end_of_line()?;
                }
                Some(_) => {
                    self.key_value(&mut root, &current)?;
                    self.end_of_line()?;
                }
            }
        }
    }

    /// `[a.b]` or `[[a.b]]`; returns the resolved path for following keys.
    fn header(&mut self, root: &mut Table) -> R<Vec<String>> {
        self.bump(); // '['
        let array = self.eat('[');
        self.skip_ws();
        let keys = self.key()?;
        self.skip_ws();
        if !self.eat(']') || (array && !self.eat(']')) {
            return self.err("expected ']' to close the table header");
        }
        // Walk to the parent, creating implicit tables.
        let mut path: Vec<String> = Vec::new();
        let mut table = root;
        for k in &keys[..keys.len() - 1] {
            table = self.descend(table, &mut path, k, true)?;
        }
        let last = keys.last().expect("key() returns at least one segment");
        if array {
            let entry = table
                .entry(last.clone())
                .or_insert_with(|| Value::Array(Vec::new()));
            path.push(last.clone());
            match entry {
                Value::Array(items) => {
                    if self.origins.get(&path) == Some(&Origin::Frozen) {
                        return self.err(format!(
                            "cannot append to static array `{}`",
                            keys.join(".")
                        ));
                    }
                    if !items.iter().all(|v| matches!(v, Value::Table(_))) {
                        return self.err(format!("`{}` is not an array of tables", keys.join(".")));
                    }
                    path.push(items.len().to_string());
                    items.push(Value::Table(Table::new()));
                    self.origins.insert(path.clone(), Origin::Header);
                    Ok(path)
                }
                _ => self.err(format!("`{}` is already defined", keys.join("."))),
            }
        } else {
            path.push(last.clone());
            match table.get(last) {
                None => {
                    table.insert(last.clone(), Value::Table(Table::new()));
                    self.origins.insert(path.clone(), Origin::Header);
                }
                Some(Value::Table(_)) => match self.origins.get(&path) {
                    Some(Origin::Implicit) => {
                        self.origins.insert(path.clone(), Origin::Header);
                    }
                    _ => return self.err(format!("table `{}` is defined twice", keys.join("."))),
                },
                Some(_) => return self.err(format!("`{}` is already defined", keys.join("."))),
            }
            Ok(path)
        }
    }

    /// Step from `table` into child `k`, following the last element of an
    /// array of tables. `implicit` marks newly created tables as implicit
    /// (header walk) rather than dotted (key walk).
    fn descend<'t>(
        &mut self,
        table: &'t mut Table,
        path: &mut Vec<String>,
        k: &str,
        implicit: bool,
    ) -> R<&'t mut Table> {
        path.push(k.to_string());
        if !table.contains_key(k) && implicit {
            self.origins.insert(path.clone(), Origin::Implicit);
        }
        let origin = self.origins.get(path).copied();
        let entry = table
            .entry(k.to_string())
            .or_insert_with(|| Value::Table(Table::new()));
        match entry {
            Value::Table(t) => {
                if origin == Some(Origin::Frozen) {
                    return self.err(format!("cannot extend inline table `{}`", path.join(".")));
                }
                Ok(t)
            }
            Value::Array(_) if !implicit || origin == Some(Origin::Frozen) => {
                self.err(format!("`{}` is not a table", path.join(".")))
            }
            Value::Array(items) => match items.split_last_mut() {
                Some((Value::Table(t), rest)) => {
                    path.push(rest.len().to_string());
                    Ok(t)
                }
                _ => self.err(format!("`{}` is not a table", path.join("."))),
            },
            _ => self.err(format!("`{}` is not a table", path.join("."))),
        }
    }

    fn key_value(&mut self, root: &mut Table, current: &[String]) -> R<()> {
        let keys = self.key()?;
        self.skip_ws();
        if !self.eat('=') {
            return self.err("expected '=' after a key");
        }
        self.skip_ws();
        let mut path: Vec<String> = Vec::new();
        let value = self.value(&mut path)?;
        // Resolve the current table, then walk the dotted prefix.
        let mut table = root;
        let mut tpath: Vec<String> = Vec::new();
        let mut i = 0;
        while i < current.len() {
            let k = &current[i];
            tpath.push(k.clone());
            table = match table.get_mut(k) {
                Some(Value::Table(t)) => t,
                Some(Value::Array(items)) => {
                    i += 1;
                    let idx: usize = current[i].parse().expect("array index segment");
                    tpath.push(current[i].clone());
                    match &mut items[idx] {
                        Value::Table(t) => t,
                        _ => unreachable!("array of tables holds tables"),
                    }
                }
                _ => unreachable!("current table exists"),
            };
            i += 1;
        }
        for k in &keys[..keys.len() - 1] {
            let before = tpath.len();
            tpath.push(k.clone());
            let origin = self.origins.get(&tpath).copied();
            match table.get(k) {
                None => {
                    self.origins.insert(tpath.clone(), Origin::Dotted);
                }
                Some(Value::Table(_)) if origin == Some(Origin::Dotted) => {}
                Some(_) => {
                    return self.err(format!("`{}` is already defined", keys.join(".")));
                }
            }
            tpath.truncate(before);
            table = self.descend(table, &mut tpath, k, false)?;
        }
        let last = keys.last().expect("key() returns at least one segment");
        if table.contains_key(last) {
            return self.err(format!("duplicate key `{}`", keys.join(".")));
        }
        tpath.push(last.clone());
        // Everything inside an inline table or static array is frozen.
        let mut frozen = Vec::new();
        collect_frozen(&value, &mut tpath.clone(), &mut frozen);
        for p in frozen {
            self.origins.insert(p, Origin::Frozen);
        }
        table.insert(last.clone(), value);
        Ok(())
    }

    /// A possibly dotted key.
    fn key(&mut self) -> R<Vec<String>> {
        let mut keys = vec![self.simple_key()?];
        loop {
            self.skip_ws();
            if self.peek() != Some('.') {
                return Ok(keys);
            }
            self.bump();
            self.skip_ws();
            keys.push(self.simple_key()?);
        }
    }

    fn simple_key(&mut self) -> R<String> {
        match self.peek() {
            Some('"') => {
                if self.starts_with("\"\"\"") {
                    return self.err("multi-line strings are not allowed as keys");
                }
                self.basic_string()
            }
            Some('\'') => {
                if self.starts_with("'''") {
                    return self.err("multi-line strings are not allowed as keys");
                }
                self.literal_string()
            }
            _ => {
                let mut s = String::new();
                while let Some(c) = self.peek() {
                    if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                        s.push(c);
                        self.bump();
                    } else {
                        break;
                    }
                }
                if s.is_empty() {
                    return self.err("expected a key");
                }
                Ok(s)
            }
        }
    }

    fn value(&mut self, path: &mut Vec<String>) -> R<Value> {
        match self.peek() {
            Some('"') => {
                if self.starts_with("\"\"\"") {
                    self.ml_basic_string().map(Value::String)
                } else {
                    self.basic_string().map(Value::String)
                }
            }
            Some('\'') => {
                if self.starts_with("'''") {
                    self.ml_literal_string().map(Value::String)
                } else {
                    self.literal_string().map(Value::String)
                }
            }
            Some('[') => self.array(path),
            Some('{') => self.inline_table(path),
            Some('t') if self.starts_with("true") => {
                self.pos += 4;
                Ok(Value::Boolean(true))
            }
            Some('f') if self.starts_with("false") => {
                self.pos += 5;
                Ok(Value::Boolean(false))
            }
            Some(c) if c.is_ascii_digit() || c == '+' || c == '-' || c == 'i' || c == 'n' => {
                self.number()
            }
            Some(c) => self.err(format!("expected a value, found {c:?}")),
            None => self.err("expected a value, found end of input"),
        }
    }

    fn array(&mut self, path: &mut Vec<String>) -> R<Value> {
        self.bump(); // '['
        let mut items = Vec::new();
        loop {
            self.skip_ws_comments_newlines()?;
            if self.eat(']') {
                return Ok(Value::Array(items));
            }
            items.push(self.value(path)?);
            self.skip_ws_comments_newlines()?;
            if self.eat(']') {
                return Ok(Value::Array(items));
            }
            if !self.eat(',') {
                return self.err("expected ',' or ']' in array");
            }
        }
    }

    fn inline_table(&mut self, path: &mut Vec<String>) -> R<Value> {
        self.bump(); // '{'
        let mut table = Table::new();
        // Dotted keys inside an inline table may extend each other.
        let mut dotted: Vec<Vec<String>> = Vec::new();
        self.skip_ws();
        if self.eat('}') {
            return Ok(Value::Table(table));
        }
        loop {
            self.skip_ws();
            let keys = self.key()?;
            self.skip_ws();
            if !self.eat('=') {
                return self.err("expected '=' in inline table");
            }
            self.skip_ws();
            let value = self.value(path)?;
            let mut t = &mut table;
            let mut prefix = Vec::new();
            for k in &keys[..keys.len() - 1] {
                prefix.push(k.clone());
                let exists = t.contains_key(k);
                if exists && !dotted.contains(&prefix) {
                    return self.err(format!("`{}` is already defined", keys.join(".")));
                }
                if !exists {
                    dotted.push(prefix.clone());
                }
                t = match t
                    .entry(k.clone())
                    .or_insert_with(|| Value::Table(Table::new()))
                {
                    Value::Table(t) => t,
                    _ => return self.err(format!("`{}` is not a table", keys.join("."))),
                };
            }
            let last = keys.last().expect("key() returns at least one segment");
            if t.contains_key(last) {
                return self.err(format!("duplicate key `{}`", keys.join(".")));
            }
            t.insert(last.clone(), value);
            self.skip_ws();
            if self.eat('}') {
                return Ok(Value::Table(table));
            }
            if !self.eat(',') {
                return self.err("expected ',' or '}' in inline table");
            }
        }
    }

    fn basic_string(&mut self) -> R<String> {
        self.bump(); // '"'
        let mut s = String::new();
        loop {
            match self.peek() {
                None | Some('\n') => return self.err("unterminated string"),
                Some('"') => {
                    self.bump();
                    return Ok(s);
                }
                Some('\\') => {
                    self.bump();
                    s.push(self.escape()?);
                }
                Some(c) if is_control(c) && c != '\t' => {
                    return self.err("control character in string");
                }
                Some(c) => {
                    self.bump();
                    s.push(c);
                }
            }
        }
    }

    fn escape(&mut self) -> R<char> {
        let c = match self.bump() {
            Some('b') => '\u{8}',
            Some('t') => '\t',
            Some('n') => '\n',
            Some('f') => '\u{c}',
            Some('r') => '\r',
            Some('"') => '"',
            Some('\\') => '\\',
            Some('u') => return self.unicode_escape(4),
            Some('U') => return self.unicode_escape(8),
            Some(c) => return self.err(format!("invalid escape \\{c}")),
            None => return self.err("unterminated escape"),
        };
        Ok(c)
    }

    fn unicode_escape(&mut self, digits: usize) -> R<char> {
        let mut v: u32 = 0;
        for _ in 0..digits {
            match self.peek().and_then(|c| c.to_digit(16)) {
                Some(d) => {
                    v = v * 16 + d;
                    self.bump();
                }
                None => return self.err("invalid unicode escape"),
            }
        }
        char::from_u32(v).map_or_else(|| self.err("escape is not a Unicode scalar value"), Ok)
    }

    fn ml_basic_string(&mut self) -> R<String> {
        self.pos += 3;
        self.trim_leading_newline();
        let mut s = String::new();
        loop {
            if self.starts_with("\"\"\"") {
                // Up to two quotes may sit right before the closing delimiter.
                let mut extra = 0;
                while extra < 2 && self.peek_at(3 + extra) == Some('"') {
                    extra += 1;
                }
                for _ in 0..extra {
                    s.push('"');
                }
                self.pos += 3 + extra;
                return Ok(s);
            }
            match self.peek() {
                None => return self.err("unterminated multi-line string"),
                Some('\\') => {
                    // A line-ending backslash swallows itself and all
                    // whitespace (newlines included) up to the next
                    // non-whitespace character.
                    let mut j = 1;
                    while matches!(self.peek_at(j), Some(' ' | '\t')) {
                        j += 1;
                    }
                    let line_end = self.peek_at(j) == Some('\n')
                        || (self.peek_at(j) == Some('\r') && self.peek_at(j + 1) == Some('\n'));
                    self.bump();
                    if line_end {
                        while matches!(self.peek(), Some(' ' | '\t' | '\n' | '\r')) {
                            if self.peek() == Some('\r') && self.peek_at(1) != Some('\n') {
                                return self.err("bare carriage return in string");
                            }
                            self.bump();
                        }
                    } else {
                        s.push(self.escape()?);
                    }
                }
                Some('\r') if self.peek_at(1) == Some('\n') => {
                    self.bump();
                    self.bump();
                    s.push('\n');
                }
                Some(c) if is_control(c) && c != '\t' && c != '\n' => {
                    return self.err("control character in string");
                }
                Some(c) => {
                    self.bump();
                    s.push(c);
                }
            }
        }
    }

    fn ml_literal_string(&mut self) -> R<String> {
        self.pos += 3;
        self.trim_leading_newline();
        let mut s = String::new();
        loop {
            if self.starts_with("'''") {
                let mut extra = 0;
                while extra < 2 && self.peek_at(3 + extra) == Some('\'') {
                    extra += 1;
                }
                for _ in 0..extra {
                    s.push('\'');
                }
                self.pos += 3 + extra;
                return Ok(s);
            }
            match self.peek() {
                None => return self.err("unterminated multi-line literal string"),
                Some('\r') if self.peek_at(1) == Some('\n') => {
                    self.bump();
                    self.bump();
                    s.push('\n');
                }
                Some(c) if is_control(c) && c != '\t' && c != '\n' => {
                    return self.err("control character in string");
                }
                Some(c) => {
                    self.bump();
                    s.push(c);
                }
            }
        }
    }

    fn trim_leading_newline(&mut self) {
        if self.peek() == Some('\n') {
            self.bump();
        } else if self.peek() == Some('\r') && self.peek_at(1) == Some('\n') {
            self.bump();
            self.bump();
        }
    }

    fn literal_string(&mut self) -> R<String> {
        self.bump(); // '\''
        let mut s = String::new();
        loop {
            match self.peek() {
                None | Some('\n') => return self.err("unterminated literal string"),
                Some('\'') => {
                    self.bump();
                    return Ok(s);
                }
                Some(c) if is_control(c) && c != '\t' => {
                    return self.err("control character in string");
                }
                Some(c) => {
                    self.bump();
                    s.push(c);
                }
            }
        }
    }

    fn number(&mut self) -> R<Value> {
        let start = self.pos;
        let mut raw = String::new();
        while let Some(c) = self.peek() {
            if c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '_' | '.' | ':') {
                raw.push(c);
                self.bump();
            } else if c == ' '
                && raw.len() == 10
                && raw.as_bytes()[4] == b'-'
                && self.peek_at(1).is_some_and(|d| d.is_ascii_digit())
            {
                // `1979-05-27 07:32:00`: a date-time with a space separator.
                raw.push(c);
                self.bump();
            } else {
                break;
            }
        }
        let fail = |p: &Self| {
            Err(Error {
                line: p.line,
                column: start - p.line_start + 1,
                message: format!("invalid number `{raw}`"),
            })
        };
        if is_date_time(&raw) {
            return Err(Error {
                line: self.line,
                column: start - self.line_start + 1,
                message: format!("date-time values are not supported (`{raw}`)"),
            });
        }
        let (sign, body) = match raw.as_bytes().first() {
            Some(b'+') => ("", &raw[1..]),
            Some(b'-') => ("-", &raw[1..]),
            _ => ("", raw.as_str()),
        };
        match body {
            "inf" => {
                return Ok(Value::Float(if sign == "-" {
                    f64::NEG_INFINITY
                } else {
                    f64::INFINITY
                }));
            }
            "nan" => return Ok(Value::Float(if sign == "-" { -f64::NAN } else { f64::NAN })),
            _ => {}
        }
        for (prefix, radix) in [("0x", 16), ("0o", 8), ("0b", 2)] {
            if let Some(digits) = body.strip_prefix(prefix) {
                if body.len() != raw.len() || !valid_underscores(digits, radix) {
                    return fail(self);
                }
                let clean: String = digits.chars().filter(|&c| c != '_').collect();
                return u64::from_str_radix(&clean, radix)
                    .ok()
                    .and_then(|v| i64::try_from(v).ok())
                    .map_or_else(|| fail(self), |v| Ok(Value::Integer(v)));
            }
        }
        let is_float = body.contains(['.', 'e', 'E']);
        if !valid_decimal(body, is_float) {
            return fail(self);
        }
        let clean: String = format!(
            "{sign}{}",
            body.chars().filter(|&c| c != '_').collect::<String>()
        );
        if is_float {
            clean
                .parse::<f64>()
                .map_or_else(|_| fail(self), |v| Ok(Value::Float(v)))
        } else {
            clean
                .parse::<i64>()
                .map_or_else(|_| fail(self), |v| Ok(Value::Integer(v)))
        }
    }
}

fn is_control(c: char) -> bool {
    (c as u32) < 0x20 || c as u32 == 0x7f
}

fn is_date_time(raw: &str) -> bool {
    let b = raw.as_bytes();
    // YYYY-MM-DD... or HH:MM...
    (b.len() >= 10 && b[..4].iter().all(u8::is_ascii_digit) && b[4] == b'-' && b[7] == b'-')
        || (b.len() >= 5 && b[..2].iter().all(u8::is_ascii_digit) && b[2] == b':')
}

/// Digits of `radix` with single `_` only between digits.
fn valid_underscores(digits: &str, radix: u32) -> bool {
    let mut prev_digit = false;
    for c in digits.chars() {
        if c == '_' {
            if !prev_digit {
                return false;
            }
            prev_digit = false;
        } else if c.is_digit(radix) {
            prev_digit = true;
        } else {
            return false;
        }
    }
    prev_digit
}

/// A decimal integer (no leading zeros) or float body without its sign.
fn valid_decimal(body: &str, is_float: bool) -> bool {
    let (mantissa, exponent) = match body.find(['e', 'E']) {
        Some(i) => (&body[..i], Some(&body[i + 1..])),
        None => (body, None),
    };
    let (int_part, frac) = match mantissa.find('.') {
        Some(i) => (&mantissa[..i], Some(&mantissa[i + 1..])),
        None => (mantissa, None),
    };
    if !valid_underscores(int_part, 10) {
        return false;
    }
    if int_part.len() > 1 && int_part.starts_with('0') {
        return false;
    }
    if let Some(f) = frac
        && !valid_underscores(f, 10)
    {
        return false;
    }
    if let Some(e) = exponent {
        let e = e.strip_prefix(['+', '-']).unwrap_or(e);
        if !valid_underscores(e, 10) {
            return false;
        }
    }
    is_float || (frac.is_none() && exponent.is_none())
}

/// Paths of every table inside `value` (inline tables, arrays of them),
/// which may never be extended later.
fn collect_frozen(value: &Value, path: &mut Vec<String>, out: &mut Vec<Vec<String>>) {
    match value {
        Value::Table(t) => {
            out.push(path.clone());
            for (k, v) in t {
                path.push(k.clone());
                collect_frozen(v, path, out);
                path.pop();
            }
        }
        Value::Array(items) => {
            out.push(path.clone());
            for (i, v) in items.iter().enumerate() {
                path.push(i.to_string());
                collect_frozen(v, path, out);
                path.pop();
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn json(text: &str) -> serde_json::Value {
        to_json(Value::Table(
            parse(text).unwrap_or_else(|e| panic!("{e}\n{text}")),
        ))
        .expect("json")
    }

    #[test]
    fn scalars_strings_and_numbers() {
        let v = json(
            r#"
            # comment
            a = "x\ty\u00e9\U0001F600" # trailing
            b = 'C:\path'
            c = """
first
  second\
      third"""
            d = '''
raw \n'''
            e = 1_000
            f = 0x10_ff
            g = 0o17
            h = 0b1010
            i = +3.5e2
            j = -0.25
            k = true
            l = false
            "quoted key" = 1
            'lit.key' = 2
            "#,
        );
        assert_eq!(v["a"], "x\tyé😀");
        assert_eq!(v["b"], "C:\\path");
        assert_eq!(v["c"], "first\n  secondthird");
        assert_eq!(v["d"], "raw \\n");
        assert_eq!(v["e"], 1000);
        assert_eq!(v["f"], 0x10ff);
        assert_eq!(v["g"], 15);
        assert_eq!(v["h"], 10);
        assert_eq!(v["i"], 350.0);
        assert_eq!(v["j"], -0.25);
        assert_eq!(v["k"], true);
        assert_eq!(v["l"], false);
        assert_eq!(v["quoted key"], 1);
        assert_eq!(v["lit.key"], 2);
        // A signed hex literal is not valid TOML.
        assert!(parse("f = -0x10").is_err());
    }

    #[test]
    fn tables_dotted_keys_and_arrays_of_tables() {
        let v = json(
            r#"
             [server]
             host = "h"
             port.http = 80
             port.https = 443

             [server.limits]
             max = [1, 2,
               3, # inside
             ]

             [[bin]]
             name = "a"
             [[bin]]
             name = "b"
             [bin.extra]
             x = { y = 1, z.w = "q" }
            "#,
        );
        assert_eq!(v["server"]["port"]["https"], 443);
        assert_eq!(v["server"]["limits"]["max"], serde_json::json!([1, 2, 3]));
        assert_eq!(v["bin"][0]["name"], "a");
        assert_eq!(v["bin"][1]["extra"]["x"]["z"]["w"], "q");
    }

    #[test]
    fn floats_special_values() {
        let t = parse("a = inf\nb = -inf\nc = nan\nd = 6.02e+23").unwrap();
        assert_eq!(t["a"], Value::Float(f64::INFINITY));
        assert_eq!(t["b"], Value::Float(f64::NEG_INFINITY));
        assert!(matches!(t["c"], Value::Float(f) if f.is_nan()));
        assert_eq!(t["d"], Value::Float(6.02e23));
    }

    #[test]
    fn invalid_documents_are_errors() {
        for bad in [
            "a = 1\na = 2",
            "[t]\n[t]",
            "a = {b = 1}\na.c = 2",
            "[fruit]\napple.color = 'red'\n[fruit.apple]",
            "a = [1]\n[[a]]",
            "a = 01",
            "a = 1__0",
            "a = _1",
            "a = 1.",
            "a = .5",
            "a = \"unterminated",
            "a = \"bad \\q escape\"",
            "a = 1 b = 2",
            "= 1",
            "a = ",
            "a = {b = 1,}",
            "a = 1979-05-27T07:32:00Z",
            "a = 07:32:00",
            "[a]]",
        ] {
            assert!(parse(bad).is_err(), "should reject: {bad:?}");
        }
    }

    #[test]
    fn implicit_tables_may_be_defined_later_once() {
        let v = json("[a.b]\nx = 1\n[a]\ny = 2");
        assert_eq!(v["a"]["b"]["x"], 1);
        assert_eq!(v["a"]["y"], 2);
        assert!(parse("[a.b]\n[a]\n[a]").is_err());
        // Sub-tables may be added under a dotted-key table.
        let v = json("[fruit]\napple.color = 'red'\n[fruit.apple.texture]\nsmooth = true");
        assert_eq!(v["fruit"]["apple"]["texture"]["smooth"], true);
    }

    #[test]
    fn errors_report_line_and_column() {
        let e = parse("a = 1\nb = ?").unwrap_err();
        assert_eq!((e.line, e.column), (2, 5));
        assert!(
            e.to_string()
                .starts_with("TOML parse error at line 2, column 5")
        );
    }

    #[test]
    fn crlf_line_endings() {
        let v = json("a = 1\r\n[t]\r\nb = \"\"\"x\r\ny\"\"\"\r\n");
        assert_eq!(v["t"]["b"], "x\ny");
    }

    /// Known answers frozen from the `toml` crate this module replaced:
    /// its value trees for these documents (compared here as JSON) and its
    /// rejections. The replacing PR ran the live differential in CI first.
    #[test]
    fn known_answers_frozen_from_the_toml_crate() {
        let docs = [
            "a = 1\n[t]\nb = 'x'\n[t.u]\nc = [true, false]\n",
            "[[p]]\nn = 1\n[[p]]\nn = 2\n[p.q]\nr = \"s\"\n",
            "x.y.z = 1\nx.y.w = 2\nx.v = 'u'\n",
            "s = \"\"\"\\\n   a \\\n   b\"\"\"\n",
            "e = \"\\b\\t\\n\\f\\r\\\"\\\\\\u0041\"\n",
            "n = [ [1, 2], ['a'], [], [{a = 1}] ]\n",
            "big = 9223372036854775807\nsmall = -9223372036854775808\n",
            "f = [1e10, 1E-10, 3.1415, -0.0, 5e+22, 1_000.000_1]\n",
            "  [ spaced . table ]  # c\n  k = 1\n",
            "\"\" = 'empty key'\n",
            "q = '''a''b'''\nr = \"\"\"a\"\"b\"\"\"\n",
            "q2 = ''''a'''' \nr2 = \"\"\"\"\"a\"\"\"\"\"\n",
            "i = { }\nj = {a.b = 1, a.c = 2}\n",
        ];
        let expected = [
            r#"{"a":1,"t":{"b":"x","u":{"c":[true,false]}}}"#,
            r#"{"p":[{"n":1},{"n":2,"q":{"r":"s"}}]}"#,
            r#"{"x":{"v":"u","y":{"w":2,"z":1}}}"#,
            r#"{"s":"a b"}"#,
            r#"{"e":"\b\t\n\f\r\"\\A"}"#,
            r#"{"n":[[1,2],["a"],[],[{"a":1}]]}"#,
            r#"{"big":9223372036854775807,"small":-9223372036854775808}"#,
            r#"{"f":[10000000000.0,1e-10,3.1415,-0.0,5e+22,1000.0001]}"#,
            r#"{"spaced":{"table":{"k":1}}}"#,
            r#"{"":"empty key"}"#,
            r#"{"q":"a''b","r":"a\"\"b"}"#,
            r#"{"q2":"'a'","r2":"\"\"a\"\""}"#,
            r#"{"i":{},"j":{"a":{"b":1,"c":2}}}"#,
        ];
        assert_eq!(docs.len(), expected.len());
        for (doc, want) in docs.iter().zip(expected) {
            let want: serde_json::Value = serde_json::from_str(want).expect("expected JSON");
            assert_eq!(json(doc), want, "{doc:?}");
        }
        let bad = [
            "a = 1\na = 2",
            "[t]\n[t]",
            "a = {b = 1}\na.c = 2",
            "[fruit]\napple.color = 'red'\n[fruit.apple]",
            "a = [1]\n[[a]]",
            "a = 01",
            "a = 1__0",
            "a = -0x1",
            "a = \"x",
            "[a]\nb.c = 1\n[a.b]\n",
            "a.b = 1\na = 2",
            "a = { b = 1 }\n[a.c]",
        ];
        for doc in bad {
            assert!(parse(doc).is_err(), "accepted {doc:?}");
        }
    }

    /// The checked-in `fission.toml` loads.
    #[test]
    fn repository_config_parses() {
        let text = include_str!("../../../../fission.toml");
        let config: crate::core::toml_config::TomlConfig = from_str(text).expect("fission.toml");
        assert_eq!(config.decompiler.timeout_ms, 300000);
    }
}
