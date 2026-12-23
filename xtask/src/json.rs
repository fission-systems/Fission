//! A JSON value and writer (xtask takes no dependencies, so no serde).
//!
//! Objects keep insertion order, so reports are deterministic and diffable.

#[derive(Clone, Debug, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl Json {
    pub fn object() -> Json {
        Json::Object(Vec::new())
    }

    /// Adds a field to an object (a no-op on any other value).
    pub fn field(mut self, key: &str, value: impl Into<Json>) -> Json {
        if let Json::Object(fields) = &mut self {
            fields.push((key.to_string(), value.into()));
        }
        self
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        self.write(&mut out, 0, false);
        out.push('\n');
        out
    }

    /// Like [`render`](Self::render), but byte-for-byte what Python's
    /// `json.dumps(value, indent=2)` prints: every non-ASCII character is
    /// escaped as `\uXXXX` (a surrogate pair above U+FFFF) and `\b`, `\f`
    /// keep their short forms. Reports consumed by tools written against the
    /// earlier Python commands keep their exact bytes.
    pub fn render_ascii(&self) -> String {
        let mut out = String::new();
        self.write(&mut out, 0, true);
        out.push('\n');
        out
    }

    /// The same value with every object's keys in sorted order, at any depth
    /// (`sort_keys=True`). Keys of equal text keep their order.
    pub fn sorted(self) -> Json {
        match self {
            Json::Array(items) => Json::Array(items.into_iter().map(Json::sorted).collect()),
            Json::Object(fields) => {
                let mut fields: Vec<(String, Json)> =
                    fields.into_iter().map(|(k, v)| (k, v.sorted())).collect();
                fields.sort_by(|a, b| a.0.cmp(&b.0));
                Json::Object(fields)
            }
            other => other,
        }
    }

    /// Whether any object, at any depth, repeats a key.
    pub fn has_duplicate_keys(&self) -> bool {
        match self {
            Json::Array(items) => items.iter().any(Json::has_duplicate_keys),
            Json::Object(fields) => {
                let mut seen = std::collections::BTreeSet::new();
                fields
                    .iter()
                    .any(|(key, value)| !seen.insert(key.as_str()) || value.has_duplicate_keys())
            }
            _ => false,
        }
    }

    /// One line, for JSON Lines output.
    #[cfg(test)]
    pub fn render_compact(&self) -> String {
        let mut out = String::new();
        self.write_compact(&mut out, false);
        out
    }

    fn write(&self, out: &mut String, indent: usize, ascii: bool) {
        match self {
            Json::Array(items) if !items.is_empty() => {
                out.push_str("[\n");
                for (index, item) in items.iter().enumerate() {
                    push_indent(out, indent + 1);
                    item.write(out, indent + 1, ascii);
                    if index + 1 < items.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                push_indent(out, indent);
                out.push(']');
            }
            Json::Object(fields) if !fields.is_empty() => {
                out.push_str("{\n");
                for (index, (key, value)) in fields.iter().enumerate() {
                    push_indent(out, indent + 1);
                    write_string(out, key, ascii);
                    out.push_str(": ");
                    value.write(out, indent + 1, ascii);
                    if index + 1 < fields.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                push_indent(out, indent);
                out.push('}');
            }
            other => other.write_compact(out, ascii),
        }
    }

    fn write_compact(&self, out: &mut String, ascii: bool) {
        match self {
            Json::Null => out.push_str("null"),
            Json::Bool(value) => out.push_str(if *value { "true" } else { "false" }),
            Json::Int(value) => out.push_str(&value.to_string()),
            Json::Float(value) if value.is_finite() => {
                let text = format!("{value}");
                out.push_str(&text);
                if !text.contains(['.', 'e', 'E']) {
                    out.push_str(".0");
                }
            }
            Json::Float(_) => out.push_str("null"),
            Json::Str(value) => write_string(out, value, ascii),
            Json::Array(items) => {
                out.push('[');
                for (index, item) in items.iter().enumerate() {
                    if index > 0 {
                        out.push(',');
                    }
                    item.write_compact(out, ascii);
                }
                out.push(']');
            }
            Json::Object(fields) => {
                out.push('{');
                for (index, (key, value)) in fields.iter().enumerate() {
                    if index > 0 {
                        out.push(',');
                    }
                    write_string(out, key, ascii);
                    out.push(':');
                    value.write_compact(out, ascii);
                }
                out.push('}');
            }
        }
    }
}

fn push_indent(out: &mut String, indent: usize) {
    for _ in 0..indent {
        out.push_str("  ");
    }
}

fn write_string(out: &mut String, value: &str, ascii: bool) {
    out.push('"');
    for c in value.chars() {
        push_escaped(out, c, ascii);
    }
    out.push('"');
}

fn push_escaped(out: &mut String, c: char, ascii: bool) {
    match short_escape(c, ascii) {
        Some(escape) => out.push_str(escape),
        None => push_plain(out, c, ascii),
    }
}

/// The two-character escape for `c`, when JSON has one.
fn short_escape(c: char, ascii: bool) -> Option<&'static str> {
    match c {
        '"' => Some("\\\""),
        '\\' => Some("\\\\"),
        '\n' => Some("\\n"),
        '\r' => Some("\\r"),
        '\t' => Some("\\t"),
        '\u{8}' if ascii => Some("\\b"),
        '\u{c}' if ascii => Some("\\f"),
        _ => None,
    }
}

fn push_plain(out: &mut String, c: char, ascii: bool) {
    if (c as u32) < 0x20 {
        out.push_str(&format!("\\u{:04x}", c as u32));
    } else if ascii && !c.is_ascii() {
        push_utf16_units(out, c);
    } else {
        out.push(c);
    }
}

/// A non-ASCII character as `\uXXXX` escapes, a surrogate pair when needed.
fn push_utf16_units(out: &mut String, c: char) {
    let mut units = [0u16; 2];
    for unit in c.encode_utf16(&mut units) {
        out.push_str(&format!("\\u{unit:04x}"));
    }
}

impl From<&str> for Json {
    fn from(value: &str) -> Json {
        Json::Str(value.to_string())
    }
}

impl From<String> for Json {
    fn from(value: String) -> Json {
        Json::Str(value)
    }
}

impl From<bool> for Json {
    fn from(value: bool) -> Json {
        Json::Bool(value)
    }
}

impl From<u64> for Json {
    fn from(value: u64) -> Json {
        Json::Int(i64::try_from(value).unwrap_or(i64::MAX))
    }
}

impl From<usize> for Json {
    fn from(value: usize) -> Json {
        Json::from(value as u64)
    }
}

impl From<u32> for Json {
    fn from(value: u32) -> Json {
        Json::Int(i64::from(value))
    }
}

impl From<i32> for Json {
    fn from(value: i32) -> Json {
        Json::Int(i64::from(value))
    }
}

impl From<f64> for Json {
    fn from(value: f64) -> Json {
        Json::Float(value)
    }
}

impl<T: Into<Json>> From<Option<T>> for Json {
    fn from(value: Option<T>) -> Json {
        value.map_or(Json::Null, Into::into)
    }
}

impl<T: Into<Json>> From<Vec<T>> for Json {
    fn from(value: Vec<T>) -> Json {
        Json::Array(value.into_iter().map(Into::into).collect())
    }
}

/// The string value of `"key": "..."` in JSON text written by [`Json`]
/// (enough to read back the harness's own records; not a general parser).
pub fn string_field(text: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\":");
    let start = text.find(&needle)? + needle.len();
    let rest = text[start..].trim_start().strip_prefix('"')?;
    let mut value = String::new();
    let mut chars = rest.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(value),
            '\\' => match chars.next()? {
                'n' => value.push('\n'),
                't' => value.push('\t'),
                'r' => value.push('\r'),
                'u' => {
                    let hex: String = chars.by_ref().take(4).collect();
                    value.push(char::from_u32(u32::from_str_radix(&hex, 16).ok()?)?);
                }
                other => value.push(other),
            },
            c => value.push(c),
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn objects_keep_field_order_and_escape_strings() {
        let value = Json::object()
            .field("b", 1u32)
            .field("a", "x\"y\n")
            .field("list", vec!["p", "q"])
            .field("none", Option::<u32>::None)
            .field("rate", 0.5);
        assert_eq!(
            value.render_compact(),
            r#"{"b":1,"a":"x\"y\n","list":["p","q"],"none":null,"rate":0.5}"#
        );
        assert!(value.render().starts_with("{\n  \"b\": 1,\n"));
    }

    #[test]
    fn whole_floats_stay_floats_and_non_finite_is_null() {
        assert_eq!(Json::from(2.0).render_compact(), "2.0");
        assert_eq!(Json::from(f64::NAN).render_compact(), "null");
    }

    #[test]
    fn a_written_string_field_reads_back() {
        let text = Json::object()
            .field("verdict", "SemanticMismatch")
            .field("detail", "a \"quoted\"\nline")
            .render();
        assert_eq!(
            string_field(&text, "verdict").as_deref(),
            Some("SemanticMismatch")
        );
        assert_eq!(
            string_field(&text, "detail").as_deref(),
            Some("a \"quoted\"\nline")
        );
        assert_eq!(string_field(&text, "missing"), None);
    }
}

/// Parse a Cargo metadata response without pulling a dependency into xtask.
pub fn parse(text: &str) -> Result<Json, String> {
    let mut p = Parser { text, pos: 0 };
    let value = p.value(0)?;
    p.ws();
    if p.pos != text.len() {
        return Err(p.error("trailing JSON data"));
    }
    Ok(value)
}

impl Json {
    pub fn get(&self, key: &str) -> Option<&Self> {
        match self {
            Self::Object(fields) => fields.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Self]> {
        match self {
            Self::Array(values) => Some(values),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&[(String, Json)]> {
        match self {
            Self::Object(fields) => Some(fields),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(value) => Some(*value),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(value) => Some(value),
            _ => None,
        }
    }
}

struct Parser<'a> {
    text: &'a str,
    pos: usize,
}

impl Parser<'_> {
    fn error(&self, message: &str) -> String {
        format!("{message} at byte {}", self.pos)
    }

    fn peek(&self) -> Option<char> {
        self.text[self.pos..].chars().next()
    }

    fn bump(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += c.len_utf8();
        Some(c)
    }

    fn ws(&mut self) {
        while matches!(self.peek(), Some(' ' | '\t' | '\n' | '\r')) {
            self.bump();
        }
    }

    fn expect(&mut self, c: char) -> Result<(), String> {
        self.ws();
        if self.bump() == Some(c) {
            Ok(())
        } else {
            Err(self.error(&format!("expected {c}")))
        }
    }

    fn hex(&mut self) -> Result<u16, String> {
        let mut value = 0;
        for _ in 0..4 {
            let digit = self
                .bump()
                .and_then(|c| c.to_digit(16))
                .ok_or_else(|| self.error("invalid Unicode escape"))?;
            value = value * 16 + digit as u16;
        }
        Ok(value)
    }

    fn string(&mut self) -> Result<String, String> {
        self.expect('"')?;
        let mut value = String::new();
        loop {
            match self.bump() {
                Some('"') => return Ok(value),
                Some('\\') => match self.bump() {
                    Some(c @ ('"' | '\\' | '/')) => value.push(c),
                    Some('b') => value.push('\u{8}'),
                    Some('f') => value.push('\u{c}'),
                    Some('n') => value.push('\n'),
                    Some('r') => value.push('\r'),
                    Some('t') => value.push('\t'),
                    Some('u') => {
                        let first = self.hex()?;
                        let scalar = if (0xd800..=0xdbff).contains(&first) {
                            if self.bump() != Some('\\') || self.bump() != Some('u') {
                                return Err(self.error("missing low surrogate"));
                            }
                            let second = self.hex()?;
                            if !(0xdc00..=0xdfff).contains(&second) {
                                return Err(self.error("invalid low surrogate"));
                            }
                            0x10000 + ((u32::from(first) - 0xd800) << 10) + u32::from(second)
                                - 0xdc00
                        } else {
                            u32::from(first)
                        };
                        value.push(
                            char::from_u32(scalar)
                                .ok_or_else(|| self.error("invalid Unicode scalar"))?,
                        );
                    }
                    _ => return Err(self.error("invalid string escape")),
                },
                Some(c) if c >= '\u{20}' => value.push(c),
                _ => return Err(self.error("invalid or unterminated JSON string")),
            }
        }
    }

    fn literal(&mut self, text: &str, value: Json) -> Result<Json, String> {
        if self.text[self.pos..].starts_with(text) {
            self.pos += text.len();
            Ok(value)
        } else {
            Err(self.error("invalid literal"))
        }
    }

    fn digits(&mut self) -> Result<(), String> {
        let start = self.pos;
        while self.peek().is_some_and(|c| c.is_ascii_digit()) {
            self.bump();
        }
        if self.pos == start {
            return Err(self.error("expected digit"));
        }
        Ok(())
    }

    fn number(&mut self) -> Result<Json, String> {
        let start = self.pos;
        if self.peek() == Some('-') {
            self.bump();
        }
        if self.peek() == Some('0') {
            self.bump();
        } else {
            self.digits()?;
        }
        if self.peek() == Some('.') {
            self.bump();
            self.digits()?;
        }
        if matches!(self.peek(), Some('e' | 'E')) {
            self.bump();
            if matches!(self.peek(), Some('+' | '-')) {
                self.bump();
            }
            self.digits()?;
        }
        let token = &self.text[start..self.pos];
        if let Ok(value) = token.parse::<i64>() {
            return Ok(Json::Int(value));
        }
        let value: f64 = token.parse().map_err(|_| self.error("invalid number"))?;
        if !value.is_finite() {
            return Err(self.error("number out of range"));
        }
        Ok(Json::Float(value))
    }

    fn value(&mut self, depth: usize) -> Result<Json, String> {
        if depth > 128 {
            return Err(self.error("JSON nesting limit exceeded"));
        }
        self.ws();
        match self.peek() {
            Some('"') => self.string().map(Json::Str),
            Some('n') => self.literal("null", Json::Null),
            Some('t') => self.literal("true", Json::Bool(true)),
            Some('f') => self.literal("false", Json::Bool(false)),
            Some('-' | '0'..='9') => self.number(),
            Some('[') => {
                self.bump();
                self.ws();
                let mut values = Vec::new();
                if self.peek() != Some(']') {
                    loop {
                        values.push(self.value(depth + 1)?);
                        self.ws();
                        if self.peek() != Some(',') {
                            break;
                        }
                        self.bump();
                    }
                }
                self.expect(']')?;
                Ok(Json::Array(values))
            }
            Some('{') => {
                self.bump();
                self.ws();
                let mut fields = Vec::new();
                if self.peek() != Some('}') {
                    loop {
                        let key = self.string()?;
                        self.expect(':')?;
                        fields.push((key, self.value(depth + 1)?));
                        self.ws();
                        if self.peek() != Some(',') {
                            break;
                        }
                        self.bump();
                    }
                }
                self.expect('}')?;
                Ok(Json::Object(fields))
            }
            _ => Err(self.error("expected JSON value")),
        }
    }
}

#[cfg(test)]
mod parser_tests {
    use super::*;

    #[test]
    fn reads_nested_cargo_style_json_and_unicode() {
        let value =
            parse(r#"{"packages":[{"name":"a\u00e9\ud83d\ude00","kind":["bench"]}],"version":1}"#)
                .unwrap();
        let packages = value.get("packages").unwrap().as_array().unwrap();
        assert_eq!(packages[0].get("name").unwrap().as_str(), Some("aé😀"));
        assert_eq!(parse(&value.render()).unwrap(), value);
    }

    #[test]
    fn rejects_truncated_or_invalid_json() {
        for input in ["[1,]", "01", "1.", "1e", "null true", r#""\ud800""#, "{"] {
            assert!(parse(input).is_err(), "{input}");
        }
    }
}
