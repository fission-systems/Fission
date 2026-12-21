//! Python `json.dumps` output, byte for byte, for the regeneration tools.
//!
//! `ensure_ascii=True` always: every non-ASCII char is `\uXXXX` (lowercase
//! hex), with a surrogate pair above U+FFFF. Floats are written the way
//! `serde_json` writes them (shortest round-trip, `1.0` stays `1.0`); that
//! agrees with Python's `repr` except for exponent forms (`1e16` against
//! Python's `1e+16`), which no regeneration input contains.

use serde_json::Value;

/// The item and key separators of `json.dumps`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Separators {
    /// Python's default: `", "` and `": "`, except that an `indent` makes the
    /// item separator `","` (Python 3.4 and later).
    Default,
    /// `separators=(",", ":")`.
    Compact,
}

/// `json.dumps(value, indent=indent, sort_keys=sort_keys)`: default separators.
pub fn to_string(value: &Value, indent: Option<usize>, sort_keys: bool) -> String {
    to_string_with(value, indent, sort_keys, Separators::Default)
}

/// `json.dumps(value, indent=indent, sort_keys=sort_keys, separators=...)`.
pub fn to_string_with(
    value: &Value,
    indent: Option<usize>,
    sort_keys: bool,
    separators: Separators,
) -> String {
    let (item, key) = match (separators, indent) {
        (Separators::Compact, _) => (",", ":"),
        (Separators::Default, Some(_)) => (",", ": "),
        (Separators::Default, None) => (", ", ": "),
    };
    let mut out = String::new();
    Writer {
        indent,
        sort_keys,
        item,
        key,
    }
    .value(value, 0, &mut out);
    out
}

struct Writer {
    indent: Option<usize>,
    sort_keys: bool,
    item: &'static str,
    key: &'static str,
}

impl Writer {
    fn newline(&self, level: usize, out: &mut String) {
        if let Some(width) = self.indent {
            out.push('\n');
            out.extend(std::iter::repeat_n(' ', width * level));
        }
    }

    fn value(&self, value: &Value, level: usize, out: &mut String) {
        match value {
            Value::Null => out.push_str("null"),
            Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Value::Number(n) => out.push_str(&n.to_string()),
            Value::String(s) => string(s, out),
            Value::Array(items) => {
                if items.is_empty() {
                    out.push_str("[]");
                    return;
                }
                out.push('[');
                for (i, v) in items.iter().enumerate() {
                    if i > 0 {
                        out.push_str(self.item);
                    }
                    self.newline(level + 1, out);
                    self.value(v, level + 1, out);
                }
                self.newline(level, out);
                out.push(']');
            }
            Value::Object(map) => {
                if map.is_empty() {
                    out.push_str("{}");
                    return;
                }
                let mut entries: Vec<_> = map.iter().collect();
                if self.sort_keys {
                    // Byte order of UTF-8 is code point order, as Python sorts `str`.
                    entries.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
                }
                out.push('{');
                for (i, (k, v)) in entries.into_iter().enumerate() {
                    if i > 0 {
                        out.push_str(self.item);
                    }
                    self.newline(level + 1, out);
                    string(k, out);
                    out.push_str(self.key);
                    self.value(v, level + 1, out);
                }
                self.newline(level, out);
                out.push('}');
            }
        }
    }
}

/// `json.dumps(s)` for a string: quoted, `ensure_ascii` escapes.
pub fn quote(s: &str) -> String {
    let mut out = String::new();
    string(s, &mut out);
    out
}

fn string(s: &str, out: &mut String) {
    use std::fmt::Write;
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 || c == '\u{7f}' => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c if c.is_ascii() => out.push(c), // 0x20..=0x7e (`[^ -~]` is escaped)
            c => {
                let mut units = [0u16; 2];
                for unit in c.encode_utf16(&mut units) {
                    let _ = write!(out, "\\u{unit:04x}");
                }
            }
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn non_ascii_is_escaped_lowercase() {
        assert_eq!(to_string(&json!("é"), None, false), r#""\u00e9""#);
    }

    #[test]
    fn astral_chars_are_surrogate_pairs() {
        assert_eq!(to_string(&json!("😀"), None, false), r#""\ud83d\ude00""#);
    }

    #[test]
    fn control_and_quote_escapes() {
        assert_eq!(
            to_string(&json!("a\"b\\c\n\r\t\u{8}\u{c}\u{1}\u{7f}"), None, false),
            "\"a\\\"b\\\\c\\n\\r\\t\\b\\f\\u0001\\u007f\""
        );
    }

    #[test]
    fn sort_keys_sorts_nested_by_code_point() {
        let v = json!({"b": {"z": 1, "a": 2}, "a": [ {"y": 1, "x": 2} ], "é": 0});
        assert_eq!(
            to_string_with(&v, None, true, Separators::Compact),
            r#"{"a":[{"x":2,"y":1}],"b":{"a":2,"z":1},"\u00e9":0}"#
        );
    }

    #[test]
    fn default_and_compact_separators() {
        let v = json!({"a": [1, 2]});
        assert_eq!(to_string(&v, None, false), r#"{"a": [1, 2]}"#);
        assert_eq!(
            to_string_with(&v, None, false, Separators::Compact),
            r#"{"a":[1,2]}"#
        );
    }

    #[test]
    fn numbers_keep_their_form() {
        assert_eq!(to_string(&json!([1, 1.0, -3]), None, false), "[1, 1.0, -3]");
    }

    #[test]
    fn indent_matches_python() {
        let v = json!({"a": [1, {}], "b": []});
        assert_eq!(
            to_string(&v, Some(2), true),
            "{\n  \"a\": [\n    1,\n    {}\n  ],\n  \"b\": []\n}"
        );
    }
}
