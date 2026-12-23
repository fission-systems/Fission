//! The `structures.json` record shape shared by the struct extractors.
//!
//! ```text
//! [{"name": "String", "size_32": 24, "size_64": 24,
//!   "fields": [{"name": "data_ptr", "type_name": "u8*",
//!               "offset_32": 0, "offset_64": 0, "size_32": 8, "size_64": 8}]}]
//! ```
//!
//! Python writes these with `json.dumps(structs, indent=2)` and keeps each
//! dict's insertion order (`name, size_32, size_64, fields`; `name, type_name,
//! offset_32, offset_64, size_32, size_64`). `serde_json::Value` objects are
//! key-sorted here, so [`render`] writes that order by hand.

use serde::{Deserialize, Serialize};

use super::py_json::quote;

/// One field of a struct.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldLayout {
    pub name: String,
    pub type_name: String,
    pub offset_32: i64,
    pub offset_64: i64,
    pub size_32: i64,
    pub size_64: i64,
}

/// A struct and its fields, with both pointer widths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructLayout {
    pub name: String,
    pub size_32: i64,
    pub size_64: i64,
    pub fields: Vec<FieldLayout>,
}

/// `json.dumps(structs, indent=2)`: no trailing newline.
pub fn render(structs: &[StructLayout]) -> String {
    if structs.is_empty() {
        return "[]".to_owned();
    }
    let mut out = String::from("[");
    for (i, s) in structs.iter().enumerate() {
        out.push_str(if i == 0 { "\n  {\n" } else { ",\n  {\n" });
        out.push_str(&format!("    \"name\": {},\n", quote(&s.name)));
        out.push_str(&format!("    \"size_32\": {},\n", s.size_32));
        out.push_str(&format!("    \"size_64\": {},\n", s.size_64));
        if s.fields.is_empty() {
            out.push_str("    \"fields\": []\n  }");
            continue;
        }
        out.push_str("    \"fields\": [");
        for (j, f) in s.fields.iter().enumerate() {
            out.push_str(if j == 0 {
                "\n      {\n"
            } else {
                ",\n      {\n"
            });
            out.push_str(&format!("        \"name\": {},\n", quote(&f.name)));
            out.push_str(&format!(
                "        \"type_name\": {},\n",
                quote(&f.type_name)
            ));
            out.push_str(&format!("        \"offset_32\": {},\n", f.offset_32));
            out.push_str(&format!("        \"offset_64\": {},\n", f.offset_64));
            out.push_str(&format!("        \"size_32\": {},\n", f.size_32));
            out.push_str(&format!("        \"size_64\": {}\n      }}", f.size_64));
        }
        out.push_str("\n    ]\n  }");
    }
    out.push_str("\n]");
    out
}

/// Parses a `structures.json` file (`json.load`).
pub fn parse(text: &str) -> Result<Vec<StructLayout>, serde_json::Error> {
    serde_json::from_str(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn field(name: &str, type_name: &str, off: i64, size: i64) -> FieldLayout {
        FieldLayout {
            name: name.into(),
            type_name: type_name.into(),
            offset_32: off,
            offset_64: off,
            size_32: size,
            size_64: size,
        }
    }

    #[test]
    fn render_matches_python_indent_two_in_insertion_order() {
        let s = StructLayout {
            name: "caf\u{e9}".into(),
            size_32: 8,
            size_64: 16,
            fields: vec![field("p", "char*", 0, 4), field("q", "int", 4, 4)],
        };
        let empty = StructLayout {
            name: "E".into(),
            size_32: 0,
            size_64: 0,
            fields: vec![],
        };
        let expected = "[\n  {\n    \"name\": \"caf\\u00e9\",\n    \"size_32\": 8,\n    \"size_64\": 16,\n    \"fields\": [\n      {\n        \"name\": \"p\",\n        \"type_name\": \"char*\",\n        \"offset_32\": 0,\n        \"offset_64\": 0,\n        \"size_32\": 4,\n        \"size_64\": 4\n      },\n      {\n        \"name\": \"q\",\n        \"type_name\": \"int\",\n        \"offset_32\": 4,\n        \"offset_64\": 4,\n        \"size_32\": 4,\n        \"size_64\": 4\n      }\n    ]\n  },\n  {\n    \"name\": \"E\",\n    \"size_32\": 0,\n    \"size_64\": 0,\n    \"fields\": []\n  }\n]";
        assert_eq!(render(&[s, empty]), expected);
        assert_eq!(render(&[]), "[]");
    }

    #[test]
    fn parse_round_trips_render() {
        let s = vec![StructLayout {
            name: "A".into(),
            size_32: 4,
            size_64: 8,
            fields: vec![field("x", "int", 0, 4)],
        }];
        assert_eq!(parse(&render(&s)).unwrap(), s);
        assert!(parse("[{\"name\": \"A\"}]").is_err());
    }
}
