// Modified for Fission from kuna's decompiler/crates/kuna-base/src/xml.rs (Apache-2.0, kuna c6cf22c45f5eb608808e71d6f1e85ff59d243cfe); see the crate README.md.
//! XML escaping and attribute writers, from `decompiler/cpp/xml.{hh,cc}`.
//!
//! Only the writers that `XmlEncode` uses for `fission_slacomp -y` (the XML
//! debug form of a `.sla`) are kept; kuna's XML parser and DOM were dropped
//! because the compiler never reads XML.

/// Send the given bytes to a stream, escaping characters with special XML
/// meaning (`xml_escape`).
///
/// This makes the following character substitutions:
///   - `<` => `&lt;`
///   - `>` => `&gt;`
///   - `&` => `&amp;`
///   - `"` => `&quot;`
///   - `'` => `&apos;`
///
/// (The C++ version stops at a NUL terminator; the slice length is the
/// boundary here.)
pub fn xml_escape(s: &mut Vec<u8>, str_: &[u8]) {
    for &b in str_ {
        match b {
            b'<' => s.extend_from_slice(b"&lt;"),
            b'>' => s.extend_from_slice(b"&gt;"),
            b'&' => s.extend_from_slice(b"&amp;"),
            b'"' => s.extend_from_slice(b"&quot;"),
            b'\'' => s.extend_from_slice(b"&apos;"),
            _ => s.push(b),
        }
    }
}

/// Output an XML attribute name/value pair to stream (`a_v`).
pub fn a_v(s: &mut Vec<u8>, attr: &str, val: &[u8]) {
    s.push(b' ');
    s.extend_from_slice(attr.as_bytes());
    s.extend_from_slice(b"=\"");
    xml_escape(s, val);
    s.push(b'"');
}

/// Output the given signed integer (decimal) as an XML attribute value
/// (`a_v_i`; C++ `intb` -> `i64`).
pub fn a_v_i(s: &mut Vec<u8>, attr: &str, val: i64) {
    s.push(b' ');
    s.extend_from_slice(attr.as_bytes());
    s.extend_from_slice(b"=\"");
    s.extend_from_slice(format!("{val}").as_bytes());
    s.push(b'"');
}

/// Output the given unsigned integer (`0x` hex) as an XML attribute value
/// (`a_v_u`; C++ `uintb` -> `u64`).
pub fn a_v_u(s: &mut Vec<u8>, attr: &str, val: u64) {
    s.push(b' ');
    s.extend_from_slice(attr.as_bytes());
    s.extend_from_slice(b"=\"0x");
    s.extend_from_slice(format!("{val:x}").as_bytes());
    s.push(b'"');
}

/// Output the given boolean value as an XML attribute (`a_v_b`).
pub fn a_v_b(s: &mut Vec<u8>, attr: &str, val: bool) {
    s.push(b' ');
    s.extend_from_slice(attr.as_bytes());
    s.extend_from_slice(b"=\"");
    s.extend_from_slice(if val {
        b"true".as_slice()
    } else {
        b"false".as_slice()
    });
    s.push(b'"');
}
