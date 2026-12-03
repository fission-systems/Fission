//! Port of `decompiler/cpp/xml.hh` + `xml.cc` (generated from `xml.y`) — the
//! lightweight (and incomplete) XML parser used for marshaling data to and
//! from the decompiler (W1, item `w1-base-xml`).
//!
//! Per LOSS-006 (`docs/rust-port/losses.md`) the bison-generated automaton is
//! replaced by a hand-written parser that reproduces the *grammar semantics*
//! of `xml.y` exactly — the same accepted language (including the quirks
//! below), the same scanner-mode protocol, the same SAX callback sequence,
//! and the same error strings:
//!
//! - The scanner (`XmlScan`) is a line-for-line transcription, including
//!   the 4-byte lookahead, the synthetic `'\n'` injected at end of stream, a
//!   NUL byte acting as end of stream, and the **signed-char** semantics of
//!   the oracle platform (bytes >= 0x80 become negative lookahead values, so
//!   they fail `isChar` in comments/CDATA, and byte 0xFF is indistinguishable
//!   from end of stream — exactly as on x86-64 g++).
//! - bison maps any token value <= 0 to `$end`; the hand parser does too.
//! - The 8 declared shift/reduce conflicts (`%expect 8`) all resolve as
//!   shifts: whitespace runs are absorbed greedily, and `<?x` at the very
//!   start of the document is committed to the `<?xml ...?>` declaration.
//! - Quirks preserved deliberately: processing instructions are rejected
//!   ("Processing instructions are not supported"), DTDs are rejected
//!   ("DTD's not supported") — but a `<!DOCTYPE` as the *first* thing in the
//!   document is a plain "syntax error" because `doctypepro` only follows a
//!   non-empty `prologpre`; a closing tag's name is **not** checked against
//!   its opening tag (`xml.y:191` discards it); the document grammar accepts
//!   exactly one trailing `Misc` after the root element, so a trailing
//!   comment can never parse (the synthetic `'\n'` always follows it);
//!   unknown entity references decode to byte 0xFF (`(char)-1`); character
//!   references append only the **low byte** of the converted value.
//! - Content and attribute values are **byte strings** (`Vec<u8>`), exactly
//!   like the C++ `std::string`: datatest `<bytechunk>` payloads and
//!   reference-decoded bytes (e.g. `&#xc2;&#xa3;`) round-trip byte-for-byte
//!   and need not be valid UTF-8.  Element and attribute *names* are
//!   scanner-restricted to ASCII and exposed as `&str`.
//! - All-whitespace content runs go to `ContentHandler::ignorable_whitespace`
//!   (which the DOM builder drops), mirroring `print_content` in `xml.y`.
//!
//! Deliberate API departures (all invisible to the C++ oracle's tests):
//!
//! - Input is `&[u8]` instead of `std::istream` (callers read files/strings
//!   into memory first; `DocumentStorage::open_document` does the read).
//! - `Element::getParent` is not ported: the Rust DOM is an owned tree
//!   (children held as `Rc<Element>` so `DocumentStorage::register_tag` can
//!   alias into it).  No vendored C++ outside `xml.cc` calls `getParent`.
//! - `ContentHandler::setDocumentLocator` is not ported (`Locator` is a
//!   `void*` placeholder upstream and the parser never invokes it).
//! - `xml_parse`'s `dbg` parameter (bison's `yydebug` trace) is dropped.
//! - `DecoderError` is [`SlaError::Decoder`] (see `error.rs`): it stays
//!   *outside* the C++ `LowlevelError` hierarchy.
//!
//! Nesting depth note (LOSS-010): bison's parse stack grows on the heap up
//! to a hard cap (`YYMAXDEPTH` 10000, xml.cc:971), so the C++ parser rejects
//! deeply nested documents cleanly — element nesting to depth 4997 parses,
//! depth >= 4998 fails with "memory exhausted" and `xml_parse` returns 2
//! (xml.cc:2042-2043).  The hand parser is *iterative* over element nesting
//! (an explicit open-element stack) and does **not** emulate the cap:
//! arbitrarily deep documents are accepted, a documented accept/reject
//! divergence on pathological input (`docs/rust-port/losses.md` LOSS-010).
//! Teardown is likewise non-recursive ([`Element`]'s worklist `Drop`), so
//! neither parsing nor dropping a deep DOM can overflow the Rust call stack.



// ---------------------------------------------------------------------------
// Token codes (XmlScan::token, xml.y:45-53). Values <= 255 are byte values.
// ---------------------------------------------------------------------------






// ---------------------------------------------------------------------------
// Attributes
// ---------------------------------------------------------------------------



// ---------------------------------------------------------------------------
// ContentHandler (the SAX interface)
// ---------------------------------------------------------------------------


// ---------------------------------------------------------------------------
// Element / Document
// ---------------------------------------------------------------------------








// ---------------------------------------------------------------------------
// TreeHandler
// ---------------------------------------------------------------------------





// ---------------------------------------------------------------------------
// DocumentStorage
// ---------------------------------------------------------------------------



// ---------------------------------------------------------------------------
// XmlScan — the XML character scanner (xml.y:33-104, 222-449)
// ---------------------------------------------------------------------------





// ---------------------------------------------------------------------------
// Grammar action helpers (xml.y:451-502)
// ---------------------------------------------------------------------------




// ---------------------------------------------------------------------------
// The parser — hand-written replacement for the bison automaton (LOSS-006)
// ---------------------------------------------------------------------------
//
// Faithfulness notes: the bison grammar arms the scanner mode inside
// reduction actions that all fire as *default reductions* (no lookahead is
// fetched first), so a recursive parser that sets the mode immediately
// before each fetch consumes the byte stream identically.  The shift/reduce
// conflicts (`%expect 8`) resolve as shifts: whitespace runs extend `S`
// greedily, and `<?` followed by `x` at the very start of the document is
// committed to the XML declaration.  bison normalizes any token <= 0 to
// `$end`, which `fetch` reproduces.



// ---------------------------------------------------------------------------
// Public parse entry points
// ---------------------------------------------------------------------------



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

// Some helper functions for writing XML documents directly to a stream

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
    s.extend_from_slice(if val { b"true".as_slice() } else { b"false".as_slice() });
    s.push(b'"');
}


// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

