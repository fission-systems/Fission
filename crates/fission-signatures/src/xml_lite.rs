//! A small XML pull reader for Ghidra's pattern files.
//!
//! Written from the XML 1.0 grammar for the parts those files use: elements
//! (start, end, empty), attributes in single or double quotes, character
//! data, comments, CDATA sections, processing instructions / the XML
//! declaration, and a DOCTYPE. Text and attribute values are returned
//! raw, without entity expansion, which is what the pattern parser expects.
//! End tags must match their start tags.
//!
//! The surface mirrors the reader the pattern parser was written against:
//! [`Reader::from_str`], `config_mut().trim_text(..)`, `read_event_into`,
//! and events whose `name()`, `attributes()` and `decode()` behave the same
//! for well-formed input.

use std::borrow::Cow;
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    pub offset: usize,
    pub message: String,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at byte {}", self.message, self.offset)
    }
}

impl std::error::Error for Error {}

/// An element or attribute name (bytes, as in the reader it replaces).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QName(Vec<u8>);

impl AsRef<[u8]> for QName {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attribute {
    pub key: QName,
    /// Raw value between the quotes.
    pub value: Cow<'static, [u8]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BytesStart {
    name: QName,
    attrs: Vec<Attribute>,
}

impl BytesStart {
    pub fn name(&self) -> QName {
        self.name.clone()
    }

    pub fn attributes(&self) -> impl Iterator<Item = Result<Attribute, Error>> + '_ {
        self.attrs.iter().cloned().map(Ok)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BytesEnd {
    name: QName,
}

impl BytesEnd {
    pub fn name(&self) -> QName {
        self.name.clone()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BytesText(String);

impl BytesText {
    pub fn decode(&self) -> Result<Cow<'_, str>, Error> {
        Ok(Cow::Borrowed(&self.0))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Start(BytesStart),
    Empty(BytesStart),
    End(BytesEnd),
    Text(BytesText),
    Comment(String),
    CData(String),
    /// `<?...?>`, including the XML declaration.
    Pi(String),
    DocType(String),
    Eof,
}

#[derive(Debug, Clone, Default)]
pub struct Config {
    trim_text: bool,
}

impl Config {
    /// Strip leading and trailing whitespace from text, and drop text that
    /// is only whitespace.
    pub fn trim_text(&mut self, trim: bool) {
        self.trim_text = trim;
    }
}

pub struct Reader<'a> {
    src: &'a str,
    pos: usize,
    open: Vec<Vec<u8>>,
    config: Config,
}

fn is_name_char(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | ':')
}

impl<'a> Reader<'a> {
    pub fn from_str(src: &'a str) -> Self {
        Self {
            src,
            pos: 0,
            open: Vec::new(),
            config: Config::default(),
        }
    }

    pub fn config_mut(&mut self) -> &mut Config {
        &mut self.config
    }

    fn err<T>(&self, message: impl Into<String>) -> Result<T, Error> {
        Err(Error {
            offset: self.pos,
            message: message.into(),
        })
    }

    fn rest(&self) -> &'a str {
        &self.src[self.pos..]
    }

    /// Text up to (not including) `end`, advancing past `end`.
    fn take_until(&mut self, end: &str, what: &str) -> Result<&'a str, Error> {
        match self.rest().find(end) {
            Some(i) => {
                let s = &self.rest()[..i];
                self.pos += i + end.len();
                Ok(s)
            }
            None => self.err(format!("unterminated {what}")),
        }
    }

    fn skip_ws(&mut self) {
        let trimmed = self.rest().trim_start_matches([' ', '\t', '\r', '\n']);
        self.pos = self.src.len() - trimmed.len();
    }

    fn name(&mut self) -> Result<Vec<u8>, Error> {
        let rest = self.rest();
        let len = rest
            .char_indices()
            .find(|&(_, c)| !is_name_char(c))
            .map_or(rest.len(), |(i, _)| i);
        if len == 0 {
            return self.err("expected a name");
        }
        self.pos += len;
        Ok(rest[..len].as_bytes().to_vec())
    }

    /// The buffer argument exists for call-site compatibility; events own
    /// their data.
    pub fn read_event_into(&mut self, _buf: &mut Vec<u8>) -> Result<Event, Error> {
        loop {
            if self.pos >= self.src.len() {
                if let Some(name) = self.open.last() {
                    return self.err(format!(
                        "unclosed element <{}>",
                        String::from_utf8_lossy(name)
                    ));
                }
                return Ok(Event::Eof);
            }
            if !self.rest().starts_with('<') {
                let end = self.rest().find('<').unwrap_or(self.rest().len());
                let raw = &self.rest()[..end];
                self.pos += end;
                if self.config.trim_text {
                    let t = raw.trim_matches([' ', '\t', '\r', '\n']);
                    if t.is_empty() {
                        continue;
                    }
                    return Ok(Event::Text(BytesText(t.to_string())));
                }
                return Ok(Event::Text(BytesText(raw.to_string())));
            }
            let rest = self.rest();
            if rest.starts_with("<!--") {
                self.pos += 4;
                let body = self.take_until("-->", "comment")?;
                return Ok(Event::Comment(body.to_string()));
            }
            if rest.starts_with("<![CDATA[") {
                self.pos += 9;
                let body = self.take_until("]]>", "CDATA section")?;
                return Ok(Event::CData(body.to_string()));
            }
            if rest.starts_with("<?") {
                self.pos += 2;
                let body = self.take_until("?>", "processing instruction")?;
                return Ok(Event::Pi(body.to_string()));
            }
            if rest.starts_with("<!") {
                // DOCTYPE, possibly with an internal subset in brackets.
                self.pos += 2;
                let start = self.pos;
                let mut depth = 0i32;
                for (i, c) in self.rest().char_indices() {
                    match c {
                        '[' => depth += 1,
                        ']' => depth -= 1,
                        '>' if depth <= 0 => {
                            let body = self.src[start..start + i].to_string();
                            self.pos = start + i + 1;
                            return Ok(Event::DocType(body));
                        }
                        _ => {}
                    }
                }
                return self.err("unterminated declaration");
            }
            if rest.starts_with("</") {
                self.pos += 2;
                let name = self.name()?;
                self.skip_ws();
                if !self.rest().starts_with('>') {
                    return self.err("expected '>' to close an end tag");
                }
                self.pos += 1;
                match self.open.pop() {
                    Some(open) if open == name => {}
                    Some(open) => {
                        return self.err(format!(
                            "expected </{}>, found </{}>",
                            String::from_utf8_lossy(&open),
                            String::from_utf8_lossy(&name)
                        ));
                    }
                    None => {
                        return self
                            .err(format!("unexpected </{}>", String::from_utf8_lossy(&name)));
                    }
                }
                return Ok(Event::End(BytesEnd { name: QName(name) }));
            }
            // Start or empty element.
            self.pos += 1;
            let name = self.name()?;
            let mut attrs = Vec::new();
            loop {
                let before = self.pos;
                self.skip_ws();
                let rest = self.rest();
                if rest.starts_with("/>") {
                    self.pos += 2;
                    return Ok(Event::Empty(BytesStart {
                        name: QName(name),
                        attrs,
                    }));
                }
                if rest.starts_with('>') {
                    self.pos += 1;
                    self.open.push(name.clone());
                    return Ok(Event::Start(BytesStart {
                        name: QName(name),
                        attrs,
                    }));
                }
                if self.pos == before {
                    return self.err("expected whitespace before an attribute");
                }
                let key = self.name()?;
                self.skip_ws();
                if !self.rest().starts_with('=') {
                    return self.err("expected '=' after an attribute name");
                }
                self.pos += 1;
                self.skip_ws();
                let quote = match self.rest().chars().next() {
                    Some(q @ ('"' | '\'')) => q,
                    _ => return self.err("expected a quoted attribute value"),
                };
                self.pos += 1;
                let value = self.take_until(&quote.to_string(), "attribute value")?;
                if value.contains('<') {
                    return self.err("'<' in an attribute value");
                }
                attrs.push(Attribute {
                    key: QName(key),
                    value: Cow::Owned(value.as_bytes().to_vec()),
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn events(xml: &str) -> Vec<Event> {
        let mut r = Reader::from_str(xml);
        r.config_mut().trim_text(true);
        let mut buf = Vec::new();
        let mut out = Vec::new();
        loop {
            match r.read_event_into(&mut buf).expect("well-formed") {
                Event::Eof => return out,
                e => out.push(e),
            }
        }
    }

    #[test]
    fn elements_attributes_text_and_comments() {
        let ev = events(
            "<?xml version=\"1.0\"?>\n<!DOCTYPE x [<!ENTITY a \"b\">]>\n<a k=\"v\" j='w &amp; x'>\n  hi <!-- c --> there\n  <b/><c x = \"1\" ></c>\n</a>",
        );
        assert!(matches!(&ev[0], Event::Pi(p) if p.starts_with("xml")));
        assert!(matches!(&ev[1], Event::DocType(_)));
        let Event::Start(a) = &ev[2] else {
            panic!("{ev:?}")
        };
        assert_eq!(a.name().as_ref(), b"a");
        let attrs: Vec<_> = a.attributes().map(Result::unwrap).collect();
        assert_eq!(attrs[0].key.as_ref(), b"k");
        assert_eq!(attrs[0].value.as_ref(), b"v");
        // Values are raw: no entity expansion.
        assert_eq!(attrs[1].value.as_ref(), b"w &amp; x");
        assert_eq!(ev[3], Event::Text(BytesText("hi".into())));
        assert_eq!(ev[4], Event::Comment(" c ".into()));
        assert_eq!(ev[5], Event::Text(BytesText("there".into())));
        assert!(matches!(&ev[6], Event::Empty(b) if b.name().as_ref() == b"b"));
        assert!(matches!(&ev[7], Event::Start(c) if c.attributes().count() == 1));
        assert!(matches!(&ev[8], Event::End(c) if c.name().as_ref() == b"c"));
        assert!(matches!(&ev[9], Event::End(a) if a.name().as_ref() == b"a"));
        assert_eq!(ev.len(), 10);
    }

    #[test]
    fn untrimmed_text_is_kept_verbatim() {
        let mut r = Reader::from_str("<a> x </a>");
        let mut buf = Vec::new();
        r.read_event_into(&mut buf).unwrap();
        assert_eq!(
            r.read_event_into(&mut buf).unwrap(),
            Event::Text(BytesText(" x ".into()))
        );
    }

    #[test]
    fn malformed_documents_are_errors() {
        for bad in [
            "<a></b>",
            "<a>",
            "</a>",
            "<a b></a>",
            "<a b=c></a>",
            "<!-- x",
            "<a b='x></a>",
        ] {
            let mut r = Reader::from_str(bad);
            let mut buf = Vec::new();
            let mut failed = false;
            for _ in 0..10 {
                match r.read_event_into(&mut buf) {
                    Err(_) => {
                        failed = true;
                        break;
                    }
                    Ok(Event::Eof) => break,
                    Ok(_) => {}
                }
            }
            assert!(failed, "accepted {bad:?}");
        }
    }

    /// Differential: on every shipped Ghidra pattern file, the events the
    /// pattern parser consumes (start, empty, text, end) are identical to
    /// those of the `quick-xml` reader this module replaces.
    #[test]
    fn matches_quick_xml_on_shipped_pattern_files() {
        fn ours(xml: &str) -> Vec<String> {
            let mut r = Reader::from_str(xml);
            r.config_mut().trim_text(true);
            let mut buf = Vec::new();
            let mut out = Vec::new();
            loop {
                let line = match r.read_event_into(&mut buf).expect("ours parses") {
                    Event::Eof => return out,
                    Event::Start(e) => describe(
                        "start",
                        e.name().as_ref(),
                        e.attributes()
                            .map(|a| a.unwrap())
                            .map(|a| (a.key.as_ref().to_vec(), a.value.to_vec())),
                    ),
                    Event::Empty(e) => describe(
                        "empty",
                        e.name().as_ref(),
                        e.attributes()
                            .map(|a| a.unwrap())
                            .map(|a| (a.key.as_ref().to_vec(), a.value.to_vec())),
                    ),
                    Event::End(e) => format!("end {}", String::from_utf8_lossy(e.name().as_ref())),
                    Event::Text(t) => format!("text {}", t.decode().unwrap()),
                    _ => continue,
                };
                out.push(line);
            }
        }
        fn theirs(xml: &str) -> Vec<String> {
            use quick_xml::events::Event as Q;
            let mut r = quick_xml::Reader::from_str(xml);
            r.config_mut().trim_text(true);
            let mut buf = Vec::new();
            let mut out = Vec::new();
            loop {
                buf.clear();
                let line = match r.read_event_into(&mut buf).expect("quick-xml parses") {
                    Q::Eof => return out,
                    Q::Start(e) => describe(
                        "start",
                        e.name().as_ref(),
                        e.attributes()
                            .map(|a| a.unwrap())
                            .map(|a| (a.key.as_ref().to_vec(), a.value.to_vec())),
                    ),
                    Q::Empty(e) => describe(
                        "empty",
                        e.name().as_ref(),
                        e.attributes()
                            .map(|a| a.unwrap())
                            .map(|a| (a.key.as_ref().to_vec(), a.value.to_vec())),
                    ),
                    Q::End(e) => format!("end {}", String::from_utf8_lossy(e.name().as_ref())),
                    Q::Text(t) => format!("text {}", t.decode().unwrap()),
                    _ => continue,
                };
                out.push(line);
            }
        }
        fn describe(
            kind: &str,
            name: &[u8],
            attrs: impl Iterator<Item = (Vec<u8>, Vec<u8>)>,
        ) -> String {
            let mut s = format!("{kind} {}", String::from_utf8_lossy(name));
            for (k, v) in attrs {
                s.push_str(&format!(
                    " {}={:?}",
                    String::from_utf8_lossy(&k),
                    String::from_utf8_lossy(&v)
                ));
            }
            s
        }

        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../utils/signatures/patterns/ghidra");
        let mut files = 0;
        for entry in std::fs::read_dir(&dir).expect("pattern dir").flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("xml") {
                continue;
            }
            let xml = std::fs::read_to_string(&path).unwrap();
            let a = ours(&xml);
            let b = theirs(&xml);
            assert_eq!(a, b, "{}", path.display());
            files += 1;
        }
        assert!(files > 10, "only {files} pattern files found");
    }
}
