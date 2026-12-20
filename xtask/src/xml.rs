//! A small, strict XML reader for JUnit reports (xtask takes no dependencies).
//!
//! It builds the element tree and nothing else: text, comments and processing
//! instructions are checked for well-formedness and dropped. It rejects what
//! the evidence commands never accept anyway: DTDs, custom entities and any
//! malformed markup (mismatched tags, repeated attributes, stray `<` or `&`,
//! control characters, more than one root, unbound namespace prefixes).
//!
//! Names are expanded like ElementTree does, `{uri}local` for an element in a
//! namespace, so a namespaced `testsuite` is not a plain `testsuite`.

use std::collections::BTreeMap;

const MAX_DEPTH: usize = 2000;

#[derive(Debug, PartialEq)]
pub struct Element {
    pub tag: String,
    pub attributes: Vec<(String, String)>,
    pub children: Vec<Element>,
}

impl Element {
    pub fn get(&self, name: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    /// This element and every descendant named `tag`, in document order.
    pub fn descendants<'a>(&'a self, tag: &str, out: &mut Vec<&'a Element>) {
        if self.tag == tag {
            out.push(self);
        }
        for child in &self.children {
            child.descendants(tag, out);
        }
    }
}

/// The namespace bindings in scope for one element.
#[derive(Clone, Default)]
struct Scope {
    default: String,
    prefixes: BTreeMap<String, String>,
}

struct Open {
    element: Element,
    name: String,
    scope: Scope,
}

struct Reader<'a> {
    text: &'a str,
    pos: usize,
}

pub fn parse(source: &str) -> Result<Element, String> {
    let source = source.strip_prefix('\u{feff}').unwrap_or(source);
    let normalized = source.replace("\r\n", "\n").replace('\r', "\n");
    Reader {
        text: &normalized,
        pos: 0,
    }
    .document()
}

fn is_xml_char(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r' | '\u{20}'..='\u{d7ff}' | '\u{e000}'..='\u{fffd}' | '\u{10000}'..='\u{10ffff}')
}

/// Name characters: ASCII as in XML 1.0, and for anything else only letters,
/// digits and U+00B7. Narrower than expat's tables on purpose: a name outside
/// the subset is rejected, never read differently.
fn is_name_start(c: char) -> bool {
    c.is_ascii_alphabetic() || matches!(c, '_' | ':') || (!c.is_ascii() && c.is_alphabetic())
}

fn is_name_char(c: char) -> bool {
    is_name_start(c)
        || matches!(c, '-' | '.' | '0'..='9' | '\u{b7}')
        || (!c.is_ascii() && c.is_alphanumeric())
}

fn is_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r')
}

impl Reader<'_> {
    fn rest(&self) -> &str {
        &self.text[self.pos..]
    }

    fn peek(&self) -> Option<char> {
        self.rest().chars().next()
    }

    fn starts_with(&self, prefix: &str) -> bool {
        self.rest().starts_with(prefix)
    }

    fn error<T>(&self, message: &str) -> Result<T, String> {
        Err(format!(
            "not well-formed XML: {message} at byte {}",
            self.pos
        ))
    }

    fn skip_space(&mut self) -> bool {
        let before = self.pos;
        while self.peek().is_some_and(is_space) {
            self.pos += 1;
        }
        self.pos > before
    }

    /// Consumes `prefix`, or fails.
    fn expect(&mut self, prefix: &str) -> Result<(), String> {
        if self.starts_with(prefix) {
            self.pos += prefix.len();
            Ok(())
        } else {
            self.error(&format!("expected {prefix:?}"))
        }
    }

    /// Text up to `terminator`, consumed with it.
    fn until(&mut self, terminator: &str, what: &str) -> Result<&str, String> {
        let Some(end) = self.rest().find(terminator) else {
            return self.error(&format!("unterminated {what}"));
        };
        let body = &self.text[self.pos..self.pos + end];
        if let Some(bad) = body.chars().find(|c| !is_xml_char(*c)) {
            return self.error(&format!("invalid character U+{:04X}", bad as u32));
        }
        self.pos += end + terminator.len();
        Ok(body)
    }

    fn name(&mut self) -> Result<String, String> {
        let start = self.pos;
        if !self.peek().is_some_and(is_name_start) {
            return self.error("expected a name");
        }
        while self.peek().is_some_and(is_name_char) {
            self.pos += self.peek().map_or(1, char::len_utf8);
        }
        Ok(self.text[start..self.pos].to_string())
    }

    fn comment(&mut self) -> Result<(), String> {
        self.expect("<!--")?;
        let body = self.until("-->", "comment")?;
        if body.contains("--") || body.ends_with('-') {
            return self.error("'--' inside a comment");
        }
        Ok(())
    }

    fn instruction(&mut self) -> Result<(), String> {
        self.expect("<?")?;
        let target = self.name()?;
        if target.contains(':') {
            return self.error("colon in a processing instruction target");
        }
        if target.eq_ignore_ascii_case("xml") {
            return self.error("misplaced XML declaration");
        }
        if !self.starts_with("?>") && !self.skip_space() {
            return self.error("malformed processing instruction");
        }
        self.until("?>", "processing instruction").map(|_| ())
    }

    fn declaration(&mut self) -> Result<(), String> {
        let starts = self.starts_with("<?xml") && self.rest()[5..].starts_with(is_space);
        if !starts {
            return Ok(());
        }
        self.pos += 5;
        self.skip_space();
        self.pseudo_attribute("version", |v| {
            v.strip_prefix("1.")
                .is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
        })?;
        let spaced = self.skip_space();
        if spaced && self.starts_with("encoding") {
            self.pseudo_attribute("encoding", |v| {
                v.starts_with(|c: char| c.is_ascii_alphabetic())
                    && v.chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
            })?;
            self.skip_space();
        } else if spaced && !self.starts_with("standalone") && !self.starts_with("?>") {
            return self.error("malformed XML declaration");
        }
        if self.starts_with("standalone") {
            self.pseudo_attribute("standalone", |v| matches!(v, "yes" | "no"))?;
            self.skip_space();
        }
        self.expect("?>")
    }

    /// `name = "value"` inside the XML declaration.
    fn pseudo_attribute(&mut self, name: &str, valid: impl Fn(&str) -> bool) -> Result<(), String> {
        self.expect(name)?;
        self.skip_space();
        self.expect("=")?;
        self.skip_space();
        let quote = match self.peek() {
            Some(q @ ('"' | '\'')) => q,
            _ => return self.error("malformed XML declaration"),
        };
        self.pos += 1;
        let value = self.until(&quote.to_string(), "XML declaration")?;
        if valid(value) {
            Ok(())
        } else {
            self.error("malformed XML declaration")
        }
    }

    /// Whitespace, comments and processing instructions.
    fn misc(&mut self) -> Result<(), String> {
        loop {
            self.skip_space();
            if self.starts_with("<!--") {
                self.comment()?;
            } else if self.starts_with("<?") {
                self.instruction()?;
            } else {
                return Ok(());
            }
        }
    }

    fn document(&mut self) -> Result<Element, String> {
        self.declaration()?;
        self.misc()?;
        if !self.starts_with("<") || self.starts_with("<!") || self.starts_with("<?") {
            return self.error("expected the root element");
        }
        let root = self.elements()?;
        self.misc()?;
        if self.pos != self.text.len() {
            return self.error("content after the root element");
        }
        Ok(root)
    }

    /// `&amp;`-style reference after the `&`, as the character it names.
    fn reference(&mut self) -> Result<char, String> {
        let body = self.until(";", "entity reference")?.to_string();
        let named = match body.as_str() {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => None,
        };
        if let Some(c) = named {
            return Ok(c);
        }
        let digits = body
            .strip_prefix('#')
            .and_then(|n| match n.strip_prefix('x') {
                Some(hex) => u32::from_str_radix(hex, 16)
                    .ok()
                    .filter(|_| !hex.is_empty()),
                None => n
                    .parse::<u32>()
                    .ok()
                    .filter(|_| n.bytes().all(|b| b.is_ascii_digit())),
            });
        match digits.and_then(char::from_u32).filter(|c| is_xml_char(*c)) {
            Some(c) => Ok(c),
            None => self.error("undefined entity or invalid character reference"),
        }
    }

    fn attribute_value(&mut self) -> Result<String, String> {
        let quote = match self.peek() {
            Some(q @ ('"' | '\'')) => q,
            _ => return self.error("expected a quoted attribute value"),
        };
        self.pos += 1;
        let mut value = String::new();
        loop {
            let Some(c) = self.peek() else {
                return self.error("unterminated attribute value");
            };
            self.pos += c.len_utf8();
            match c {
                c if c == quote => return Ok(value),
                '<' => return self.error("'<' in an attribute value"),
                '&' => value.push(self.reference()?),
                '\t' | '\n' => value.push(' '),
                c if is_xml_char(c) => value.push(c),
                _ => return self.error("invalid character"),
            }
        }
    }

    /// Attributes of a start tag, up to (not including) `>` or `/>`.
    fn attributes(&mut self) -> Result<Vec<(String, String)>, String> {
        let mut attributes: Vec<(String, String)> = Vec::new();
        loop {
            let spaced = self.skip_space();
            if matches!(self.peek(), Some('>' | '/')) {
                return Ok(attributes);
            }
            if !spaced {
                return self.error("expected whitespace before an attribute");
            }
            let name = self.name()?;
            self.skip_space();
            self.expect("=")?;
            self.skip_space();
            let value = self.attribute_value()?;
            if attributes.iter().any(|(existing, _)| *existing == name) {
                return self.error("repeated attribute");
            }
            attributes.push((name, value));
        }
    }

    fn start_tag(&mut self, parent: &Scope) -> Result<(Open, bool), String> {
        self.expect("<")?;
        let name = self.name()?;
        let raw = self.attributes()?;
        let empty = self.starts_with("/>");
        self.expect(if empty { "/>" } else { ">" })?;
        let scope = bind(parent, &raw).map_err(|m| format!("not well-formed XML: {m}"))?;
        let tag = expand(&name, &scope, true).map_err(|m| format!("not well-formed XML: {m}"))?;
        let mut attributes = Vec::new();
        for (key, value) in raw {
            if key == "xmlns" || key.starts_with("xmlns:") {
                continue;
            }
            let key =
                expand(&key, &scope, false).map_err(|m| format!("not well-formed XML: {m}"))?;
            attributes.push((key, value));
        }
        let element = Element {
            tag,
            attributes,
            children: Vec::new(),
        };
        Ok((
            Open {
                element,
                name,
                scope,
            },
            empty,
        ))
    }

    /// Character data up to the next `<`, checked and dropped.
    fn text(&mut self) -> Result<(), String> {
        loop {
            let Some(c) = self.peek() else { return Ok(()) };
            match c {
                '<' => return Ok(()),
                '&' => {
                    self.pos += 1;
                    self.reference()?;
                }
                ']' if self.starts_with("]]>") => return self.error("']]>' in text"),
                c if is_xml_char(c) => self.pos += c.len_utf8(),
                _ => return self.error("invalid character"),
            }
        }
    }

    /// The root element and everything inside it.
    fn elements(&mut self) -> Result<Element, String> {
        let mut stack: Vec<Open> = Vec::new();
        let root_scope = Scope::default();
        loop {
            if self.starts_with("</") {
                let Some(open) = stack.pop() else {
                    return self.error("unexpected end tag");
                };
                self.pos += 2;
                if self.name()? != open.name {
                    return self.error("mismatched end tag");
                }
                self.skip_space();
                self.expect(">")?;
                match stack.last_mut() {
                    Some(parent) => parent.element.children.push(open.element),
                    None => return Ok(open.element),
                }
            } else if self.starts_with("<!--") {
                self.comment()?;
            } else if self.starts_with("<![CDATA[") {
                self.pos += 9;
                self.until("]]>", "CDATA section")?;
            } else if self.starts_with("<?") {
                self.instruction()?;
            } else if self.starts_with("<!") {
                return self.error("DTDs and declarations are not accepted");
            } else if self.starts_with("<") {
                if stack.len() >= MAX_DEPTH {
                    return self.error("nesting too deep");
                }
                let scope = stack.last().map_or(&root_scope, |open| &open.scope);
                let (open, empty) = self.start_tag(&scope.clone())?;
                match (empty, stack.last_mut()) {
                    (false, _) => stack.push(open),
                    (true, Some(parent)) => parent.element.children.push(open.element),
                    (true, None) => return Ok(open.element),
                }
            } else if self.peek().is_some() {
                self.text()?;
            } else {
                return self.error("unexpected end of document");
            }
        }
    }
}

/// The scope an element's `xmlns` declarations create inside `parent`'s.
fn bind(parent: &Scope, attributes: &[(String, String)]) -> Result<Scope, String> {
    let mut scope = parent.clone();
    for (key, value) in attributes {
        if key == "xmlns" {
            scope.default = value.clone();
        } else if let Some(prefix) = key.strip_prefix("xmlns:") {
            if prefix.is_empty() || prefix.contains(':') || value.is_empty() {
                return Err("invalid namespace declaration".into());
            }
            scope.prefixes.insert(prefix.to_string(), value.clone());
        }
    }
    Ok(scope)
}

/// `{uri}local` for a name in a namespace; an element without a prefix uses the
/// default namespace, an attribute without one has none.
fn expand(name: &str, scope: &Scope, element: bool) -> Result<String, String> {
    let Some((prefix, local)) = name.split_once(':') else {
        return Ok(if element && !scope.default.is_empty() {
            format!("{{{}}}{name}", scope.default)
        } else {
            name.to_string()
        });
    };
    if prefix.is_empty() || local.is_empty() || local.contains(':') {
        return Err(format!("malformed qualified name {name:?}"));
    }
    if prefix == "xml" {
        return Ok(format!("{{http://www.w3.org/XML/1998/namespace}}{local}"));
    }
    match scope.prefixes.get(prefix) {
        Some(uri) => Ok(format!("{{{uri}}}{local}")),
        None => Err(format!("unbound prefix {prefix:?}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tags(element: &Element) -> Vec<&str> {
        element.children.iter().map(|c| c.tag.as_str()).collect()
    }

    #[test]
    fn reads_nested_elements_attributes_and_text() {
        let root = parse(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!-- c -->\n<suites a='1' b=\"x &amp; y &#65;&#x42;\">text<s name=\"n\"><case/></s><![CDATA[ <raw> ]]>tail<?pi data?></suites>\n<!-- end -->\n",
        )
        .unwrap();
        assert_eq!(root.tag, "suites");
        assert_eq!(root.get("a"), Some("1"));
        assert_eq!(root.get("b"), Some("x & y AB"));
        assert_eq!(tags(&root), ["s"]);
        assert_eq!(tags(&root.children[0]), ["case"]);
        assert_eq!(root.children[0].get("name"), Some("n"));
        assert_eq!(root.get("missing"), None);
    }

    #[test]
    fn descendants_come_in_document_order_and_include_the_root() {
        let root = parse("<a><s id='1'><s id='2'/></s><x><s id='3'/></x><s id='4'/></a>").unwrap();
        let mut found = Vec::new();
        root.descendants("s", &mut found);
        let ids: Vec<&str> = found.iter().map(|e| e.get("id").unwrap()).collect();
        assert_eq!(ids, ["1", "2", "3", "4"]);
        let lone = parse("<s/>").unwrap();
        let mut itself = Vec::new();
        lone.descendants("s", &mut itself);
        assert_eq!(itself.len(), 1);
    }

    #[test]
    fn attribute_whitespace_is_normalized_and_text_may_hold_markup_lookalikes() {
        let root = parse("<a b=\"x\ty\nz\r\nw\" c='\"'>1 &gt; 0 ]] ></a>").unwrap();
        assert_eq!(root.get("b"), Some("x y z w"));
        assert_eq!(root.get("c"), Some("\""));
    }

    #[test]
    fn malformed_documents_are_rejected() {
        for bad in [
            "",
            "text",
            "<a>",
            "<a></b>",
            "<a><b></a></b>",
            "<a/><b/>",
            "<a/>text",
            "</a>",
            "<a b=1/>",
            "<a b='1' b='2'/>",
            "<a b='<'/>",
            "<a b='1'c='2'/>",
            "<a b/>",
            "<a>&unknown;</a>",
            "<a>&amp</a>",
            "<a>&#0;</a>",
            "<a>&#xD800;</a>",
            "<a>&#;</a>",
            "<a>]]></a>",
            "<a>\u{1}</a>",
            "<a b='\u{1}'/>",
            "<a><!-- -- --></a>",
            "<a><!-- x ---></a>",
            "<a><!-- x</a>",
            "<a><![CDATA[ x</a>",
            "<a><?pi x</a>",
            "<a><?xml version='1.0'?></a>",
            " <?xml version='1.0'?><a/>",
            "<!DOCTYPE a><a/>",
            "<!DOCTYPE a [<!ENTITY e 'x'>]><a>&e;</a>",
            "<a><!ELEMENT x></a>",
            "<1a/>",
            "<a b:c='1'/>",
            "<p:a/>",
            "<a xmlns:p=''/>",
            "<:a xmlns:p='u'/>",
            "<a:b:c xmlns:a='u'/>",
            // A byte-order mark inside a name is not a name character.
            "<a\u{feff}b/>",
            "<?:xml version='1.0'?><a/>",
            "<a><?p:q x?></a>",
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_xml_declaration_is_validated_not_skipped() {
        for good in [
            "<?xml version='1.0'?><a/>",
            "<?xml version=\"1.1\" encoding=\"UTF-8\" standalone=\"yes\"?><a/>",
            "<?xml  version = '1.0'  encoding = 'x-y_z.1'  ?><a/>",
            "<?xml version='1.0' standalone='no'?><a/>",
            "<?xml version='1.0' ?><a/>",
        ] {
            assert!(parse(good).is_ok(), "{good:?}");
        }
        for bad in [
            "<?xml?><a/>",
            "<?xml ?><a/>",
            "<?xml encoding='UTF-8'?><a/>",
            "<?xml version='2.0'?><a/>",
            "<?xml version='1.'?><a/>",
            "<?xml version='1.0'encoding='UTF-8'?><a/>",
            "<?xml version='1.0' encoding='1x'?><a/>",
            "<?xml version='1.0' encoding=''?><a/>",
            "<?xml version='1.0' standalone='maybe'?><a/>",
            "<?xml version='1.0' standalone='yes' encoding='UTF-8'?><a/>",
            "<?xml version='1.0' encoding='UTF-8' encoding='UTF-8'?><a/>",
            "<?xml version=1.0?><a/>",
            "<?xml version='1.0\"?><a/>",
            "<?xml version='1.0' junk?><a/>",
            "<?xml version='1.0'",
            "<?xml version='1.0' encoding='UTF-8\"?><a/>",
            "<?xml version='1.0'?\n><a/>",
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_byte_order_mark_and_surrounding_whitespace_are_allowed() {
        assert!(parse("\u{feff}<a/>").is_ok());
        assert!(parse("\n  <!-- c -->  <a/>  <!-- d -->\n").is_ok());
        assert!(parse("<a\n/>").is_ok());
        assert!(parse("<a ></a >").is_ok());
        assert!(parse("<?xml version='1.0'?>\n<a/>").is_ok());
    }

    #[test]
    fn namespaces_expand_like_elementtree() {
        let root =
            parse("<a xmlns='u'><b/><c xmlns=''><d/></c><p:e xmlns:p='v' p:k='1' j='2'/></a>")
                .unwrap();
        assert_eq!(root.tag, "{u}a");
        assert_eq!(root.children[0].tag, "{u}b");
        assert_eq!(root.children[1].tag, "c");
        assert_eq!(root.children[1].children[0].tag, "d");
        let e = &root.children[2];
        assert_eq!(e.tag, "{v}e");
        assert_eq!(e.get("{v}k"), Some("1"));
        assert_eq!(e.get("j"), Some("2"));
        assert!(e.attributes.iter().all(|(k, _)| !k.starts_with("xmlns")));
        let scoped = parse("<a xmlns:p='u'><b xmlns:p='v'><p:c/></b><p:d/></a>").unwrap();
        assert_eq!(scoped.children[0].children[0].tag, "{v}c");
        assert_eq!(scoped.children[1].tag, "{u}d");
        assert!(
            parse("<a><b xmlns:p='u'/><p:c/></a>").is_err(),
            "a prefix is scoped to its element"
        );
        assert_eq!(parse("<x:a xmlns:x='u'/>").unwrap().tag, "{u}a");
    }

    #[test]
    fn deeply_nested_documents_fail_cleanly_instead_of_overflowing() {
        let deep = format!(
            "{}{}",
            "<a>".repeat(MAX_DEPTH + 5),
            "</a>".repeat(MAX_DEPTH + 5)
        );
        assert!(parse(&deep).is_err());
        let ok = format!("{}{}", "<a>".repeat(500), "</a>".repeat(500));
        assert!(parse(&ok).is_ok());
    }

    #[test]
    fn non_ascii_names_and_values_survive() {
        let root = parse("<测试 名='é😀'/>").unwrap();
        assert_eq!(root.tag, "测试");
        assert_eq!(root.get("名"), Some("é😀"));
    }
}
