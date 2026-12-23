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

    fn bump(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += c.len_utf8();
        Some(c)
    }

    /// The quote character that opens a value, if there is one.
    fn quote(&self) -> Option<char> {
        self.peek().filter(|c| matches!(c, '"' | '\''))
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
            self.bump();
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

    fn starts_declaration(&self) -> bool {
        self.rest()
            .strip_prefix("<?xml")
            .is_some_and(|after| after.starts_with(is_space))
    }

    fn declaration(&mut self) -> Result<(), String> {
        if !self.starts_declaration() {
            return Ok(());
        }
        self.pos += 5;
        self.skip_space();
        self.pseudo_attribute("version", valid_version)?;
        self.optional_pseudo("encoding", valid_encoding)?;
        self.optional_pseudo("standalone", valid_standalone)?;
        self.skip_space();
        self.expect("?>")
    }

    /// A declaration part that may be absent, but must follow whitespace.
    fn optional_pseudo(&mut self, name: &str, valid: fn(&str) -> bool) -> Result<(), String> {
        let mark = self.pos;
        if self.skip_space() && self.starts_with(name) {
            return self.pseudo_attribute(name, valid);
        }
        self.pos = mark;
        Ok(())
    }

    /// `name = "value"` inside the XML declaration.
    fn pseudo_attribute(&mut self, name: &str, valid: fn(&str) -> bool) -> Result<(), String> {
        self.expect(name)?;
        self.skip_space();
        self.expect("=")?;
        self.skip_space();
        let Some(quote) = self.quote() else {
            return self.error("malformed XML declaration");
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

    /// At a start tag, not a comment, declaration or processing instruction.
    fn at_element(&self) -> bool {
        self.starts_with("<") && !self.starts_with_any(&["<!", "<?"])
    }

    fn starts_with_any(&self, prefixes: &[&str]) -> bool {
        prefixes.iter().any(|prefix| self.starts_with(prefix))
    }

    fn document(&mut self) -> Result<Element, String> {
        self.declaration()?;
        self.misc()?;
        if !self.at_element() {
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
        let found = decode_reference(self.until(";", "entity reference")?);
        match found {
            Some(c) => Ok(c),
            None => self.error("undefined entity or invalid character reference"),
        }
    }

    fn attribute_value(&mut self) -> Result<String, String> {
        let Some(quote) = self.quote() else {
            return self.error("expected a quoted attribute value");
        };
        self.pos += 1;
        let mut value = String::new();
        loop {
            let Some(c) = self.bump() else {
                return self.error("unterminated attribute value");
            };
            if c == quote {
                return Ok(value);
            }
            self.attribute_char(c, &mut value)?;
        }
    }

    fn attribute_char(&mut self, c: char, value: &mut String) -> Result<(), String> {
        match c {
            '<' => self.error("'<' in an attribute value"),
            '&' => Ok(value.push(self.reference()?)),
            '\t' | '\n' => Ok(value.push(' ')),
            c if is_xml_char(c) => Ok(value.push(c)),
            _ => self.error("invalid character"),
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
        let open =
            open_element(parent, name, raw).map_err(|m| format!("not well-formed XML: {m}"))?;
        Ok((open, empty))
    }

    /// Character data up to the next `<`, checked and dropped.
    fn text(&mut self) -> Result<(), String> {
        while let Some(c) = self.peek().filter(|c| *c != '<') {
            self.text_char(c)?;
        }
        Ok(())
    }

    fn text_char(&mut self, c: char) -> Result<(), String> {
        match c {
            '&' => {
                self.pos += 1;
                self.reference().map(|_| ())
            }
            ']' if self.starts_with("]]>") => self.error("']]>' in text"),
            c if is_xml_char(c) => Ok(self.pos += c.len_utf8()),
            _ => self.error("invalid character"),
        }
    }

    /// The root element and everything inside it.
    fn elements(&mut self) -> Result<Element, String> {
        let mut stack: Vec<Open> = Vec::new();
        loop {
            if let Some(root) = self.step(&mut stack)? {
                return Ok(root);
            }
        }
    }

    /// One piece of markup or text; the root element once it closes.
    fn step(&mut self, stack: &mut Vec<Open>) -> Result<Option<Element>, String> {
        if self.starts_with("</") {
            return self.end_tag(stack);
        }
        if self.skip_markup()? {
            return Ok(None);
        }
        if self.starts_with("<") {
            return self.start(stack);
        }
        if self.peek().is_none() {
            return self.error("unexpected end of document");
        }
        self.text()?;
        Ok(None)
    }

    /// A comment, CDATA section or processing instruction, dropped.
    fn skip_markup(&mut self) -> Result<bool, String> {
        if self.starts_with("<!--") {
            self.comment()?;
        } else if self.starts_with("<![CDATA[") {
            self.pos += 9;
            self.until("]]>", "CDATA section")?;
        } else if self.starts_with("<?") {
            self.instruction()?;
        } else if self.starts_with("<!") {
            return self.error("DTDs and declarations are not accepted");
        } else {
            return Ok(false);
        }
        Ok(true)
    }

    fn end_tag(&mut self, stack: &mut Vec<Open>) -> Result<Option<Element>, String> {
        let Some(open) = stack.pop() else {
            return self.error("unexpected end tag");
        };
        self.pos += 2;
        if self.name()? != open.name {
            return self.error("mismatched end tag");
        }
        self.skip_space();
        self.expect(">")?;
        Ok(attach(stack, open.element))
    }

    fn start(&mut self, stack: &mut Vec<Open>) -> Result<Option<Element>, String> {
        if stack.len() >= MAX_DEPTH {
            return self.error("nesting too deep");
        }
        let scope = stack
            .last()
            .map_or_else(Scope::default, |open| open.scope.clone());
        let (open, empty) = self.start_tag(&scope)?;
        if !empty {
            stack.push(open);
            return Ok(None);
        }
        Ok(attach(stack, open.element))
    }
}

/// Adds a finished element to its parent; the root has none, so it is the
/// result.
fn attach(stack: &mut [Open], element: Element) -> Option<Element> {
    let Some(parent) = stack.last_mut() else {
        return Some(element);
    };
    parent.element.children.push(element);
    None
}

fn predefined(body: &str) -> Option<char> {
    match body {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        _ => None,
    }
}

fn parse_digits(text: &str, radix: u32) -> Option<u32> {
    let plain = !text.is_empty() && text.chars().all(|c| c.is_digit(radix));
    plain.then(|| u32::from_str_radix(text, radix).ok())?
}

/// The character an entity or character reference (without `&` and `;`)
/// names.
fn decode_reference(body: &str) -> Option<char> {
    if let Some(c) = predefined(body) {
        return Some(c);
    }
    let number = body.strip_prefix('#')?;
    let code = match number.strip_prefix('x') {
        Some(hex) => parse_digits(hex, 16)?,
        None => parse_digits(number, 10)?,
    };
    char::from_u32(code).filter(|c| is_xml_char(*c))
}

fn valid_version(value: &str) -> bool {
    let digits = value.strip_prefix("1.").unwrap_or_default();
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}

fn valid_encoding(value: &str) -> bool {
    let name_char = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-');
    value.starts_with(|c: char| c.is_ascii_alphabetic()) && value.chars().all(name_char)
}

fn valid_standalone(value: &str) -> bool {
    matches!(value, "yes" | "no")
}

/// An open element with its attributes expanded and its namespaces bound.
fn open_element(parent: &Scope, name: String, raw: Vec<(String, String)>) -> Result<Open, String> {
    let scope = bind(parent, &raw)?;
    let tag = expand(&name, &scope, true)?;
    let mut attributes: Vec<(String, String)> = Vec::new();
    for (key, value) in raw.into_iter().filter(|(key, _)| !is_declaration(key)) {
        let key = expand(&key, &scope, false)?;
        if attributes.iter().any(|(seen, _)| *seen == key) {
            return Err("duplicate attribute".into());
        }
        attributes.push((key, value));
    }
    let element = Element {
        tag,
        attributes,
        children: Vec::new(),
    };
    Ok(Open {
        element,
        name,
        scope,
    })
}

fn is_declaration(key: &str) -> bool {
    key == "xmlns" || key.starts_with("xmlns:")
}

/// The scope an element's `xmlns` declarations create inside `parent`'s.
fn bind(parent: &Scope, attributes: &[(String, String)]) -> Result<Scope, String> {
    let mut scope = parent.clone();
    for (key, value) in attributes {
        declare(&mut scope, key, value)?;
    }
    Ok(scope)
}

fn declare(scope: &mut Scope, key: &str, value: &str) -> Result<(), String> {
    if key == "xmlns" {
        scope.default = value.to_string();
        return Ok(());
    }
    let Some(prefix) = key.strip_prefix("xmlns:") else {
        return Ok(());
    };
    let invalid = [prefix.is_empty(), prefix.contains(':'), value.is_empty()];
    if invalid.contains(&true) {
        return Err("invalid namespace declaration".into());
    }
    scope.prefixes.insert(prefix.to_string(), value.to_string());
    Ok(())
}

const XML_NAMESPACE: &str = "http://www.w3.org/XML/1998/namespace";

/// `{uri}local` for a name in a namespace; an element without a prefix uses the
/// default namespace, an attribute without one has none.
fn expand(name: &str, scope: &Scope, element: bool) -> Result<String, String> {
    let Some((prefix, local)) = name.split_once(':') else {
        return Ok(unprefixed(name, scope, element));
    };
    let malformed = [prefix.is_empty(), local.is_empty(), local.contains(':')];
    if malformed.contains(&true) {
        return Err(format!("malformed qualified name {name:?}"));
    }
    match namespace(prefix, scope) {
        Some(uri) => Ok(format!("{{{uri}}}{local}")),
        None => Err(format!("unbound prefix {prefix:?}")),
    }
}

fn unprefixed(name: &str, scope: &Scope, element: bool) -> String {
    match scope.default.as_str() {
        uri if element && !uri.is_empty() => format!("{{{uri}}}{name}"),
        _ => name.to_string(),
    }
}

fn namespace<'a>(prefix: &str, scope: &'a Scope) -> Option<&'a str> {
    if prefix == "xml" {
        return Some(XML_NAMESPACE);
    }
    scope.prefixes.get(prefix).map(String::as_str)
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
        let child = &root.children[0];
        let seen = (
            [root.tag.as_str(), child.tag.as_str()],
            [root.get("a"), root.get("b"), child.get("name")],
            (tags(&root), tags(child), root.get("missing")),
        );
        let expected = (
            ["suites", "s"],
            [Some("1"), Some("x & y AB"), Some("n")],
            (vec!["s"], vec!["case"], None),
        );
        assert_eq!(seen, expected);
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
        for good in [
            "\u{feff}<a/>",
            "\n  <!-- c -->  <a/>  <!-- d -->\n",
            "<a\n/>",
            "<a ></a >",
            "<?xml version='1.0'?>\n<a/>",
        ] {
            assert!(parse(good).is_ok(), "{good:?}");
        }
    }

    #[test]
    fn namespaces_expand_like_elementtree() {
        let root =
            parse("<a xmlns='u'><b/><c xmlns=''><d/></c><p:e xmlns:p='v' p:k='1' j='2'/></a>")
                .unwrap();
        let e = &root.children[2];
        let seen = (
            [root.tag.as_str(), root.children[0].tag.as_str()],
            [
                root.children[1].tag.as_str(),
                root.children[1].children[0].tag.as_str(),
            ],
            [e.tag.as_str(), e.get("{v}k").unwrap(), e.get("j").unwrap()],
        );
        let expected = (["{u}a", "{u}b"], ["c", "d"], ["{v}e", "1", "2"]);
        assert_eq!(seen, expected);
        assert!(e.attributes.iter().all(|(k, _)| !k.starts_with("xmlns")));
    }

    #[test]
    fn a_prefix_is_scoped_to_its_element() {
        let scoped = parse("<a xmlns:p='u'><b xmlns:p='v'><p:c/></b><p:d/></a>").unwrap();
        let seen = [
            scoped.children[0].children[0].tag.as_str(),
            scoped.children[1].tag.as_str(),
        ];
        assert_eq!(seen, ["{v}c", "{u}d"]);
        assert!(parse("<a><b xmlns:p='u'/><p:c/></a>").is_err());
        // Two prefixes for one namespace make the same attribute twice.
        assert!(parse("<a xmlns:p='u' xmlns:q='u' p:k='1' q:k='2'/>").is_err());
        assert!(parse("<a xmlns:p='u' xmlns:q='v' p:k='1' q:k='2'/>").is_ok());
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
