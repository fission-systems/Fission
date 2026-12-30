//! A lexer for chat templates, which are Jinja2. It reads the code between
//! `{{ }}` and `{% %}`, decodes string literals as Jinja does, and says which
//! constructs it meets that a plain chat template has no need for. Nothing is
//! parsed further, evaluated or rendered.

use std::str::Chars;

/// What a template does that a plain chat template has no need for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Construct {
    /// An attribute or a string used as a subscript that starts with `_`, or a
    /// dunder name: the way to the internals of a Python object.
    Underscore,
    /// The `attr` filter or function, which reads an attribute by name.
    Attr,
    /// A subscript put together from parts, which hides the name it reads.
    BuiltSubscript,
}

#[derive(Debug)]
pub(super) struct Hit {
    pub(super) construct: Construct,
    pub(super) text: String,
}

/// The first occurrence of each construct, in the order they are met.
pub(super) fn suspicious(template: &str) -> Vec<Hit> {
    let mut lexer = Lexer {
        rest: template,
        hits: Vec::new(),
        no_comment_end: false,
        no_raw_end: false,
    };
    lexer.template();
    lexer.hits
}

/// No name of a Unicode character is as long as this.
const CHARACTER_NAME_BYTES: usize = 128;

/// What opens a bracket.
#[derive(Clone, Copy)]
enum Bracket {
    /// The arguments of a call. `map` when the callee is `map`, whose first
    /// argument names a filter.
    Call {
        map: bool,
    },
    Subscript,
    /// Grouping parentheses, a list or a dictionary.
    Other,
}

/// What holds inside an open bracket. Kept for each one, so that no token has
/// to look through all of them.
#[derive(Clone, Copy, Default)]
struct Frame {
    /// Whether this is the arguments of `map`.
    map: bool,
    /// Whether some bracket around here is a subscript.
    in_subscript: bool,
    /// Whether the innermost call or subscript around here is a subscript: an
    /// argument of a call inside a subscript is not the subscript.
    subscript_expression: bool,
}

impl Frame {
    fn new(bracket: Bracket, outer: Self) -> Self {
        Self {
            map: matches!(bracket, Bracket::Call { map: true }),
            in_subscript: outer.in_subscript || matches!(bracket, Bracket::Subscript),
            subscript_expression: match bracket {
                Bracket::Subscript => true,
                Bracket::Call { .. } => false,
                Bracket::Other => outer.subscript_expression,
            },
        }
    }
}

/// The token before the one being read.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Previous<'a> {
    Start,
    Name(&'a str),
    /// A statement word, or an operator word read as one.
    Keyword,
    /// `is` or `is not`: an `in` after it names that test.
    Infix,
    Number,
    Literal,
    Open,
    Close,
    Dot,
    Pipe,
    /// An arithmetic or comparison operator. A `not` right after one is a name.
    Operator,
    Other,
}

impl Previous<'_> {
    /// Whether the token ends a value, so that a `[` or `(` after it applies to
    /// that value and a `+` after it joins two.
    fn ends_value(self) -> bool {
        matches!(self, Self::Name(_) | Self::Literal | Self::Close)
    }

    /// Whether an operator that joins two values can stand after the token.
    fn ends_operand(self) -> bool {
        self.ends_value() || self == Self::Number
    }
}

struct Lexer<'a> {
    rest: &'a str,
    hits: Vec<Hit>,
    /// Set when no `#}` is left, so that it is not searched for again.
    no_comment_end: bool,
    /// The same for `{% endraw %}`.
    no_raw_end: bool,
}

impl<'a> Lexer<'a> {
    fn hit(&mut self, construct: Construct, text: &str) {
        if !self.hits.iter().any(|hit| hit.construct == construct) {
            self.hits.push(Hit {
                construct,
                text: text.to_string(),
            });
        }
    }

    /// Skip the text between tags and comments, and lex each tag.
    fn template(&mut self) {
        while let Some(at) = self.rest.find('{') {
            self.rest = &self.rest[at + 1..];
            if let Some(rest) = self.rest.strip_prefix('{') {
                self.rest = without_sign(rest);
                self.code(false);
            } else if let Some(rest) = self.rest.strip_prefix('%') {
                self.rest = rest;
                if !self.raw() {
                    self.rest = without_sign(self.rest);
                    self.code(true);
                }
            } else if let Some(rest) = self.rest.strip_prefix('#') {
                self.comment(rest);
            }
        }
    }

    /// Move past a comment. An unterminated one does not compile, and what
    /// follows is read all the same.
    fn comment(&mut self, body: &'a str) {
        let end = (!self.no_comment_end).then(|| body.find("#}")).flatten();
        self.no_comment_end = end.is_none();
        self.rest = end.map_or(body, |end| &body[end + 2..]);
    }

    /// Move past the body of a `{% raw %}` block, which is text. `false` when
    /// there is no such block here.
    fn raw(&mut self) -> bool {
        let Some(rest) = tag(self.rest, "raw") else {
            return false;
        };
        let rest = rest.trim_start();
        let Some(body) = rest.strip_prefix("-%}").or_else(|| rest.strip_prefix("%}")) else {
            return false;
        };
        if self.no_raw_end {
            return false;
        }
        let mut search = body;
        while let Some(at) = search.find("{%") {
            if tag(&search[at + 2..], "endraw").is_some() {
                self.rest = &search[at..];
                return true;
            }
            search = &search[at + 2..];
        }
        // Unterminated, so it does not compile: what follows is read.
        self.no_raw_end = true;
        false
    }

    /// Whether the tag ends here. Moves past its end.
    fn end(&mut self, statement: bool) -> bool {
        let ends: &[&str] = if statement {
            &["%}", "-%}", "+%}"]
        } else {
            &["}}", "-}}"]
        };
        let rest = ends.iter().find_map(|end| self.rest.strip_prefix(end));
        if let Some(rest) = rest {
            self.rest = rest;
        }
        rest.is_some()
    }

    /// Lex the code of one tag. As in Jinja, the tag does not end inside a
    /// bracket or a string.
    fn code(&mut self, statement: bool) {
        let mut brackets: Vec<Frame> = Vec::new();
        let mut previous = Previous::Start;
        // Set until the `in` of a `for` tag is met. That one is no comparison:
        // a `not` after it negates.
        let mut loop_head = statement && tag(self.rest, "for").is_some();
        loop {
            self.rest = self.rest.trim_start();
            if brackets.is_empty() && self.end(statement) {
                return;
            }
            let Some(first) = self.rest.chars().next() else {
                return;
            };
            previous = match first {
                '\'' | '"' => {
                    self.literal(previous, &brackets);
                    Previous::Literal
                }
                '0'..='9' => {
                    self.number();
                    Previous::Number
                }
                _ if first == '_' || first.is_alphabetic() => {
                    let token = self.name(previous, statement && previous == Previous::Start);
                    if loop_head && brackets.is_empty() && token == Previous::Operator {
                        loop_head = false;
                        Previous::Keyword
                    } else {
                        token
                    }
                }
                _ => {
                    self.rest = &self.rest[first.len_utf8()..];
                    self.punctuation(first, previous, &mut brackets)
                }
            };
        }
    }

    fn punctuation(
        &mut self,
        mark: char,
        previous: Previous<'a>,
        brackets: &mut Vec<Frame>,
    ) -> Previous<'a> {
        let outer = brackets.last().copied().unwrap_or_default();
        let mut open = |bracket| {
            brackets.push(Frame::new(bracket, outer));
            Previous::Open
        };
        match mark {
            '(' if previous.ends_value() => open(Bracket::Call {
                map: previous == Previous::Name("map"),
            }),
            '[' if previous.ends_value() || previous == Previous::Number => {
                open(Bracket::Subscript)
            }
            '(' | '[' | '{' => open(Bracket::Other),
            // A mismatched bracket does not compile, so any of them closes.
            ')' | ']' | '}' => {
                brackets.pop();
                Previous::Close
            }
            '.' => Previous::Dot,
            '|' => Previous::Pipe,
            '~' => {
                if outer.in_subscript {
                    self.hit(Construct::BuiltSubscript, "~");
                }
                Previous::Operator
            }
            '+' => {
                // Adding to a number is arithmetic: a string cannot be added
                // to one.
                let number_follows = self
                    .rest
                    .trim_start()
                    .starts_with(|next: char| next.is_ascii_digit());
                if previous.ends_value() && !number_follows && outer.in_subscript {
                    self.hit(Construct::BuiltSubscript, "+");
                }
                Previous::Operator
            }
            '-' | '*' | '/' | '%' | '<' | '>' => Previous::Operator,
            // `==` and `!=`, and the end of `<=` and `>=`. A `=` alone assigns.
            '=' | '!' => {
                if let Some(rest) = self.rest.strip_prefix('=') {
                    self.rest = rest;
                    Previous::Operator
                } else if previous == Previous::Operator {
                    Previous::Operator
                } else {
                    Previous::Other
                }
            }
            _ => Previous::Other,
        }
    }

    /// `tag_name` when this is the word a statement tag starts with.
    fn name(&mut self, previous: Previous<'a>, tag_name: bool) -> Previous<'a> {
        let end = self
            .rest
            .find(|next: char| !is_name_character(next))
            .unwrap_or(self.rest.len());
        let (name, rest) = self.rest.split_at(end);
        self.rest = rest;
        let attribute = previous == Previous::Dot;
        // A variable is the template's own, whatever it is called. An attribute
        // or a dunder name is how Python's internals are reached.
        if attribute && name.starts_with('_') || name.starts_with("__") {
            self.hit(Construct::Underscore, name);
        }
        if name == "attr"
            && (previous == Previous::Pipe || !attribute && rest.trim_start().starts_with('('))
        {
            self.hit(Construct::Attr, name);
        }
        if tag_name {
            Previous::Keyword
        } else if attribute {
            Previous::Name(name)
        } else {
            operator_word(name, previous).unwrap_or(Previous::Name(name))
        }
    }

    /// Move past a number, so that its letters and underscores are not read as
    /// a name.
    fn number(&mut self) {
        let bytes = self.rest.as_bytes();
        let prefixed = matches!(bytes, [b'0', b'x' | b'X' | b'o' | b'O' | b'b' | b'B', ..]);
        let mut end = 1;
        while let Some(&byte) = bytes.get(end) {
            let next = bytes.get(end + 1).copied().unwrap_or(0);
            let exponent_sign =
                !prefixed && matches!(byte, b'e' | b'E') && matches!(next, b'+' | b'-');
            let part = byte.is_ascii_digit()
                || (prefixed && (byte.is_ascii_alphanumeric() || byte == b'_'))
                || (matches!(byte, b'_' | b'.' | b'e' | b'E') && next.is_ascii_digit())
                || exponent_sign;
            if !part {
                break;
            }
            end += if exponent_sign { 2 } else { 1 };
        }
        self.rest = &self.rest[end..];
    }

    /// A string literal, with the ones right after it: Jinja joins them.
    fn literal(&mut self, previous: Previous<'a>, brackets: &[Frame]) {
        let mut value = String::new();
        loop {
            self.quoted(&mut value);
            let next = self.rest.trim_start();
            if !next.starts_with(['\'', '"']) {
                break;
            }
            self.rest = next;
        }
        let frame = brackets.last().copied().unwrap_or_default();
        if value.starts_with('_') && frame.subscript_expression {
            self.hit(Construct::Underscore, &value);
        }
        let names_a_filter = previous == Previous::Open && frame.map;
        if value == "attr" && names_a_filter {
            self.hit(Construct::Attr, &value);
        }
    }

    /// Decode the literal that starts at the quote here onto `value`.
    fn quoted(&mut self, value: &mut String) {
        let mut characters = self.rest.chars();
        let quote = characters.next();
        while let Some(character) = characters.next() {
            if Some(character) == quote {
                break;
            }
            if character == '\\' {
                escape(&mut characters, value);
            } else {
                value.push(character);
            }
        }
        self.rest = characters.as_str();
    }
}

/// What the word is after `previous`, when Jinja reads it as an operator
/// there. Where no operator can stand it is an ordinary name, so that a `[`
/// after it is a subscript.
fn operator_word(word: &str, previous: Previous<'_>) -> Option<Previous<'static>> {
    let joins = previous.ends_operand();
    match word {
        "and" | "or" | "if" | "else" if joins => Some(Previous::Keyword),
        "is" if joins => Some(Previous::Infix),
        "in" if joins || previous == Previous::Infix => Some(Previous::Operator),
        // `is not`.
        "not" if previous == Previous::Infix => Some(Previous::Infix),
        // After a value it can only begin `not in`, and the `in` then joins as
        // it does after any value.
        "not" if !joins && previous != Previous::Operator => Some(Previous::Keyword),
        _ => None,
    }
}

/// Decode what follows a backslash, with the escapes of Python's
/// `unicode-escape`, which Jinja uses.
fn escape(characters: &mut Chars<'_>, value: &mut String) {
    let Some(escaped) = characters.next() else {
        return;
    };
    let decoded = match escaped {
        // A backslash at the end of a line joins it to the next.
        '\n' => return,
        '\\' | '\'' | '"' => escaped,
        'a' => '\u{7}',
        'b' => '\u{8}',
        'f' => '\u{c}',
        'n' => '\n',
        'r' => '\r',
        't' => '\t',
        'v' => '\u{b}',
        '0'..='7' => {
            let rest = characters.as_str();
            let more = rest
                .bytes()
                .take(2)
                .take_while(|byte| (b'0'..=b'7').contains(byte))
                .count();
            let digits = format!("{escaped}{}", &rest[..more]);
            *characters = rest[more..].chars();
            code_point(&digits, 8)
        }
        'x' => hexadecimal(characters, 2),
        'u' => hexadecimal(characters, 4),
        'U' => hexadecimal(characters, 8),
        'N' => named(characters),
        other => {
            value.push('\\');
            other
        }
    };
    value.push(decoded);
}

fn code_point(digits: &str, radix: u32) -> char {
    u32::from_str_radix(digits, radix)
        .ok()
        .and_then(char::from_u32)
        .unwrap_or(char::REPLACEMENT_CHARACTER)
}

/// The character named by the next `count` hexadecimal digits. Too few of them
/// do not compile.
fn hexadecimal(characters: &mut Chars<'_>, count: usize) -> char {
    let rest = characters.as_str();
    let Some(digits) = rest
        .get(..count)
        .filter(|digits| digits.bytes().all(|byte| byte.is_ascii_hexdigit()))
    else {
        return char::REPLACEMENT_CHARACTER;
    };
    *characters = rest[count..].chars();
    code_point(digits, 16)
}

/// `\N{NAME}`. There is no table of names here, and the one that matters is the
/// name of the underscore.
fn named(characters: &mut Chars<'_>) -> char {
    let Some(braced) = characters.as_str().strip_prefix('{') else {
        return char::REPLACEMENT_CHARACTER;
    };
    let Some(end) = braced
        .bytes()
        .take(CHARACTER_NAME_BYTES)
        .position(|byte| byte == b'}')
    else {
        return char::REPLACEMENT_CHARACTER;
    };
    let name = &braced[..end];
    *characters = braced[end + 1..].chars();
    if name.eq_ignore_ascii_case("low line") {
        '_'
    } else {
        char::REPLACEMENT_CHARACTER
    }
}

fn is_name_character(character: char) -> bool {
    character == '_' || character.is_alphanumeric()
}

/// Past the `-` or `+` that says how a tag treats the whitespace before it.
fn without_sign(inside: &str) -> &str {
    inside.strip_prefix(['-', '+']).unwrap_or(inside)
}

/// What follows `word` when the tag that starts with `inside` begins with it.
fn tag<'a>(inside: &'a str, word: &str) -> Option<&'a str> {
    let rest = without_sign(inside).trim_start().strip_prefix(word)?;
    (!rest.starts_with(is_name_character)).then_some(rest)
}

#[cfg(test)]
mod tests {
    use super::Construct::{self, Attr, BuiltSubscript, Underscore};
    use super::suspicious;

    fn constructs(template: &str) -> Vec<Construct> {
        suspicious(template)
            .iter()
            .map(|hit| hit.construct)
            .collect()
    }

    #[test]
    fn names_and_subscripts_that_start_with_an_underscore() {
        for template in [
            "{{ self.__init__ }}",
            "{{ self . __init__ }}",
            "{% set x = obj._private %}",
            "{{ x['__class__'] }}",
            "{{ x[\"\\x5f\\x5fclass\\x5f\\x5f\"] }}",
            "{{ x['\\u005fa'] }}",
            "{{ x['\\137a'] }}",
            "{{ x['\\N{LOW LINE}a'] }}",
            // Adjacent literals are one string.
            "{{ x['' '__class__'] }}",
            "{{ x[('__class__')] }}",
            "{{ f()['_a'] }}",
            "{{- x._a -}}",
        ] {
            assert_eq!(constructs(template), [Underscore], "{template}");
        }
    }

    /// A variable is the template's own, whatever it is called: real templates
    /// (MiniMax-M2, GLM-4.6) keep a tool call's arguments in `_args`. What
    /// reaches into Python is an attribute, a subscript or a dunder name.
    #[test]
    fn a_variable_of_the_template_may_start_with_an_underscore() {
        for template in [
            "{% set _args = tc.arguments %}{% for k, v in _args.items() %}{% endfor %}",
            "{{ _x }}{{ _x['name'] }}{{ _x.name }}",
        ] {
            assert_eq!(constructs(template), [], "{template}");
        }
        for template in [
            "{{ __builtins__ }}",
            "{{ _x.__class__ }}",
            "{{ _x._private }}",
            "{{ _x['_private'] }}",
        ] {
            assert_eq!(constructs(template), [Underscore], "{template}");
        }
    }

    #[test]
    fn the_attr_filter_and_function() {
        for template in [
            "{{ x|attr('a') }}",
            "{{ x | attr ('a') }}",
            "{{ attr(x, 'a') }}",
            "{{ x|map('attr', 'a')|list }}",
            "{% filter attr('a') %}{% endfilter %}",
            // Adjacent literals are one string.
            "{{ x|map('at' 'tr', 'a') }}",
        ] {
            assert_eq!(constructs(template), [Attr], "{template}");
        }
    }

    #[test]
    fn subscripts_built_from_strings() {
        for template in [
            "{{ x['a' ~ 'b'] }}",
            "{{ x[a ~ b] }}",
            "{{ x['a' + 'b'] }}",
            "{{ x[a + b] }}",
            "{{ x[(a + 'b')] }}",
        ] {
            assert_eq!(constructs(template), [BuiltSubscript], "{template}");
        }
        assert_eq!(
            constructs("{{ x['_' ~ 'y'] }}"),
            [Underscore, BuiltSubscript]
        );
    }

    #[test]
    fn what_plain_chat_templates_do() {
        for template in [
            "{% for m in messages %}{{ m['content'] }}{% endfor %}",
            "{{ messages[loop.index0 + 1]['role'] }}",
            "{{ messages[1 + i] }}{{ messages[1:] }}{{ messages[::-1] }}",
            "{{ '<|' + m['role'] + '|>' ~ m['content'] }}",
            "{{ x.split('_')[0] }}{{ x[y.split('_')[0]] }}",
            "{{ x|replace('_', ' ') }}{{ ['_a', 'b'] }}",
            "{% for x in ['_a'] %}{% endfor %}",
            "{% set _ = items.append(1) %}",
            "self.__init__ {{ 'self.__init__' }} {{ \"x|attr('a')\" }}",
            "{# {{ self.__init__ }} #}",
            "{% raw %}{{ self.__init__ }}{% endraw %}",
            "{{ {'a': {'b': 1}}['a']['b'] }}",
            "{{ 1_000 + 2.5e-3 }}{{ x[0x1_f] }}",
            "{{ attribute }}{{ x.attrs }}",
            "{{ x['a' '_b'] }}",
        ] {
            assert_eq!(constructs(template), [], "{template}");
        }
    }

    #[test]
    fn a_tag_does_not_end_inside_a_string_or_a_bracket() {
        for template in [
            "{{ '}}' ~ self.__init__ }}",
            "{% set x = '%}' ~ self.__init__ %}",
            "{{ {'a': {}} ~ self.__init__ }}",
            "{{ (1 %}) ~ self.__init__ }}",
        ] {
            assert_eq!(constructs(template), [Underscore], "{template}");
        }
        // What follows an unterminated raw block or comment is still read.
        assert_eq!(constructs("{% raw %}{{ self.__init__ }}"), [Underscore]);
    }

    #[test]
    fn one_hit_per_construct_with_the_first_text() {
        let hits = suspicious("{{ a.__b__ }}{{ c.__d__ }}{{ e|attr('f') }}");
        let found: Vec<_> = hits.iter().map(|h| (h.construct, &h.text[..])).collect();
        assert_eq!(found, [(Underscore, "__b__"), (Attr, "attr")]);
    }

    /// Statement words are ordinary names everywhere else, so a `[` after one
    /// is a subscript.
    #[test]
    fn a_variable_named_like_a_statement_is_a_value() {
        for name in ["call", "do", "filter", "print", "recursive", "set", "with"] {
            let template = format!("{{{{ {name}['__class__'] }}}}");
            assert_eq!(constructs(&template), [Underscore], "{template}");
        }
        for template in [
            "{% print ['_a'] %}",
            "{%- print ['_a'] -%}",
            "{% if ['_a'] %}{% elif ['_a'] %}{% endif %}",
        ] {
            assert_eq!(constructs(template), [], "{template}");
        }
    }

    /// Jinja reads an operator word as a name where no operator can stand, so a
    /// `[` after it is a subscript there.
    #[test]
    fn an_operator_word_where_no_operator_fits_is_a_value() {
        for template in [
            "{{ and['__class__'] }}",
            "{{ or['__class__'] }}",
            "{{ in['__class__'] }}",
            "{{ is['__class__'] }}",
            "{{ if['__class__'] }}",
            "{{ else['__class__'] }}",
            "{% if and['__class__'] %}{% endif %}",
            "{{ not in['__class__'] }}",
            "{{ a and in['__class__'] }}",
            "{{ x == not['__class__'] }}",
            "{{ x <= not['__class__'] }}",
            "{{ 1 + not['__class__'] }}",
            "{{ y in not['__class__'] }}",
            "{{ y not in not['__class__'] }}",
            "{{ x is sameas not['__class__'] }}",
            "{% for v in not or['__class__'] %}{% endfor %}",
            "{% for a, b in not and['__class__'] %}{% endfor %}",
            // Only the first `in` of a `for` tag is the loop's.
            "{% for a in b if c in not['__class__'] %}{% endfor %}",
        ] {
            assert_eq!(constructs(template), [Underscore], "{template}");
        }
        for template in [
            "{{ not ['_a'] }}",
            "{{ a and not ['_a'] or ['_b'] }}",
            "{{ a if b else ['_a'] }}",
            "{{ y in ['_a'] }}{{ 1 in ['_a'] }}",
            "{{ y not in ['_a'] }}",
            "{{ y is in ['_a'] }}",
            "{{ y is not in ['_a'] }}",
            "{{ y is not not ['_a'] }}",
            "{% set v = not ['_a'] %}",
            "{% if not ['_a'] %}{% endif %}",
            "{% for a in b if not ['_a'] %}{% endfor %}",
            "{% for a in not ['_a'] %}{% endfor %}",
        ] {
            assert_eq!(constructs(template), [], "{template}");
        }
    }

    /// A template can be 16 MiB, and each of these would take hours with a
    /// lexer that looks back or ahead over all of it for each token.
    #[test]
    fn hostile_templates_are_lexed_in_linear_time() {
        let templates = [
            "{#".repeat(300_000),
            "{% raw %}".repeat(100_000),
            format!("{{{{ {}{}", "(".repeat(300_000), "a ~ ".repeat(300_000)),
            format!("{{{{ {}{}", "(".repeat(300_000), "'_a' , ".repeat(300_000)),
            format!("{{{{ '{}", "\\N{".repeat(300_000)),
        ];
        let started = std::time::Instant::now();
        for template in templates {
            assert_eq!(constructs(&template), []);
        }
        let taken = started.elapsed();
        assert!(taken < std::time::Duration::from_secs(5), "{taken:?}");
    }

    #[test]
    fn no_input_panics() {
        let template = "{{ x['\\x5f\\N{LOW LINE}\\u00\\'é_'] ~ a[b+1] }}{% raw %}{# -#}";
        for (at, _) in template.char_indices() {
            let _ = suspicious(&template[..at]);
            let _ = suspicious(&template[at..]);
        }
        for template in ["{{ ]))}} {{ '\\", "{{ \"\\N{", "{%", "{{", "{#"] {
            let _ = suspicious(template);
        }
    }
}
