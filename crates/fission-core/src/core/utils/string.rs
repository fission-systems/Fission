//! String and hex utilities

/// Parse a hex or decimal address string.
///
/// Accepts:
/// - `0x`/`0X`-prefixed hex: `0x401000`, `0X401000`
/// - Bare hex string ≥ 4 all-hex-digit chars: `401000`
/// - Decimal: `4198400`
pub fn parse_address(s: &str) -> Option<u64> {
    let trimmed = s.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).ok()
    } else if trimmed.len() >= 4 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        u64::from_str_radix(trimmed, 16).ok()
    } else {
        trimmed.parse::<u64>().ok()
    }
}

/// Format a 64-bit address as a lowercase hex string with `0x` prefix.
///
/// ```
/// use fission_core::format_addr;
/// assert_eq!(format_addr(0x401000), "0x401000");
/// ```
pub fn format_addr(addr: u64) -> String {
    format!("0x{:x}", addr)
}

/// Format bytes as a hex string with spaces
pub fn format_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{:02X}", b))
        .collect::<Vec<String>>()
        .join(" ")
}

/// Parse a hex string (with or without spaces/0x) into bytes
pub fn parse_hex(s: &str) -> Option<Vec<u8>> {
    let clean = s.replace("0x", "").replace("0X", "").replace(' ', "");
    // Pairs are sliced by byte index below, which panics inside a multi-byte
    // character; anything that is not ASCII is not hex anyway.
    if !clean.is_ascii() || !clean.len().is_multiple_of(2) {
        return None;
    }

    (0..clean.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).ok())
        .collect()
}

/// Truncate a string with ellipsis if it exceeds max length.
///
/// Counted in characters, not bytes. Slicing a `&str` at a byte offset panics
/// when the offset lands inside a multi-byte character, and the strings that
/// reach a truncator here are binary-derived -- symbol names, paths,
/// disassembly text -- so they are not reliably ASCII. A Go symbol carries
/// `·`; a path can be in any script.
pub fn truncate(s: &str, max_len: usize) -> String {
    if s.chars().count() <= max_len {
        return s.to_string();
    }
    let kept: String = s.chars().take(max_len.saturating_sub(3)).collect();
    format!("{kept}...")
}

/// Extract a trailing GCC clone decoration such as `[clone .cold]` or
/// `[clone .constprop.0]` and return the base name plus an identifier-safe
/// suffix (e.g. `cold`, `constprop_0`).
fn split_clone_suffix(name: &str) -> (&str, Option<String>) {
    let trimmed = name.trim_end();
    let Some(base) = trimmed.strip_suffix(']') else {
        return (name, None);
    };
    let Some(marker) = base.rfind(" [clone ") else {
        return (name, None);
    };
    let raw_tag = base[marker + " [clone ".len()..].trim();
    if raw_tag.is_empty() {
        return (name, None);
    }
    let mut tag = String::with_capacity(raw_tag.len());
    for ch in raw_tag.chars() {
        if ch.is_ascii_alphanumeric() {
            tag.push(ch);
        } else if !tag.is_empty() && !tag.ends_with('_') {
            tag.push('_');
        }
    }
    let tag = tag.trim_end_matches('_');
    if tag.is_empty() {
        return (name, None);
    }
    (base[..marker].trim_end(), Some(tag.to_string()))
}

/// Normalize a symbol-like name into a stable decompiler-facing identifier.
///
/// This strips common import/export decorations, module prefixes, and C-style
/// signature suffixes while preserving structured names like `{lambda#1}` and
/// GCC clone tags like `[clone .cold]`.
pub fn sanitize_symbol_name(name: &str) -> String {
    let mut sanitized = name.trim().to_string();
    if let Some((_, tail)) = sanitized.rsplit_once('!') {
        sanitized = tail.trim().to_string();
    }
    if let Some(stripped) = sanitized.strip_prefix("__imp_") {
        sanitized = stripped.trim().to_string();
    }
    for suffix in [" [import]", " [export]"] {
        if let Some(stripped) = sanitized.strip_suffix(suffix) {
            sanitized = stripped.trim_end().to_string();
        }
    }
    if sanitized.starts_with('{') {
        return sanitized;
    }
    let (without_clone, clone_tag) = split_clone_suffix(&sanitized);
    let mut base = without_clone.to_string();
    if let Some(paren) = find_signature_open_paren(&base) {
        let prefix = base[..paren].trim_end();
        if !prefix.is_empty() {
            base = trailing_qualified_name(prefix).to_string();
        }
    }
    if let Some(tag) = clone_tag {
        base.push('_');
        base.push_str(&tag);
    }
    base
}

/// Match a C++ overloadable operator spelling containing `<` or `>` right
/// after the `operator` keyword, longest match first so `>><` consumes `>>`
/// and leaves `<` to open template arguments.
fn operator_angle_len(rest: &[u8]) -> Option<usize> {
    const OPS: &[&[u8]] = &[
        b"<=>", b"<<=", b">>=", b"->*", b"<<", b">>", b"<=", b">=", b"->", b"<", b">",
    ];
    OPS.iter()
        .find(|op| rest.starts_with(op))
        .map(|op| op.len())
}

/// If `bytes[i..]` starts the `operator` keyword (not preceded by an
/// identifier byte and not followed by one), return the byte index right after
/// the keyword plus any immediately attached `()` or `<`/`>` operator token.
fn advance_past_operator(
    bytes: &[u8],
    i: usize,
    prev_is_ident: bool,
    angle_depth: usize,
) -> Option<usize> {
    const KW: &[u8] = b"operator";
    if prev_is_ident || !bytes[i..].starts_with(KW) {
        return None;
    }
    let after_kw = i + KW.len();
    let next_is_ident = bytes
        .get(after_kw)
        .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_');
    if next_is_ident {
        return None;
    }
    if angle_depth != 0 {
        return Some(after_kw);
    }
    let rest = &bytes[after_kw..];
    if rest.starts_with(b"()") {
        return Some(after_kw + 2);
    }
    if let Some(op_len) = operator_angle_len(rest) {
        return Some(after_kw + op_len);
    }
    Some(after_kw)
}

/// Find the first `(` at top level (outside `<...>` template arguments),
/// skipping `operator()`'s own parentheses.
fn find_signature_open_paren(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = 0;
    let mut angle_depth = 0usize;
    let mut prev_is_ident = false;

    while i < bytes.len() {
        if let Some(next_i) = advance_past_operator(bytes, i, prev_is_ident, angle_depth) {
            i = next_i;
            prev_is_ident = false;
            continue;
        }
        let b = bytes[i];
        match b {
            b'<' => angle_depth += 1,
            b'>' => angle_depth = angle_depth.saturating_sub(1),
            b'(' if angle_depth == 0 => return Some(i),
            _ => {}
        }
        prev_is_ident = b.is_ascii_alphanumeric() || b == b'_';
        i += 1;
    }
    None
}

fn is_operator_punct_token(tok: &str) -> bool {
    let tail = tok.rsplit_once("::").map_or(tok, |(_, t)| t);
    let Some(after) = tail.strip_prefix("operator") else {
        return false;
    };
    !after.is_empty()
        && after.bytes().all(|b| {
            matches!(
                b,
                b'<' | b'>'
                    | b'='
                    | b'+'
                    | b'-'
                    | b'*'
                    | b'/'
                    | b'%'
                    | b'^'
                    | b'&'
                    | b'|'
                    | b'~'
                    | b'!'
                    | b','
                    | b'['
                    | b']'
                    | b'('
                    | b')'
            )
        })
}

/// Return the trailing qualified name from a function signature prefix,
/// splitting only on whitespace outside `<...>` template arguments and keeping
/// spaced C++ operator names (`operator<< <T>`, `operator new[]`) intact.
fn trailing_qualified_name(prefix: &str) -> &str {
    let tokens = qualified_name_tokens(prefix);
    let Some(&(mut start, end)) = tokens.last() else {
        return prefix;
    };
    let mut idx = tokens.len() - 1;
    while idx > 0 {
        let prev = tokens[idx - 1];
        let prev_text = &prefix[prev.0..prev.1];
        let cur_text = &prefix[start..end];
        let keep_prev = (cur_text.starts_with('<') && is_operator_punct_token(prev_text))
            || (matches!(cur_text, "new" | "new[]" | "delete" | "delete[]")
                && (prev_text == "operator" || prev_text.ends_with("::operator")));
        if keep_prev {
            start = prev.0;
            idx -= 1;
        } else {
            break;
        }
    }
    &prefix[start..end]
}

fn qualified_name_tokens(prefix: &str) -> Vec<(usize, usize)> {
    let bytes = prefix.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0;
    let mut angle_depth = 0usize;
    let mut prev_is_ident = false;
    let mut token_start: Option<usize> = None;

    while i < bytes.len() {
        if let Some(next_i) = advance_past_operator(bytes, i, prev_is_ident, angle_depth) {
            token_start.get_or_insert(i);
            i = next_i;
            prev_is_ident = false;
            continue;
        }
        let b = bytes[i];
        if angle_depth == 0 && b.is_ascii_whitespace() {
            if let Some(start) = token_start.take() {
                tokens.push((start, i));
            }
            prev_is_ident = false;
            i += 1;
            continue;
        }
        token_start.get_or_insert(i);
        match b {
            b'<' => angle_depth += 1,
            b'>' => angle_depth = angle_depth.saturating_sub(1),
            _ => {}
        }
        prev_is_ident = b.is_ascii_alphanumeric() || b == b'_';
        i += 1;
    }
    if let Some(start) = token_start {
        tokens.push((start, bytes.len()));
    }
    tokens
}

/// `name` without a trailing `const`/`volatile` word, if it ends in one that
/// stands alone (preceded by whitespace or a pointer/reference mark).
fn strip_trailing_qualifier(name: &str) -> Option<&str> {
    for qualifier in ["const", "volatile"] {
        if let Some(rest) = name.strip_suffix(qualifier) {
            let standalone = rest
                .chars()
                .next_back()
                .is_none_or(|c| c.is_whitespace() || c == '*' || c == '&');
            if standalone {
                return Some(rest);
            }
        }
    }
    None
}

/// Normalize a spelled type name into a stable nominal identity.
///
/// This strips trailing pointer/reference qualifiers and C/C++ storage keywords
/// so different provenance paths can agree on the same type spelling.
pub fn normalize_named_type_identity(type_name: &str) -> Option<String> {
    let mut cleaned = type_name.trim();
    if cleaned.is_empty() {
        return None;
    }

    // Peel what follows the name: pointer/reference marks and the qualifiers
    // of the pointer itself, which C writes after the star (`Foo* const`). A
    // qualifier is a whole word: `is_const` is a type name, not `is_` + const.
    loop {
        if let Some(stripped) = cleaned.strip_suffix('*') {
            cleaned = stripped.trim_end();
        } else if let Some(stripped) = cleaned.strip_suffix('&') {
            cleaned = stripped.trim_end();
        } else if let Some(stripped) = strip_trailing_qualifier(cleaned) {
            cleaned = stripped.trim_end();
        } else {
            break;
        }
    }

    let tokens: Vec<&str> = cleaned
        .split_whitespace()
        .filter(|token| !matches!(*token, "const" | "volatile" | "struct" | "class" | "enum"))
        .collect();
    if tokens.is_empty() {
        return None;
    }

    Some(tokens.join(" "))
}

#[cfg(test)]
mod truncate_char_boundary_tests {
    use super::truncate;

    /// Byte slicing panicked here: the strings that reach a truncator are
    /// binary-derived -- symbol names, paths, disassembly text -- and a Go
    /// symbol carries `\u{b7}`, two bytes.
    #[test]
    fn a_multi_byte_string_truncates_without_panicking() {
        let name = format!("main{}main{}", '\u{b7}', "x".repeat(60));
        let cut = truncate(&name, 20);
        assert!(cut.ends_with("..."), "{cut}");
        assert_eq!(cut.chars().count(), 20, "{cut}");
    }

    #[test]
    fn a_short_string_is_returned_whole() {
        assert_eq!(truncate("abc", 20), "abc");
        assert_eq!(truncate("가나다", 20), "가나다");
    }
}

#[cfg(test)]
mod tests {
    use super::{normalize_named_type_identity, parse_hex, sanitize_symbol_name};

    #[test]
    fn parse_hex_accepts_either_case_of_the_prefix_and_spaces() {
        assert_eq!(parse_hex("0x41 42"), Some(vec![0x41, 0x42]));
        assert_eq!(parse_hex("0X41 0X42"), Some(vec![0x41, 0x42]));
        assert_eq!(parse_hex("4142"), Some(vec![0x41, 0x42]));
        assert_eq!(parse_hex("414"), None);
        assert_eq!(parse_hex("zz"), None);
    }

    #[test]
    fn parse_hex_rejects_non_ascii_instead_of_slicing_inside_a_character() {
        // Six bytes, even length: byte-indexed pairs would cut a 3-byte char.
        assert_eq!(parse_hex("가가"), None);
        assert_eq!(parse_hex("4é"), None);
    }

    #[test]
    fn sanitize_symbol_name_strips_common_import_and_signature_wrappers() {
        assert_eq!(
            sanitize_symbol_name("USER32!__imp_MessageBoxW [import]"),
            "MessageBoxW"
        );
        assert_eq!(sanitize_symbol_name("int __cdecl foo(int)"), "foo");
        assert_eq!(sanitize_symbol_name("{lambda#1}"), "{lambda#1}");
    }

    #[test]
    fn sanitize_symbol_name_preserves_templated_cpp_names() {
        let cin_extract = "std::basic_istream<char, std::char_traits<char> >& \
            std::operator>><char, std::char_traits<char>, std::allocator<char> >(\
            std::basic_istream<char, std::char_traits<char> >&, \
            std::__cxx11::basic_string<char, std::char_traits<char>, std::allocator<char> >&)";
        let ostream_insert = "std::basic_ostream<char, std::char_traits<char> >& \
            std::__ostream_insert<char, std::char_traits<char> >(\
            std::basic_ostream<char, std::char_traits<char> >&, char const*, long)";
        let spaced_op_insert = "std::basic_ostream<char, std::char_traits<char> >& \
            std::operator<< <std::char_traits<char> >(\
            std::basic_ostream<char, std::char_traits<char> >&, char const*)";
        let ctor = "std::__cxx11::basic_string<char, std::char_traits<char>, std::allocator<char> >::basic_string()";
        let op_call = "std::function<void (int)>::operator()(int)";
        let op_new = "void* ns::operator new[](unsigned long)";

        assert_eq!(
            sanitize_symbol_name(cin_extract),
            "std::operator>><char, std::char_traits<char>, std::allocator<char> >"
        );
        assert_eq!(
            sanitize_symbol_name(ostream_insert),
            "std::__ostream_insert<char, std::char_traits<char> >"
        );
        assert_ne!(
            sanitize_symbol_name(cin_extract),
            sanitize_symbol_name(ostream_insert)
        );
        assert_eq!(
            sanitize_symbol_name(spaced_op_insert),
            "std::operator<< <std::char_traits<char> >"
        );
        assert_eq!(
            sanitize_symbol_name(ctor),
            "std::__cxx11::basic_string<char, std::char_traits<char>, std::allocator<char> >::basic_string"
        );
        assert_eq!(
            sanitize_symbol_name(op_call),
            "std::function<void (int)>::operator()"
        );
        assert_eq!(sanitize_symbol_name(op_new), "ns::operator new[]");
    }

    #[test]
    fn sanitize_symbol_name_preserves_gcc_clone_suffixes() {
        assert_eq!(sanitize_symbol_name("thrower(int)"), "thrower");
        assert_eq!(
            sanitize_symbol_name("thrower(int) [clone .cold]"),
            "thrower_cold"
        );
        assert_eq!(
            sanitize_symbol_name("foo(int, char*) [clone .constprop.0] [export]"),
            "foo_constprop_0"
        );
        assert_eq!(sanitize_symbol_name("bar [clone .isra.0]"), "bar_isra_0");
        assert_ne!(
            sanitize_symbol_name("thrower(int)"),
            sanitize_symbol_name("thrower(int) [clone .cold]")
        );
    }

    #[test]
    fn normalize_named_type_identity_strips_cvref_noise() {
        assert_eq!(
            normalize_named_type_identity("const struct MY_TYPE *"),
            Some("MY_TYPE".to_string())
        );
        assert_eq!(
            normalize_named_type_identity("volatile class FooBar &"),
            Some("FooBar".to_string())
        );
    }
}

#[cfg(test)]
mod named_type_identity_tests {
    use super::normalize_named_type_identity as identity;

    #[test]
    fn pointer_and_leading_qualifiers_reduce_to_the_type_name() {
        assert_eq!(identity("Foo*").as_deref(), Some("Foo"));
        assert_eq!(identity("const Foo*").as_deref(), Some("Foo"));
        assert_eq!(identity("struct Foo *").as_deref(), Some("Foo"));
        assert_eq!(identity("volatile const Foo**").as_deref(), Some("Foo"));
        assert_eq!(identity("Foo").as_deref(), Some("Foo"));
    }

    /// A qualifier on the pointer itself follows the star (`Foo* const`) and
    /// must not stop the stars from being peeled -- it left `Foo*`, a name no
    /// definition has, so the type's typedef and fields were lost.
    #[test]
    fn qualifiers_after_the_star_do_not_hide_the_type_name() {
        assert_eq!(identity("const Foo* const").as_deref(), Some("Foo"));
        assert_eq!(identity("Foo* volatile").as_deref(), Some("Foo"));
        assert_eq!(identity("Foo *const").as_deref(), Some("Foo"));
        assert_eq!(
            identity("const Foo* const volatile").as_deref(),
            Some("Foo")
        );
        assert_eq!(identity("Foo* const*").as_deref(), Some("Foo"));
    }

    /// A type whose own name ends in a qualifier word is not a qualifier.
    #[test]
    fn identifiers_that_merely_end_in_const_are_kept() {
        assert_eq!(identity("is_const").as_deref(), Some("is_const"));
        assert_eq!(identity("my_volatile*").as_deref(), Some("my_volatile"));
    }

    #[test]
    fn nothing_left_is_none() {
        assert_eq!(identity(""), None);
        assert_eq!(identity("const"), None);
        assert_eq!(identity("*"), None);
    }
}
