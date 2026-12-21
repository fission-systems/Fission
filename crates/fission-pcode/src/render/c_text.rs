//! Lexical reading of printed C text: the identifiers it uses outside
//! comments and string or character literals.
//!
//! The printer's output is the one place every spelling meets: type names
//! from `print_type`, debug-info surface names, signature strings in `extern`
//! prototypes, aggregate member types. Questions about the text as a whole,
//! such as which names it uses or how to rename one everywhere, are answered here
//! rather than by each producer.

/// Call `visit(start, end, identifier)` for every C identifier in `source`
/// that is not inside a comment, a string literal or a character literal.
///
/// `start..end` is the identifier's byte range in `source`. An identifier
/// that touches a non-ASCII byte is not reported: it is part of a longer
/// name this lexer does not model, and reporting a piece of it would be wrong.
pub fn visit_c_identifiers<'s>(source: &'s str, mut visit: impl FnMut(usize, usize, &'s str)) {
    let bytes = source.as_bytes();
    let mut cursor = 0;
    while cursor < bytes.len() {
        if bytes[cursor] == b'/' && bytes.get(cursor + 1) == Some(&b'/') {
            cursor = skip_line_comment(bytes, cursor + 2);
            continue;
        }
        if bytes[cursor] == b'/' && bytes.get(cursor + 1) == Some(&b'*') {
            cursor = skip_block_comment(bytes, cursor + 2);
            continue;
        }
        if matches!(bytes[cursor], b'\'' | b'"') {
            cursor = skip_quoted(bytes, cursor);
            continue;
        }
        if !is_c_identifier_start(bytes[cursor]) {
            cursor += 1;
            continue;
        }

        let start = cursor;
        cursor += 1;
        while cursor < bytes.len() && is_c_identifier_continue(bytes[cursor]) {
            cursor += 1;
        }
        if is_standalone_c_identifier(bytes, start, cursor) {
            visit(start, cursor, &source[start..cursor]);
        }
    }
}

fn skip_line_comment(bytes: &[u8], mut cursor: usize) -> usize {
    while cursor < bytes.len() && bytes[cursor] != b'\n' {
        cursor += 1;
    }
    cursor
}

fn skip_block_comment(bytes: &[u8], mut cursor: usize) -> usize {
    while cursor + 1 < bytes.len() && !(bytes[cursor] == b'*' && bytes[cursor + 1] == b'/') {
        cursor += 1;
    }
    (cursor + 2).min(bytes.len())
}

/// The position after the literal that opens at `open`, honouring escapes.
fn skip_quoted(bytes: &[u8], open: usize) -> usize {
    let quote = bytes[open];
    let mut cursor = open + 1;
    while cursor < bytes.len() {
        if bytes[cursor] == b'\\' {
            cursor = (cursor + 2).min(bytes.len());
        } else if bytes[cursor] == quote {
            return cursor + 1;
        } else {
            cursor += 1;
        }
    }
    cursor
}

fn is_standalone_c_identifier(bytes: &[u8], start: usize, end: usize) -> bool {
    let left_is_identifier =
        start > 0 && (is_c_identifier_continue(bytes[start - 1]) || bytes[start - 1] >= 0x80);
    let right_is_identifier =
        end < bytes.len() && (is_c_identifier_continue(bytes[end]) || bytes[end] >= 0x80);
    !left_is_identifier && !right_is_identifier
}

fn is_c_identifier_start(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || byte == b'_'
}

fn is_c_identifier_continue(byte: u8) -> bool {
    is_c_identifier_start(byte) || byte.is_ascii_digit()
}

#[cfg(test)]
mod tests {
    use super::visit_c_identifiers;

    fn identifiers(source: &str) -> Vec<&str> {
        let mut out = Vec::new();
        visit_c_identifiers(source, |_, _, name| out.push(name));
        out
    }

    #[test]
    fn comments_and_literals_hide_their_words() {
        let source =
            "uint f(void) /* uint */ { // uchar\n  puts(\"bool \\\" size_t\"); return 'u'; }";
        assert_eq!(identifiers(source), ["uint", "f", "void", "puts", "return"]);
    }

    #[test]
    fn ranges_point_back_into_the_source() {
        let source = "x = y_1 + 2z;";
        let mut ranges = Vec::new();
        visit_c_identifiers(source, |start, end, name| ranges.push((start, end, name)));
        // `2z` is not an identifier start, and `z` touching a digit is not reported
        // on its own either: the digit-led token is a number with a suffix.
        assert_eq!(ranges, [(0, 1, "x"), (4, 7, "y_1")]);
    }

    #[test]
    fn an_unterminated_comment_or_literal_ends_the_text() {
        assert_eq!(identifiers("a /* b"), ["a"]);
        assert_eq!(identifiers("a \"b"), ["a"]);
    }
}
