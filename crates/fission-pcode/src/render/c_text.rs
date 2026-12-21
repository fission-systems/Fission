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
        if let Some(after) = skip_comment_or_literal(bytes, cursor) {
            cursor = after;
            continue;
        }
        if !is_c_identifier_start(bytes[cursor]) {
            cursor += 1;
            continue;
        }
        let end = identifier_end(bytes, cursor);
        if is_standalone_c_identifier(bytes, cursor, end) {
            visit(cursor, end, &source[cursor..end]);
        }
        cursor = end;
    }
}

/// Where the comment or literal that opens at `cursor` ends, or `None` when
/// none opens there. An unterminated one runs to the end of the text.
fn skip_comment_or_literal(bytes: &[u8], cursor: usize) -> Option<usize> {
    match (bytes[cursor], bytes.get(cursor + 1)) {
        (b'/', Some(b'/')) => Some(skip_line_comment(bytes, cursor + 2)),
        (b'/', Some(b'*')) => Some(skip_block_comment(bytes, cursor + 2)),
        (b'\'' | b'"', _) => Some(skip_quoted(bytes, cursor)),
        _ => None,
    }
}

/// The position of the newline that ends a `//` comment, left for the caller.
fn skip_line_comment(bytes: &[u8], from: usize) -> usize {
    bytes[from..]
        .iter()
        .position(|&byte| byte == b'\n')
        .map_or(bytes.len(), |offset| from + offset)
}

/// The position after the `*/` that closes a block comment.
fn skip_block_comment(bytes: &[u8], from: usize) -> usize {
    bytes
        .get(from..)
        .and_then(|rest| rest.windows(2).position(|pair| pair == b"*/"))
        .map_or(bytes.len(), |offset| from + offset + 2)
}

/// The position after the literal that opens at `open`, honouring escapes.
fn skip_quoted(bytes: &[u8], open: usize) -> usize {
    let quote = bytes[open];
    let mut cursor = open + 1;
    while cursor < bytes.len() {
        match bytes[cursor] {
            b'\\' => cursor += 2,
            byte if byte == quote => return cursor + 1,
            _ => cursor += 1,
        }
    }
    bytes.len()
}

fn identifier_end(bytes: &[u8], start: usize) -> usize {
    bytes[start..]
        .iter()
        .position(|&byte| !is_c_identifier_continue(byte))
        .map_or(bytes.len(), |offset| start + offset)
}

/// Neither neighbour continues the name: not an ASCII identifier byte, and
/// not a non-ASCII byte of a longer name this lexer does not model.
fn is_standalone_c_identifier(bytes: &[u8], start: usize, end: usize) -> bool {
    let continues_name = |index: Option<usize>| {
        index
            .and_then(|index| bytes.get(index))
            .is_some_and(|&byte| is_c_identifier_continue(byte) || byte >= 0x80)
    };
    !continues_name(start.checked_sub(1)) && !continues_name(Some(end))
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
