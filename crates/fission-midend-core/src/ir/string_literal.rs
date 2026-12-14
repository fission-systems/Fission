//! The spelling of a string literal the builder recovered from read-only
//! data.
//!
//! A constant that points at string bytes is materialized as an
//! `AddressOfGlobal` whose name *is* the C literal: `"text"` for a byte
//! string, `L"text"` / `u"text"` for UTF-16 code units. Everything
//! downstream (types, printers, the verifier's address map) keys on that
//! spelling, so the one place that says which names are literals, and how
//! wide their characters are, is here.

/// The character width of a recovered string literal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StringLiteralWidth {
    /// `"..."`: one byte per character, NUL-terminated.
    Narrow,
    /// `L"..."` (where `wchar_t` is 16 bits) or `u"..."`: UTF-16 code units,
    /// terminated by a zero code unit.
    Utf16,
}

impl StringLiteralWidth {
    /// Bits in one character, which is also the terminator's width.
    pub const fn unit_bits(self) -> u32 {
        match self {
            Self::Narrow => 8,
            Self::Utf16 => 16,
        }
    }
}

/// The C prefix a UTF-16 literal is spelled with. `L` only means 16-bit
/// characters where `wchar_t` is 16 bits (the Windows ABI); everywhere else
/// C11 `u` is the spelling that does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Utf16LiteralPrefix {
    /// `L"..."`, `const wchar_t *`.
    WideChar,
    /// `u"..."`, `const char16_t *`.
    Char16,
}

impl Utf16LiteralPrefix {
    const fn letter(self) -> char {
        match self {
            Self::WideChar => 'L',
            Self::Char16 => 'u',
        }
    }

    /// The C pointer type a literal with this prefix decays to.
    pub const fn c_pointer_type(self) -> &'static str {
        match self {
            Self::WideChar => "const wchar_t *",
            Self::Char16 => "const char16_t *",
        }
    }
}

/// The literal name for byte-string `text`.
pub fn narrow_string_literal(text: &str) -> String {
    format!("\"{}\"", text.escape_default())
}

/// The literal name for UTF-16 `text`.
pub fn utf16_string_literal(text: &str, prefix: Utf16LiteralPrefix) -> String {
    format!("{}\"{}\"", prefix.letter(), text.escape_default())
}

/// Split a literal name into its prefix and the escaped text between the
/// quotes. `None` if `name` is not a literal.
fn split_literal(name: &str) -> Option<(Option<Utf16LiteralPrefix>, &str)> {
    let (prefix, quoted) = match name.as_bytes().first()? {
        b'"' => (None, name),
        b'L' => (Some(Utf16LiteralPrefix::WideChar), &name[1..]),
        b'u' => (Some(Utf16LiteralPrefix::Char16), &name[1..]),
        _ => return None,
    };
    let inner = quoted.strip_prefix('"')?.strip_suffix('"')?;
    Some((prefix, inner))
}

/// Whether `name` spells a recovered string literal rather than naming an
/// object.
pub fn is_string_literal_name(name: &str) -> bool {
    split_literal(name).is_some()
}

/// The character width of the literal `name` spells, `None` if it is not one.
pub fn string_literal_width(name: &str) -> Option<StringLiteralWidth> {
    Some(match split_literal(name)?.0 {
        None => StringLiteralWidth::Narrow,
        Some(_) => StringLiteralWidth::Utf16,
    })
}

/// The C pointer type the literal `name` decays to.
pub fn string_literal_c_pointer_type(name: &str) -> Option<&'static str> {
    Some(match split_literal(name)?.0 {
        None => "const char *",
        Some(prefix) => prefix.c_pointer_type(),
    })
}

/// The escaped text between the quotes of the literal `name`, whatever its
/// width.
pub fn string_literal_escaped_text(name: &str) -> Option<&str> {
    split_literal(name).map(|(_, inner)| inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literal_names_carry_their_width() {
        assert_eq!(
            string_literal_width("\"p\""),
            Some(StringLiteralWidth::Narrow)
        );
        assert_eq!(
            string_literal_width("L\"path\""),
            Some(StringLiteralWidth::Utf16)
        );
        assert_eq!(
            string_literal_width("u\"path\""),
            Some(StringLiteralWidth::Utf16)
        );
        assert_eq!(
            string_literal_c_pointer_type("L\"path\""),
            Some("const wchar_t *")
        );
        assert_eq!(
            string_literal_c_pointer_type("u\"path\""),
            Some("const char16_t *")
        );
        assert_eq!(string_literal_c_pointer_type("\"p\""), Some("const char *"));
    }

    /// Identifiers that merely start with the prefix letters are objects.
    #[test]
    fn identifiers_are_not_literals() {
        for name in [
            "L",
            "Lfoo",
            "u8",
            "uVar1",
            "local_10",
            "\"unterminated",
            "L\"",
        ] {
            assert!(!is_string_literal_name(name), "{name}");
        }
    }

    #[test]
    fn spelling_round_trips() {
        let wide = utf16_string_literal("=\t ", Utf16LiteralPrefix::WideChar);
        assert_eq!(wide, "L\"=\\t \"");
        assert_eq!(string_literal_escaped_text(&wide), Some("=\\t "));
        assert_eq!(narrow_string_literal("a\"b"), "\"a\\\"b\"");
    }
}
