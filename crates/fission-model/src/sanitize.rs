//! Escaping of text that came from a file.
//!
//! One sanitizer serves text, JSON and MCP output, so a name in a file cannot
//! move a terminal cursor, reorder a line or hide characters from a reader.
//! That takes every code point that shows as nothing, variation selectors too,
//! so an emoji that uses one shows it escaped.

use std::fmt::Write;

/// Escaped text, cut at a byte limit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Clipped {
    /// The escaped text. It never ends inside an escape or a character.
    pub text: String,
    /// Whether anything was left out.
    pub truncated: bool,
}

/// Escape every control character, format character, line and paragraph
/// separator, default-ignorable code point, tag character and backslash in
/// `text`.
pub fn escape(text: &str) -> String {
    escape_clipped(text, usize::MAX).text
}

/// [`escape`], stopping before the output would pass `max_bytes`.
pub fn escape_clipped(text: &str, max_bytes: usize) -> Clipped {
    let mut escaped = String::new();
    for character in text.chars() {
        let kept = escaped.len();
        push_escaped(&mut escaped, character);
        if escaped.len() > max_bytes {
            escaped.truncate(kept);
            return Clipped {
                text: escaped,
                truncated: true,
            };
        }
    }
    Clipped {
        text: escaped,
        truncated: false,
    }
}

fn push_escaped(out: &mut String, character: char) {
    match character {
        '\\' => out.push_str("\\\\"),
        '\n' => out.push_str("\\n"),
        '\r' => out.push_str("\\r"),
        '\t' => out.push_str("\\t"),
        hidden if is_hidden(hidden) => {
            // Writing into a `String` does not fail.
            let _ = write!(out, "\\u{{{:x}}}", u32::from(hidden));
        }
        shown => out.push(shown),
    }
}

/// Unicode 16 general categories Cc and Cf, the line and paragraph separators,
/// the code points of `Default_Ignorable_Code_Point` (assigned or not), and the
/// whole tag block.
fn is_hidden(character: char) -> bool {
    matches!(
        character,
        '\0'..='\u{1f}'
            | '\u{7f}'..='\u{9f}'
            | '\u{ad}'
            | '\u{34f}'
            | '\u{600}'..='\u{605}'
            | '\u{61c}'
            | '\u{6dd}'
            | '\u{70f}'
            | '\u{890}'..='\u{891}'
            | '\u{8e2}'
            | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{feff}'
            | '\u{ffa0}'
            | '\u{fff0}'..='\u{fffb}'
            | '\u{110bd}'
            | '\u{110cd}'
            | '\u{13430}'..='\u{1343f}'
            | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0000}'..='\u{e0fff}'
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_format_and_tag_characters_are_escaped() {
        assert_eq!(escape("a\u{9b}31m"), "a\\u{9b}31m"); // C1
        assert_eq!(escape("a\u{e0041}b"), "a\\u{e0041}b"); // tag character
        assert_eq!(
            escape("a\u{2028}\u{200b}\u{feff}"),
            "a\\u{2028}\\u{200b}\\u{feff}"
        );
        assert_eq!(escape("a\u{1b}[31m\0\u{7f}"), "a\\u{1b}[31m\\u{0}\\u{7f}");
    }

    /// Variation selectors can carry hidden bytes, and fillers show as nothing.
    #[test]
    fn default_ignorable_code_points_are_escaped() {
        assert_eq!(
            escape("a\u{e0100}\u{e0148}\u{fe0f}\u{3164}b"),
            "a\\u{e0100}\\u{e0148}\\u{fe0f}\\u{3164}b"
        );
        for character in [
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{17b4}',
            '\u{17b5}',
            '\u{180b}',
            '\u{180f}',
            '\u{2065}',
            '\u{fe00}',
            '\u{ffa0}',
            '\u{fff0}',
            '\u{fff8}',
            '\u{e0080}',
            '\u{e01ef}',
            '\u{e0fff}',
        ] {
            let text = character.to_string();
            assert_ne!(escape(&text), text, "{:x}", u32::from(character));
        }
    }

    #[test]
    fn short_forms_and_the_backslash() {
        assert_eq!(escape("x\ny\t\\"), "x\\ny\\t\\\\");
        assert_eq!(escape("\r"), "\\r");
    }

    #[test]
    fn printable_text_is_kept() {
        assert_eq!(escape("layers.0.wéight"), "layers.0.wéight");
    }

    #[test]
    fn the_escaped_set_is_controls_formats_separators_ignorables_tags_and_backslash() {
        // Unicode 16: 65 controls (Cc), 170 format characters (Cf), U+2028 and
        // U+2029, the 31 code points of the tag block that are not Cf, `\`, and
        // the 4,005 of the 4,174 default-ignorable code points that are in none
        // of those.
        let escaped = ('\0'..=char::MAX)
            .filter(|c| {
                let text = c.to_string();
                escape(&text) != text
            })
            .count();
        assert_eq!(escaped, 65 + 170 + 2 + 31 + 1 + 4005);
    }

    #[test]
    fn clipping_never_cuts_an_escape_or_a_character() {
        let clipped = escape_clipped("aaaa\u{1}", 6);
        assert!(clipped.truncated);
        assert_eq!(clipped.text, "aaaa");

        let clipped = escape_clipped("aé", 2);
        assert!(clipped.truncated);
        assert_eq!(clipped.text, "a");

        let whole = escape_clipped("aaaa\u{1}", 9);
        assert!(!whole.truncated);
        assert_eq!(whole.text, "aaaa\\u{1}");
    }
}
