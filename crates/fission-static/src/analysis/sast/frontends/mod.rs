//! Language frontends. Each one parses source text into the same
//! language-neutral [`crate::analysis::sast::ir`] tree.

mod c_like;
mod expr;
mod lexer;
mod python;
mod rust;

use crate::analysis::sast::ir::{Language, Unit};
use std::path::Path;

pub use lexer::{Token, TokenKind, tokenize};

/// Parse one source file with the frontend for `language`.
pub fn parse_unit(path: &str, source: &str, language: Language) -> Unit {
    match language {
        Language::C | Language::Cpp => c_like::parse(source, path, language),
        Language::Python => python::parse(source, path),
        Language::Rust => rust::parse(source, path),
        Language::Binary => Unit {
            path: path.to_string(),
            language,
            functions: Vec::new(),
            parse_warnings: Vec::new(),
        },
    }
}

/// Guess a source language from the file extension, then from a shebang or
/// common syntax markers when the extension is absent.
pub fn detect_language(path: &Path, source: Option<&str>) -> Option<Language> {
    if let Some(extension) = path.extension().and_then(|extension| extension.to_str())
        && let Some(language) = Language::from_extension(extension)
    {
        return Some(language);
    }
    let source = source?;
    let first_line = source.lines().next().unwrap_or("");
    if first_line.starts_with("#!") && first_line.contains("python") {
        return Some(Language::Python);
    }
    if source.contains("def ") && source.contains(":\n") && !source.contains(';') {
        return Some(Language::Python);
    }
    if source.contains("fn ") && source.contains("->") {
        return Some(Language::Rust);
    }
    if source.contains("#include") || source.contains("int main(") {
        return Some(Language::C);
    }
    None
}

/// Source file extensions the directory walker accepts.
pub fn is_source_extension(extension: &str) -> bool {
    Language::from_extension(extension).is_some()
}
