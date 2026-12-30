//! Fixed-width instructions from templates: a word, and where each operand's
//! bits go. A template is derived from the tables ahead of time, so encoding
//! with one searches nothing and loads nothing.

mod template;

pub use template::{BitRun, Field, InstructionTemplate, Range, TemplateError};
