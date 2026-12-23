//! Boundary tests: hostile or oversized project files are refused before they
//! are trusted, and a crashed or failed writer leaves a recoverable project.

mod commit_durability_recovery;
mod deserialization_hardening;
