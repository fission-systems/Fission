//! Multi-language source SAST engine with a language-neutral IR.
//!
//! Source frontends parse C/C++, Python and Rust into [`ir`]; [`engine`]
//! tracks input sources through calls, assignments and user functions; rule
//! evaluation in [`checks`] reads one normalized site shape for source and
//! binary facts alike. Results are leads for review, never verdicts.

pub mod binary;
pub mod catalog;
pub mod checks;
pub mod diff;
pub mod engine;
pub mod equiv;
pub mod frontends;
pub mod ir;
pub mod matcher;
pub mod model;
pub mod sarif;

#[cfg(test)]
mod tests;

use std::path::{Path, PathBuf};

use self::engine::{SastQuery, analyze_source_units};
use self::frontends::{detect_language, parse_unit};
use self::ir::{Language, Unit};
use self::model::SastReport;

pub use self::binary::analyze_binary_leads;
pub use self::catalog::{CHECKS, CheckSpec, check_spec};
pub use self::diff::{
    CallDiffEntry, CallDiffStatus, CallDiffSummary, FindingDiffSummary, MatchedFinding,
    SourceBinaryDiff, UnmatchedFinding, diff_source_and_binary,
};
pub use self::engine::SastQuery as SastAnalyzeQuery;
pub use self::equiv::{
    DEFAULT_SOURCE_STEP_BUDGET, EquivCounterexample, EquivVerdict, EquivalenceReport,
    EquivalenceSummary, EvalOutcome, FunctionEquivalenceResult, eval_source_function,
    generate_test_vectors, judge_runs,
};
pub use self::matcher::{
    BinaryFunctionRecord, FeatureDelta, FunctionFeatureSummary, FunctionMatch, FunctionMatchReport,
    FunctionMatchSummary, MatchCandidate, MatchKind, MatchStatus, SourceFunctionRecord,
    UnmatchedBinaryFunction, UnmatchedSourceFunction, extract_binary_functions,
    extract_source_functions, match_functions,
};
pub use self::model::{
    ArgumentReport, CheckResult, FindingOrigin, OriginFact, ResultLocation, ResultTier,
    SAST_SCHEMA, SastBudgets, SastCoverage, SastMode, SastReport as SastResultReport,
};
pub use self::sarif::{SarifProfile, render_sarif};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SastError {
    NotFound(PathBuf),
    NotAFile(PathBuf),
    NoSourceFiles(PathBuf),
    UnsupportedLanguage(String),
    UnreadableFile { path: PathBuf, message: String },
}

impl std::fmt::Display for SastError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound(path) => write!(f, "{}: no such file or directory", path.display()),
            Self::NotAFile(path) => write!(f, "{}: not a regular file", path.display()),
            Self::NoSourceFiles(path) => {
                write!(
                    f,
                    "{}: no C, C++, Rust or Python source files found",
                    path.display()
                )
            }
            Self::UnsupportedLanguage(text) => write!(
                f,
                "unsupported source language `{text}` (expected c, cpp, rust or python)"
            ),
            Self::UnreadableFile { path, message } => {
                write!(f, "{}: {message}", path.display())
            }
        }
    }
}

impl std::error::Error for SastError {}

/// Parse a source file or directory tree without running checks (used by
/// binary + source augmentation and by library callers).
pub fn load_source_units(
    path: &Path,
    language_override: Option<Language>,
) -> Result<Vec<Unit>, SastError> {
    if !path.exists() {
        return Err(SastError::NotFound(path.to_path_buf()));
    }
    let mut units = Vec::new();
    if path.is_dir() {
        let mut files = Vec::new();
        collect_source_files(path, &mut files)?;
        files.sort();
        for file in files {
            let source =
                std::fs::read_to_string(&file).map_err(|error| SastError::UnreadableFile {
                    path: file.clone(),
                    message: error.to_string(),
                })?;
            let language = language_override
                .or_else(|| detect_language(&file, Some(&source)))
                .unwrap_or(Language::C);
            let path_text = file.to_string_lossy().into_owned();
            units.push(parse_unit(&path_text, &source, language));
        }
        if units.is_empty() {
            return Err(SastError::NoSourceFiles(path.to_path_buf()));
        }
    } else if path.is_file() {
        let source = std::fs::read_to_string(path).map_err(|error| SastError::UnreadableFile {
            path: path.to_path_buf(),
            message: error.to_string(),
        })?;
        let language = language_override
            .or_else(|| detect_language(path, Some(&source)))
            .ok_or_else(|| {
                SastError::UnsupportedLanguage(
                    path.extension()
                        .and_then(|extension| extension.to_str())
                        .unwrap_or("unknown")
                        .to_string(),
                )
            })?;
        let path_text = path.to_string_lossy().into_owned();
        units.push(parse_unit(&path_text, &source, language));
    } else {
        return Err(SastError::NotAFile(path.to_path_buf()));
    }
    Ok(units)
}

/// Analyse a source file or directory tree.
pub fn analyze_sast_path(
    path: &Path,
    language_override: Option<Language>,
    query: &SastQuery,
) -> Result<SastReport, SastError> {
    let units = load_source_units(path, language_override)?;
    Ok(analyze_source_units(&units, query))
}

/// Analyse one in-memory source unit (used by tests and library callers).
pub fn analyze_source_text(
    path: &str,
    source: &str,
    language: Language,
    query: &SastQuery,
) -> SastReport {
    let unit: Unit = parse_unit(path, source, language);
    analyze_source_units(&[unit], query)
}

/// Build an unspecified report for an empty unit list (useful for composition).
pub fn analyze_units(units: &[Unit], query: &SastQuery) -> SastReport {
    analyze_source_units(units, query)
}

fn collect_source_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), SastError> {
    let entries = std::fs::read_dir(dir).map_err(|error| SastError::UnreadableFile {
        path: dir.to_path_buf(),
        message: error.to_string(),
    })?;
    let mut entries: Vec<_> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .collect();
    entries.sort();
    for entry in entries {
        let name = entry
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("");
        if entry.is_dir() {
            if name.starts_with('.') || matches!(name, "target" | "node_modules" | "vendor") {
                continue;
            }
            collect_source_files(&entry, out)?;
        } else if entry.is_file()
            && entry
                .extension()
                .and_then(|extension| extension.to_str())
                .is_some_and(frontends::is_source_extension)
        {
            out.push(entry);
        }
    }
    Ok(())
}
