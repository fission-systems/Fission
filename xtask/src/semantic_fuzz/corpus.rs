//! The regression corpus: minimized programs checked in with the verdict
//! they gave when they were added.
//!
//! `xtask/semantic-fuzz-corpus/MANIFEST.tsv` has one line per entry:
//! `name`, the `program` (`<program>.c` beside the manifest; one program can
//! serve several entries), the `case` id it came from (its compiler,
//! optimization level and architecture are the ones replayed; its seed is
//! only provenance), the `expect`ed verdict and a `note`.
//!
//! An entry that expects `Equivalent` is a guard: anything else is a
//! regression and fails the check. An entry that expects a behavioral defect
//! records a known bug: it turning `Equivalent` is a fix (the check says to
//! flip the expectation), and it turning into another failure is a change
//! worth reading, but neither fails the check, so a known bug never holds
//! the scheduled job red on its own.

use super::case::{CaseSpec, Verdict};
use std::fmt;

pub const DIR: &str = "xtask/semantic-fuzz-corpus";
pub const MANIFEST: &str = "MANIFEST.tsv";
pub const HEADER: &str = "name\tprogram\tcase\texpect\tnote";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub program: String,
    pub case: CaseSpec,
    pub expect: Verdict,
    pub note: String,
}

impl Entry {
    pub fn line(&self) -> String {
        format!(
            "{}\t{}\t{}\t{}\t{}",
            self.name,
            self.program,
            self.case.id(),
            self.expect,
            self.note.replace(['\t', '\n'], " ")
        )
    }
}

/// A name is a file stem: lower-case letters, digits, `-` and `_`.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
}

pub fn parse_manifest(text: &str) -> Result<Vec<Entry>, String> {
    let mut entries: Vec<Entry> = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let number = index + 1;
        if line.trim().is_empty() || line.starts_with('#') || line == HEADER {
            continue;
        }
        let fields: Vec<&str> = line.splitn(5, '\t').collect();
        let [name, program, case, expect, ..] = fields[..] else {
            return Err(format!(
                "{MANIFEST}:{number}: needs name, program, case, expect, note"
            ));
        };
        if !valid_name(name) {
            return Err(format!("{MANIFEST}:{number}: bad name `{name}`"));
        }
        if !valid_name(program) {
            return Err(format!("{MANIFEST}:{number}: bad program `{program}`"));
        }
        if entries.iter().any(|entry| entry.name == name) {
            return Err(format!("{MANIFEST}:{number}: `{name}` appears twice"));
        }
        entries.push(Entry {
            name: name.to_string(),
            program: program.to_string(),
            case: CaseSpec::parse(case).map_err(|e| format!("{MANIFEST}:{number}: {e}"))?,
            expect: Verdict::parse(expect)
                .ok_or_else(|| format!("{MANIFEST}:{number}: unknown verdict `{expect}`"))?,
            note: fields.get(4).unwrap_or(&"").to_string(),
        });
    }
    Ok(entries)
}

/// What replaying one entry showed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The verdict is the one recorded.
    Same,
    /// A known defect now passes: flip its expectation to `Equivalent`.
    Fixed,
    /// A guard no longer passes.
    Regressed,
    /// A known defect now fails differently.
    Changed,
    /// This host cannot run the entry (another architecture, say).
    Skipped,
    /// The harness itself failed.
    Infra,
}

impl Outcome {
    pub fn fails_check(self) -> bool {
        matches!(self, Outcome::Regressed | Outcome::Infra)
    }
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Outcome::Same => "same",
            Outcome::Fixed => "fixed",
            Outcome::Regressed => "REGRESSED",
            Outcome::Changed => "changed",
            Outcome::Skipped => "skipped",
            Outcome::Infra => "INFRA",
        })
    }
}

pub fn classify(expect: Verdict, got: Verdict) -> Outcome {
    match got {
        Verdict::InfrastructureFailure => Outcome::Infra,
        Verdict::Unsupported => Outcome::Skipped,
        _ if got == expect => Outcome::Same,
        _ if expect == Verdict::Equivalent => Outcome::Regressed,
        Verdict::Equivalent => Outcome::Fixed,
        _ => Outcome::Changed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CASE: &str = "scalar-868405494-gcc-O2-x86_64-unstripped";

    #[test]
    fn manifest_round_trips() {
        let entry = Entry {
            name: "sign-extend-compare".into(),
            program: "sign-extend".into(),
            case: CaseSpec::parse(CASE).unwrap(),
            expect: Verdict::SemanticMismatch,
            note: "movsbl\tbecomes a zero extension".into(),
        };
        let text = format!("{HEADER}\n# comment\n\n{}\n", entry.line());
        let parsed = parse_manifest(&text).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].name, entry.name);
        assert_eq!(parsed[0].program, "sign-extend");
        assert_eq!(parsed[0].case, entry.case);
        assert_eq!(parsed[0].expect, Verdict::SemanticMismatch);
        assert_eq!(parsed[0].note, "movsbl becomes a zero extension");
    }

    #[test]
    fn manifest_rejects_bad_lines() {
        assert!(parse_manifest(&format!("a\tp\t{CASE}\n")).is_err());
        assert!(parse_manifest(&format!("Bad Name\tp\t{CASE}\tEquivalent\t\n")).is_err());
        assert!(parse_manifest(&format!("a\t../p\t{CASE}\tEquivalent\t\n")).is_err());
        assert!(parse_manifest(&format!("a\tp\t{CASE}\tNope\t\n")).is_err());
        assert!(parse_manifest("a\tp\tnot-a-case\tEquivalent\t\n").is_err());
        let twice = format!("a\tp\t{CASE}\tEquivalent\t\na\tp\t{CASE}\tEquivalent\t\n");
        assert!(parse_manifest(&twice).is_err());
    }

    #[test]
    fn names_are_file_stems() {
        assert!(valid_name("sign-extend_2"));
        assert!(!valid_name(""));
        assert!(!valid_name("../x"));
        assert!(!valid_name("A"));
    }

    #[test]
    fn only_guards_and_infra_fail_the_check() {
        use Verdict::*;
        assert_eq!(classify(Equivalent, Equivalent), Outcome::Same);
        assert_eq!(classify(Equivalent, SemanticMismatch), Outcome::Regressed);
        assert_eq!(
            classify(Equivalent, RecompilationFailure),
            Outcome::Regressed
        );
        assert_eq!(classify(SemanticMismatch, SemanticMismatch), Outcome::Same);
        assert_eq!(classify(SemanticMismatch, Equivalent), Outcome::Fixed);
        assert_eq!(
            classify(SemanticMismatch, RecompilationFailure),
            Outcome::Changed
        );
        assert_eq!(classify(SemanticMismatch, Unsupported), Outcome::Skipped);
        assert_eq!(classify(Equivalent, InfrastructureFailure), Outcome::Infra);
        let failing: Vec<Outcome> = [
            Outcome::Same,
            Outcome::Fixed,
            Outcome::Regressed,
            Outcome::Changed,
            Outcome::Skipped,
            Outcome::Infra,
        ]
        .into_iter()
        .filter(|o| o.fails_check())
        .collect();
        assert_eq!(failing, vec![Outcome::Regressed, Outcome::Infra]);
    }
}
