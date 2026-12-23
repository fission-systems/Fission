//! The adjudicated differences (`baseline.txt`).
//!
//! QEMU only finds a difference; the architecture manual says who is right.
//! So a line carries a verdict and the manual text it rests on, and the gate
//! refuses a line without either.

use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verdict {
    /// The manual contradicts Fission: a known defect.
    Fission,
    /// The manual contradicts QEMU.
    Qemu,
    /// The manual contradicts both, in different states or in the same one.
    Both,
    /// The manual leaves the result open, so both are right.
    Undefined,
    /// Fission refuses the instruction in every state (field `refused`).
    Unsupported,
    /// Not checked against the manual yet.
    Open,
}

#[derive(Debug, PartialEq)]
pub struct Entry {
    pub line: usize,
    pub isa: String,
    pub case: String,
    pub fields: BTreeSet<String>,
    pub verdict: Verdict,
}

/// `<isa> <case> <field,...> <verdict> <manual section and reason>`; a case
/// ending in `*` is a prefix, and `#` starts a comment line.
pub fn parse(text: &str) -> Result<Vec<Entry>, String> {
    let lines = text.lines().enumerate().map(|(i, l)| (i + 1, l.trim()));
    lines
        .filter(|(_, l)| !l.is_empty() && !l.starts_with('#'))
        .map(|(line, text)| parse_line(line, text).map_err(|e| format!("baseline.txt:{line}: {e}")))
        .collect()
}

fn parse_line(line: usize, text: &str) -> Result<Entry, String> {
    let mut parts = text.splitn(5, char::is_whitespace);
    let mut next = |what: &str| parts.next().ok_or(format!("no {what}"));
    let (isa, case, fields) = (next("isa")?, next("case")?, next("fields")?);
    let verdict = match next("verdict")? {
        "fission" => Verdict::Fission,
        "qemu" => Verdict::Qemu,
        "both" => Verdict::Both,
        "undefined" => Verdict::Undefined,
        "unsupported" => Verdict::Unsupported,
        "open" => Verdict::Open,
        other => return Err(format!("unknown verdict `{other}`")),
    };
    if next("reason")?.trim().is_empty() {
        return Err("no reason".into());
    }
    Ok(Entry {
        line,
        isa: isa.into(),
        case: case.into(),
        fields: fields.split(',').map(str::to_string).collect(),
        verdict,
    })
}

impl Entry {
    fn names(&self, case: &str) -> bool {
        match self.case.strip_suffix('*') {
            Some(prefix) => case.starts_with(prefix),
            None => self.case == case,
        }
    }
}

/// The differing fields of each case of one ISA, held against the baseline.
/// `Err` lists every field no line covers and every line nothing needs.
pub fn check(
    entries: &[Entry],
    isa: &str,
    differing: &[(String, BTreeSet<String>)],
) -> Result<(), Vec<String>> {
    let entries: Vec<&Entry> = entries.iter().filter(|e| e.isa == isa).collect();
    let mut problems = Vec::new();
    for (case, fields) in differing {
        let new: Vec<&str> = fields
            .iter()
            .filter(|f| {
                !entries
                    .iter()
                    .any(|e| e.names(case) && e.fields.contains(*f))
            })
            .map(String::as_str)
            .collect();
        if !new.is_empty() {
            problems.push(format!("[NEW] {isa} {case} {}", new.join(",")));
        }
    }
    for e in entries {
        let needed = |(case, fields): &(String, BTreeSet<String>)| {
            e.names(case) && !fields.is_disjoint(&e.fields)
        };
        if !differing.iter().any(needed) {
            problems.push(format!(
                "baseline.txt:{}: `{isa} {}` no longer differs; remove the line",
                e.line, e.case
            ));
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems)
    }
}

fn fields(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|s| s.to_string()).collect()
}

#[test]
fn a_line_needs_a_verdict_and_a_reason() {
    let ok = parse("# c\n\nriscv64 fmin.d f0 fission 21.4: -0.0 is less than +0.0\n").unwrap();
    assert_eq!(ok[0].line, 3);
    assert_eq!(ok[0].verdict, Verdict::Fission);
    for bad in [
        "riscv64 x f0",
        "riscv64 x f0 maybe why",
        "riscv64 x f0 qemu",
    ] {
        assert!(parse(bad).is_err(), "{bad}");
    }
}

#[test]
fn an_unlisted_field_and_an_unused_line_both_fail() {
    let entries = parse("a x f0,f1 fission m\na y* r0 qemu m\nb z r0 open m").unwrap();
    let differing = |case: &str, names: &[&str]| (case.to_string(), fields(names));
    let both = [differing("x", &["f0"]), differing("y1", &["r0"])];
    assert_eq!(check(&entries, "a", &both), Ok(()));
    let new = check(
        &entries,
        "a",
        &[differing("x", &["f0", "r3"]), both[1].clone()],
    );
    assert_eq!(new, Err(vec!["[NEW] a x r3".to_string()]));
    let stale = check(&entries, "a", &both[..1]).unwrap_err();
    assert_eq!(stale.len(), 1);
    assert!(stale[0].starts_with("baseline.txt:2:"), "{stale:?}");
}
