//! The known divergences (`baseline.txt`) and the gate over a run's results.

use crate::decode_differential::verdict::{Kind, Verdict};

#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    pub line: usize,
    pub isa: String,
    pub kind: Kind,
    /// A mnemonic, or a family: `*` matches any run of characters
    /// (`vfmadd*`, `*mopa`).
    pub mnemonic: String,
    /// One byte string the entry reproduces with; run as a case every run.
    pub witness: Vec<u8>,
    pub reason: String,
}

impl Entry {
    pub fn covers(&self, isa: &str, kind: Kind, mnemonic: &str) -> bool {
        self.isa == isa && self.kind == kind && glob(&self.mnemonic, mnemonic)
    }
}

/// `pattern` against all of `text`; `*` matches any run of characters.
fn glob(pattern: &str, text: &str) -> bool {
    let mut parts = pattern.split('*');
    let first = parts.next().unwrap_or("");
    let Some(mut rest) = text.strip_prefix(first) else {
        return false;
    };
    let parts: Vec<&str> = parts.collect();
    let Some((last, middle)) = parts.split_last() else {
        // No `*`: the whole text.
        return rest.is_empty();
    };
    for part in middle {
        match rest.find(part) {
            Some(at) => rest = &rest[at + part.len()..],
            None => return false,
        }
    }
    rest.len() >= last.len() && rest.ends_with(last)
}

fn parse_hex(s: &str) -> Option<Vec<u8>> {
    if s.is_empty() || s.len() % 2 != 0 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// Parse the baseline: `<isa> <kind> <mnemonic> <witness hex> <reason...>`;
/// `#` starts a comment line.
pub fn parse(text: &str, known_isa: impl Fn(&str) -> bool) -> Result<Vec<Entry>, String> {
    let mut entries = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.splitn(5, char::is_whitespace);
        let mut next = || fields.next().map(str::trim).unwrap_or("");
        let (isa, kind, mnemonic, witness, reason) = (next(), next(), next(), next(), next());
        let at = i + 1;
        if !known_isa(isa) {
            return Err(format!("baseline.txt:{at}: unknown isa {isa:?}"));
        }
        let kind =
            Kind::parse(kind).ok_or_else(|| format!("baseline.txt:{at}: unknown kind {kind:?}"))?;
        let witness = parse_hex(witness)
            .ok_or_else(|| format!("baseline.txt:{at}: witness {witness:?} is not hex bytes"))?;
        if mnemonic.is_empty() || reason.is_empty() {
            return Err(format!("baseline.txt:{at}: needs a mnemonic and a reason"));
        }
        entries.push(Entry {
            line: at,
            isa: isa.to_string(),
            kind,
            mnemonic: mnemonic.to_ascii_lowercase(),
            witness,
            reason: reason.to_string(),
        });
    }
    Ok(entries)
}

/// One case's outcome, as the gate needs it.
pub struct Outcome<'a> {
    pub isa: &'a str,
    pub case_id: &'a str,
    pub verdict: &'a Verdict,
    /// The baseline entry this case is the witness of.
    pub witness_of: Option<usize>,
}

pub struct GateResult {
    /// New divergences: `(isa, kind, mnemonic, first case id, count)`.
    pub new: Vec<(String, Kind, String, String, usize)>,
    /// Entries that are used (covered a divergence in this run).
    pub used: Vec<bool>,
    /// Entries whose witness no longer reproduces them.
    pub stale: Vec<usize>,
}

impl GateResult {
    pub fn failures(&self, entries: &[Entry]) -> Vec<String> {
        let mut failures: Vec<String> = self
            .new
            .iter()
            .map(|(isa, kind, mnemonic, case, n)| {
                format!(
                    "{isa} {} {mnemonic}: {n} new divergence(s), first {case}",
                    kind.name()
                )
            })
            .collect();
        failures.extend(self.stale.iter().map(|&i| {
            let e = &entries[i];
            format!(
                "baseline.txt:{}: `{} {} {}` no longer reproduces on its witness; remove the line",
                e.line,
                e.isa,
                e.kind.name(),
                e.mnemonic
            )
        }));
        failures
    }
}

/// The gate: a divergence no entry covers is new; an entry whose witness
/// case does not diverge as the entry says is stale. Entries of an ISA that
/// did not run are neither.
pub fn gate(entries: &[Entry], outcomes: &[Outcome<'_>]) -> GateResult {
    let mut used = vec![false; entries.len()];
    let mut stale = Vec::new();
    let mut new: Vec<(String, Kind, String, String, usize)> = Vec::new();
    for outcome in outcomes {
        let Verdict::Diverged { kind, mnemonic } = outcome.verdict else {
            continue;
        };
        let mut covered = false;
        for (i, e) in entries.iter().enumerate() {
            if e.covers(outcome.isa, *kind, mnemonic) {
                used[i] = true;
                covered = true;
            }
        }
        if !covered {
            match new
                .iter_mut()
                .find(|(isa, k, m, _, _)| isa == outcome.isa && k == kind && m == mnemonic)
            {
                Some(group) => group.4 += 1,
                None => new.push((
                    outcome.isa.to_string(),
                    *kind,
                    mnemonic.clone(),
                    outcome.case_id.to_string(),
                    1,
                )),
            }
        }
    }
    let mut witnesses: Vec<Option<&Outcome<'_>>> = vec![None; entries.len()];
    for outcome in outcomes {
        if let Some(i) = outcome.witness_of {
            witnesses[i] = Some(outcome);
        }
    }
    for (i, e) in entries.iter().enumerate() {
        let Some(witness) = witnesses[i] else {
            continue; // the ISA did not run
        };
        let reproduces = matches!(
            witness.verdict,
            Verdict::Diverged { kind, mnemonic } if e.covers(witness.isa, *kind, mnemonic)
        );
        if !reproduces {
            stale.push(i);
        }
    }
    GateResult { new, used, stale }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
# comment
x86_64 rejects vaddps 62f17c4858c1 AVX-512 not in the spec
aarch64 accepts ld* 0000c039 a family
";

    fn entries() -> Vec<Entry> {
        parse(SAMPLE, |isa| ["x86_64", "aarch64"].contains(&isa)).unwrap()
    }

    fn diverged(kind: Kind, mnemonic: &str) -> Verdict {
        Verdict::Diverged {
            kind,
            mnemonic: mnemonic.into(),
        }
    }

    #[test]
    fn parses_lines_and_rejects_malformed_ones() {
        let e = entries();
        assert_eq!(e.len(), 2);
        assert_eq!(e[0].line, 2);
        assert_eq!(e[0].kind, Kind::Rejects);
        assert_eq!(e[0].witness, [0x62, 0xf1, 0x7c, 0x48, 0x58, 0xc1]);
        assert_eq!(e[0].reason, "AVX-512 not in the spec");
        assert!(e[1].covers("aarch64", Kind::Accepts, "ldr"));
        assert!(!e[1].covers("aarch64", Kind::Length, "ldr"));
        assert!(!e[0].covers("i386", Kind::Rejects, "vaddps"));
        assert!(!e[0].covers("x86_64", Kind::Rejects, "vaddpsx"));
        let known = |isa: &str| isa == "x86_64";
        assert!(
            parse("x86_64 rejects m 6 reason", known).is_err(),
            "odd hex"
        );
        assert!(parse("x86_64 wrong m 66 reason", known).is_err(), "kind");
        assert!(parse("arm64 rejects m 66 reason", known).is_err(), "isa");
        assert!(parse("x86_64 rejects m 66", known).is_err(), "no reason");
    }

    #[test]
    fn patterns_match_the_whole_mnemonic() {
        for (pattern, text, matches) in [
            ("ldr", "ldr", true),
            ("ldr", "ldrb", false),
            ("ld*", "ld", true),
            ("ld*", "ldnt1w", true),
            ("ld*", "st1w", false),
            ("*mopa", "sumopa", true),
            ("*mopa", "sumops", false),
            ("*mop*", "bmops", true),
            ("lock+*", "lock+cld", true),
            ("lock+*", "cld", false),
            ("x*x", "x", false),
            ("x*x", "xx", true),
            ("*", "anything", true),
        ] {
            assert_eq!(glob(pattern, text), matches, "{pattern} {text}");
        }
    }

    /// Negative control: a divergence nobody listed fails the gate, and the
    /// same divergence listed passes it.
    #[test]
    fn a_new_divergence_fails_and_a_listed_one_passes() {
        let e = entries();
        let witness0 = diverged(Kind::Rejects, "vaddps");
        let witness1 = diverged(Kind::Accepts, "ldrb");
        let planted = diverged(Kind::Length, "movq");
        let mut outcomes = vec![
            Outcome {
                isa: "x86_64",
                case_id: "b:2",
                verdict: &witness0,
                witness_of: Some(0),
            },
            Outcome {
                isa: "aarch64",
                case_id: "b:3",
                verdict: &witness1,
                witness_of: Some(1),
            },
        ];
        let clean = gate(&e, &outcomes);
        assert!(clean.failures(&e).is_empty(), "{:?}", clean.failures(&e));
        assert_eq!(clean.used, [true, true]);

        outcomes.push(Outcome {
            isa: "x86_64",
            case_id: "r:x86_64:7",
            verdict: &planted,
            witness_of: None,
        });
        let failed = gate(&e, &outcomes);
        let failures = failed.failures(&e);
        assert_eq!(failures.len(), 1, "{failures:?}");
        assert!(failures[0].contains("x86_64 length movq"), "{failures:?}");
    }

    /// Negative control: an entry whose witness no longer diverges (the bug
    /// was fixed) fails the gate until its line is removed; so does one
    /// whose witness now diverges differently.
    #[test]
    fn a_stale_entry_fails() {
        let e = entries();
        let fixed = Verdict::Agree {
            target_checked: false,
        };
        let other = diverged(Kind::Length, "vaddps");
        let still = diverged(Kind::Accepts, "ldrb");
        for now in [&fixed, &other] {
            let outcomes = [
                Outcome {
                    isa: "x86_64",
                    case_id: "b:2",
                    verdict: now,
                    witness_of: Some(0),
                },
                Outcome {
                    isa: "aarch64",
                    case_id: "b:3",
                    verdict: &still,
                    witness_of: Some(1),
                },
            ];
            let result = gate(&e, &outcomes);
            assert_eq!(result.stale, [0]);
            assert!(result
                .failures(&e)
                .iter()
                .any(|f| f.starts_with("baseline.txt:2:")));
        }
        // An ISA that did not run cannot make its entries stale.
        let outcomes = [Outcome {
            isa: "aarch64",
            case_id: "b:3",
            verdict: &still,
            witness_of: Some(1),
        }];
        assert!(gate(&e, &outcomes).failures(&e).is_empty());
    }
}
