//! What each side says about one byte string, and the verdict.
//!
//! Only structure is compared: whether the bytes decode, the first
//! instruction's length, and a direct branch's target. Mnemonic and operand
//! text never are (syntax and alias choices differ between all three); a
//! mnemonic is kept only to group divergences and to key the baseline.

use std::fmt;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    /// The bytes do not start with an instruction (within the case's bytes).
    Invalid,
    Valid {
        len: usize,
        /// A direct branch or call's target; `None` when not a direct branch
        /// or when the target could not be read from the output.
        target: Option<u64>,
        /// Lower case; grouping only.
        mnemonic: String,
        /// The side's own text, for reproducers.
        text: String,
    },
    /// The oracle gave no usable answer (its output could not be matched to
    /// this case, or it decoded the bytes in a way this harness cannot read).
    Unknown(String),
    /// Fission panicked (never produced by an oracle).
    Panic(String),
}

impl Answer {
    pub fn valid(len: usize, target: Option<u64>, mnemonic: &str) -> Self {
        Answer::Valid {
            len,
            target,
            mnemonic: mnemonic.to_ascii_lowercase(),
            text: mnemonic.to_ascii_lowercase(),
        }
    }
}

impl fmt::Display for Answer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Answer::Invalid => write!(f, "invalid"),
            Answer::Valid {
                len, target, text, ..
            } => {
                write!(f, "len {len}")?;
                if let Some(t) = target {
                    write!(f, " target {t:#x}")?;
                }
                write!(f, " \"{text}\"")
            }
            Answer::Unknown(why) => write!(f, "unknown ({why})"),
            Answer::Panic(why) => write!(f, "PANIC ({why})"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// Fission decodes bytes both oracles reject.
    Accepts,
    /// Fission rejects bytes both oracles decode.
    Rejects,
    /// All decode; the oracles agree on a length Fission does not give.
    Length,
    /// Same length; the oracles agree on a direct target Fission does not give.
    Target,
    /// Fission panicked.
    Panic,
}

impl Kind {
    pub const ALL: [Kind; 5] = [
        Kind::Accepts,
        Kind::Rejects,
        Kind::Length,
        Kind::Target,
        Kind::Panic,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Kind::Accepts => "accepts",
            Kind::Rejects => "rejects",
            Kind::Length => "length",
            Kind::Target => "target",
            Kind::Panic => "panic",
        }
    }

    pub fn parse(s: &str) -> Option<Kind> {
        Kind::ALL.into_iter().find(|k| k.name() == s)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    Agree {
        /// A direct target was compared (both oracles printed one).
        target_checked: bool,
    },
    /// The oracles disagree with each other, or one could not answer.
    Inconclusive(&'static str),
    /// Both oracles agree and Fission does not. `mnemonic` keys the baseline:
    /// Fission's, or for `rejects` the LLVM one.
    Diverged { kind: Kind, mnemonic: String },
}

/// The `rejects` key: LLVM's mnemonic, marked when a prefix rather than the
/// opcode decides validity, so one baseline line covers the family:
/// `lock+` when LLVM prints a LOCK prefix (a LOCK on an instruction that
/// cannot take one is #UD), `rex2+` when objdump names an APX REX2 prefix
/// (LLVM prints none).
fn rejects_key(llvm: &Answer, objdump: &Answer, llvm_mnemonic: &str) -> String {
    let text = |answer: &Answer| match answer {
        Answer::Valid { text, .. } => text.to_ascii_lowercase(),
        _ => String::new(),
    };
    let mut key = String::new();
    if text(objdump).contains("{rex2") {
        key.push_str("rex2+");
    }
    if text(llvm).split_whitespace().next() == Some("lock") {
        key.push_str("lock+");
    }
    key.push_str(llvm_mnemonic);
    key
}

/// The verdict for one byte string.
pub fn judge(fission: &Answer, llvm: &Answer, objdump: &Answer) -> Verdict {
    if let Answer::Panic(_) = fission {
        return Verdict::Diverged {
            kind: Kind::Panic,
            mnemonic: "-".to_string(),
        };
    }
    if matches!(llvm, Answer::Unknown(_) | Answer::Panic(_))
        || matches!(objdump, Answer::Unknown(_) | Answer::Panic(_))
    {
        return Verdict::Inconclusive("an oracle gave no usable answer");
    }
    match (llvm, objdump) {
        (Answer::Invalid, Answer::Invalid) => match fission {
            Answer::Valid { mnemonic, .. } => Verdict::Diverged {
                kind: Kind::Accepts,
                mnemonic: mnemonic.clone(),
            },
            _ => Verdict::Agree {
                target_checked: false,
            },
        },
        (
            Answer::Valid {
                len: llvm_len,
                target: llvm_target,
                mnemonic: llvm_mnemonic,
                ..
            },
            Answer::Valid {
                len: objdump_len,
                target: objdump_target,
                ..
            },
        ) => {
            if llvm_len != objdump_len {
                return Verdict::Inconclusive("oracles disagree on the length");
            }
            let Answer::Valid {
                len,
                target,
                mnemonic: fission_mnemonic,
                ..
            } = fission
            else {
                return Verdict::Diverged {
                    kind: Kind::Rejects,
                    mnemonic: rejects_key(llvm, objdump, llvm_mnemonic),
                };
            };
            if len != llvm_len {
                return Verdict::Diverged {
                    kind: Kind::Length,
                    mnemonic: fission_mnemonic.clone(),
                };
            }
            match (llvm_target, objdump_target) {
                (Some(a), Some(b)) if a != b => {
                    Verdict::Inconclusive("oracles disagree on the target")
                }
                (Some(a), Some(_)) => {
                    if *target == Some(*a) {
                        Verdict::Agree {
                            target_checked: true,
                        }
                    } else {
                        Verdict::Diverged {
                            kind: Kind::Target,
                            mnemonic: fission_mnemonic.clone(),
                        }
                    }
                }
                // Neither oracle printed a target, or only one did (a form
                // the target reader does not know): nothing to compare.
                _ => Verdict::Agree {
                    target_checked: false,
                },
            }
        }
        (Answer::Valid { .. }, Answer::Invalid) | (Answer::Invalid, Answer::Valid { .. }) => {
            Verdict::Inconclusive("oracles disagree on validity")
        }
        _ => unreachable!("unknown answers handled above"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(len: usize, target: Option<u64>) -> Answer {
        Answer::valid(len, target, "jmp")
    }

    #[test]
    fn all_three_agreeing_is_agree() {
        assert_eq!(
            judge(&v(2, Some(7)), &v(2, Some(7)), &v(2, Some(7))),
            Verdict::Agree {
                target_checked: true
            }
        );
        assert_eq!(
            judge(&Answer::Invalid, &Answer::Invalid, &Answer::Invalid),
            Verdict::Agree {
                target_checked: false
            }
        );
        // A target only one oracle printed is not compared.
        assert_eq!(
            judge(&v(2, None), &v(2, Some(7)), &v(2, None)),
            Verdict::Agree {
                target_checked: false
            }
        );
    }

    #[test]
    fn fission_alone_against_both_oracles_is_diverged() {
        let diverged = |fission: &Answer, oracle: &Answer| match judge(fission, oracle, oracle) {
            Verdict::Diverged { kind, .. } => Some(kind),
            _ => None,
        };
        assert_eq!(diverged(&v(3, None), &v(2, None)), Some(Kind::Length));
        assert_eq!(diverged(&v(2, Some(8)), &v(2, Some(7))), Some(Kind::Target));
        assert_eq!(diverged(&v(2, None), &v(2, Some(7))), Some(Kind::Target));
        assert_eq!(diverged(&Answer::Invalid, &v(2, None)), Some(Kind::Rejects));
        assert_eq!(diverged(&v(2, None), &Answer::Invalid), Some(Kind::Accepts));
        assert_eq!(
            diverged(&Answer::Panic("boom".into()), &Answer::Invalid),
            Some(Kind::Panic)
        );
    }

    #[test]
    fn the_rejects_key_is_the_llvm_mnemonic() {
        let llvm = Answer::valid(4, None, "vaddps");
        let objdump = Answer::valid(4, None, "vaddps_objdump_spelling");
        assert_eq!(
            judge(&Answer::Invalid, &llvm, &objdump),
            Verdict::Diverged {
                kind: Kind::Rejects,
                mnemonic: "vaddps".into()
            }
        );
    }

    #[test]
    fn the_rejects_key_names_a_deciding_prefix() {
        let valid = |text: &str, mnemonic: &str| Answer::Valid {
            len: 2,
            target: None,
            mnemonic: mnemonic.into(),
            text: text.into(),
        };
        let key = |llvm: &Answer, objdump: &Answer| match judge(&Answer::Invalid, llvm, objdump) {
            Verdict::Diverged { mnemonic, .. } => mnemonic,
            other => panic!("{other:?}"),
        };
        assert_eq!(
            key(&valid("lock cld", "cld"), &valid("lock cld", "cld")),
            "lock+cld"
        );
        // A LOCK somewhere else in the text is not the prefix.
        assert_eq!(
            key(&valid("cld # lock", "cld"), &valid("cld", "cld")),
            "cld"
        );
        assert_eq!(
            key(
                &valid("popq %fs", "popq"),
                &valid("{rex2 0xd7} pop %fs", "pop")
            ),
            "rex2+popq"
        );
    }

    #[test]
    fn oracles_that_disagree_never_diverge() {
        for (llvm, objdump) in [
            (v(2, None), v(3, None)),
            (v(2, None), Answer::Invalid),
            (Answer::Invalid, v(2, None)),
            (Answer::Unknown("desync".into()), v(2, None)),
        ] {
            for fission in [v(2, None), v(5, Some(9)), Answer::Invalid] {
                assert!(
                    matches!(judge(&fission, &llvm, &objdump), Verdict::Inconclusive(_)),
                    "{fission} / {llvm} / {objdump}"
                );
            }
        }
        // Oracles that disagree only on the target still agree on validity
        // and length: those are compared, the target is not.
        let (llvm, objdump) = (v(2, Some(1)), v(2, Some(2)));
        for fission in [v(2, None), v(2, Some(9))] {
            assert!(matches!(
                judge(&fission, &llvm, &objdump),
                Verdict::Inconclusive(_)
            ));
        }
        for (fission, kind) in [(v(5, None), Kind::Length), (Answer::Invalid, Kind::Rejects)] {
            assert!(matches!(
                judge(&fission, &llvm, &objdump),
                Verdict::Diverged { kind: k, .. } if k == kind
            ));
        }
    }
}
