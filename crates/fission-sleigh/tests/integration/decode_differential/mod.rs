//! Fission's SLEIGH decoder against two independent decoders: LLVM
//! (`llvm-mc --disassemble`) and GNU binutils (`objdump -b binary -D`).
//!
//! # Why
//!
//! A decoder that gets one instruction's length wrong derails everything
//! after it: the rest of the function decodes as garbage, and every later
//! stage works from that. Decoding comes from the SLEIGH specs Fission
//! compiles, and upstream specs can be wrong (ADR 0017): Ghidra cannot catch
//! such a bug, since it reads the same spec. LLVM and binutils implement each
//! ISA independently of SLEIGH and of each other.
//!
//! # What is compared
//!
//! Structure only, never text (syntax, aliases and operand order differ
//! between all three): per byte string, whether it starts with a valid
//! instruction, the instruction's length, and a direct branch or call's
//! target. When both oracles agree and Fission does not, the case is
//! DIVERGED; when the oracles disagree with each other (or one gives no
//! usable answer) it is INCONCLUSIVE, counted and never failing.
//!
//! # Cases
//!
//! Per ISA (`isa.rs`): the witness of every baseline line (`b:<line>`), the
//! directed cases (`d:<isa>:<n>`, `directed.rs`), and seeded random byte
//! strings (`r:<isa>:<n>`) whose bytes depend only on the seed, the ISA and
//! the index, so a pull request's cases are a prefix of the nightly run's.
//!
//! # The gate
//!
//! `baseline.txt` lists known divergences, one line per ISA, kind and
//! mnemonic (or mnemonic family), each with a witness byte string and a
//! reason. The test fails on a divergence no line covers, and on a line
//! whose witness no longer diverges as the line says, so the list cannot
//! rot and a fix removes its line.
//!
//! # Running it
//!
//! The comparison is `#[ignore]`d: it needs the two tools. CI installs
//! pinned builds (`.github/actions/setup-decode-oracles`) and sets
//! `FISSION_LLVM_MC`, `FISSION_OBJDUMP` and `FISSION_REQUIRE_TEST_INPUTS=1`,
//! under which a missing tool fails the test.
//!
//! ```text
//! FISSION_LLVM_MC=$(which llvm-mc) FISSION_OBJDUMP=$(which objdump) \
//!   cargo nextest run -p fission-sleigh --test integration --run-ignored only \
//!   -E 'test(=decode_differential::decoders_agree)' --no-capture
//! ```
//!
//! `objdump` must be a multi-architecture build (Debian/Ubuntu
//! `binutils-multiarch`, or binutils configured with `--enable-targets=all`).
//! Knobs: `FISSION_DECODE_DIFF_SEED`, `FISSION_DECODE_DIFF_RANDOM` (random
//! cases per ISA), `FISSION_DECODE_DIFF_ISA` (comma-separated ISA names),
//! `FISSION_DECODE_DIFF_SHOW` (reproducers printed per group).

mod baseline;
mod directed;
mod isa;
mod oracle;
mod rng;
mod verdict;

use std::collections::BTreeMap;
use std::path::PathBuf;

use fission_sleigh::runtime::RuntimeSleighFrontend;

use baseline::{Entry, Outcome};
use isa::{Isa, BASE_ADDRESS, ISAS};
use oracle::{Case, Tools};
use rng::Rng;
use verdict::{judge, Answer, Kind, Verdict};

const DEFAULT_SEED: u64 = 0x5EED_DEC0_DE00_0001;
/// Random cases per ISA in a pull request; the nightly runs 25x this.
const DEFAULT_RANDOM: u64 = 4000;
/// Slots reserved for baseline witnesses and directed cases, so a random
/// case's address does not move when the baseline grows.
const FIXED_SLOTS: u64 = 4096;

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| {
            let v = v.trim();
            match v.strip_prefix("0x") {
                Some(h) => u64::from_str_radix(h, 16).ok(),
                None => v.parse().ok(),
            }
        })
        .unwrap_or(default)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

pub fn load_baseline() -> Vec<Entry> {
    baseline::parse(include_str!("baseline.txt"), |name| {
        isa::by_name(name).is_some()
    })
    .unwrap_or_else(|e| panic!("{e}"))
}

/// Fission's answer: `RuntimeSleighFrontend::decode_single_no_pcode`, the
/// decode `fission_cli disasm` and function discovery use, given only the
/// case's bytes.
pub struct FissionDecoder {
    frontend: RuntimeSleighFrontend,
    context: Option<fission_sleigh::runtime::PackedContextOverride>,
    isa: &'static Isa,
}

impl FissionDecoder {
    pub fn new(isa: &'static Isa) -> Self {
        let frontend = RuntimeSleighFrontend::new_for_language(isa.language)
            .unwrap_or_else(|e| panic!("{}: frontend for {}: {e:#}", isa.name, isa.language));
        let context = if isa.thumb {
            Some(
                frontend
                    .low_bit_code_mode_override()
                    .unwrap_or_else(|| panic!("{}: no Thumb context field", isa.name)),
            )
        } else {
            None
        };
        Self {
            frontend,
            context,
            isa,
        }
    }

    pub fn decode(&self, bytes: &[u8], address: u64) -> Answer {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.frontend
                .decode_single_no_pcode(bytes, address, self.context)
        }));
        match result {
            Err(payload) => Answer::Panic(
                payload
                    .downcast_ref::<String>()
                    .cloned()
                    .or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string()))
                    .unwrap_or_default(),
            ),
            Ok(Err(_)) => Answer::Invalid,
            Ok(Ok(inst)) if inst.length == 0 || inst.length > bytes.len() => Answer::Invalid,
            Ok(Ok(inst)) => Answer::Valid {
                len: inst.length,
                target: inst.direct_target.map(|t| self.isa.mask(t)),
                mnemonic: inst.mnemonic.to_ascii_lowercase(),
                text: inst.instruction_text(),
            },
        }
    }
}

/// The cases of one ISA, in slot order.
fn build_cases(
    isa: &Isa,
    entries: &[(usize, &Entry)],
    seed: u64,
    random: u64,
) -> Vec<(Case, Option<usize>)> {
    let slot = |n: u64| BASE_ADDRESS + n * isa.slot as u64;
    let mut cases = Vec::new();
    let mut fixed = 0u64;
    for (index, entry) in entries {
        assert!(
            isa.accepts_case(&entry.witness),
            "baseline.txt:{}: witness {} does not fit {} cases",
            entry.line,
            hex(&entry.witness),
            isa.name
        );
        cases.push((
            Case {
                id: format!("b:{}", entry.line),
                bytes: entry.witness.clone(),
                address: slot(fixed),
            },
            Some(*index),
        ));
        fixed += 1;
    }
    for (n, h) in directed::cases(isa.name).iter().enumerate() {
        cases.push((
            Case {
                id: format!("d:{}:{n}", isa.name),
                bytes: unhex(h),
                address: slot(fixed),
            },
            None,
        ));
        fixed += 1;
    }
    assert!(fixed <= FIXED_SLOTS, "{}: too many fixed cases", isa.name);
    for n in 0..random {
        let mut bytes = vec![0u8; isa.case_len];
        Rng::for_case(seed, isa.name, n).fill(&mut bytes);
        cases.push((
            Case {
                id: format!("r:{}:{n}", isa.name),
                bytes,
                address: slot(FIXED_SLOTS + n),
            },
            None,
        ));
    }
    cases
}

pub struct Judged {
    pub case: Case,
    pub witness_of: Option<usize>,
    pub fission: Answer,
    pub llvm: Answer,
    pub objdump: Answer,
    pub verdict: Verdict,
}

#[derive(Default)]
struct Counts {
    cases: u64,
    agree: u64,
    target_checked: u64,
    diverged: u64,
    inconclusive: u64,
    reasons: BTreeMap<&'static str, (u64, String)>,
}

fn reproducer(isa: &Isa, seed: u64, j: &Judged) -> String {
    format!(
        "REPRO isa={} case={} seed={seed:#x} address={:#x} bytes={} | fission: {} | llvm-mc: {} | objdump: {}",
        isa.name,
        j.case.id,
        j.case.address,
        hex(&j.case.bytes),
        j.fission,
        j.llvm,
        j.objdump
    )
}

fn run_isa(
    isa: &'static Isa,
    tools: &Tools,
    entries: &[(usize, &Entry)],
    seed: u64,
    random: u64,
) -> Vec<Judged> {
    let built = build_cases(isa, entries, seed, random);
    let cases: Vec<Case> = built.iter().map(|(c, _)| c.clone()).collect();
    let fission = FissionDecoder::new(isa);
    let llvm = oracle::run_llvm(tools, isa, &cases).unwrap_or_else(|e| panic!("{e}"));
    let objdump = oracle::run_objdump(tools, isa, &cases).unwrap_or_else(|e| panic!("{e}"));
    // A few cases an oracle cannot answer (it crashed on them, its output
    // went out of step) are inconclusive. Many mean the harness no longer
    // reads the tool, which must fail rather than pass as inconclusive.
    for (tool, answers) in [("llvm-mc", &llvm), ("objdump", &objdump)] {
        let unknown = answers
            .iter()
            .filter(|a| matches!(a, Answer::Unknown(_)))
            .count();
        assert!(
            unknown * 100 <= cases.len(),
            "{tool} ({}) gave no usable answer for {unknown} of {} cases (more than 1%)",
            isa.name,
            cases.len()
        );
    }
    built
        .into_iter()
        .zip(llvm)
        .zip(objdump)
        .map(|(((case, witness_of), llvm), objdump)| {
            let fission = fission.decode(&case.bytes, case.address);
            let verdict = match judge(&fission, &llvm, &objdump) {
                Verdict::Diverged { kind, mnemonic } => Verdict::Diverged {
                    kind,
                    mnemonic: format!("{}{mnemonic}", isa.prefix_family(&case.bytes)),
                },
                other => other,
            };
            Judged {
                case,
                witness_of,
                fission,
                llvm,
                objdump,
                verdict,
            }
        })
        .collect()
}

fn tool(var: &str, what: &str) -> Option<PathBuf> {
    let Some(path) = std::env::var_os(var).map(PathBuf::from) else {
        fission_core::test_inputs::absent(&format!("{what} (set {var})"));
        return None;
    };
    match oracle::version(&path) {
        Ok(version) => {
            println!("   {var}={} ({version})", path.display());
            Some(path)
        }
        Err(e) => {
            fission_core::test_inputs::absent(&format!("{what}: {e}"));
            None
        }
    }
}

#[test]
#[ignore = "needs llvm-mc and a multi-arch GNU objdump (FISSION_LLVM_MC, FISSION_OBJDUMP)"]
fn decoders_agree() {
    println!("== decode differential: Fission's SLEIGH decoder vs llvm-mc and GNU objdump");
    let (Some(llvm_mc), Some(objdump)) = (
        tool("FISSION_LLVM_MC", "llvm-mc"),
        tool("FISSION_OBJDUMP", "a multi-architecture GNU objdump"),
    ) else {
        return;
    };
    let scratch = std::env::temp_dir().join(format!("fission-decode-diff-{}", std::process::id()));
    std::fs::create_dir_all(&scratch).expect("scratch dir");
    let tools = Tools {
        llvm_mc,
        objdump,
        scratch: scratch.clone(),
    };
    let seed = env_u64("FISSION_DECODE_DIFF_SEED", DEFAULT_SEED);
    let random = env_u64("FISSION_DECODE_DIFF_RANDOM", DEFAULT_RANDOM);
    let show = env_u64("FISSION_DECODE_DIFF_SHOW", 3) as usize;
    let only = std::env::var("FISSION_DECODE_DIFF_ISA").ok();
    let selected: Vec<&'static Isa> = ISAS
        .iter()
        .filter(|isa| {
            only.as_deref()
                .is_none_or(|list| list.split(',').any(|n| n.trim() == isa.name))
        })
        .collect();
    assert!(
        !selected.is_empty(),
        "FISSION_DECODE_DIFF_ISA={only:?} selects no ISA"
    );
    println!("   seed {seed:#x}, {random} random cases per ISA");

    let entries = load_baseline();
    let mut judged: Vec<(&'static Isa, Judged)> = Vec::new();
    for isa in &selected {
        let start = std::time::Instant::now();
        let mine: Vec<(usize, &Entry)> = entries
            .iter()
            .enumerate()
            .filter(|(_, e)| e.isa == isa.name)
            .collect();
        let results = run_isa(isa, &tools, &mine, seed, random);
        let mut counts = Counts::default();
        for j in &results {
            counts.cases += 1;
            match &j.verdict {
                Verdict::Agree { target_checked } => {
                    counts.agree += 1;
                    counts.target_checked += u64::from(*target_checked);
                }
                Verdict::Diverged { .. } => counts.diverged += 1,
                Verdict::Inconclusive(why) => {
                    counts.inconclusive += 1;
                    let slot = counts
                        .reasons
                        .entry(why)
                        .or_insert_with(|| (0, reproducer(isa, seed, j)));
                    slot.0 += 1;
                }
            }
        }
        println!(
            "SUMMARY isa={} language={} cases={} agree={} (targets compared {}) diverged={} inconclusive={} ({:.1}s)",
            isa.name,
            isa.language,
            counts.cases,
            counts.agree,
            counts.target_checked,
            counts.diverged,
            counts.inconclusive,
            start.elapsed().as_secs_f64()
        );
        for (why, (n, example)) in &counts.reasons {
            println!("   inconclusive: {why}: {n}");
            println!("     {example}");
        }
        judged.extend(results.into_iter().map(|j| (*isa, j)));
    }
    let _ = std::fs::remove_dir_all(&scratch);

    let outcomes: Vec<Outcome<'_>> = judged
        .iter()
        .map(|(isa, j)| Outcome {
            isa: isa.name,
            case_id: &j.case.id,
            verdict: &j.verdict,
            witness_of: j.witness_of,
        })
        .collect();
    let result = baseline::gate(&entries, &outcomes);

    // Every divergence group, known or new, with reproducers.
    let mut groups: BTreeMap<(&str, Kind, &str), Vec<&Judged>> = BTreeMap::new();
    for (isa, j) in &judged {
        if let Verdict::Diverged { kind, mnemonic } = &j.verdict {
            groups
                .entry((isa.name, *kind, mnemonic.as_str()))
                .or_default()
                .push(j);
        }
    }
    for ((isa_name, kind, mnemonic), cases) in &groups {
        let known = entries.iter().find(|e| e.covers(isa_name, *kind, mnemonic));
        let status = match known {
            Some(e) => format!("known, baseline.txt:{}", e.line),
            None => "NEW".to_string(),
        };
        println!(
            "   diverged [{status}] {isa_name} {} {mnemonic}: {} case(s)",
            kind.name(),
            cases.len()
        );
        let isa = isa::by_name(isa_name).expect("isa");
        let take = if known.is_some() { show.min(1) } else { show };
        for j in cases.iter().take(take) {
            println!("     {}", reproducer(isa, seed, j));
        }
        if known.is_none() {
            let first = cases[0];
            println!(
                "     baseline line: {isa_name} {} {mnemonic} {} <reason>",
                kind.name(),
                hex(&first.case.bytes)
            );
        }
    }
    let failures = result.failures(&entries);
    assert!(
        failures.is_empty(),
        "decode differential failed:\n  {}",
        failures.join("\n  ")
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The checked-in baseline parses, and its witnesses fit their ISAs.
    #[test]
    fn the_baseline_parses() {
        for e in load_baseline() {
            let isa = isa::by_name(&e.isa).expect("isa");
            assert!(isa.accepts_case(&e.witness), "baseline.txt:{}", e.line);
        }
    }

    /// Negative control through the real decoder: Fission's answer for a
    /// known instruction, with its length made wrong on purpose, is a new
    /// divergence that fails the gate; the true answer passes.
    #[test]
    fn a_planted_wrong_length_fails_the_gate() {
        let isa = isa::by_name("x86_64").expect("isa");
        let fission = FissionDecoder::new(isa);
        // mov rax, rcx; then bytes that belong to the next instruction.
        let bytes = [0x48, 0x89, 0xc8, 0x90, 0x90];
        let truth = fission.decode(&bytes, BASE_ADDRESS);
        let Answer::Valid {
            len, ref mnemonic, ..
        } = truth
        else {
            panic!("Fission no longer decodes mov rax, rcx: {truth}");
        };
        assert_eq!(len, 3);
        // What both oracles print for these bytes (see oracle/tests.rs).
        let llvm = Answer::valid(3, None, "movq");
        let objdump = Answer::valid(3, None, "mov");
        let verdict = judge(&truth, &llvm, &objdump);
        assert_eq!(
            verdict,
            Verdict::Agree {
                target_checked: false
            }
        );

        let mut planted = truth.clone();
        if let Answer::Valid { len, .. } = &mut planted {
            *len += 1;
        }
        let planted_verdict = judge(&planted, &llvm, &objdump);
        assert_eq!(
            planted_verdict,
            Verdict::Diverged {
                kind: Kind::Length,
                mnemonic: mnemonic.clone()
            }
        );
        // An empty baseline: the control must not depend on what is listed.
        for (verdict, fails) in [(&verdict, false), (&planted_verdict, true)] {
            let outcomes = [Outcome {
                isa: "x86_64",
                case_id: "planted",
                verdict,
                witness_of: None,
            }];
            let failures = baseline::gate(&[], &outcomes).failures(&[]);
            assert_eq!(!failures.is_empty(), fails, "{failures:?}");
        }
    }

    /// The Thumb decoder really decodes Thumb: a 16-bit encoding is 2 bytes.
    #[test]
    fn thumb_cases_decode_in_thumb_mode() {
        let isa = isa::by_name("thumbv7").expect("isa");
        let fission = FissionDecoder::new(isa);
        match fission.decode(&[0x00, 0xe0, 0x00, 0xbf], BASE_ADDRESS) {
            Answer::Valid { len, target, .. } => {
                assert_eq!(len, 2);
                assert_eq!(target, Some(BASE_ADDRESS + 4));
            }
            other => panic!("b.n: {other}"),
        }
    }
}
