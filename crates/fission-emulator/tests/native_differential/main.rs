//! Single instructions on the real CPU against Fission's lift and interpreter.
//!
//! # Why
//!
//! Fission's emulator and decompiler share one lift: the SLEIGH specs it
//! compiles from Ghidra. When a spec is wrong, everything built on it agrees
//! on the wrong answer -- AArch64 FCVT{A,M,N,P} all lifted as truncation
//! (#834) and every FRINT mode wrote integer bits into a float register
//! (#838), and neither Ghidra nor `fission_cli verify` could see it. The
//! processor does not read SLEIGH, so it can (ADR 0017, decision 2.1).
//!
//! # How
//!
//! For each case: build a random but valid state (GPRs, flags, vector
//! registers, a 16 KiB buffer the pointers aim into), lift the bytes with
//! [`RuntimeSleighFrontend`](fission_sleigh::runtime::RuntimeSleighFrontend)
//! and run the p-code in Fission's interpreter, run the same bytes on the host
//! CPU from the same state (see `native.rs`), and compare every register,
//! flag, vector register and buffer byte. Results the architecture manual
//! leaves undefined are masked per instruction, with the manual section
//! cited at the mask.
//!
//! Four sources of cases:
//! - **curated**: hand-picked instructions (integer ALU and flags, shifts,
//!   multiply/divide, bit scans, conditional moves, SSE/NEON conversions,
//!   rounding, min/max, shuffles) each run from `STATES` random states;
//! - **directed** (`directed.rs`): one encoding per SLEIGH constructor, found
//!   by writing each constructor's own decode pattern over bytes that reach
//!   its table, each run from `DIRECTED_STATES` states. Random bytes reach a
//!   constructor with probability 2^-(its constrained bits), so most of a
//!   frontend is reached only this way; the search depends on the frontend
//!   alone, so every run has the same directed cases (`k:<hex>#<state>`);
//! - **random**: random byte strings the SLEIGH decoder accepts, minus those
//!   that branch, call into the host, or touch state the harness cannot share.
//! - **verify gate** (`gate.rs`): every distinct instruction encoding in the
//!   fixtures `fission_cli verify` is gated on (`.github/verify-gate/`), each
//!   run from `GATE_STATES` states (`g:<hex>#<state>`). `verify` runs
//!   Fission's lift on both sides of its comparison, so this is the only
//!   check of those instructions' lift that does not share SLEIGH.
//!
//! Every run prints how many of the frontend's constructors a compared case
//! selected (`coverage.rs`); `lints.rs` checks invariants over the lifted
//! p-code of every directed encoding without running it.
//!
//! # The gate
//!
//! `baseline.txt` lists the known divergences, each with an issue. The test
//! fails on a divergence not listed there, and on a listed one that no longer
//! reproduces, so the list cannot rot. Every failure prints a one-line
//! reproducer (seed, case, bytes, input state, both results).
//!
//! Knobs (environment): `FISSION_NATIVE_DIFF_SEED`, `FISSION_NATIVE_DIFF_STATES`
//! (states per curated instruction), `FISSION_NATIVE_DIFF_RANDOM` (random
//! cases), `FISSION_NATIVE_DIFF_ONLY` (run only case ids containing this),
//! `FISSION_NATIVE_DIFF_CASE` (run exactly one case id, e.g. `r:52993` or
//! `c:add eax, ecx#100`, whatever the bounds; a reproducer prints it),
//! `FISSION_NATIVE_DIFF_SHOW` (reproducers printed per new divergence),
//! `FISSION_NATIVE_DIFF_PCODE` (print each reproducer's lifted p-code),
//! `FISSION_NATIVE_DIFF_DIRECTED_STATES` (states per directed case, 0 turns
//! them off), `FISSION_NATIVE_DIFF_GATE_STATES` (states per verify-gate
//! encoding, 0 turns them off), `FISSION_NATIVE_DIFF_COVERAGE` (print the full per-family
//! constructor coverage report).

#![cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(any(target_os = "linux", target_os = "macos"), target_arch = "aarch64")
))]

mod coverage;
mod directed;
mod fission;
mod gate;
mod lints;
mod model;
mod rng;
mod target_aarch64;
mod target_x86_64;
mod userop_evidence;

mod native;

use std::collections::{BTreeMap, BTreeSet};

use fission::{FissionFail, FissionMachine, Lifted};
use fission_pcode_ir::ir::PcodeOp;
use model::{CpuState, FieldDiff, Isa, Mask};
use rng::Rng;

pub struct Curated {
    pub name: String,
    pub bytes: Vec<u8>,
}

/// One ISA's half of the harness.
pub struct Target {
    pub isa: &'static Isa,
    /// A fixture of this ISA; only its language id is used.
    pub fixture: &'static str,
    pub curated: fn() -> Vec<Curated>,
    pub state: fn(&mut Rng, Option<&str>) -> CpuState,
    pub random_insn: fn(&mut Rng) -> Vec<u8>,
    pub skip: fn(&[u8], &Lifted, &FissionMachine) -> Option<String>,
    /// Whether the instruction re-executes itself by design (`rep movsb`).
    pub repeats: fn(&[u8], &Lifted) -> bool,
    pub mask: fn(&[u8], &Lifted, &CpuState) -> Mask,
    pub extra: fn() -> Vec<(&'static str, u64)>,
    /// Bytes before a root-table pattern in the constructor-directed search.
    pub directed_prefix: fn(&mut dyn FnMut() -> u64) -> Vec<u8>,
    /// A second prefix source, searched for the constructors `directed_prefix`
    /// cannot reach; running it afterwards leaves the earlier encodings as they were.
    pub directed_late_prefix: Option<fn(&mut dyn FnMut() -> u64) -> Vec<u8>>,
    /// Bytes per directed-search candidate.
    pub directed_len: usize,
}

const DEFAULT_SEED: u64 = 0x5EED_F155_10A0_0001;
const DEFAULT_STATES: u64 = 24;
/// States per constructor-directed encoding (`directed.rs`).
const DEFAULT_DIRECTED_STATES: u64 = 4;
const DEFAULT_RANDOM: u64 = 3000;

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

#[derive(Clone)]
struct Divergence {
    case_id: String,
    bytes: Vec<u8>,
    text: String,
    input: CpuState,
    diffs: Vec<FieldDiff>,
    /// The lifted p-code, one op per line.
    pcode: Vec<String>,
}

#[derive(Default)]
struct Stats {
    cases: u64,
    compared: u64,
    undecodable: u64,
    both_fault: u64,
    /// Fission faulted outside the shared regions, so the CPU was not run.
    fission_fault_outside: u64,
    skipped: BTreeMap<String, u64>,
    native_only_fault: BTreeMap<String, (u64, String)>,
    unmodeled: BTreeMap<String, (u64, String)>,
    compared_mnemonics: BTreeSet<String>,
    curated_mnemonics: BTreeSet<String>,
    /// Curated instruction name -> why its cases did not compare (the last
    /// reason seen); removed once any of its cases compares.
    curated_uncompared: BTreeMap<String, String>,
    curated_compared: BTreeSet<String>,
    random_mnemonics: BTreeSet<String>,
    /// Mnemonic -> divergences.
    divergences: BTreeMap<String, Vec<Divergence>>,
    /// SLEIGH constructors the cases selected.
    coverage: coverage::Coverage,
    /// Which userops the CPU has checked (`userop_evidence.rs`).
    userops: userop_evidence::Ledger,
    /// Constructor-directed cases run.
    directed_cases: u64,
    /// The verify-gate source (`gate.rs`), when it ran.
    gate: Option<GateReport>,
}

/// Per-encoding outcome of the verify-gate source: an encoding counts as
/// compared when any of its states compared on both sides, otherwise under
/// the first reason one of its states gave.
#[derive(Default)]
struct GateReport {
    fixtures: BTreeMap<String, u64>,
    missing: Vec<String>,
    instructions: u64,
    undecodable_bytes: u64,
    encodings: u64,
    /// Encodings no curated or directed case already has, byte for byte.
    not_in_other_sources: u64,
    states: u64,
    cases: u64,
    compared: u64,
    /// Encodings with at least one divergent state.
    diverged: u64,
    /// Encodings that never compared, by reason.
    not_compared: BTreeMap<String, u64>,
}

/// The native side maps fixed addresses and installs process-wide signal
/// handlers, so harnesses never overlap (libtest runs tests on threads).
static EXCLUSIVE: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct Harness<'a> {
    target: &'a Target,
    fission: FissionMachine,
    native: native::NativeRunner,
    insn_pc: u64,
    extra: Vec<(&'static str, u64)>,
    seed: u64,
    tracer: fission_sleigh::runtime::ConstructorTracer,
    // Last, so it is released after the native runner has been dropped.
    _exclusive: std::sync::MutexGuard<'static, ()>,
}

impl<'a> Harness<'a> {
    fn new(target: &'a Target, seed: u64) -> Self {
        let exclusive = EXCLUSIVE.lock().unwrap_or_else(|e| e.into_inner());
        let native = native::NativeRunner::new();
        let (_, insn_pc, _, _) = native.page_for(&[]);
        let fission = FissionMachine::new(
            target.isa,
            target.fixture,
            native::buf_addr(),
            native.code_addr,
            native::REGION_LEN,
        );
        if target.isa.name == "x86_64" {
            // The concrete capability list is filed under this exact language id; evidence from
            // another language would be evidence for nothing it claims.
            let language = fission
                .emu
                .binary
                .load_spec()
                .map(|spec| spec.pair.language_id.as_str().to_string());
            assert_eq!(
                language.as_deref(),
                Some(fission_emulator::concrete_capabilities::ORACLE_X86_64_LANGUAGE_ID),
                "the x86-64 oracle run must lift under the language the capability list names"
            );
        }
        let tracer =
            fission_sleigh::runtime::ConstructorTracer::new(&fission.emu.sleigh).expect("tracer");
        Self {
            target,
            fission,
            native,
            tracer,
            insn_pc,
            extra: (target.extra)(),
            seed,
            _exclusive: exclusive,
        }
    }

    /// Run one case. `curated` names the instruction for curated cases.
    fn run_case(
        &mut self,
        stats: &mut Stats,
        case_id: &str,
        raw: &[u8],
        input: &CpuState,
        curated: bool,
        mutate: Option<fn(&mut Vec<PcodeOp>)>,
    ) {
        stats.cases += 1;
        let curated_name = case_id
            .strip_prefix("c:")
            .and_then(|c| c.rsplit_once('#'))
            .map(|(name, _)| name.to_string());
        let note = |stats: &mut Stats, why: &str| {
            if let Some(name) = &curated_name {
                if !stats.curated_compared.contains(name) {
                    stats
                        .curated_uncompared
                        .insert(name.clone(), why.to_string());
                }
            }
        };
        let Some(mut lifted) = self.fission.lift(raw, self.insn_pc) else {
            if curated {
                stats
                    .divergences
                    .entry(format!("<undecodable {}>", hex(raw)))
                    .or_default()
                    .push(Divergence {
                        case_id: case_id.to_string(),
                        bytes: raw.to_vec(),
                        text: String::new(),
                        input: input.clone(),
                        pcode: Vec::new(),
                        diffs: vec![FieldDiff {
                            field: "decode".into(),
                            input: String::new(),
                            native: "decodes".into(),
                            fission: "no decode".into(),
                        }],
                    });
            } else {
                stats.undecodable += 1;
            }
            return;
        };
        if let Some(m) = mutate {
            m(&mut lifted.ops);
        }
        let bytes = &raw[..lifted.len];
        let repeats = (self.target.repeats)(bytes, &lifted);
        let skip = fission::control_flow_skip(&lifted, self.insn_pc, &self.fission, repeats)
            .or_else(|| (self.target.skip)(bytes, &lifted, &self.fission));
        if let Some(reason) = skip {
            if std::env::var_os("FISSION_NATIVE_DIFF_PCODE").is_some() {
                println!("   skipped {case_id} ({reason}): {}", lifted.text);
                for op in &lifted.ops {
                    println!("       {op:?}");
                }
            }
            note(stats, &format!("skipped: {reason}"));
            stats
                .coverage
                .record_skipped(self.constructors(bytes), &reason);
            *stats.skipped.entry(reason).or_default() += 1;
            return;
        }
        let (page, insn_pc, end_pc, exit_pc) = self.native.page_for(bytes);
        debug_assert_eq!(insn_pc, self.insn_pc);
        let fis = self
            .fission
            .run(&lifted, insn_pc, &page, input, &self.extra);
        // Fission faulted outside the two shared regions: the CPU would touch
        // the same address in the host's own memory, where it may well be
        // mapped (a heap, a library) and a store would corrupt this process.
        // Neither side's answer means anything there, so it is not run.
        if let Err(FissionFail::Fault(msg)) = &fis {
            let shared = |a: u64| {
                (native::buf_addr()..native::buf_addr() + model::BUF_LEN as u64).contains(&a)
                    || (self.native.code_addr..self.native.code_addr + native::REGION_LEN as u64)
                        .contains(&a)
            };
            if fault_address(msg).is_none_or(|a| !shared(a)) {
                note(stats, "Fission faulted outside the buffer");
                stats.fission_fault_outside += 1;
                return;
            }
        }
        if std::env::var_os("FISSION_NATIVE_DIFF_TRACE").is_some() {
            // Before the native run, so a case that takes the host down is named.
            eprintln!("native {case_id} {} {}", hex(bytes), lifted.text);
        }
        let nat = self.native.run(&page, end_pc, exit_pc, input);
        let mn = lifted.mnemonic.clone();
        let diverge = |stats: &mut Stats, diffs: Vec<FieldDiff>| {
            stats
                .divergences
                .entry(mn.clone())
                .or_default()
                .push(Divergence {
                    case_id: case_id.to_string(),
                    bytes: bytes.to_vec(),
                    text: lifted.text.clone(),
                    input: input.clone(),
                    diffs,
                    pcode: lifted.ops.iter().map(|op| format!("{op:?}")).collect(),
                });
        };
        match (fis, nat) {
            (Ok(f), Ok(n)) => {
                if let Some(name) = &curated_name {
                    stats.curated_uncompared.remove(name);
                    stats.curated_compared.insert(name.clone());
                }
                stats.compared += 1;
                stats.coverage.record_compared(self.constructors(bytes));
                stats.compared_mnemonics.insert(mn.clone());
                if curated {
                    stats.curated_mnemonics.insert(mn.clone());
                } else {
                    stats.random_mnemonics.insert(mn.clone());
                }
                let mask = (self.target.mask)(bytes, &lifted, input);
                let lane = float_lane_width(&lifted.mnemonic, &lifted.ops);
                let mut diffs = model::compare(self.target.isa, mask, lane, input, &n, &f);
                if half_precision(&lifted.ops) {
                    for d in &mut diffs {
                        d.field.push_str("~fp16");
                    }
                }
                if self.target.isa.name == "aarch64" && is_mte_tag_instruction(&lifted.mnemonic) {
                    for d in &mut diffs {
                        if mte_tag_only(d) {
                            d.field.push_str("~mtetag");
                        }
                    }
                }
                if mutate.is_none() {
                    self.record_userop_evidence(
                        stats,
                        &lifted,
                        &page,
                        input,
                        &n,
                        (mask, lane),
                        diffs.is_empty(),
                    );
                }
                if !diffs.is_empty() {
                    diverge(stats, diffs);
                }
            }
            (Err(FissionFail::Fault(_)), Err(_)) => {
                note(stats, "both faulted");
                stats.both_fault += 1;
            }
            (Err(FissionFail::Fault(msg)), Ok(_)) => diverge(
                stats,
                vec![FieldDiff {
                    field: "fault".into(),
                    input: String::new(),
                    native: "completes".into(),
                    fission: msg,
                }],
            ),
            (Ok(_), Err(fault)) => {
                note(stats, &format!("only the CPU faulted: {fault}"));
                let e = stats
                    .native_only_fault
                    .entry(mn.clone())
                    .or_insert((0, format!("{case_id}: {fault}")));
                e.0 += 1;
            }
            (Err(FissionFail::Panic(msg)), _) => diverge(
                stats,
                vec![FieldDiff {
                    field: "panic".into(),
                    input: String::new(),
                    native: "-".into(),
                    fission: msg,
                }],
            ),
            (Err(FissionFail::Unmodeled(msg)), _) => {
                for name in userop_evidence::unanswered_names(&msg) {
                    stats.userops.entry(&name).unanswered += 1;
                }
                note(stats, &format!("Fission could not execute: {msg}"));
                let e = stats
                    .unmodeled
                    .entry(mn.clone())
                    .or_insert((0, format!("{case_id}: {msg}")));
                e.0 += 1;
            }
        }
    }

    /// Record, for each userop the lift calls, whether this compared case is
    /// evidence for it (`userop_evidence.rs`): the baseline agreed with the
    /// CPU and the same run with that userop answered by zero does not.
    #[allow(clippy::too_many_arguments)]
    fn record_userop_evidence(
        &mut self,
        stats: &mut Stats,
        lifted: &Lifted,
        page: &[u8],
        input: &CpuState,
        native: &CpuState,
        (mask, lane): (Mask, Option<u32>),
        agreed: bool,
    ) {
        let table = self.fission.emu.userop_map.clone();
        let name_of = |op: &PcodeOp| {
            let id = op
                .inputs
                .first()
                .map(|v| v.constant_val as u32)
                .unwrap_or(0);
            table
                .get(&id)
                .cloned()
                .unwrap_or_else(|| format!("userop_{id}"))
        };
        for name in userop_evidence::userops_in(&lifted.ops, name_of) {
            stats.userops.entry(&name).compared += 1;
            if !userop_evidence::has_output(&lifted.ops, &name, name_of) {
                stats.userops.entry(&name).no_output += 1;
                continue;
            }
            if !agreed {
                continue;
            }
            stats.userops.entry(&name).agreed += 1;
            let variant = Lifted {
                mnemonic: lifted.mnemonic.clone(),
                text: lifted.text.clone(),
                len: lifted.len,
                ops: userop_evidence::answer_with_zero(&lifted.ops, &name, name_of),
            };
            let ran = self
                .fission
                .run(&variant, self.insn_pc, page, input, &self.extra);
            let e = stats.userops.entry(&name);
            match ran {
                Ok(f) => {
                    let diffs = model::compare(self.target.isa, mask, lane, input, native, &f);
                    if diffs.is_empty() {
                        e.not_discriminating += 1;
                    } else {
                        e.witnessed += 1;
                    }
                }
                Err(_) => e.variant_failed += 1,
            }
        }
    }

    /// The SLEIGH constructors the decode of `bytes` selects.
    fn constructors(&self, bytes: &[u8]) -> Vec<fission_sleigh::runtime::ConstructorKey> {
        self.tracer
            .trace(bytes, self.insn_pc)
            .map(|(t, _)| t.into_iter().map(|(key, _)| key).collect())
            .unwrap_or_default()
    }

    fn reproducer(&self, mnemonic: &str, d: &Divergence) -> String {
        let isa = self.target.isa;
        let mut state = String::new();
        for (i, name) in isa.gpr.iter().enumerate() {
            state.push_str(&format!("{name}={:#x} ", d.input.gpr[i]));
        }
        for (i, name) in isa.flags.iter().enumerate() {
            state.push_str(&format!("{name}={} ", d.input.flags[i]));
        }
        // The vector registers the instruction names (xmm1; v1, q1, d1, s1...).
        let named: BTreeSet<usize> = d
            .text
            .to_ascii_lowercase()
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter_map(|tok| {
                let digits = tok.trim_start_matches(|c: char| c.is_ascii_alphabetic());
                let prefix = &tok[..tok.len() - digits.len()];
                let vector = match isa.name {
                    "x86_64" => prefix == "xmm",
                    _ => matches!(prefix, "v" | "q" | "d" | "s" | "h" | "b"),
                };
                if vector {
                    digits.parse::<usize>().ok()
                } else {
                    None
                }
            })
            .filter(|&n| n < isa.vec.len())
            .collect();
        for n in named {
            state.push_str(&format!(
                "{}={:032x} ",
                isa.vec[n],
                u128::from_le_bytes(d.input.vec[n])
            ));
        }
        let diffs: Vec<String> = d
            .diffs
            .iter()
            .map(|f| {
                format!(
                    "{}: in={} native={} fission={}",
                    f.field, f.input, f.native, f.fission
                )
            })
            .collect();
        format!(
            "REPRO isa={} mnemonic={mnemonic} bytes={} text=\"{}\" seed={:#x} case=\"{}\" | {}| {} | rerun: FISSION_NATIVE_DIFF_SEED={:#x} FISSION_NATIVE_DIFF_CASE='{}' cargo nextest run -p fission-emulator --test native_differential --no-capture",
            isa.name,
            hex(&d.bytes),
            d.text,
            self.seed,
            d.case_id,
            state,
            diffs.join("; "),
            self.seed,
            d.case_id,
        )
    }
}

/// The page address in a page-fault message ("... at 0x74B234000 (Read)").
fn fault_address(msg: &str) -> Option<u64> {
    let hex = msg.split("at 0x").nth(1)?;
    let end = hex
        .find(|c: char| !c.is_ascii_hexdigit())
        .unwrap_or(hex.len());
    u64::from_str_radix(&hex[..end], 16).ok()
}

/// Whether the p-code does float arithmetic on two-byte (half-precision)
/// varnodes, which the evaluator does not implement (#1065).
fn half_precision(ops: &[PcodeOp]) -> bool {
    use fission_pcode_ir::ir::PcodeOpcode as O;
    ops.iter().any(|op| {
        matches!(
            op.opcode,
            O::FloatAdd
                | O::FloatSub
                | O::FloatMult
                | O::FloatDiv
                | O::FloatNeg
                | O::FloatAbs
                | O::FloatSqrt
                | O::FloatFloat2Float
                | O::FloatInt2Float
                | O::FloatTrunc
                | O::FloatCeil
                | O::FloatFloor
                | O::FloatRound
                | O::FloatEqual
                | O::FloatNotEqual
                | O::FloatLess
                | O::FloatLessEqual
                | O::FloatNan
        ) && (op.output.as_ref().is_some_and(|v| v.size == 2)
            || op.inputs.iter().any(|v| v.size == 2))
    })
}

/// The byte width of the float elements an instruction produces: the output of
/// its last value-producing float op (a widening lift ends on the wide format,
/// a narrowing one on the narrow format). A lift that only compares floats and
/// selects bits (FMAX, MINSS) has the width it compares. A float user op shows
/// no float op in the p-code, so its width comes from the mnemonic. `None`
/// without any.
fn float_lane_width(mnemonic: &str, ops: &[PcodeOp]) -> Option<u32> {
    use fission_pcode_ir::ir::PcodeOpcode as O;
    let produced = ops.iter().rev().find_map(|op| {
        matches!(
            op.opcode,
            O::FloatAdd
                | O::FloatSub
                | O::FloatMult
                | O::FloatDiv
                | O::FloatNeg
                | O::FloatAbs
                | O::FloatSqrt
                | O::FloatFloat2Float
                | O::FloatInt2Float
                | O::FloatCeil
                | O::FloatFloor
                | O::FloatRound
        )
        .then(|| op.output.as_ref().map(|v| v.size))
        .flatten()
    });
    produced
        .or_else(|| {
            ops.iter().rev().find_map(|op| {
                matches!(
                    op.opcode,
                    O::FloatEqual
                        | O::FloatNotEqual
                        | O::FloatLess
                        | O::FloatLessEqual
                        | O::FloatNan
                )
                .then(|| op.inputs.first().map(|v| v.size))
                .flatten()
            })
        })
        .or_else(|| {
            ops.iter()
                .any(|op| op.opcode == O::CallOther)
                .then(|| float_userop_lane(mnemonic))
                .flatten()
        })
}

/// The element width of the x86 SSE/AVX float instructions Fission lifts to a
/// user op that its evaluator computes (`dpps`, `roundsd`, `minps`, ...).
fn float_userop_lane(mnemonic: &str) -> Option<u32> {
    let m = mnemonic.strip_prefix('V').unwrap_or(mnemonic);
    ["DP", "ROUND", "MIN", "MAX", "DIV", "SQRT", "RCP", "RSQRT"]
        .iter()
        .find_map(|family| match m.strip_prefix(family)? {
            "PS" | "SS" => Some(4),
            "PD" | "SD" => Some(8),
            _ => None,
        })
}

#[test]
fn float_user_ops_have_the_width_of_their_mnemonic() {
    for (mnemonic, width) in [
        ("DPPS", Some(4)),
        ("DPPD", Some(8)),
        ("VROUNDSD", Some(8)),
        ("RSQRTSS", Some(4)),
        ("PMADDWD", None),
        ("PMINSD", None),
        ("MOVSD", None),
    ] {
        assert_eq!(float_userop_lane(mnemonic), width, "{mnemonic}");
    }
}

// ── Baseline ────────────────────────────────────────────────────────────────

struct BaselineEntry {
    line: usize,
    isa: String,
    mnemonic: String,
    /// Fields allowed to diverge; `*` allows any.
    fields: Vec<String>,
    issue: String,
    /// Reproduced only at the nightly case count (`@nightly` in the reason).
    nightly: bool,
    /// Reproduces on some host CPUs and not others (`@host` in the reason):
    /// the hardware itself disagrees, so a run that does not reproduce it is
    /// not evidence it was fixed.
    host_dependent: bool,
    /// Reproduced by a constructor-directed case (`@directed` in the reason):
    /// a run without directed cases does not call it stale.
    directed: bool,
}

/// Which case sets a run had at their full size.
#[derive(Clone, Copy)]
struct RunSize {
    /// The nightly state and random counts (or more).
    nightly: bool,
    /// Every directed case with the default number of states (or more).
    directed: bool,
}

/// Whether a baseline row that did not reproduce is stale: only when the
/// run included the cases that found it. A host-dependent row is never
/// stale (the hardware disagrees, so not reproducing proves nothing).
fn staleness_checked(e: &BaselineEntry, run: RunSize) -> bool {
    !e.host_dependent && (run.nightly || !e.nightly) && (run.directed || !e.directed)
}

/// The host CPU model, so a host-dependent result can be traced to the
/// machine that produced it (CI runners differ in vendor and generation).
/// Every userop `fission_emulator::concrete_capabilities` calls `Verified` must still meet the
/// admission rule against this run: all compared cases agreed, none unanswered, and the zero
/// answer was told apart in at least one. A name this host never reached (a feature it lacks) is
/// skipped, not passed; a name that was reached and no longer qualifies fails the run.
fn check_concrete_capability_list(ledger: &userop_evidence::Ledger) {
    let mut failures = Vec::new();
    let mut checked = 0usize;
    let mut skipped = Vec::new();
    for name in fission_emulator::concrete_capabilities::CONCRETE_VERIFIED_X86_64_USEROPS {
        // Reached means the harness tried it, compared or not: a listed name that is now only
        // ever unanswered has compared == 0 and must fail below, not be mistaken for unreached.
        let Some(e) = ledger
            .userops
            .get(*name)
            .filter(|e| e.compared > 0 || e.unanswered > 0)
        else {
            skipped.push(*name);
            continue;
        };
        checked += 1;
        if e.compared == 0 || e.compared != e.agreed || e.unanswered > 0 || e.witnessed == 0 {
            failures.push(format!(
                "{name}: compared {} agreed {} witnessed {} unanswered {}",
                e.compared, e.agreed, e.witnessed, e.unanswered
            ));
        }
    }
    println!(
        "   concrete capability list: {checked} entries re-checked, {} not reached on this host",
        skipped.len()
    );
    assert!(
        failures.is_empty(),
        "entries of the Concrete capability list no longer meet the oracle rule (fix the emulator or drop the entry):\n{}",
        failures.join("\n")
    );
}

fn host_cpu() -> String {
    #[cfg(target_os = "linux")]
    if let Ok(info) = std::fs::read_to_string("/proc/cpuinfo") {
        if let Some(model) = info.lines().find_map(|l| {
            l.strip_prefix("model name")
                .map(|r| r.trim_start_matches([' ', '\t', ':']))
        }) {
            return model.to_string();
        }
    }
    #[cfg(target_os = "macos")]
    if let Ok(out) = std::process::Command::new("sysctl")
        .args(["-n", "machdep.cpu.brand_string"])
        .output()
    {
        return String::from_utf8_lossy(&out.stdout).trim().to_string();
    }
    std::env::consts::ARCH.to_string()
}

/// The nightly workflow's case count (`native-differential.yml`).
const NIGHTLY_STATES: u64 = 128;
const NIGHTLY_RANDOM: u64 = 100_000;

fn load_baseline() -> Vec<BaselineEntry> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/native_differential/baseline.txt");
    let text = std::fs::read_to_string(&path).expect("baseline.txt");
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let line_no = i + 1;
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = l.split_whitespace().collect();
        assert!(
            parts.len() >= 5 && parts[3].starts_with('#'),
            "baseline.txt:{line_no}: expected `<isa> <MNEMONIC> <fields|*> #<issue> <reason>`"
        );
        out.push(BaselineEntry {
            line: line_no,
            isa: parts[0].to_string(),
            mnemonic: parts[1].to_string(),
            fields: parts[2].split(',').map(str::to_string).collect(),
            issue: parts[3].to_string(),
            nightly: parts[4..].contains(&"@nightly"),
            host_dependent: parts[4..].contains(&"@host"),
            directed: parts[4..].contains(&"@directed"),
        });
    }
    out
}

/// The MTE instructions that write an allocation tag into a register (bits
/// 59:56): `ADDG`, `SUBG`, `LDG` and `IRG`. Fission lifts them tag-preserving
/// (the spec's `ShowMemTag=0` form); the CPU recomputes the tag (IRG draws a
/// random one), or writes 0 where the process has not enabled tag access,
/// which is system state no test input sets (#1474).
fn is_mte_tag_instruction(mnemonic: &str) -> bool {
    matches!(mnemonic, "ADDG" | "SUBG" | "LDG" | "IRG")
}

/// Whether a register difference is confined to the allocation-tag nibble.
/// The address arithmetic in the other bits stays compared.
fn mte_tag_only(d: &FieldDiff) -> bool {
    const TAG: u64 = 0xF << 56;
    let parse = |s: &str| {
        s.strip_prefix("0x")
            .and_then(|h| u64::from_str_radix(h, 16).ok())
    };
    match (parse(&d.native), parse(&d.fission)) {
        (Some(n), Some(f)) => n != f && (n ^ f) & !TAG == 0,
        _ => false,
    }
}

/// `*` matches every mnemonic, `LDADD*` every one starting with `LDADD`.
fn mnemonic_matches(pattern: &str, mnemonic: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) => mnemonic.starts_with(prefix),
        None => pattern == mnemonic,
    }
}

/// `*` covers any field; `~tag` covers any field carrying that tag (`~nan`:
/// both sides NaN, payloads differ; `~fp16`: the instruction computes on
/// half-precision floats; `~mtetag`: an MTE tag instruction whose register
/// differs only in bits 59:56).
fn covered(entry: &BaselineEntry, field: &str) -> bool {
    entry
        .fields
        .iter()
        .any(|f| f == "*" || f == field || (f.starts_with('~') && field.contains(f.as_str())))
}

// ── Driver ──────────────────────────────────────────────────────────────────

fn host_target() -> Option<&'static Target> {
    if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        Some(&target_x86_64::TARGET)
    } else if cfg!(all(
        any(target_os = "linux", target_os = "macos"),
        target_arch = "aarch64"
    )) {
        Some(&target_aarch64::TARGET)
    } else {
        None
    }
}

fn parse_hex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn run_all<'a>(
    target: &'a Target,
    seed: u64,
    states: u64,
    directed_states: u64,
    gate_states: u64,
    random: u64,
    only: Option<&str>,
    exact: Option<&str>,
) -> (Stats, Harness<'a>) {
    let mut h = Harness::new(target, seed);
    let mut stats = Stats::default();
    let isa = target.isa.name;
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let curated = (target.curated)();
    if let Some(case_id) = exact {
        // One case by its id, whatever the case-count bounds: a nightly
        // reproducer (`r:52993`, `c:...#100`) must run at the PR defaults.
        let mut rng = Rng::for_case(seed, &format!("{isa}:{case_id}"), 0);
        if case_id
            .strip_prefix("r:")
            .is_some_and(|i| i.parse::<u64>().is_ok())
        {
            let bytes = (target.random_insn)(&mut rng);
            let input = (target.state)(&mut rng, None);
            h.run_case(&mut stats, case_id, &bytes, &input, false, None);
        } else if let Some((name, _)) = case_id
            .strip_prefix("c:")
            .and_then(|c| c.rsplit_once('#'))
            .filter(|(_, k)| k.parse::<u64>().is_ok())
        {
            if let Some(c) = curated.iter().find(|c| c.name == name) {
                let input = (target.state)(&mut rng, Some(&c.name));
                h.run_case(&mut stats, case_id, &c.bytes, &input, true, None);
            }
        } else if let Some(bytes) = case_id
            .strip_prefix("k:")
            .or_else(|| case_id.strip_prefix("g:"))
            .and_then(|c| c.rsplit_once('#'))
            .filter(|(_, k)| k.parse::<u64>().is_ok())
            .and_then(|(hex, _)| parse_hex(hex))
        {
            let input = (target.state)(&mut rng, None);
            h.run_case(&mut stats, case_id, &bytes, &input, false, None);
        }
        std::panic::set_hook(hook);
        return (stats, h);
    }
    for c in &curated {
        for k in 0..states {
            let case_id = format!("c:{}#{k}", c.name);
            if only.is_some_and(|o| !case_id.contains(o)) {
                continue;
            }
            let mut rng = Rng::for_case(seed, &format!("{isa}:{case_id}"), 0);
            let input = (target.state)(&mut rng, Some(&c.name));
            h.run_case(&mut stats, &case_id, &c.bytes, &input, true, None);
        }
    }
    if directed_states > 0 {
        for bytes in directed::comparable(target, &h.fission) {
            for k in 0..directed_states {
                let case_id = format!("k:{}#{k}", hex(&bytes));
                if only.is_some_and(|o| !case_id.contains(o)) {
                    continue;
                }
                let mut rng = Rng::for_case(seed, &format!("{isa}:{case_id}"), 0);
                let input = (target.state)(&mut rng, None);
                stats.directed_cases += 1;
                h.run_case(&mut stats, &case_id, &bytes, &input, false, None);
            }
        }
    }
    if gate_states > 0 {
        let mut other: BTreeSet<Vec<u8>> = curated.iter().map(|c| c.bytes.clone()).collect();
        if directed_states > 0 {
            other.extend(directed::comparable(target, &h.fission));
        }
        stats.gate = Some(run_gate(&mut h, &mut stats, &other, gate_states, only));
    }
    for i in 0..random {
        let case_id = format!("r:{i}");
        if only.is_some_and(|o| case_id != o && !case_id.starts_with(&format!("{o}#"))) {
            continue;
        }
        let mut rng = Rng::for_case(seed, &format!("{isa}:{case_id}"), 0);
        let bytes = (target.random_insn)(&mut rng);
        let input = (target.state)(&mut rng, None);
        h.run_case(&mut stats, &case_id, &bytes, &input, false, None);
    }
    std::panic::set_hook(hook);
    (stats, h)
}

/// Run the verify-gate encodings (`gate.rs`), `states` states each, and
/// account for them per encoding.
fn run_gate(
    h: &mut Harness<'_>,
    stats: &mut Stats,
    other: &BTreeSet<Vec<u8>>,
    states: u64,
    only: Option<&str>,
) -> GateReport {
    let isa = h.target.isa.name;
    let found = gate::encodings(h.target, &h.fission);
    let mut report = GateReport {
        fixtures: found.fixtures,
        missing: found.missing,
        instructions: found.instructions,
        undecodable_bytes: found.undecodable_bytes,
        encodings: found.encodings.len() as u64,
        not_in_other_sources: found
            .encodings
            .iter()
            .filter(|e| !other.contains(*e))
            .count() as u64,
        states,
        ..GateReport::default()
    };
    let seed = h.seed;
    for bytes in &found.encodings {
        let before = Outcomes::of(stats);
        let mut ran = false;
        for k in 0..states {
            let case_id = format!("g:{}#{k}", hex(bytes));
            if only.is_some_and(|o| !case_id.contains(o)) {
                continue;
            }
            ran = true;
            let mut rng = Rng::for_case(seed, &format!("{isa}:{case_id}"), 0);
            let input = (h.target.state)(&mut rng, None);
            report.cases += 1;
            h.run_case(stats, &case_id, bytes, &input, false, None);
        }
        if !ran {
            continue;
        }
        let after = Outcomes::of(stats);
        if after.divergent > before.divergent {
            report.diverged += 1;
        }
        if after.compared > before.compared {
            report.compared += 1;
        } else {
            *report
                .not_compared
                .entry(after.reason_since(&before))
                .or_default() += 1;
        }
    }
    report
}

/// Counters `run_case` advances, to tell which outcome a run of cases had.
struct Outcomes {
    compared: u64,
    divergent: usize,
    undecodable: u64,
    both_fault: u64,
    fission_fault_outside: u64,
    skipped: BTreeMap<String, u64>,
    unmodeled: u64,
    native_only_fault: u64,
}

impl Outcomes {
    fn of(stats: &Stats) -> Self {
        Self {
            compared: stats.compared,
            divergent: stats.divergences.values().map(Vec::len).sum(),
            undecodable: stats.undecodable,
            both_fault: stats.both_fault,
            fission_fault_outside: stats.fission_fault_outside,
            skipped: stats.skipped.clone(),
            unmodeled: stats.unmodeled.values().map(|(n, _)| n).sum(),
            native_only_fault: stats.native_only_fault.values().map(|(n, _)| n).sum(),
        }
    }

    /// Why nothing compared between `before` and `self`.
    fn reason_since(&self, before: &Outcomes) -> String {
        if let Some((reason, _)) = self
            .skipped
            .iter()
            .find(|(r, n)| **n > before.skipped.get(*r).copied().unwrap_or(0))
        {
            return format!("skipped: {reason}");
        }
        if self.divergent > before.divergent {
            return "diverged without comparing (fault or panic)".into();
        }
        if self.fission_fault_outside > before.fission_fault_outside {
            return "Fission faulted outside the buffer".into();
        }
        if self.both_fault > before.both_fault {
            return "both faulted".into();
        }
        if self.native_only_fault > before.native_only_fault {
            return "only the CPU faulted".into();
        }
        if self.unmodeled > before.unmodeled {
            return "Fission could not execute".into();
        }
        if self.undecodable > before.undecodable {
            return "undecodable at the harness pc".into();
        }
        "unknown".into()
    }
}

impl GateReport {
    fn print(&self) {
        println!(
            "   verify gate: {} fixtures, {} instructions, {} distinct encodings ({} in no curated or directed case), {} undecodable bytes stepped over{}",
            self.fixtures.len(),
            self.instructions,
            self.encodings,
            self.not_in_other_sources,
            self.undecodable_bytes,
            if self.missing.is_empty() {
                String::new()
            } else {
                format!("; MISSING {:?}", self.missing)
            }
        );
        let mut not: Vec<_> = self.not_compared.iter().collect();
        not.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
        println!(
            "   verify gate: {} cases ({} states each); encodings compared {} of {}, diverged {}; not compared: {}",
            self.cases,
            self.states,
            self.compared,
            self.encodings,
            self.diverged,
            not.iter()
                .map(|(r, n)| format!("{r}={n}"))
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
}

#[test]
fn native_differential() {
    let Some(target) = host_target() else {
        eprintln!("native_differential: no native runner for this host; skipped");
        return;
    };
    let seed = env_u64("FISSION_NATIVE_DIFF_SEED", DEFAULT_SEED);
    let states = env_u64("FISSION_NATIVE_DIFF_STATES", DEFAULT_STATES);
    let directed_states = env_u64(
        "FISSION_NATIVE_DIFF_DIRECTED_STATES",
        DEFAULT_DIRECTED_STATES,
    );
    let gate_states = env_u64("FISSION_NATIVE_DIFF_GATE_STATES", gate::DEFAULT_GATE_STATES);
    let random = env_u64("FISSION_NATIVE_DIFF_RANDOM", DEFAULT_RANDOM);
    let only = std::env::var("FISSION_NATIVE_DIFF_ONLY").ok();
    let exact = std::env::var("FISSION_NATIVE_DIFF_CASE").ok();
    let isa = target.isa.name;
    let start = std::time::Instant::now();
    let curated_count = (target.curated)().len();
    let (stats, h) = run_all(
        target,
        seed,
        states,
        directed_states,
        gate_states,
        random,
        only.as_deref(),
        exact.as_deref(),
    );
    let elapsed = start.elapsed();

    println!(
        "== native differential: {isa}, seed {seed:#x}, host {}",
        host_cpu()
    );
    println!(
        "   curated: {curated_count} instructions x {states} states; directed: {} cases ({directed_states} states each); random: {random} byte strings; {:.1}s",
        stats.directed_cases,
        elapsed.as_secs_f64()
    );
    if let Some(gate) = &stats.gate {
        gate.print();
    }
    stats.userops.print_summary();
    stats.userops.assert_accounted();
    if isa == "x86_64" && only.is_none() && exact.is_none() {
        // The sensitivity control must not die quietly: AES-NI is on every
        // x86-64 CI host, so when `aesdec` compared at all the zero-answer
        // variant has to have told it apart from the real answer.
        if let Some(e) = stats.userops.userops.get("aesdec").filter(|e| e.agreed > 0) {
            assert!(
                e.witnessed > 0,
                "aesdec agreed with the CPU in {} cases but no zero-answer variant diverged: the userop witness is broken",
                e.agreed
            );
        }
    }
    if isa == "x86_64" && only.is_none() && exact.is_none() {
        check_concrete_capability_list(&stats.userops);
    }
    if let Some(path) = std::env::var_os("FISSION_NATIVE_DIFF_USEROP_LEDGER") {
        std::fs::write(&path, stats.userops.markdown(isa, &host_cpu(), seed))
            .unwrap_or_else(|e| panic!("write the userop ledger to {path:?}: {e}"));
    }
    println!(
        "   cases {} | compared {} | both faulted {} | Fission faulted outside the buffer (CPU not run) {} | undecodable {} | skipped {}",
        stats.cases,
        stats.compared,
        stats.both_fault,
        stats.fission_fault_outside,
        stats.undecodable,
        stats.skipped.values().sum::<u64>()
    );
    println!(
        "   coverage: {} distinct mnemonics compared ({} curated, {} from random)",
        stats.compared_mnemonics.len(),
        stats.curated_mnemonics.len(),
        stats.random_mnemonics.len()
    );
    println!(
        "   curated instructions compared: {} of {curated_count}",
        stats.curated_compared.len()
    );
    {
        let report = stats.coverage.report(&h.fission.emu.sleigh, 40);
        if std::env::var_os("FISSION_NATIVE_DIFF_COVERAGE").is_some() {
            for line in report.lines() {
                println!("   {line}");
            }
        } else if let Some(first) = report.lines().next() {
            println!("   SLEIGH {first}");
        }
    }
    if !stats.curated_uncompared.is_empty() {
        println!("   curated instructions never compared (the reason last seen):");
        for (name, why) in &stats.curated_uncompared {
            println!("     {name}: {why}");
        }
    }
    if std::env::var_os("FISSION_NATIVE_DIFF_VERBOSE").is_some() {
        println!("   mnemonics: {:?}", stats.compared_mnemonics);
    }
    let mut skipped: Vec<_> = stats.skipped.iter().collect();
    skipped.sort_by(|a, b| b.1.cmp(a.1));
    println!(
        "   skipped by reason: {}",
        skipped
            .iter()
            .take(25)
            .map(|(r, n)| format!("{r}={n}"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    if !stats.unmodeled.is_empty() {
        println!("   Fission could not execute (reported, not gated):");
        for (mn, (n, first)) in &stats.unmodeled {
            println!("     {mn}: {n} ({first})");
        }
    }
    if !stats.native_only_fault.is_empty() {
        println!(
            "   only the CPU faulted (unsupported/privileged on this host, or undefined input):"
        );
        for (mn, (n, first)) in &stats.native_only_fault {
            println!("     {mn}: {n} ({first})");
        }
    }

    let baseline: Vec<BaselineEntry> = load_baseline()
        .into_iter()
        .filter(|e| e.isa == isa)
        .collect();
    let mut used = vec![false; baseline.len()];
    let mut failures = Vec::new();
    for (mn, divs) in &stats.divergences {
        let fields: BTreeSet<&str> = divs
            .iter()
            .flat_map(|d| d.diffs.iter().map(|f| f.field.as_str()))
            .collect();
        let mut issues = BTreeSet::new();
        let unexplained: Vec<&str> = fields
            .iter()
            .copied()
            .filter(|f| {
                let mut hit = false;
                for (i, e) in baseline.iter().enumerate() {
                    if mnemonic_matches(&e.mnemonic, mn) && covered(e, f) {
                        used[i] = true;
                        issues.insert(e.issue.as_str());
                        hit = true;
                    }
                }
                !hit
            })
            .collect();
        let status = if unexplained.is_empty() {
            format!("known {}", issues.into_iter().collect::<Vec<_>>().join(","))
        } else {
            "NEW".to_string()
        };
        println!(
            "   divergence [{status}] {mn}: {} case(s), fields {:?}",
            divs.len(),
            fields
        );
        let show = env_u64("FISSION_NATIVE_DIFF_SHOW", 3) as usize;
        let show = if unexplained.is_empty() {
            show.min(1)
        } else {
            show
        };
        for d in divs.iter().take(show) {
            println!("     {}", h.reproducer(mn, d));
            if std::env::var_os("FISSION_NATIVE_DIFF_PCODE").is_some() {
                for op in &d.pcode {
                    println!("       {op}");
                }
            }
        }
        if !unexplained.is_empty() {
            failures.push(format!("{mn}: new divergence in {unexplained:?}"));
        }
    }
    // An `@nightly` entry is rare enough that only the nightly case count is
    // sure to hit it; smaller runs do not call it stale.
    let run_size = RunSize {
        nightly: states >= NIGHTLY_STATES && random >= NIGHTLY_RANDOM,
        directed: directed_states >= DEFAULT_DIRECTED_STATES,
    };
    // A filter that selects nothing would pass while checking nothing (a
    // misspelt id, or a reproducer past the case-count bounds).
    if (only.is_some() || exact.is_some()) && stats.cases == 0 {
        failures.push(format!(
            "FISSION_NATIVE_DIFF_ONLY={only:?} / FISSION_NATIVE_DIFF_CASE={exact:?} selected no case"
        ));
    }
    if only.is_none() && exact.is_none() {
        for (i, e) in baseline.iter().enumerate() {
            if !used[i] && staleness_checked(e, run_size) {
                failures.push(format!(
                    "baseline.txt:{}: {} {} {} no longer reproduces; remove it (and close the issue if fixed)",
                    e.line, e.isa, e.mnemonic, e.issue
                ));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "native differential ({isa}) failed:\n  {}",
        failures.join("\n  ")
    );
}

/// The harness has to be able to fail. Corrupt one p-code op of an `add`
/// (INT_ADD becomes INT_SUB) and check that the comparison sees it.
#[test]
fn a_corrupted_lift_is_caught() {
    let Some(target) = host_target() else {
        return;
    };
    let (name, bytes): (&str, &[u8]) = match target.isa.name {
        // LEA: an INT_ADD with no flags, so nothing else can differ.
        "x86_64" => ("lea rax, [rax+rcx]", &[0x48, 0x8D, 0x04, 0x08]),
        _ => ("add x0, x1, x2", &[0x20, 0x00, 0x02, 0x8B]),
    };
    let mut h = Harness::new(target, DEFAULT_SEED);
    let flip: fn(&mut Vec<PcodeOp>) = |ops| {
        let op = ops
            .iter_mut()
            .find(|op| op.opcode == fission_pcode_ir::ir::PcodeOpcode::IntAdd)
            .expect("an INT_ADD to corrupt");
        op.opcode = fission_pcode_ir::ir::PcodeOpcode::IntSub;
    };
    let mut clean = Stats::default();
    let mut corrupt = Stats::default();
    for k in 0..8 {
        let mut rng = Rng::for_case(DEFAULT_SEED, &format!("control:{k}"), 0);
        let mut input = (target.state)(&mut rng, Some(name));
        // A nonzero second operand, so add and sub differ.
        input.gpr[if target.isa.name == "x86_64" { 1 } else { 2 }] |= 1;
        h.run_case(
            &mut clean,
            &format!("control#{k}"),
            bytes,
            &input,
            true,
            None,
        );
        h.run_case(
            &mut corrupt,
            &format!("control#{k}"),
            bytes,
            &input,
            true,
            Some(flip),
        );
    }
    assert_eq!(clean.compared, 8, "the clean add must run on both sides");
    let clean_diffs: Vec<String> = clean
        .divergences
        .iter()
        .flat_map(|(mn, ds)| ds.iter().map(|d| h.reproducer(mn, d)))
        .collect();
    assert!(
        clean_diffs.is_empty(),
        "the clean add must agree: {clean_diffs:#?}"
    );
    let caught: usize = corrupt.divergences.values().map(Vec::len).sum();
    assert_eq!(caught, 8, "every corrupted case must diverge");
}

/// The flag [`negate_flag`] corrupts: (space, offset, size).
static NEGATED_FLAG: std::sync::Mutex<Option<(u64, u64, u32)>> = std::sync::Mutex::new(None);

/// A lift corruption: negate one flag after the instruction's own p-code.
fn negate_flag(ops: &mut Vec<PcodeOp>) {
    use fission_pcode_ir::ir::{PcodeOpcode, Varnode};
    let (space_id, offset, size) = NEGATED_FLAG
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .expect("NEGATED_FLAG set");
    let flag = Varnode {
        space_id,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    };
    ops.push(PcodeOp {
        seq_num: ops.len() as u32,
        opcode: PcodeOpcode::BoolNegate,
        address: ops.first().map_or(0, |op| op.address),
        output: Some(flag.clone()),
        inputs: vec![flag],
        asm_mnemonic: None,
    });
}

/// A mask hides only what the manual leaves undefined. `imul rax, rcx`
/// leaves SF, ZF, AF and PF undefined and defines CF and OF (SDM 2, IMUL,
/// Flags Affected); DF it does not touch. Negating one flag after the lift
/// must go unseen exactly when the mask covers that flag, and be caught on
/// every state otherwise: a mask that grew to cover CF or OF would hide a
/// wrong lift, and one that shrank would report the CPU's undefined bits.
#[test]
fn a_mask_hides_only_undefined_flags() {
    let Some(target) = host_target() else {
        return;
    };
    if target.isa.name != "x86_64" {
        return;
    }
    let (name, bytes): (&str, &[u8]) = ("imul rax, rcx", &[0x48, 0x0f, 0xaf, 0xc1]);
    let mut h = Harness::new(target, DEFAULT_SEED);
    let lifted = h.fission.lift(bytes, h.insn_pc).expect("imul lifts");
    let mut masked = BTreeSet::new();
    for (i, flag) in target.isa.flags.iter().enumerate() {
        *NEGATED_FLAG.lock().unwrap_or_else(|e| e.into_inner()) = Some(h.fission.flag_loc(i));
        let mut stats = Stats::default();
        let mut undefined = BTreeSet::new();
        for k in 0..8 {
            let mut rng = Rng::for_case(DEFAULT_SEED, &format!("mask:{k}"), 0);
            let input = (target.state)(&mut rng, Some(name));
            undefined.insert((target.mask)(bytes, &lifted, &input).flags & (1 << i) != 0);
            h.run_case(
                &mut stats,
                &format!("mask:{flag}#{k}"),
                bytes,
                &input,
                true,
                Some(negate_flag),
            );
        }
        assert_eq!(stats.compared, 8, "{flag}: every case must compare");
        assert_eq!(
            undefined.len(),
            1,
            "{flag}: the IMUL mask must not depend on the input"
        );
        let caught: usize = stats.divergences.values().map(Vec::len).sum();
        if undefined.contains(&true) {
            masked.insert(*flag);
            assert_eq!(caught, 0, "{flag} is masked, so negating it must go unseen");
        } else {
            assert_eq!(
                caught, 8,
                "{flag} is defined, so negating it must be caught on every state"
            );
        }
    }
    assert_eq!(
        masked,
        BTreeSet::from(["AF", "PF", "SF", "ZF"]),
        "IMUL's undefined flags"
    );
}

/// The verify-gate source reaches the comparison, and misses nothing it could
/// see. Inject a wrong semantic into the gate's own encodings (every signed
/// compare lifted as unsigned, as a SLEIGH body could get it wrong) and run
/// each state twice in Fission, clean and corrupted. Where the two Fission
/// results differ in a bit the mask leaves defined, the corruption is
/// observable on that state; the clean result agreed with the CPU there, so
/// the corrupted one must diverge from it. Every observable state must be
/// caught, and there must be some: a corruption no state can observe (a
/// signed compare whose result nothing reads, or whose operand's sign bit is
/// clear) proves nothing either way and is only counted. `verify` cannot see
/// any of these: both sides of its comparison run the same lift.
#[test]
fn the_gate_source_catches_an_injected_lift_bug() {
    let Some(target) = host_target() else {
        return;
    };
    let unsigned: fn(&mut Vec<PcodeOp>) = |ops| {
        for op in ops.iter_mut() {
            if op.opcode == fission_pcode_ir::ir::PcodeOpcode::IntSLess {
                op.opcode = fission_pcode_ir::ir::PcodeOpcode::IntLess;
            }
        }
    };
    let mut h = Harness::new(target, DEFAULT_SEED);
    let found = gate::encodings(target, &h.fission);
    let (mut encodings, mut states, mut observable, mut caught) = (0, 0, 0, 0);
    let mut unobservable_encodings = 0;
    let mut missed = Vec::new();
    for bytes in &found.encodings {
        let Some(lifted) = h.fission.lift(bytes, h.insn_pc) else {
            continue;
        };
        if !lifted
            .ops
            .iter()
            .any(|op| op.opcode == fission_pcode_ir::ir::PcodeOpcode::IntSLess)
        {
            continue;
        }
        let mut corrupted = h.fission.lift(bytes, h.insn_pc).expect("lifts twice");
        unsigned(&mut corrupted.ops);
        let lane = float_lane_width(&lifted.mnemonic, &lifted.ops);
        let (page, insn_pc, _, _) = h.native.page_for(&bytes[..lifted.len]);
        let mut seen_here = false;
        let mut compared_here = false;
        for k in 0..8 {
            let case_id = format!("g:{}#{k}", hex(bytes));
            let mut rng = Rng::for_case(DEFAULT_SEED, &case_id, 0);
            let input = (target.state)(&mut rng, None);
            let extra = h.extra.clone();
            let a = h.fission.run(&lifted, insn_pc, &page, &input, &extra);
            let b = h.fission.run(&corrupted, insn_pc, &page, &input, &extra);
            let mut clean = Stats::default();
            let mut corrupt = Stats::default();
            h.run_case(&mut clean, &case_id, bytes, &input, false, None);
            h.run_case(&mut corrupt, &case_id, bytes, &input, false, Some(unsigned));
            // Only a state that compared and agreed can show the corruption.
            if clean.compared == 0 || !clean.divergences.is_empty() {
                continue;
            }
            compared_here = true;
            states += 1;
            let (Ok(a), Ok(b)) = (a, b) else {
                continue;
            };
            let mask = (target.mask)(bytes, &lifted, &input);
            if model::compare(target.isa, mask, lane, &input, &a, &b).is_empty() {
                continue;
            }
            seen_here = true;
            observable += 1;
            if corrupt.divergences.is_empty() {
                missed.push(format!("{case_id} {}", lifted.text));
            } else {
                caught += 1;
            }
        }
        if compared_here {
            encodings += 1;
            if !seen_here {
                unobservable_encodings += 1;
            }
        }
    }
    println!(
        "gate encodings with a signed compare: {encodings} compared ({states} states); \
         corruption observable on {observable} states, caught on {caught}; \
         {unobservable_encodings} encodings where no state could observe it"
    );
    assert!(observable > 0, "no state could observe the corruption");
    assert!(
        missed.is_empty(),
        "observable corruptions the CPU comparison missed: {missed:#?}"
    );
}

/// The watchdog's SIGALRM is process-directed, so the kernel may hand it to
/// any thread. An instruction that never finishes (`jmp $` / `b .`) must
/// still be stopped on the thread running the stub, with every other thread
/// left alone, and that thread must run the next case normally.
#[test]
fn a_looping_instruction_is_stopped_on_its_own_thread() {
    let Some(target) = host_target() else {
        return;
    };
    let _exclusive = EXCLUSIVE.lock().unwrap_or_else(|e| e.into_inner());
    let (looping, nop): (&[u8], &[u8]) = match target.isa.name {
        "x86_64" => (&[0xEB, 0xFE], &[0x90]),
        _ => (&[0x00, 0x00, 0x00, 0x14], &[0x1F, 0x20, 0x03, 0xD5]),
    };
    // Two busy threads that do not block SIGALRM, so delivery elsewhere
    // than the stub thread is likely.
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let spinners: Vec<_> = (0..2)
        .map(|_| {
            let stop = stop.clone();
            std::thread::spawn(move || {
                let mut n = 0u64;
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    n = n.wrapping_add(1);
                    std::hint::black_box(n);
                }
            })
        })
        .collect();
    let stub_thread = std::thread::spawn(move || {
        let mut runner = native::NativeRunner::new();
        let mut rng = Rng::new(7);
        let mut outcomes = Vec::new();
        for _ in 0..4 {
            let input = (target.state)(&mut rng, Some("loop"));
            let (page, _, end, exit) = runner.page_for(looping);
            outcomes.push(match runner.run(&page, end, exit, &input) {
                Err(native::NativeFault::Signal { signal, .. }) => signal,
                Ok(_) => 0,
            });
        }
        let input = (target.state)(&mut rng, Some("nop"));
        let (page, _, end, exit) = runner.page_for(nop);
        let after = runner.run(&page, end, exit, &input).is_ok();
        (outcomes, after)
    });
    let (outcomes, after) = stub_thread.join().expect("the stub thread survives");
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    for s in spinners {
        s.join().expect("the other threads are untouched");
    }
    println!(
        "watchdog: {outcomes:?}, {} signal(s) forwarded from another thread",
        native::forwarded_watchdog_signals()
    );
    assert_eq!(
        outcomes,
        vec![libc::SIGALRM; 4],
        "each loop ends by the watchdog on its own thread"
    );
    assert!(after, "the stub thread runs the next case normally");
}

#[test]
fn an_mte_tag_difference_is_only_the_tag_nibble() {
    let diff = |native: &str, fission: &str| FieldDiff {
        field: "x8".into(),
        input: String::new(),
        native: native.into(),
        fission: fission.into(),
    };
    // The allocation tag (bits 59:56) alone differs.
    assert!(mte_tag_only(&diff(
        "0x300c73caaf442b2f",
        "0x320c73caaf442b2f"
    )));
    // A wrong address bit next to the tag is not excused, nor is the top byte's other nibble.
    assert!(!mte_tag_only(&diff(
        "0x300c73caaf442b2f",
        "0x320c73caaf442b2e"
    )));
    assert!(!mte_tag_only(&diff(
        "0x300c73caaf442b2f",
        "0x400c73caaf442b2f"
    )));
    // Not a register value (a vector or `mem` difference).
    assert!(!mte_tag_only(&diff("buf+0x0..0x4: 00", "01")));
}

#[cfg(test)]
mod baseline_rules {
    use super::*;

    fn entry(directed: bool, nightly: bool, host_dependent: bool) -> BaselineEntry {
        BaselineEntry {
            line: 1,
            isa: "x86_64".into(),
            mnemonic: "LEA".into(),
            fields: vec!["RSI".into()],
            issue: "#1".into(),
            nightly,
            host_dependent,
            directed,
        }
    }

    /// A row a directed case found is not called stale by a run without
    /// the directed cases (FISSION_NATIVE_DIFF_DIRECTED_STATES=0 or fewer
    /// states than the default), and is by a run with them.
    #[test]
    fn directed_rows_are_stale_only_when_directed_cases_ran() {
        let full = RunSize {
            nightly: false,
            directed: true,
        };
        let without = RunSize {
            nightly: false,
            directed: false,
        };
        assert!(staleness_checked(&entry(true, false, false), full));
        assert!(!staleness_checked(&entry(true, false, false), without));
        assert!(staleness_checked(&entry(false, false, false), without));
        assert!(!staleness_checked(&entry(false, true, false), full));
        assert!(!staleness_checked(&entry(false, false, true), full));
    }

    /// A row a directed case found names the fields it differs in: a `*`
    /// would hide a different defect of the same instruction.
    #[test]
    fn directed_rows_name_their_fields() {
        let wide: Vec<String> = load_baseline()
            .iter()
            .filter(|e| e.directed && e.fields.iter().any(|f| f == "*"))
            .map(|e| format!("baseline.txt:{} {} {}", e.line, e.isa, e.mnemonic))
            .collect();
        assert!(wide.is_empty(), "directed rows with `*`: {wide:?}");
    }
}
