//! Optional, independently kernel-checked proofs of Verify's pure
//! bit-vector claims (research prototype, #1348).
//!
//! # What this is
//!
//! A [`ProofObligation`] says that two [`PcodeNativeExpr`]s, the reviewed
//! pure fixed-width fragment Verify already reconstructs from P-code,
//! compute the same value for every input. [`export_challenge`] turns it
//! into a Lean *challenge*: a file that defines both sides with the
//! semantics library in `formal/` and states the equality with its proof
//! left as `sorry`. A *solution* is the same file with a proof. Whoever
//! writes the solution (a tactic script, a person, an AI agent) is
//! untrusted; the solution is accepted only if `lake comparator`, run by
//! [`LeanChecker`] on a project this module assembles, finds that:
//!
//! * it proves exactly the challenge's statement, over the same
//!   definitions (comparator compares the kernel terms, not the text);
//! * its proof uses only the permitted axioms of the chosen
//!   [`AxiomProfile`];
//! * Lean's kernel accepts the exported proof.
//!
//! Comparator builds and exports the untrusted module inside a `bwrap`
//! sandbox and never loads its `.olean` files into its own process, so a
//! solution cannot redefine the check with macros or by switching kernel
//! checking off.
//!
//! # Trust
//!
//! Trusted: the Rust that builds the obligation from P-code (the
//! reconstructor and this exporter), the semantics library
//! (`formal/FissionFormal/PCode.lean`), its agreement with
//! `evaluate_expression` (tested, not proved), the Lean toolchain, its kernel
//! and comparator. Untrusted: the proof. A proof shows the statement about
//! the two expressions; it says nothing about whether the expressions model
//! the binary, which is the reconstructor's and the lifter's business.
//!
//! An unproved obligation is not a counterexample, and a rejected proof says
//! nothing about the claim. [`Verdict`] keeps those apart.
//!
//! # Status
//!
//! Nothing calls this module outside its tests; ordinary builds and the CLI
//! are unchanged and do not need Lean.

use crate::product::{PcodeNativeBinaryOp, PcodeNativeConvertOp, PcodeNativeExpr};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

/// Version of the semantics library the statements are written against.
/// Bumped whenever `formal/FissionFormal/PCode.lean` changes meaning.
pub const SEMANTICS_VERSION: &str = "fission-pcode-semantics/0";
/// The Lean toolchain the statements are checked with.
pub const LEAN_TOOLCHAIN: &str = "leanprover/lean4:v4.36.0";
/// Fully qualified name of the theorem every challenge states.
pub const THEOREM: &str = "Fission.Obligation.obligation";

/// Two expressions over the same inputs, claimed equal for every input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofObligation {
    /// For people; it goes into a comment and the digest.
    pub description: String,
    /// Width of each input, in bits; input `i` is `x{i}`.
    pub input_bits: Vec<u32>,
    pub lhs: PcodeNativeExpr,
    pub rhs: PcodeNativeExpr,
    /// Digest of the artifact the claim is about (for instance the P-code
    /// the two sides were reconstructed from). Bound into the statement, so
    /// a proof of a claim about one artifact is not reusable for another.
    pub artifact_digest: String,
}

/// Why an obligation cannot be stated.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ExportError {
    #[error("`{0}` has no definition in the semantics library")]
    Unsupported(&'static str),
    #[error("width {0} is outside 1..=64")]
    WidthRange(u32),
    #[error("input {0} is not declared")]
    UnknownInput(usize),
    #[error("input {index} is declared at {declared} bits and used at {used}")]
    InputWidth {
        index: usize,
        declared: u32,
        used: u32,
    },
    #[error("`{op}` combines {left}- and {right}-bit operands into {result} bits")]
    OperandWidths {
        op: &'static str,
        left: u32,
        right: u32,
        result: u32,
    },
    #[error("the sides have different widths ({lhs} and {rhs} bits)")]
    SideWidths { lhs: u32, rhs: u32 },
}

/// A stated obligation: the challenge file and its digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Challenge {
    pub source: String,
    /// SHA-256 of `source`, hex.
    pub statement_digest: String,
}

/// What a proof may assume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AxiomProfile {
    /// The three axioms `#print axioms` treats as a clean proof. Native
    /// evaluation (`native_decide`, the default `bv_decide`) is excluded:
    /// it adds an axiom per proof stating its own result, which neither the
    /// kernel nor an independent checker can verify.
    Strict,
}

impl AxiomProfile {
    pub fn permitted_axioms(self) -> &'static [&'static str] {
        match self {
            AxiomProfile::Strict => &["propext", "Quot.sound", "Classical.choice"],
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            AxiomProfile::Strict => "strict",
        }
    }
}

/// What was claimed, recorded beside a proof so a later check can tell the
/// proof still belongs to the claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofManifest {
    pub statement_digest: String,
    pub artifact_digest: String,
    pub semantics_version: String,
    pub toolchain: String,
    pub profile: AxiomProfile,
}

impl ProofManifest {
    pub fn for_challenge(
        challenge: &Challenge,
        obligation: &ProofObligation,
        profile: AxiomProfile,
    ) -> Self {
        Self {
            statement_digest: challenge.statement_digest.clone(),
            artifact_digest: obligation.artifact_digest.clone(),
            semantics_version: SEMANTICS_VERSION.to_string(),
            toolchain: LEAN_TOOLCHAIN.to_string(),
            profile,
        }
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// SHA-256 of `bytes`, hex.
pub fn digest(bytes: &[u8]) -> String {
    hex(&fission_util::sha256::sha256(bytes))
}

fn width_of(expr: &PcodeNativeExpr) -> u32 {
    match expr {
        PcodeNativeExpr::Input { bits, .. }
        | PcodeNativeExpr::Constant { bits, .. }
        | PcodeNativeExpr::Binary { bits, .. }
        | PcodeNativeExpr::Convert { bits, .. }
        | PcodeNativeExpr::Unary { bits, .. } => *bits,
    }
}

fn check_width(bits: u32) -> Result<(), ExportError> {
    if (1..=64).contains(&bits) {
        Ok(())
    } else {
        Err(ExportError::WidthRange(bits))
    }
}

fn op_name(op: PcodeNativeBinaryOp) -> &'static str {
    use PcodeNativeBinaryOp::*;
    match op {
        Add => "add",
        Subtract => "sub",
        Multiply => "mul",
        BitAnd => "band",
        BitOr => "bor",
        BitXor => "bxor",
        Equal => "eq",
        NotEqual => "ne",
        UnsignedLess => "ult",
        UnsignedLessEqual => "ule",
        SignedLess => "slt",
        SignedLessEqual => "sle",
        ShiftLeft => "shl",
        ShiftRightLogical => "lshr",
    }
}

/// The Lean term for `expr`, every node annotated with its width.
fn term(expr: &PcodeNativeExpr, inputs: &[u32]) -> Result<String, ExportError> {
    use PcodeNativeBinaryOp::*;
    let bits = width_of(expr);
    check_width(bits)?;
    Ok(match expr {
        PcodeNativeExpr::Input { index, bits } => {
            let declared = *inputs
                .get(*index)
                .ok_or(ExportError::UnknownInput(*index))?;
            if declared != *bits {
                return Err(ExportError::InputWidth {
                    index: *index,
                    declared,
                    used: *bits,
                });
            }
            format!("x{index}")
        }
        PcodeNativeExpr::Constant { value, bits } => {
            let masked = if *bits == 64 {
                *value
            } else {
                value & ((1u64 << bits) - 1)
            };
            format!("({masked:#x}#{bits})")
        }
        PcodeNativeExpr::Binary {
            op,
            left,
            right,
            bits,
        } => {
            let (l, r) = (width_of(left), width_of(right));
            let name = op_name(*op);
            let a = term(left, inputs)?;
            let b = term(right, inputs)?;
            let mismatch = ExportError::OperandWidths {
                op: name,
                left: l,
                right: r,
                result: *bits,
            };
            match op {
                Add | Subtract | Multiply | BitAnd | BitOr | BitXor => {
                    if l != *bits || r != *bits {
                        return Err(mismatch);
                    }
                    format!("(Fission.PCode.{name} {a} {b} : BitVec {bits})")
                }
                Equal | NotEqual | UnsignedLess | UnsignedLessEqual | SignedLess
                | SignedLessEqual => {
                    if l != r {
                        return Err(mismatch);
                    }
                    format!("(Fission.PCode.{name} {bits} {a} {b} : BitVec {bits})")
                }
                ShiftLeft | ShiftRightLogical => {
                    if l != *bits {
                        return Err(mismatch);
                    }
                    format!("(Fission.PCode.{name} {a} {b} : BitVec {bits})")
                }
            }
        }
        PcodeNativeExpr::Convert { op, value, bits } => {
            let a = term(value, inputs)?;
            match op {
                PcodeNativeConvertOp::ZeroExtend => {
                    format!("(Fission.PCode.zext {bits} {a} : BitVec {bits})")
                }
                PcodeNativeConvertOp::SignExtend => {
                    format!("(Fission.PCode.sext {bits} {a} : BitVec {bits})")
                }
                PcodeNativeConvertOp::Truncate { lsb_bits } => {
                    format!("(Fission.PCode.subpiece {bits} {lsb_bits} {a} : BitVec {bits})")
                }
            }
        }
        PcodeNativeExpr::Unary { .. } => return Err(ExportError::Unsupported("PopCount")),
    })
}

/// State `obligation` as a Lean challenge. Deterministic: the same
/// obligation always gives the same text and digest.
pub fn export_challenge(obligation: &ProofObligation) -> Result<Challenge, ExportError> {
    for &bits in &obligation.input_bits {
        check_width(bits)?;
    }
    let (lw, rw) = (width_of(&obligation.lhs), width_of(&obligation.rhs));
    if lw != rw {
        return Err(ExportError::SideWidths { lhs: lw, rhs: rw });
    }
    let lhs = term(&obligation.lhs, &obligation.input_bits)?;
    let rhs = term(&obligation.rhs, &obligation.input_bits)?;
    let binders: String = obligation
        .input_bits
        .iter()
        .enumerate()
        .map(|(i, bits)| format!(" (x{i} : BitVec {bits})"))
        .collect();
    let args: String = (0..obligation.input_bits.len())
        .map(|i| format!(" x{i}"))
        .collect();
    let statement = if obligation.input_bits.is_empty() {
        format!("lhs{args} = rhs{args}")
    } else {
        format!("∀{binders}, lhs{args} = rhs{args}")
    };
    // The description cannot end the comment early.
    let description = obligation.description.replace("-/", "- /");
    let source = format!(
        "/- Generated by fission-dir; do not edit.\n\
         \n  {description}\n\
         \n  artifact: {artifact}\n  semantics: {SEMANTICS_VERSION}\n  toolchain: {LEAN_TOOLCHAIN}\n-/\n\
         import FissionFormal\n\
         \n\
         namespace Fission.Obligation\n\
         \n\
         def lhs{binders} : BitVec {lw} :=\n  {lhs}\n\
         \n\
         def rhs{binders} : BitVec {lw} :=\n  {rhs}\n\
         \n\
         theorem obligation : {statement} := by\n  sorry\n\
         \n\
         end Fission.Obligation\n",
        artifact = obligation.artifact_digest,
    );
    Ok(Challenge {
        statement_digest: digest(source.as_bytes()),
        source,
    })
}

/// A solution: the challenge with `proof` (a tactic block's lines) in place
/// of `sorry`. This is how the untrusted provers in this module write one;
/// a solution from anywhere else is checked the same way.
pub fn solution_with_proof(challenge: &Challenge, proof: &str) -> String {
    challenge.source.replacen("  sorry\n", proof, 1)
}

/// The definitions a statement is built from, for a proof to unfold.
pub const DEFINITIONS: &[&str] = &[
    "Fission.Obligation.lhs",
    "Fission.Obligation.rhs",
    "Fission.PCode.ofBool",
    "Fission.PCode.add",
    "Fission.PCode.sub",
    "Fission.PCode.mul",
    "Fission.PCode.band",
    "Fission.PCode.bor",
    "Fission.PCode.bxor",
    "Fission.PCode.eq",
    "Fission.PCode.ne",
    "Fission.PCode.ult",
    "Fission.PCode.ule",
    "Fission.PCode.slt",
    "Fission.PCode.sle",
    "Fission.PCode.inRange",
    "Fission.PCode.shl",
    "Fission.PCode.lshr",
    "Fission.PCode.zext",
    "Fission.PCode.sext",
    "Fission.PCode.subpiece",
];

/// Untrusted proof strategies. Each is a fixed tactic script; none sees
/// more than the statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Prover {
    /// Tactics whose proofs the kernel checks: unfold, then `rfl`,
    /// `decide`, or `bv_omega` (linear arithmetic over the bit-vectors'
    /// values).
    Kernel,
    /// `bv_decide`: complete for this fragment, but its proof rests on a
    /// natively evaluated axiom, which [`AxiomProfile::Strict`] refuses.
    NativeBitBlast,
}

impl Prover {
    pub fn name(self) -> &'static str {
        match self {
            Prover::Kernel => "kernel",
            Prover::NativeBitBlast => "bv_decide",
        }
    }

    /// The tactic block that replaces `sorry`.
    pub fn proof(self) -> String {
        let unfold = DEFINITIONS.join(", ");
        match self {
            Prover::Kernel => format!(
                "  intros\n  simp only [{unfold}]\n  all_goals first\n    | rfl\n    | decide\n    | bv_omega\n    | (simp; done)\n    | (simp; bv_omega)\n"
            ),
            Prover::NativeBitBlast => {
                format!("  intros\n  simp only [{unfold}]\n  all_goals bv_decide\n")
            }
        }
    }

    /// A complete solution for `challenge`.
    pub fn solve(self, challenge: &Challenge) -> String {
        let solution = solution_with_proof(challenge, &self.proof());
        match self {
            Prover::Kernel => solution,
            Prover::NativeBitBlast => solution.replacen(
                "import FissionFormal\n",
                "import FissionFormal\nimport Std.Tactic.BVDecide\n",
                1,
            ),
        }
    }
}

/// Why a proof was not accepted. None of these says anything about whether
/// the claim holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rejection {
    /// The proof uses an axiom outside the profile.
    IllegalAxiom(String),
    /// The solution's theorem, or a definition it depends on, is not the
    /// challenge's.
    StatementMismatch,
    /// The solution did not build: a failed tactic, a syntax error.
    BuildFailed,
    /// A kernel refused the export, or exited abnormally (the label as
    /// comparator prints it).
    KernelRejected(String),
    /// An export given in place of a build is not a valid export.
    BadExport,
    /// Comparator rejected it for a reason not classified above.
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// The kernel accepted a proof of exactly this statement that uses only
    /// the profile's axioms.
    Proved,
    /// The proof was not accepted.
    Rejected { reason: Rejection, detail: String },
    /// The manifest is not about this obligation (statement, artifact,
    /// semantics or toolchain changed).
    Stale,
    /// The obligation cannot be stated.
    Unsupported(ExportError),
    /// The check did not finish in time.
    Timeout,
    /// Lean, Lake, `bwrap` or `timeout` is not available.
    ToolMissing(String),
    /// The checker itself failed (sandbox, file system).
    CheckerError(String),
}

/// Runs `lake comparator` on challenge/solution pairs.
#[derive(Debug, Clone)]
pub struct LeanChecker {
    /// The `formal/` Lake project holding the semantics library.
    pub formal_dir: PathBuf,
    /// The `lake` executable (an elan proxy or a toolchain's own).
    pub lake: PathBuf,
    pub timeout: Duration,
}

fn copy_dir(from: &Path, to: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(to)?;
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        let target = to.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir(&entry.path(), &target)?;
        } else {
            std::fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}

/// The `comparator.json` for one challenge.
pub fn comparator_config(profile: AxiomProfile) -> String {
    let axioms: Vec<String> = profile
        .permitted_axioms()
        .iter()
        .map(|a| format!("\"{a}\""))
        .collect();
    format!(
        "{{\"challenge_module\": \"Challenge\", \"solution_module\": \"Solution\", \"theorem_names\": [\"{THEOREM}\"], \"permitted_axioms\": [{}]}}\n",
        axioms.join(", ")
    )
}

/// Classify comparator's output.
pub fn classify(exit: Option<i32>, output: &str) -> Verdict {
    let detail = output
        .lines()
        .filter(|l| l.contains("error") || l.contains("Illegal") || l.contains("mismatch"))
        .take(6)
        .collect::<Vec<_>>()
        .join("\n");
    match exit {
        Some(0) if !output.contains("error:") => Verdict::Proved,
        Some(124) | Some(137) => Verdict::Timeout,
        Some(2) => Verdict::CheckerError(detail),
        _ => {
            let reason = if let Some(at) = output.find("Illegal axiom detected: '") {
                let rest = &output[at + "Illegal axiom detected: '".len()..];
                Rejection::IllegalAxiom(rest.split('\'').next().unwrap_or("").to_string())
            } else if output.contains("does not match") || output.contains("do not match") {
                Rejection::StatementMismatch
            } else if let Some(label) = output.lines().find_map(|l| {
                l.strip_suffix(" kernel rejected the solution")
                    .map(str::to_string)
                    .or_else(|| {
                        l.strip_prefix("error: ")
                            .and_then(|r| r.split_once(" exited with "))
                            .map(|(label, _)| label.to_string())
                    })
            }) {
                Rejection::KernelRejected(label)
            } else if output.contains("Invalid JSON") || output.contains("Unknown export object") {
                Rejection::BadExport
            } else if output.contains("error: build failed")
                || output.contains("Some required targets logged failures")
                || output.contains(".lean:")
            {
                Rejection::BuildFailed
            } else {
                Rejection::Other
            };
            Verdict::Rejected { reason, detail }
        }
    }
}

/// Digest of every file under `dir`, by relative path. Ignores `.lake`.
fn tree_digest(dir: &Path) -> std::io::Result<String> {
    fn walk(root: &Path, dir: &Path, out: &mut Vec<(String, String)>) -> std::io::Result<()> {
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            if entry.file_name() == ".lake" {
                continue;
            }
            if entry.file_type()?.is_dir() {
                walk(root, &path, out)?;
            } else {
                let rel = path
                    .strip_prefix(root)
                    .unwrap_or(&path)
                    .display()
                    .to_string();
                out.push((rel, digest(&std::fs::read(&path)?)));
            }
        }
        Ok(())
    }
    let mut files = Vec::new();
    walk(dir, dir, &mut files)?;
    files.sort();
    let joined: String = files.iter().map(|(p, d)| format!("{p} {d}\n")).collect();
    Ok(digest(joined.as_bytes()))
}

/// How one comparator run is configured.
#[derive(Debug, Clone, Default)]
pub(crate) struct ComparatorOptions {
    /// `comparator.json`; `None` uses [`comparator_config`] for the profile.
    pub config: Option<String>,
    /// Extra arguments to `lake comparator`, such as `--paranoid`.
    pub args: Vec<String>,
}

/// What a comparator run printed and how it ended.
#[derive(Debug, Clone)]
pub(crate) struct ComparatorRun {
    pub output: String,
    pub verdict: Verdict,
}

impl LeanChecker {
    /// Write a challenge/solution Lake project into `root`: the semantics
    /// library, `Challenge.lean`, `Solution.lean` and `comparator.json`.
    pub(crate) fn write_project(
        &self,
        root: &Path,
        challenge: &str,
        solution: &str,
        config: &str,
    ) -> std::io::Result<()> {
        copy_dir(
            &self.formal_dir.join("FissionFormal"),
            &root.join("FissionFormal"),
        )?;
        std::fs::copy(
            self.formal_dir.join("FissionFormal.lean"),
            root.join("FissionFormal.lean"),
        )?;
        std::fs::write(root.join("lean-toolchain"), format!("{LEAN_TOOLCHAIN}\n"))?;
        std::fs::write(
            root.join("lakefile.toml"),
            "name = \"fission_obligation\"\ndefaultTargets = [\"FissionFormal\"]\n\n\
             [[lean_lib]]\nname = \"FissionFormal\"\n\n\
             [[lean_lib]]\nname = \"Challenge\"\n\n\
             [[lean_lib]]\nname = \"Solution\"\n",
        )?;
        std::fs::write(
            root.join("lake-manifest.json"),
            "{\"version\": \"1.3.0\",\n \"packagesDir\": \".lake/packages\",\n \"packages\": [],\n \"name\": \"fission_obligation\",\n \"lakeDir\": \".lake\",\n \"fixedToolchain\": false}\n",
        )?;
        std::fs::write(root.join("Challenge.lean"), challenge)?;
        std::fs::write(root.join("Solution.lean"), solution)?;
        std::fs::write(root.join("comparator.json"), config)?;
        Ok(())
    }

    /// Check `solution` against the challenge `obligation` states, under
    /// `manifest`'s profile. The manifest must describe this obligation.
    pub fn check(
        &self,
        obligation: &ProofObligation,
        manifest: &ProofManifest,
        solution: &str,
    ) -> Verdict {
        match self.run_comparator(
            obligation,
            manifest,
            solution,
            &ComparatorOptions::default(),
        ) {
            Ok(run) => run.verdict,
            Err(verdict) => verdict,
        }
    }

    /// The shared body of every check: the manifest test, the tool test, a
    /// throwaway project, and one `lake comparator` run in it. `Err` is a
    /// verdict reached before comparator ran.
    pub(crate) fn run_comparator(
        &self,
        obligation: &ProofObligation,
        manifest: &ProofManifest,
        solution: &str,
        options: &ComparatorOptions,
    ) -> Result<ComparatorRun, Verdict> {
        let challenge = export_challenge(obligation).map_err(Verdict::Unsupported)?;
        if manifest.statement_digest != challenge.statement_digest
            || manifest.artifact_digest != obligation.artifact_digest
            || manifest.semantics_version != SEMANTICS_VERSION
            || manifest.toolchain != LEAN_TOOLCHAIN
        {
            return Err(Verdict::Stale);
        }
        for tool in ["bwrap", "timeout"] {
            if Command::new(tool).arg("--version").output().is_err() {
                return Err(Verdict::ToolMissing(tool.to_string()));
            }
        }
        if !self.lake.exists() && Command::new(&self.lake).arg("--version").output().is_err() {
            return Err(Verdict::ToolMissing(self.lake.display().to_string()));
        }
        let work =
            fission_util::tempdir::tempdir().map_err(|e| Verdict::CheckerError(e.to_string()))?;
        let root = work.path();
        let config = options
            .config
            .clone()
            .unwrap_or_else(|| comparator_config(manifest.profile));
        let setup = self.write_project(root, &challenge.source, solution, &config);
        setup.map_err(|e| Verdict::CheckerError(e.to_string()))?;
        let before = tree_digest(root).map_err(|e| Verdict::CheckerError(e.to_string()))?;
        // `timeout` kills the whole process group of the comparator run.
        let out = Command::new("timeout")
            .arg("--kill-after=5")
            .arg(format!("{}", self.timeout.as_secs().max(1)))
            .arg(&self.lake)
            .arg("comparator")
            .args(&options.args)
            .current_dir(root)
            .output()
            .map_err(|e| Verdict::CheckerError(e.to_string()))?;
        let output = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        // Only `.lake` is writable inside the sandbox; anything else that
        // changed means the trusted inputs were not what was judged.
        let after = tree_digest(root).map_err(|e| Verdict::CheckerError(e.to_string()))?;
        let verdict = if before != after {
            Verdict::CheckerError("the challenge project changed during the check".to_string())
        } else {
            classify(out.status.code(), &output)
        };
        Ok(ComparatorRun { output, verdict })
    }
}

pub mod replay;

#[cfg(test)]
mod tests;
