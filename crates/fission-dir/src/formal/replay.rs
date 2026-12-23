//! Independent replay of accepted proofs (research prototype, #1349).
//!
//! [`LeanChecker::check`] trusts one kernel: Lean's own, run by comparator.
//! This module asks comparator to replay the same export through kernels
//! implemented separately, and reports each one's answer. A
//! [`ReplayProfile`] names the kernels whose acceptance it requires;
//! [`Assurance::Established`] needs every one of them, plus comparator's own
//! statement and axiom checks. There is no vote: one rejection, crash or
//! missing kernel leaves the assurance unestablished, and none of those says
//! anything about whether the claim is false.
//!
//! # What independent kernels do and do not add
//!
//! They guard against a bug in Lean's kernel accepting a bad proof term.
//! They share everything before the export: the obligation generator, the
//! semantics library, the elaborator that produced the terms, `leanexport`
//! and comparator's statement comparison. A wrong statement checked by six
//! kernels is still wrong.
//!
//! # Which kernel is which
//!
//! comparator runs an external kernel as a command with the export file as
//! its argument, and treats exit status 0 as acceptance. A command that
//! ignores its input therefore "accepts" anything; the tests show it. So the
//! kernels here are a closed set ([`Kernel`]), each resolved to a binary in
//! the pinned toolchain, and each binary's digest is recorded in the report
//! and can be pinned by a [`ReplayPolicy`].

use super::{
    AxiomProfile, ComparatorOptions, LEAN_TOOLCHAIN, LeanChecker, ProofManifest, ProofObligation,
    SEMANTICS_VERSION, THEOREM, Verdict, digest, export_challenge,
};
use std::collections::BTreeMap;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

/// A kernel comparator can run over an export.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kernel {
    /// Lean's own kernel, as comparator always runs it.
    LeanDefault,
    /// Lean's kernel with its extra checks (`leanchecker-paranoid`).
    LeanParanoid,
    /// Lean's kernel reimplemented in Lean (Mario Carneiro).
    Lean4Lean,
    /// A kernel written in Rust from the type-checking specification
    /// (Chris Bailey).
    Nanoda,
    /// A kernel with a machine-checked soundness proof (Lean FRO), run in
    /// its `--verified` mode.
    ConLeche,
    /// con-leche ported to Rust; the same design, so not counted as
    /// independent of it.
    ConRon,
}

impl Kernel {
    pub const ALL: [Kernel; 6] = [
        Kernel::LeanDefault,
        Kernel::LeanParanoid,
        Kernel::Lean4Lean,
        Kernel::Nanoda,
        Kernel::ConLeche,
        Kernel::ConRon,
    ];

    /// How comparator names the kernel in its output.
    pub fn label(self) -> &'static str {
        match self {
            Kernel::LeanDefault => "Lean default",
            Kernel::LeanParanoid => "Lean paranoid",
            Kernel::Lean4Lean => "lean4lean",
            Kernel::Nanoda => "nanoda",
            Kernel::ConLeche => "con-leche",
            Kernel::ConRon => "con-ron",
        }
    }

    /// The files under the toolchain root that implement it. `bin/lean` is
    /// a 9 KB launcher; Lean's kernel is in `libleanshared.so`, so both are
    /// part of its identity. The other checkers are single binaries.
    pub fn files(self) -> &'static [&'static str] {
        match self {
            Kernel::LeanDefault => &["bin/lean", "lib/lean/libleanshared.so"],
            Kernel::LeanParanoid => &["bin/leanchecker-paranoid"],
            Kernel::Lean4Lean => &["bin/lean4lean"],
            Kernel::Nanoda => &["bin/nanoda_bin"],
            Kernel::ConLeche => &["bin/con-leche"],
            Kernel::ConRon => &["bin/con-ron"],
        }
    }

    /// The binary in the toolchain's `bin/` that implements it.
    pub fn binary(self) -> &'static str {
        match self {
            Kernel::LeanDefault => "lean",
            Kernel::LeanParanoid => "leanchecker-paranoid",
            Kernel::Lean4Lean => "lean4lean",
            Kernel::Nanoda => "nanoda_bin",
            Kernel::ConLeche => "con-leche",
            Kernel::ConRon => "con-ron",
        }
    }

    /// Kernels of one design share a family; independence is counted in
    /// families, not binaries.
    pub fn family(self) -> &'static str {
        match self {
            Kernel::LeanDefault | Kernel::LeanParanoid => "lean4",
            Kernel::Lean4Lean => "lean4lean",
            Kernel::Nanoda => "nanoda",
            Kernel::ConLeche | Kernel::ConRon => "con-leche",
        }
    }

    /// Whether comparator can run it as an `external_kernels` entry; the
    /// rest it runs only under `--paranoid`.
    fn external(self) -> bool {
        matches!(self, Kernel::Nanoda | Kernel::ConLeche | Kernel::ConRon)
    }
}

/// The kernels whose acceptance a verdict requires.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayProfile {
    pub name: &'static str,
    pub axioms: AxiomProfile,
    /// Always contains [`Kernel::LeanDefault`], which comparator runs
    /// anyway.
    pub required: Vec<Kernel>,
}

impl ReplayProfile {
    /// Lean's kernel only: what [`LeanChecker::check`] establishes.
    pub fn lean() -> Self {
        Self {
            name: "lean",
            axioms: AxiomProfile::Strict,
            required: vec![Kernel::LeanDefault],
        }
    }

    /// Lean's kernel and nanoda: two independently implemented kernels.
    pub fn independent() -> Self {
        Self {
            name: "independent",
            axioms: AxiomProfile::Strict,
            required: vec![Kernel::LeanDefault, Kernel::Nanoda],
        }
    }

    /// Every kernel bundled with the toolchain (`lake comparator --paranoid`).
    pub fn paranoid() -> Self {
        Self {
            name: "paranoid",
            axioms: AxiomProfile::Strict,
            required: Kernel::ALL.to_vec(),
        }
    }

    /// Number of distinct kernel designs the profile requires.
    pub fn families(&self) -> usize {
        let mut families: Vec<&str> = self.required.iter().map(|k| k.family()).collect();
        families.sort_unstable();
        families.dedup();
        families.len()
    }

    fn uses_paranoid(&self) -> bool {
        self.required
            .iter()
            .any(|k| !k.external() && *k != Kernel::LeanDefault)
    }
}

/// A checker as found, by content: its main binary, and the SHA-256 over
/// every file of [`Kernel::files`] (each file's own digest, in order).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BinaryIdentity {
    pub path: PathBuf,
    pub sha256: String,
}

/// SHA-256 of a file, remembered by path, size and modification time:
/// `libleanshared.so` is 238 MB, and every replay asks.
fn file_digest(path: &Path) -> std::io::Result<String> {
    use std::sync::{Mutex, OnceLock};
    type Key = (PathBuf, u64, Option<std::time::SystemTime>);
    static MEMO: OnceLock<Mutex<BTreeMap<Key, String>>> = OnceLock::new();
    let meta = std::fs::metadata(path)?;
    let key = (path.to_path_buf(), meta.len(), meta.modified().ok());
    let memo = MEMO.get_or_init(|| Mutex::new(BTreeMap::new()));
    if let Some(found) = memo.lock().unwrap_or_else(|e| e.into_inner()).get(&key) {
        return Ok(found.clone());
    }
    let computed = {
        use std::io::Read as _;
        let mut file = std::fs::File::open(path)?;
        let mut hasher = fission_util::sha256::Sha256::new();
        let mut buf = [0u8; 32 * 1024];
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        fission_util::hex::to_hex(&hasher.finalize())
    };
    memo.lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(key, computed.clone());
    Ok(computed)
}

/// The pinned toolchain's checkers, by kernel.
pub fn kernel_identities(sysroot: &Path) -> std::io::Result<BTreeMap<Kernel, BinaryIdentity>> {
    Kernel::ALL
        .iter()
        .map(|&kernel| {
            let mut parts = String::new();
            for file in kernel.files() {
                parts.push_str(&format!("{file} {}\n", file_digest(&sysroot.join(file))?));
            }
            let path = sysroot.join("bin").join(kernel.binary());
            Ok((
                kernel,
                BinaryIdentity {
                    path,
                    sha256: digest(parts.as_bytes()),
                },
            ))
        })
        .collect()
}

/// What to require, and optionally which binaries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayPolicy {
    pub profile: ReplayProfile,
    /// Expected SHA-256 of each kernel's binary. A kernel listed here whose
    /// binary differs stops the replay before anything runs.
    pub pins: BTreeMap<Kernel, String>,
}

/// One kernel's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KernelOutcome {
    Accepted,
    /// It ran and refused the export (non-zero exit below 128).
    Rejected {
        status: Option<i32>,
    },
    /// It was killed by a signal (exit status 128 or above).
    Crashed {
        status: i32,
    },
    /// comparator never started it: an earlier stage failed, or it was not
    /// configured.
    NotRun,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelResult {
    pub kernel: Kernel,
    pub outcome: KernelOutcome,
}

/// Whether the profile's assurance holds for this proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Assurance {
    Established,
    /// Why not. Never a statement about the claim itself.
    NotEstablished(String),
}

/// What one replay found. Only [`LeanChecker::replay`] makes one: the
/// assurance and the key are private, so a report cannot be assembled or
/// edited to claim an assurance for a replay that did not happen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayReport {
    pub profile: ReplayProfile,
    /// comparator's own verdict (statement, axioms, every kernel it ran).
    pub verdict: Verdict,
    /// One entry per required kernel, in [`Kernel::ALL`] order, and one per
    /// other kernel comparator reported running.
    pub kernels: Vec<KernelResult>,
    pub identities: BTreeMap<Kernel, BinaryIdentity>,
    pub elapsed: Duration,
    assurance: Assurance,
    /// What this replay checked: the claim, the input judged, the policy's
    /// profile and the binaries that ran. `None` when the replay stopped
    /// before the binaries were identified.
    key: Option<ReplayKey>,
}

impl ReplayReport {
    pub fn assurance(&self) -> &Assurance {
        &self.assurance
    }

    /// The identity of what was replayed; [`ReplayCache::store`] files the
    /// report under it.
    pub fn key(&self) -> Option<&ReplayKey> {
        self.key.as_ref()
    }
}

/// Per-kernel outcomes from comparator's output. Its lines are
/// `Running <label> kernel on solution`, then `<label> kernel accepts the
/// solution` or `<label> kernel rejected the solution`, with `error: <label>
/// exited with <n>` for an external kernel's exit status.
pub fn parse_kernel_outcomes(output: &str) -> BTreeMap<Kernel, KernelOutcome> {
    let mut outcomes = BTreeMap::new();
    for kernel in Kernel::ALL {
        let label = kernel.label();
        if !output.contains(&format!("Running {label} kernel on solution")) {
            continue;
        }
        let outcome = if output.contains(&format!("{label} kernel accepts the solution")) {
            KernelOutcome::Accepted
        } else {
            let status = output
                .lines()
                .find_map(|l| l.strip_prefix(&format!("error: {label} exited with ")))
                .and_then(|s| s.trim().parse::<i32>().ok());
            match status {
                Some(s) if s >= 128 => KernelOutcome::Crashed { status: s },
                status => KernelOutcome::Rejected { status },
            }
        };
        outcomes.insert(kernel, outcome);
    }
    outcomes
}

/// The assurance a profile gets from comparator's verdict and the kernels'
/// outcomes. Exposed so the policy can be tested without running Lean.
pub fn decide(
    profile: &ReplayProfile,
    verdict: &Verdict,
    outcomes: &BTreeMap<Kernel, KernelOutcome>,
) -> Assurance {
    if *verdict != Verdict::Proved {
        return Assurance::NotEstablished(format!("comparator: {verdict:?}"));
    }
    for kernel in &profile.required {
        match outcomes.get(kernel).unwrap_or(&KernelOutcome::NotRun) {
            KernelOutcome::Accepted => {}
            other => {
                return Assurance::NotEstablished(format!(
                    "required kernel {} {other:?}",
                    kernel.label()
                ));
            }
        }
    }
    // comparator fails the run if any kernel it ran rejects; this is the
    // same rule restated, for an output that says otherwise.
    if let Some((kernel, outcome)) = outcomes
        .iter()
        .find(|(_, o)| !matches!(o, KernelOutcome::Accepted))
    {
        return Assurance::NotEstablished(format!(
            "kernel {} {outcome:?} although comparator accepted",
            kernel.label()
        ));
    }
    Assurance::Established
}

/// The `comparator.json` for a profile. Kernels comparator can run as
/// external commands are named by absolute path in the toolchain.
pub fn replay_config(profile: &ReplayProfile, sysroot: &Path) -> String {
    let axioms: Vec<String> = profile
        .axioms
        .permitted_axioms()
        .iter()
        .map(|a| format!("\"{a}\""))
        .collect();
    let external: Vec<String> = if profile.uses_paranoid() {
        Vec::new()
    } else {
        profile
            .required
            .iter()
            .filter(|k| k.external())
            .map(|k| {
                format!(
                    "\"{}\": [\"{}\"]",
                    k.label(),
                    sysroot.join("bin").join(k.binary()).display()
                )
            })
            .collect()
    };
    format!(
        "{{\"challenge_module\": \"Challenge\", \"solution_module\": \"Solution\", \
         \"theorem_names\": [\"{THEOREM}\"], \"permitted_axioms\": [{}], \
         \"external_kernels\": {{{}}}}}\n",
        axioms.join(", "),
        external.join(", ")
    )
}

impl LeanChecker {
    /// The toolchain's root, as Lake resolves it for the semantics project.
    pub fn sysroot(&self) -> Result<PathBuf, Verdict> {
        let out = Command::new(&self.lake)
            .args(["env", "printenv", "LEAN_SYSROOT"])
            .current_dir(&self.formal_dir)
            .output()
            .map_err(|e| Verdict::ToolMissing(format!("{}: {e}", self.lake.display())))?;
        let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !out.status.success() || text.is_empty() {
            return Err(Verdict::ToolMissing("LEAN_SYSROOT".to_string()));
        }
        Ok(PathBuf::from(text))
    }

    /// Replay `solution` under `policy`. `solution_export`, when given, is
    /// judged instead of building `solution` (comparator's
    /// `--solution-from-export`); the challenge is always built here. The
    /// export is copied first, and the copy that comparator reads is the one
    /// whose digest goes into the report's key.
    pub fn replay(
        &self,
        obligation: &ProofObligation,
        manifest: &ProofManifest,
        solution: &str,
        policy: &ReplayPolicy,
        solution_export: Option<&Path>,
    ) -> ReplayReport {
        let started = Instant::now();
        let report = |verdict: Verdict,
                      kernels: Vec<KernelResult>,
                      identities: BTreeMap<Kernel, BinaryIdentity>,
                      assurance: Assurance,
                      key: Option<ReplayKey>| ReplayReport {
            profile: policy.profile.clone(),
            verdict,
            kernels,
            identities,
            elapsed: started.elapsed(),
            assurance,
            key,
        };
        let not_run = || -> Vec<KernelResult> {
            policy
                .profile
                .required
                .iter()
                .map(|&kernel| KernelResult {
                    kernel,
                    outcome: KernelOutcome::NotRun,
                })
                .collect()
        };
        if manifest.profile != policy.profile.axioms {
            let reason = "the manifest's axiom profile is not the policy's".to_string();
            return report(
                Verdict::Stale,
                not_run(),
                BTreeMap::new(),
                Assurance::NotEstablished(reason),
                None,
            );
        }
        let sysroot = match self.sysroot() {
            Ok(sysroot) => sysroot,
            Err(verdict) => {
                let reason = format!("{verdict:?}");
                return report(
                    verdict,
                    not_run(),
                    BTreeMap::new(),
                    Assurance::NotEstablished(reason),
                    None,
                );
            }
        };
        let identities = match kernel_identities(&sysroot) {
            Ok(identities) => identities,
            Err(e) => {
                let verdict = Verdict::ToolMissing(e.to_string());
                let reason = format!("{verdict:?}");
                return report(
                    verdict,
                    not_run(),
                    BTreeMap::new(),
                    Assurance::NotEstablished(reason),
                    None,
                );
            }
        };
        for (kernel, pin) in &policy.pins {
            if identities.get(kernel).map(|i| &i.sha256) != Some(pin) {
                let reason = format!("{} is not the pinned binary", kernel.label());
                return report(
                    Verdict::Stale,
                    not_run(),
                    identities,
                    Assurance::NotEstablished(reason),
                    None,
                );
            }
        }
        // What is judged: the solution's source, or a private copy of the
        // export, so that the bytes hashed are the bytes comparator reads.
        // Holds the copy until comparator has run.
        let mut _export_dir = None;
        let (input, export_copy) = match solution_export {
            None => (ReplayInput::source(solution), None),
            Some(export) => {
                let copied = (|| -> std::io::Result<_> {
                    let dir = fission_util::tempdir::tempdir()?;
                    let path = dir.path().join("solution.ndjson");
                    std::fs::copy(export, &path)?;
                    let input = ReplayInput::export_file(&path)?;
                    Ok((input, dir, path))
                })();
                match copied {
                    Ok((input, dir, path)) => {
                        _export_dir = Some(dir);
                        (input, Some(path))
                    }
                    Err(e) => {
                        let verdict = Verdict::CheckerError(format!("reading the export: {e}"));
                        let reason = format!("{verdict:?}");
                        return report(
                            verdict,
                            not_run(),
                            identities,
                            Assurance::NotEstablished(reason),
                            None,
                        );
                    }
                }
            }
        };
        let key = ReplayKey::new(obligation, &input, &policy.profile, &identities);
        let mut args = Vec::new();
        if policy.profile.uses_paranoid() {
            args.push("--paranoid".to_string());
        }
        if let Some(export) = &export_copy {
            args.push(format!("--solution-from-export={}", export.display()));
        }
        let options = ComparatorOptions {
            config: Some(replay_config(&policy.profile, &sysroot)),
            args,
        };
        let (verdict, outcomes) =
            match self.run_comparator(obligation, manifest, solution, &options) {
                Ok(run) => {
                    let outcomes = parse_kernel_outcomes(&run.output);
                    (run.verdict, outcomes)
                }
                Err(verdict) => (verdict, BTreeMap::new()),
            };
        let assurance = decide(&policy.profile, &verdict, &outcomes);
        let mut kernels: Vec<KernelResult> = Kernel::ALL
            .iter()
            .filter(|k| policy.profile.required.contains(k) || outcomes.contains_key(k))
            .map(|&kernel| KernelResult {
                kernel,
                outcome: outcomes
                    .get(&kernel)
                    .cloned()
                    .unwrap_or(KernelOutcome::NotRun),
            })
            .collect();
        kernels.sort_by_key(|r| r.kernel);
        report(verdict, kernels, identities, assurance, key)
    }
}

// ---------------------------------------------------------------------------
// Cache
// ---------------------------------------------------------------------------

/// Format tag of a cache record.
pub const RECORD_FORMAT: &str = "fission-replay-record/1";

/// What a replay judged.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ReplayInput {
    /// A solution's source, built in comparator's sandbox.
    Source { solution_digest: String },
    /// An export judged in place of a build.
    Export { export_digest: String },
}

impl ReplayInput {
    pub fn source(solution: &str) -> Self {
        ReplayInput::Source {
            solution_digest: digest(solution.as_bytes()),
        }
    }

    pub fn export(bytes: &[u8]) -> Self {
        ReplayInput::Export {
            export_digest: digest(bytes),
        }
    }

    /// Identify an export file using fixed-size reads.
    pub fn export_file(path: &Path) -> std::io::Result<Self> {
        let mut file = std::fs::File::open(path)?;
        let mut hash = fission_util::sha256::Sha256::new();
        let mut buffer = [0; 32 * 1024];
        loop {
            let count = file.read(&mut buffer)?;
            if count == 0 {
                return Ok(Self::Export {
                    export_digest: super::hex(&hash.finalize()),
                });
            }
            hash.update(&buffer[..count]);
        }
    }

    fn line(&self) -> String {
        match self {
            ReplayInput::Source { solution_digest } => format!("solution {solution_digest}"),
            ReplayInput::Export { export_digest } => format!("export {export_digest}"),
        }
    }
}

/// Everything an established replay depends on. Its digest is the cache
/// key, so a change to any field is a miss.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayKey {
    pub statement_digest: String,
    pub artifact_digest: String,
    pub input: ReplayInput,
    pub semantics_version: String,
    pub toolchain: String,
    pub axioms: Vec<String>,
    pub profile: String,
    /// `(kernel label, binary digest)` for every required kernel.
    pub kernels: Vec<(String, String)>,
}

impl ReplayKey {
    pub fn new(
        obligation: &ProofObligation,
        input: &ReplayInput,
        profile: &ReplayProfile,
        identities: &BTreeMap<Kernel, BinaryIdentity>,
    ) -> Option<Self> {
        let challenge = export_challenge(obligation).ok()?;
        let mut kernels = Vec::new();
        for kernel in &profile.required {
            kernels.push((
                kernel.label().to_string(),
                identities.get(kernel)?.sha256.clone(),
            ));
        }
        Some(Self {
            statement_digest: challenge.statement_digest,
            artifact_digest: obligation.artifact_digest.clone(),
            input: input.clone(),
            semantics_version: SEMANTICS_VERSION.to_string(),
            toolchain: LEAN_TOOLCHAIN.to_string(),
            axioms: profile
                .axioms
                .permitted_axioms()
                .iter()
                .map(|a| a.to_string())
                .collect(),
            profile: profile.name.to_string(),
            kernels,
        })
    }

    /// The record body without its key line, one field per line.
    fn body(&self) -> String {
        let mut body = format!(
            "{RECORD_FORMAT}\nstatement {}\nartifact {}\n{}\nsemantics {}\ntoolchain {}\naxioms {}\nprofile {}\n",
            self.statement_digest,
            self.artifact_digest,
            self.input.line(),
            self.semantics_version,
            self.toolchain,
            self.axioms.join(","),
            self.profile
        );
        for (label, sha) in &self.kernels {
            body.push_str(&format!("kernel {label} {sha}\n"));
        }
        body
    }

    pub fn digest(&self) -> String {
        digest(self.body().as_bytes())
    }
}

/// Why a stored record was not used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheMiss {
    /// No record for this key.
    Absent,
    /// A record is filed under this key but does not hash to it, or is not
    /// a record: it was edited, or written by something else.
    Corrupt,
}

/// A directory of established replays, by key digest. Only established
/// replays are stored, and a hit is an exact key match, so a record made
/// under a weaker profile or older binaries never answers a stronger
/// request. The cache is as trustworthy as the directory: a record that
/// hashes correctly is believed. [`LeanChecker::replay`] ignores it.
#[derive(Debug, Clone)]
pub struct ReplayCache {
    pub dir: PathBuf,
}

impl ReplayCache {
    /// File an established report under the key of the replay that made
    /// it. A report that was not established, or that has no key, is not
    /// stored.
    pub fn store(&self, report: &ReplayReport) -> std::io::Result<bool> {
        let (Assurance::Established, Some(key)) = (&report.assurance, &report.key) else {
            return Ok(false);
        };
        std::fs::create_dir_all(&self.dir)?;
        let record = format!("{}established\n", key.body());
        std::fs::write(self.dir.join(key.digest()), record)?;
        Ok(true)
    }

    pub fn lookup(&self, key: &ReplayKey) -> Result<(), CacheMiss> {
        let wanted = key.digest();
        let Ok(text) = std::fs::read_to_string(self.dir.join(&wanted)) else {
            return Err(CacheMiss::Absent);
        };
        let Some(body) = text.strip_suffix("established\n") else {
            return Err(CacheMiss::Corrupt);
        };
        if digest(body.as_bytes()) != wanted || body != key.body() {
            return Err(CacheMiss::Corrupt);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
