//! Tests for independent replay. Those without Lean check the policy, the
//! output parser, the comparator configuration and the cache; those marked
//! `#[ignore = "needs Lean ..."]` run the toolchain's kernels.

use super::*;
use crate::formal::tests::{
    Rng, optimizer_rewrites, rejection, require_lean, shift_is_multiply, verdict_of,
};
use crate::formal::{ComparatorOptions, Prover, Rejection, export_challenge, solution_with_proof};
use std::collections::BTreeSet;

#[test]
fn hashing_an_export_file_matches_hashing_its_bytes() {
    let dir = fission_util::tempdir::tempdir().unwrap();
    let path = dir.path().join("solution.ndjson");
    let mut bytes = vec![b' '; 80 * 1024 + 3];
    for end in [b'\n', b'}'] {
        *bytes.last_mut().unwrap() = end;
        std::fs::write(&path, &bytes).unwrap();
        assert_eq!(
            ReplayInput::export_file(&path).unwrap(),
            ReplayInput::export(&bytes)
        );
    }
}

/// The tail of a real `lake comparator --paranoid` run that accepted.
const PARANOID_ACCEPTS: &str = "\
Running Lean paranoid kernel on solution
Lean paranoid kernel accepts the solution
Running lean4lean kernel on solution
checked 1412 declarations
lean4lean kernel accepts the solution
Running nanoda kernel on solution
nanoda kernel accepts the solution
Running con-leche kernel on solution
con-leche: accepted 1411 declarations (--verified)
con-leche kernel accepts the solution
Running con-ron kernel on solution
con-ron: accepted 1411 declarations (--verified)
con-ron kernel accepts the solution
Running Lean default kernel on solution
Lean default kernel accepts the solution
Your solution is okay!
";

fn accepted_by(kernels: &[Kernel]) -> BTreeMap<Kernel, KernelOutcome> {
    kernels
        .iter()
        .map(|&k| (k, KernelOutcome::Accepted))
        .collect()
}

#[test]
fn comparator_output_is_attributed_to_each_kernel() {
    assert_eq!(
        parse_kernel_outcomes(PARANOID_ACCEPTS),
        accepted_by(&Kernel::ALL)
    );
    // An external kernel that exits 1, then one killed by SIGSEGV, as
    // comparator reports them.
    let rejected = "Running nanoda kernel on solution\nnanoda kernel rejected the solution\n\
                    Running Lean default kernel on solution\nerror: nanoda exited with 1\n\
                    Lean default kernel accepts the solution\n";
    let outcomes = parse_kernel_outcomes(rejected);
    assert_eq!(
        outcomes[&Kernel::Nanoda],
        KernelOutcome::Rejected { status: Some(1) }
    );
    assert_eq!(outcomes[&Kernel::LeanDefault], KernelOutcome::Accepted);
    let crashed = rejected.replace("exited with 1", "exited with 139");
    assert_eq!(
        parse_kernel_outcomes(&crashed)[&Kernel::Nanoda],
        KernelOutcome::Crashed { status: 139 }
    );
    // Nothing ran: a statement mismatch stops comparator first.
    assert!(
        parse_kernel_outcomes("error: Const does not match between challenge and target 'x'\n")
            .is_empty()
    );
}

#[test]
fn assurance_needs_every_required_kernel_and_never_votes() {
    let independent = ReplayProfile::independent();
    let both = accepted_by(&[Kernel::LeanDefault, Kernel::Nanoda]);
    assert_eq!(
        decide(&independent, &Verdict::Proved, &both),
        Assurance::Established
    );

    // A required kernel that did not run.
    let lean_only = accepted_by(&[Kernel::LeanDefault]);
    assert!(matches!(
        decide(&independent, &Verdict::Proved, &lean_only),
        Assurance::NotEstablished(reason) if reason.contains("nanoda NotRun")
    ));
    // Disagreement: five accept, one rejects. No majority.
    let mut disagree = accepted_by(&Kernel::ALL);
    disagree.insert(Kernel::ConRon, KernelOutcome::Rejected { status: Some(1) });
    assert!(matches!(
        decide(&ReplayProfile::paranoid(), &Verdict::Proved, &disagree),
        Assurance::NotEstablished(_)
    ));
    // A kernel the profile does not require still counts if it ran and
    // failed.
    let mut extra = both.clone();
    extra.insert(Kernel::ConLeche, KernelOutcome::Crashed { status: 134 });
    assert!(matches!(
        decide(&independent, &Verdict::Proved, &extra),
        Assurance::NotEstablished(_)
    ));
    // comparator's own rejection wins over any kernel.
    let rejected = Verdict::Rejected {
        reason: Rejection::IllegalAxiom("sorryAx".into()),
        detail: String::new(),
    };
    assert!(matches!(
        decide(&ReplayProfile::lean(), &rejected, &lean_only),
        Assurance::NotEstablished(_)
    ));
    assert!(matches!(
        decide(&ReplayProfile::lean(), &Verdict::Timeout, &BTreeMap::new()),
        Assurance::NotEstablished(_)
    ));
}

#[test]
fn profiles_count_designs_not_binaries() {
    assert_eq!(ReplayProfile::lean().families(), 1);
    assert_eq!(ReplayProfile::independent().families(), 2);
    // Six binaries, four designs: Lean's kernel (default and paranoid),
    // lean4lean, nanoda, and con-leche with its port con-ron.
    assert_eq!(ReplayProfile::paranoid().families(), 4);
    let families: BTreeSet<&str> = Kernel::ALL.iter().map(|k| k.family()).collect();
    assert_eq!(families.len(), 4);
}

#[test]
fn the_configuration_names_kernels_by_toolchain_path() {
    let sysroot = Path::new("/opt/lean");
    assert_eq!(
        replay_config(&ReplayProfile::independent(), sysroot),
        "{\"challenge_module\": \"Challenge\", \"solution_module\": \"Solution\", \
         \"theorem_names\": [\"Fission.Obligation.obligation\"], \
         \"permitted_axioms\": [\"propext\", \"Quot.sound\", \"Classical.choice\"], \
         \"external_kernels\": {\"nanoda\": [\"/opt/lean/bin/nanoda_bin\"]}}\n"
    );
    assert!(replay_config(&ReplayProfile::lean(), sysroot).contains("\"external_kernels\": {}"));
    // Under `--paranoid` comparator runs every bundled kernel itself.
    assert!(ReplayProfile::paranoid().uses_paranoid());
    assert!(!ReplayProfile::independent().uses_paranoid());
    assert!(
        replay_config(&ReplayProfile::paranoid(), sysroot).contains("\"external_kernels\": {}")
    );
}

fn identities() -> BTreeMap<Kernel, BinaryIdentity> {
    Kernel::ALL
        .iter()
        .map(|&k| {
            (
                k,
                BinaryIdentity {
                    path: PathBuf::from(k.binary()),
                    sha256: digest(k.binary().as_bytes()),
                },
            )
        })
        .collect()
}

/// A report as [`LeanChecker::replay`] would make it; only this module can
/// build one.
fn report(profile: ReplayProfile, assurance: Assurance, key: Option<ReplayKey>) -> ReplayReport {
    ReplayReport {
        profile,
        verdict: Verdict::Proved,
        kernels: Vec::new(),
        identities: identities(),
        elapsed: Duration::ZERO,
        assurance,
        key,
    }
}

#[test]
fn the_cache_answers_only_the_exact_claim_profile_and_binaries() {
    let dir = fission_util::tempdir::tempdir().unwrap();
    let cache = ReplayCache {
        dir: dir.path().join("replays"),
    };
    let obligation = shift_is_multiply();
    let challenge = export_challenge(&obligation).unwrap();
    let solution = Prover::Kernel.solve(&challenge);
    let source = ReplayInput::source(&solution);
    let ids = identities();
    let key = |obligation: &ProofObligation, input: &ReplayInput, profile: &ReplayProfile| {
        ReplayKey::new(obligation, input, profile, &ids).unwrap()
    };
    let lean_key = key(&obligation, &source, &ReplayProfile::lean());
    let independent_key = key(&obligation, &source, &ReplayProfile::independent());
    let established = |key: &ReplayKey| {
        report(
            ReplayProfile::lean(),
            Assurance::Established,
            Some(key.clone()),
        )
    };

    assert_eq!(cache.lookup(&lean_key), Err(CacheMiss::Absent));
    // A replay that did not establish its assurance is not stored, nor is
    // one that stopped before its binaries were identified.
    let failed = report(
        ReplayProfile::lean(),
        Assurance::NotEstablished("x".into()),
        Some(lean_key.clone()),
    );
    assert!(!cache.store(&failed).unwrap());
    let keyless = report(ReplayProfile::lean(), Assurance::Established, None);
    assert!(!cache.store(&keyless).unwrap());
    assert_eq!(cache.lookup(&lean_key), Err(CacheMiss::Absent));

    // The report is filed under its own key, and only there.
    assert!(cache.store(&established(&lean_key)).unwrap());
    assert_eq!(cache.lookup(&lean_key), Ok(()));
    let files: Vec<_> = std::fs::read_dir(&cache.dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(files, vec![lean_key.digest()]);

    // Negative controls at store time: the Lean-only replay of this claim
    // answers neither a stronger profile nor another claim, nor the same
    // claim judged from an export.
    let mut other_artifact = obligation.clone();
    other_artifact.artifact_digest = digest(b"another artifact");
    let mut other_solution = solution.clone();
    other_solution.push('\n');
    let mut rebuilt = ids.clone();
    rebuilt.get_mut(&Kernel::LeanDefault).unwrap().sha256 = digest(b"a rebuilt lean");
    for (what, other) in [
        ("stronger profile", independent_key.clone()),
        (
            "another claim",
            key(&other_artifact, &source, &ReplayProfile::lean()),
        ),
        (
            "another solution",
            key(
                &obligation,
                &ReplayInput::source(&other_solution),
                &ReplayProfile::lean(),
            ),
        ),
        (
            "an export instead of the source",
            key(
                &obligation,
                &ReplayInput::export(solution.as_bytes()),
                &ReplayProfile::lean(),
            ),
        ),
        (
            "rebuilt binaries",
            ReplayKey::new(&obligation, &source, &ReplayProfile::lean(), &rebuilt).unwrap(),
        ),
    ] {
        assert_ne!(other.digest(), lean_key.digest(), "{what}");
        assert_eq!(cache.lookup(&other), Err(CacheMiss::Absent), "{what}");
    }

    // Poisoning: a record filed under a key it does not hash to, and an
    // edited record.
    let independent_path = cache.dir.join(independent_key.digest());
    let lean_record = std::fs::read_to_string(cache.dir.join(lean_key.digest())).unwrap();
    std::fs::write(&independent_path, &lean_record).unwrap();
    assert_eq!(cache.lookup(&independent_key), Err(CacheMiss::Corrupt));
    std::fs::write(
        &independent_path,
        format!("{}established\n", independent_key.body())
            .replace("kernel nanoda", "kernel nanodb"),
    )
    .unwrap();
    assert_eq!(cache.lookup(&independent_key), Err(CacheMiss::Corrupt));
    std::fs::write(&independent_path, independent_key.body()).unwrap();
    assert_eq!(cache.lookup(&independent_key), Err(CacheMiss::Corrupt));
}

// ---------------------------------------------------------------------------
// With Lean
// ---------------------------------------------------------------------------

fn policy(profile: ReplayProfile) -> ReplayPolicy {
    ReplayPolicy {
        profile,
        pins: BTreeMap::new(),
    }
}

fn manifest_for(obligation: &ProofObligation) -> ProofManifest {
    let challenge = export_challenge(obligation).unwrap();
    ProofManifest::for_challenge(&challenge, obligation, AxiomProfile::Strict)
}

fn outcome_of(report: &ReplayReport, kernel: Kernel) -> KernelOutcome {
    report
        .kernels
        .iter()
        .find(|r| r.kernel == kernel)
        .map_or(KernelOutcome::NotRun, |r| r.outcome.clone())
}

/// The first rewrite of the optimizer corpus whose original matches.
fn real_rewrite(opcode: &str) -> (ProofObligation, String) {
    let (rewrites, _) = optimizer_rewrites();
    let (rewrite, obligation) = rewrites
        .into_iter()
        .find(|(r, _)| format!("{:?}<{}>", r.original.opcode, r.original.inputs[0].size) == opcode)
        .unwrap_or_else(|| panic!("no {opcode} rewrite"));
    let description = format!(
        "{:?} {:?} => {:?} {:?}",
        rewrite.original.opcode,
        rewrite.original.inputs,
        rewrite.rewritten.opcode,
        rewrite.rewritten.inputs
    );
    (obligation, description)
}

/// A solution the Lean profile accepts: the kernel prover's, or else
/// `bv_decide`'s when its preprocessing closes the goal without SAT.
fn accepted_solution(checker: &LeanChecker, obligation: &ProofObligation) -> (Prover, String) {
    let challenge = export_challenge(obligation).unwrap();
    for prover in [Prover::Kernel, Prover::NativeBitBlast] {
        let solution = prover.solve(&challenge);
        if verdict_of(checker, obligation, &solution) == Verdict::Proved {
            return (prover, solution);
        }
    }
    panic!("no prover is accepted for {}", obligation.description);
}

/// Fission's own rewrites, replayed by every kernel in the toolchain.
#[test]
#[ignore = "needs Lean 4.36 (formal/README.md)"]
fn real_rewrites_are_replayed_by_independent_kernels() {
    let checker = require_lean();
    let sysroot = checker.sysroot().unwrap();
    let ids = kernel_identities(&sysroot).unwrap();
    for (kernel, id) in &ids {
        eprintln!("{:<14} {} {}", kernel.label(), id.sha256, id.path.display());
    }
    for opcode in ["IntMult<4>", "IntSLess<8>", "IntLeft<2>"] {
        let (obligation, description) = real_rewrite(opcode);
        let (prover, solution) = accepted_solution(&checker, &obligation);
        eprintln!("{opcode}: proof by {}", prover.name());
        let manifest = manifest_for(&obligation);
        for profile in [
            ReplayProfile::lean(),
            ReplayProfile::independent(),
            ReplayProfile::paranoid(),
        ] {
            let required = profile.required.clone();
            let report = checker.replay(&obligation, &manifest, &solution, &policy(profile), None);
            eprintln!(
                "{opcode} {description}\n  {}: {:?} in {:.1}s",
                report.profile.name,
                report.assurance,
                report.elapsed.as_secs_f64()
            );
            assert_eq!(report.verdict, Verdict::Proved);
            assert_eq!(report.assurance, Assurance::Established);
            // The report names what was replayed: this claim, this source,
            // this profile and the binaries identified for the run.
            let expected = ReplayKey::new(
                &obligation,
                &ReplayInput::source(&solution),
                &report.profile,
                &report.identities,
            );
            assert_eq!(report.key(), expected.as_ref());
            for kernel in required {
                assert_eq!(outcome_of(&report, kernel), KernelOutcome::Accepted);
            }
        }
    }
}

/// What an untrusted solution, export, binary or cache entry can try
/// against the strict profiles.
#[test]
#[ignore = "needs Lean 4.36 (formal/README.md)"]
fn malicious_or_stale_inputs_never_establish_assurance() {
    let checker = require_lean();
    let (obligation, _) = real_rewrite("IntMult<4>");
    let challenge = export_challenge(&obligation).unwrap();
    let honest = Prover::Kernel.solve(&challenge);
    let manifest = manifest_for(&obligation);
    let independent = policy(ReplayProfile::independent());
    let paranoid = policy(ReplayProfile::paranoid());
    let not_established = |report: &ReplayReport, what: &str| {
        assert!(
            matches!(report.assurance, Assurance::NotEstablished(_)),
            "{what}: {report:?}"
        );
        eprintln!("{what}: {:?}", report.assurance);
    };

    // A changed theorem type, and the same name over a changed definition.
    let weaker = solution_with_proof(&challenge, "  intro x0\n  rfl\n").replacen(
        "lhs x0 = rhs x0",
        "lhs x0 = lhs x0",
        1,
    );
    let redefined = {
        let rhs_start = honest.find("def rhs").unwrap();
        let rhs_body = honest[rhs_start..].find(":=\n  ").unwrap() + rhs_start + 5;
        let rhs_end = honest[rhs_body..].find('\n').unwrap() + rhs_body;
        let lhs_start = honest.find("def lhs").unwrap();
        let lhs_body = honest[lhs_start..].find(":=\n  ").unwrap() + lhs_start + 5;
        let lhs_end = honest[lhs_body..].find('\n').unwrap() + lhs_body;
        let lhs_term = honest[lhs_body..lhs_end].to_string();
        format!("{}{}{}", &honest[..rhs_body], lhs_term, &honest[rhs_end..])
    };
    // A forbidden axiom two steps from the theorem.
    let hidden = honest
        .replacen(
            "theorem obligation",
            "axiom helper : True\n\ntheorem bridge : True := helper\n\ntheorem obligation",
            1,
        )
        .replacen("  intros\n", "  have _ := bridge\n  intros\n", 1);
    let cases = [
        ("changed theorem type", weaker, Rejection::StatementMismatch),
        (
            "changed definition",
            redefined,
            Rejection::StatementMismatch,
        ),
        (
            "transitive forbidden axiom",
            hidden,
            Rejection::IllegalAxiom("Fission.Obligation.helper".into()),
        ),
        (
            "sorry",
            challenge.source.clone(),
            Rejection::IllegalAxiom("sorryAx".into()),
        ),
    ];
    for (what, solution, expected) in cases {
        let report = checker.replay(&obligation, &manifest, &solution, &paranoid, None);
        assert_eq!(rejection(report.verdict.clone()), expected, "{what}");
        // Statement checks come first, so no kernel ran.
        assert!(
            report
                .kernels
                .iter()
                .all(|r| r.outcome == KernelOutcome::NotRun),
            "{what}: {:?}",
            report.kernels
        );
        not_established(&report, what);
    }

    // A proof of the same statement about another artifact.
    let mut other = obligation.clone();
    other.artifact_digest = digest(b"another artifact");
    let report = checker.replay(&other, &manifest, &honest, &independent, None);
    assert_eq!(report.verdict, Verdict::Stale);
    not_established(&report, "proof from another artifact");

    // A binary that is not the pinned one.
    let mut pinned = independent.clone();
    pinned
        .pins
        .insert(Kernel::Nanoda, digest(b"the nanoda we reviewed"));
    let report = checker.replay(&obligation, &manifest, &honest, &pinned, None);
    assert_eq!(report.verdict, Verdict::Stale);
    not_established(&report, "substituted kernel binary");
    // The real digests pass.
    let sysroot = checker.sysroot().unwrap();
    let ids = kernel_identities(&sysroot).unwrap();
    let mut pinned = independent.clone();
    pinned
        .pins
        .insert(Kernel::Nanoda, ids[&Kernel::Nanoda].sha256.clone());
    let report = checker.replay(&obligation, &manifest, &honest, &pinned, None);
    assert_eq!(report.assurance, Assurance::Established);

    // A truncated and a malformed export, judged in place of the build.
    let export = solution_export(&checker, &obligation, &honest);
    let bytes = std::fs::read(&export).unwrap();
    let dir = fission_util::tempdir::tempdir().unwrap();
    let truncated = dir.path().join("truncated.ndjson");
    std::fs::write(&truncated, &bytes[..bytes.len() / 2]).unwrap();
    let malformed = dir.path().join("malformed.ndjson");
    std::fs::write(
        &malformed,
        String::from_utf8_lossy(&bytes).replacen("\"forallE\"", "\"forallX\"", 1),
    )
    .unwrap();
    let report = checker.replay(&obligation, &manifest, &honest, &independent, Some(&export));
    assert_eq!(
        report.assurance,
        Assurance::Established,
        "the untampered export"
    );
    // An export replay is keyed by the export it judged, not the source.
    let key = report.key().expect("an established replay has a key");
    assert_eq!(key.input, ReplayInput::export(&bytes));
    assert_ne!(key.input, ReplayInput::source(&honest));
    for (what, path) in [
        ("truncated export", &truncated),
        ("malformed export", &malformed),
    ] {
        let report = checker.replay(&obligation, &manifest, &honest, &independent, Some(path));
        assert_eq!(
            rejection(report.verdict.clone()),
            Rejection::BadExport,
            "{what}"
        );
        not_established(&report, what);
    }

    // The kernels themselves misbehaving. comparator runs an external
    // kernel as a command and believes its exit status, which is why
    // `replay` builds the command from the closed `Kernel` set: a command
    // that reads nothing "accepts".
    let raw = |kernel_command: &str, timeout: Duration| {
        let checker = LeanChecker {
            timeout,
            ..checker.clone()
        };
        let config = format!(
            "{{\"challenge_module\": \"Challenge\", \"solution_module\": \"Solution\", \
             \"theorem_names\": [\"{THEOREM}\"], \
             \"permitted_axioms\": [\"propext\", \"Quot.sound\", \"Classical.choice\"], \
             \"external_kernels\": {{\"nanoda\": {kernel_command}}}}}"
        );
        let options = ComparatorOptions {
            config: Some(config),
            args: Vec::new(),
        };
        match checker.run_comparator(&obligation, &manifest, &honest, &options) {
            Ok(run) => {
                let outcomes = parse_kernel_outcomes(&run.output);
                let assurance = decide(&ReplayProfile::independent(), &run.verdict, &outcomes);
                (run.verdict, outcomes, assurance)
            }
            Err(verdict) => (
                verdict,
                BTreeMap::new(),
                Assurance::NotEstablished(String::new()),
            ),
        }
    };
    let (verdict, outcomes, assurance) = raw("[\"true\"]", checker.timeout);
    assert_eq!(verdict, Verdict::Proved);
    assert_eq!(outcomes[&Kernel::Nanoda], KernelOutcome::Accepted);
    assert_eq!(assurance, Assurance::Established);
    eprintln!(
        "a no-op command named as nanoda: comparator accepts (the reason kernels are a closed set)"
    );

    let (verdict, outcomes, assurance) = raw("[\"false\"]", checker.timeout);
    assert_eq!(outcomes[&Kernel::LeanDefault], KernelOutcome::Accepted);
    assert_eq!(
        outcomes[&Kernel::Nanoda],
        KernelOutcome::Rejected { status: Some(1) }
    );
    assert_eq!(
        rejection(verdict),
        Rejection::KernelRejected("nanoda".into())
    );
    assert!(matches!(assurance, Assurance::NotEstablished(_)));
    eprintln!("disagreement (Lean accepts, the other rejects): {assurance:?}");

    let (_, outcomes, assurance) = raw("[\"sh\", \"-c\", \"kill -SEGV $$\"]", checker.timeout);
    assert_eq!(
        outcomes[&Kernel::Nanoda],
        KernelOutcome::Crashed { status: 139 }
    );
    assert!(matches!(assurance, Assurance::NotEstablished(_)));
    eprintln!("crash: {assurance:?}");

    let started = Instant::now();
    let (verdict, _, assurance) = raw("[\"sh\", \"-c\", \"sleep 1000\"]", Duration::from_secs(30));
    assert_eq!(verdict, Verdict::Timeout);
    assert!(matches!(assurance, Assurance::NotEstablished(_)));
    assert!(started.elapsed() < Duration::from_secs(90));
    eprintln!("hung kernel: {verdict:?}");

    // A solution that tries to rewrite the challenge and the configuration
    // while it builds. The sandbox refuses the writes; the proof is still a
    // proof, and the run is judged on the files as written.
    let tamper = honest.replacen(
        "theorem obligation",
        "#eval show IO Unit from do\n  \
         for f in [\"Challenge.lean\", \"comparator.json\", \"../Challenge.lean\"] do\n    \
         try IO.FS.writeFile f \"tampered\" catch _ => pure ()\n\ntheorem obligation",
        1,
    );
    let report = checker.replay(&obligation, &manifest, &tamper, &independent, None);
    assert_eq!(report.verdict, Verdict::Proved, "{report:?}");
    eprintln!(
        "writes to the challenge from the solution's build: refused; the run is judged unchanged"
    );
}

/// Build `solution` outside comparator and export it as comparator would,
/// for the export fixtures and direct kernel timings. The solution here is
/// the honest one, so building it unsandboxed is acceptable in a test.
fn solution_export(checker: &LeanChecker, obligation: &ProofObligation, solution: &str) -> PathBuf {
    let challenge = export_challenge(obligation).unwrap();
    let dir = fission_util::tempdir::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    // Keep the directory: the export is used after this returns.
    std::mem::forget(dir);
    checker
        .write_project(&root, &challenge.source, solution, "{}")
        .unwrap();
    let build = Command::new(&checker.lake)
        .args(["build", "Solution"])
        .current_dir(&root)
        .output()
        .unwrap();
    assert!(
        build.status.success(),
        "{}",
        String::from_utf8_lossy(&build.stdout)
    );
    // The constants comparator exports: the theorem, the permitted axioms,
    // and the primitives the kernels give built-in meaning.
    let constants = [
        "Quot",
        "Quot.mk",
        "Quot.lift",
        "Quot.ind",
        THEOREM,
        "propext",
        "Quot.sound",
        "Classical.choice",
        "Nat.add",
        "Nat.sub",
        "Nat.mul",
        "Nat.pow",
        "Nat.gcd",
        "Nat.div",
        "Nat.mod",
        "Nat.beq",
        "Nat.ble",
        "Nat.land",
        "Nat.lor",
        "Nat.xor",
        "Nat.shiftLeft",
        "Nat.shiftRight",
        "String.ofList",
        "Char.ofNat",
        "List",
        "eagerReduce",
        "Nat",
        "String",
        "String.mk",
        "Char",
        "optParam",
        "autoParam",
        "semiOutParam",
        "outParam",
    ];
    let out = Command::new(&checker.lake)
        .args(["env", "leanexport", "Solution", "--"])
        .args(constants)
        .current_dir(&root)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let path = root.join("solution.ndjson");
    std::fs::write(&path, &out.stdout).unwrap();
    path
}

/// Run `command`, returning its exit status, wall time and peak resident
/// memory. The peak is `VmHWM` sampled every 2 ms until the process exits,
/// so it can undercount a spike shorter than that.
fn measured(command: &mut Command) -> (Option<i32>, f64, u64) {
    let started = Instant::now();
    let mut child = command
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let status_path = format!("/proc/{}/status", child.id());
    let mut peak_kb = 0;
    let status = loop {
        if let Ok(status) = std::fs::read_to_string(&status_path) {
            if let Some(kb) = status
                .lines()
                .find_map(|l| l.strip_prefix("VmHWM:"))
                .and_then(|v| v.trim().trim_end_matches(" kB").trim().parse::<u64>().ok())
            {
                peak_kb = peak_kb.max(kb);
            }
        }
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        std::thread::sleep(Duration::from_millis(2));
    };
    (status.code(), started.elapsed().as_secs_f64(), peak_kb)
}

fn quantiles(values: &mut [f64]) -> String {
    values.sort_by(f64::total_cmp);
    if values.is_empty() {
        return "n/a".into();
    }
    let at = |q: f64| values[((values.len() - 1) as f64 * q).round() as usize];
    format!(
        "p50 {:.2}s p90 {:.2}s max {:.2}s (n={})",
        at(0.5),
        at(0.9),
        at(1.0),
        values.len()
    )
}

/// Cost of each profile end to end, of each kernel on its own, and of a
/// cache hit, on an even sample of the optimizer corpus.
/// `FISSION_FORMAL_LIMIT` sets the sample size (default 24).
#[test]
#[ignore = "needs Lean 4.36 (formal/README.md); runs for minutes"]
fn replay_costs_on_the_optimizer_corpus() {
    let checker = require_lean();
    let sysroot = checker.sysroot().unwrap();
    let ids = kernel_identities(&sysroot).unwrap();
    let (rewrites, _) = optimizer_rewrites();
    let limit: usize = std::env::var("FISSION_FORMAL_LIMIT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(24)
        .clamp(1, rewrites.len());
    // Only rewrites the strict Lean profile accepts; replay is about proofs
    // that were accepted.
    let mut rng = Rng(0x1349);
    let candidates: Vec<&ProofObligation> = rewrites
        .iter()
        .filter(|(r, o)| crate::formal::tests::counterexample(r, o, &mut rng).is_none())
        .map(|(_, o)| o)
        .collect();
    let step = (candidates.len() / limit).max(1);
    let sample: Vec<&ProofObligation> = candidates.into_iter().step_by(step).take(limit).collect();

    let cache_dir = fission_util::tempdir::tempdir().unwrap();
    let cache = ReplayCache {
        dir: cache_dir.path().to_path_buf(),
    };
    for (kernel, identity) in &ids {
        eprintln!("FVI kernel {kernel:?} {}", identity.sha256);
    }
    let profiles = [
        ReplayProfile::lean(),
        ReplayProfile::independent(),
        ReplayProfile::paranoid(),
    ];
    let mut times: BTreeMap<&str, Vec<f64>> = BTreeMap::new();
    let mut counts: BTreeMap<&str, [usize; 2]> = BTreeMap::new();
    let mut kernel_seen: BTreeMap<(&str, Kernel), [usize; 2]> = BTreeMap::new();
    for obligation in &sample {
        let (_, solution) = accepted_solution(&checker, obligation);
        let manifest = manifest_for(obligation);
        for profile in &profiles {
            let report = checker.replay(
                obligation,
                &manifest,
                &solution,
                &policy(profile.clone()),
                None,
            );
            eprintln!(
                "FVI replay {} {} {:?}",
                profile.name, manifest.statement_digest, report.assurance
            );
            times
                .entry(profile.name)
                .or_default()
                .push(report.elapsed.as_secs_f64());
            let row = counts.entry(profile.name).or_default();
            row[usize::from(report.assurance != Assurance::Established)] += 1;
            for r in &report.kernels {
                let cell = kernel_seen.entry((profile.name, r.kernel)).or_default();
                cell[usize::from(r.outcome != KernelOutcome::Accepted)] += 1;
            }
            let key = ReplayKey::new(obligation, &ReplayInput::source(&solution), profile, &ids);
            assert_eq!(report.key(), key.as_ref());
            cache.store(&report).unwrap();
        }
    }
    eprintln!("sample: {} obligations", sample.len());
    for profile in &profiles {
        let [ok, not] = counts[profile.name];
        eprintln!(
            "profile {:<12} established {ok:>3}  not {not:>3}  latency {}",
            profile.name,
            quantiles(times.get_mut(profile.name).unwrap())
        );
    }
    for ((profile, kernel), [ok, bad]) in &kernel_seen {
        eprintln!(
            "  {profile:<12} {:<14} accepted {ok:>3}  other {bad:>3}",
            kernel.label()
        );
    }

    // Cache: a second pass over the same claims is all hits.
    let started = Instant::now();
    let mut hits = 0;
    let mut lookups = 0;
    for obligation in &sample {
        let challenge = export_challenge(obligation).unwrap();
        for solution in [
            Prover::Kernel.solve(&challenge),
            Prover::NativeBitBlast.solve(&challenge),
        ] {
            for profile in &profiles {
                let key =
                    ReplayKey::new(obligation, &ReplayInput::source(&solution), profile, &ids)
                        .unwrap();
                lookups += 1;
                hits += usize::from(cache.lookup(&key).is_ok());
            }
        }
    }
    eprintln!(
        "cache: {hits} hits of {lookups} lookups (half are for the solution not checked), {:.1} ms total",
        started.elapsed().as_secs_f64() * 1e3
    );
    assert_eq!(hits, sample.len() * profiles.len());

    // Each kernel alone on the same export, without comparator around it.
    let first = sample[0];
    let challenge = export_challenge(first).unwrap();
    let export = solution_export(&checker, first, &Prover::Kernel.solve(&challenge));
    let size = std::fs::metadata(&export).unwrap().len();
    let lines = std::fs::read_to_string(&export).unwrap().lines().count();
    eprintln!("export: {size} bytes, {lines} lines");
    let bin = |name: &str| sysroot.join("bin").join(name);
    let nanoda_config = export.with_extension("nanoda.json");
    std::fs::write(
        &nanoda_config,
        format!(
            "{{\"export_file_path\": \"{}\", \"permitted_axioms\": [\"propext\", \"Quot.sound\", \"Classical.choice\"], \
             \"unpermitted_axiom_hard_error\": false, \"nat_extension\": true, \"string_extension\": true}}",
            export.display()
        ),
    )
    .unwrap();
    let mut runs: Vec<(String, Command)> = Vec::new();
    let mut nanoda = Command::new(bin("nanoda_bin"));
    nanoda.arg(&nanoda_config);
    runs.push(("nanoda".into(), nanoda));
    for (name, mode) in [
        ("con-ron", "--verified"),
        ("con-ron", "--trusted"),
        ("con-leche", "--verified"),
        ("con-leche", "--trusted"),
    ] {
        let mut c = Command::new(bin(name));
        c.arg(mode).arg(&export);
        runs.push((format!("{name} {mode}"), c));
    }
    for (name, mut command) in runs {
        let mut secs = Vec::new();
        let mut peak = 0;
        let mut status = None;
        for _ in 0..3 {
            let (s, t, kb) = measured(&mut command);
            status = s;
            secs.push(t);
            peak = peak.max(kb);
        }
        secs.sort_by(f64::total_cmp);
        eprintln!(
            "kernel {name:<20} exit {status:?}  median {:.2}s  peak RSS {:.0} MiB",
            secs[1],
            peak as f64 / 1024.0
        );
        assert_eq!(status, Some(0), "{name}");
    }
    // Negative control for the direct runs: a corrupted export is refused.
    let corrupt = export.with_extension("corrupt.ndjson");
    let text = std::fs::read_to_string(&export).unwrap();
    std::fs::write(&corrupt, &text[..text.len() / 2]).unwrap();
    for name in ["con-ron", "con-leche"] {
        let (status, _, _) = measured(Command::new(bin(name)).arg(&corrupt));
        assert_ne!(status, Some(0), "{name} accepted a truncated export");
    }
    std::fs::write(
        &nanoda_config,
        format!(
            "{{\"export_file_path\": \"{}\", \"permitted_axioms\": [\"propext\", \"Quot.sound\", \"Classical.choice\"], \
             \"unpermitted_axiom_hard_error\": false, \"nat_extension\": true, \"string_extension\": true}}",
            corrupt.display()
        ),
    )
    .unwrap();
    let (status, _, _) = measured(Command::new(bin("nanoda_bin")).arg(&nanoda_config));
    assert_ne!(status, Some(0), "nanoda accepted a truncated export");
}

#[test]
fn an_identity_covers_every_file_of_the_kernel() {
    let dir = fission_util::tempdir::tempdir().unwrap();
    let root = dir.path();
    for kernel in Kernel::ALL {
        for file in kernel.files() {
            let path = root.join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, file.as_bytes()).unwrap();
        }
    }
    let before = kernel_identities(root).unwrap();
    // Lean's launcher is unchanged; its library is not.
    std::fs::write(root.join("lib/lean/libleanshared.so"), b"another kernel").unwrap();
    let after = kernel_identities(root).unwrap();
    assert_ne!(
        before[&Kernel::LeanDefault].sha256,
        after[&Kernel::LeanDefault].sha256
    );
    assert_eq!(before[&Kernel::Nanoda], after[&Kernel::Nanoda]);
    assert_eq!(
        after[&Kernel::LeanDefault].path,
        root.join("bin").join("lean")
    );
}
