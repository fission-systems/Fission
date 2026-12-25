use crate::ast::{Sort, SymExpr};
use crate::cnf::{parse_dimacs_cnf, sha256_hex, to_dimacs_cnf, Clause, Lit};
use crate::validate::{validate_query_with_nodes, ValidationError};
use std::collections::HashMap;
use std::fmt;

pub const ENCODING_VERSION: &str = "fission-pure-bv-aig-tseitin-v1";
pub const SOLVER_VERSION: &str = concat!("fission-solver-cdcl-", env!("CARGO_PKG_VERSION"));
pub const CHECKER_VERSION: &str = "fission-rup-drat-checker-v1";
pub const TCB_SCOPE_STATEMENT: &str = "An independently checked RUP/DRAT refutation proves unsatisfiability of the exported DIMACS CNF plus assumptions only; it does not verify binary lifting, bit-blasting/Tseitin encoding equivalence, or target ISA semantics.";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DratStep {
    Add(Vec<Lit>),
    Delete(Vec<Lit>),
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DratProof {
    pub steps: Vec<DratStep>,
    pub truncated: bool,
}

impl DratProof {
    /// Deterministic text DRAT serialization (`<lits...> 0` for additions, `d <lits...> 0` for deletions).
    pub fn to_drat_text(&self) -> String {
        use std::fmt::Write;
        let mut out = String::new();
        for step in &self.steps {
            let lits = match step {
                DratStep::Add(lits) => lits,
                DratStep::Delete(lits) => {
                    out.push_str("d ");
                    lits
                }
            };
            for lit in lits {
                let _ = write!(out, "{} ", lit.0);
            }
            out.push_str("0\n");
        }
        out
    }

    pub fn parse_drat_text(text: &str) -> Result<Vec<DratStep>, ProofCheckError> {
        let mut steps = Vec::new();
        for (line_idx, raw_line) in text.lines().enumerate() {
            let line_no = line_idx + 1;
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('c') {
                continue;
            }
            let mut tokens = line.split_whitespace().peekable();
            let is_delete = tokens.peek() == Some(&"d");
            if is_delete {
                tokens.next();
            }
            let mut lits = Vec::new();
            let mut terminated = false;
            for tok in tokens {
                if terminated {
                    return Err(ProofCheckError::InvalidDrat(format!(
                        "line {line_no}: unexpected token `{tok}` after clause terminator `0`"
                    )));
                }
                let val = tok.parse::<i32>().map_err(|e| {
                    ProofCheckError::InvalidDrat(format!(
                        "line {line_no}: invalid literal `{tok}`: {e}"
                    ))
                })?;
                if val == 0 {
                    terminated = true;
                } else {
                    lits.push(Lit(val));
                }
            }
            if !terminated {
                return Err(ProofCheckError::InvalidDrat(format!(
                    "line {line_no}: missing clause terminator `0`"
                )));
            }
            steps.push(if is_delete {
                DratStep::Delete(lits)
            } else {
                DratStep::Add(lits)
            });
        }
        Ok(steps)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProofCheckerLimits {
    pub max_steps: usize,
    pub max_propagations: usize,
}

impl Default for ProofCheckerLimits {
    fn default() -> Self {
        Self {
            max_steps: 200_000,
            max_propagations: 20_000_000,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProofCheckError {
    InvalidCnf(String),
    InvalidDrat(String),
    UnknownVariable {
        step: usize,
        lit: Lit,
        num_vars: u32,
    },
    UnknownAssumptionVariable {
        lit: Lit,
        num_vars: u32,
    },
    RupCheckFailed {
        step: usize,
        clause: Vec<Lit>,
    },
    MissingEmptyClause,
    ResourceLimitExceeded {
        kind: &'static str,
        limit: usize,
    },
}

impl fmt::Display for ProofCheckError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCnf(msg) => write!(f, "invalid DIMACS CNF: {msg}"),
            Self::InvalidDrat(msg) => write!(f, "invalid DRAT text: {msg}"),
            Self::UnknownVariable {
                step,
                lit,
                num_vars,
            } => write!(
                f,
                "DRAT step {step} references literal {} outside declared num_vars {num_vars}",
                lit.0
            ),
            Self::UnknownAssumptionVariable { lit, num_vars } => write!(
                f,
                "assumption literal {} outside declared num_vars {num_vars}",
                lit.0
            ),
            Self::RupCheckFailed { step, clause } => write!(
                f,
                "RUP verification failed at DRAT step {step} for clause {:?}",
                clause.iter().map(|l| l.0).collect::<Vec<_>>()
            ),
            Self::MissingEmptyClause => {
                write!(f, "DRAT proof did not derive the empty clause")
            }
            Self::ResourceLimitExceeded { kind, limit } => {
                write!(f, "proof checker {kind} limit exceeded ({limit})")
            }
        }
    }
}

impl std::error::Error for ProofCheckError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedRefutationReport {
    pub checker_version: &'static str,
    pub cnf_sha256: String,
    pub drat_sha256: String,
    pub num_vars: u32,
    pub input_clauses: usize,
    pub assumption_clauses: usize,
    pub verified_add_steps: usize,
    pub delete_steps: usize,
    pub propagations: usize,
}

/// Standalone, solver-independent RUP/DRAT proof checker for bounded CNF + assumptions.
pub fn verify_drat_rup_proof(
    dimacs_cnf: &str,
    assumptions: &[Lit],
    drat_text: &str,
    limits: ProofCheckerLimits,
) -> Result<CheckedRefutationReport, ProofCheckError> {
    let (num_vars, parsed_clauses) =
        parse_dimacs_cnf(dimacs_cnf).map_err(ProofCheckError::InvalidCnf)?;
    let steps = DratProof::parse_drat_text(drat_text)?;
    if steps.len() > limits.max_steps {
        return Err(ProofCheckError::ResourceLimitExceeded {
            kind: "steps",
            limit: limits.max_steps,
        });
    }

    let normalize_clause = |mut lits: Vec<Lit>| -> Vec<Lit> {
        lits.sort_by_key(|l| l.0);
        lits.dedup();
        lits
    };

    let mut active_clauses: Vec<Option<Vec<Lit>>> =
        Vec::with_capacity(parsed_clauses.len() + assumptions.len() + steps.len());
    let input_clauses = parsed_clauses.len();
    for clause in parsed_clauses {
        active_clauses.push(Some(normalize_clause(clause.0)));
    }
    for &lit in assumptions {
        let var = lit.var();
        if var == 0 || var > num_vars {
            return Err(ProofCheckError::UnknownAssumptionVariable { lit, num_vars });
        }
        active_clauses.push(Some(vec![lit]));
    }

    let mut assigns = vec![0_i8; num_vars as usize + 1];
    let mut propagations = 0usize;
    let mut verified_add_steps = 0usize;
    let mut delete_steps = 0usize;
    let mut derived_empty = false;

    for (step_idx, step) in steps.into_iter().enumerate() {
        match step {
            DratStep::Delete(raw_lits) => {
                for &lit in &raw_lits {
                    let var = lit.var();
                    if var == 0 || var > num_vars {
                        return Err(ProofCheckError::UnknownVariable {
                            step: step_idx,
                            lit,
                            num_vars,
                        });
                    }
                }
                let target = normalize_clause(raw_lits);
                if let Some(slot) = active_clauses
                    .iter_mut()
                    .rev()
                    .find(|entry| entry.as_ref() == Some(&target))
                {
                    *slot = None;
                }
                delete_steps += 1;
            }
            DratStep::Add(raw_lits) => {
                for &lit in &raw_lits {
                    let var = lit.var();
                    if var == 0 || var > num_vars {
                        return Err(ProofCheckError::UnknownVariable {
                            step: step_idx,
                            lit,
                            num_vars,
                        });
                    }
                }
                let lits = normalize_clause(raw_lits);
                if !check_clause_rup(
                    &active_clauses,
                    &lits,
                    &mut assigns,
                    &mut propagations,
                    limits.max_propagations,
                )? {
                    return Err(ProofCheckError::RupCheckFailed {
                        step: step_idx,
                        clause: lits,
                    });
                }
                verified_add_steps += 1;
                if lits.is_empty() {
                    derived_empty = true;
                    break;
                }
                active_clauses.push(Some(lits));
            }
        }
    }

    if !derived_empty {
        return Err(ProofCheckError::MissingEmptyClause);
    }

    Ok(CheckedRefutationReport {
        checker_version: CHECKER_VERSION,
        cnf_sha256: sha256_hex(dimacs_cnf.as_bytes()),
        drat_sha256: sha256_hex(drat_text.as_bytes()),
        num_vars,
        input_clauses,
        assumption_clauses: assumptions.len(),
        verified_add_steps,
        delete_steps,
        propagations,
    })
}

fn check_clause_rup(
    active_clauses: &[Option<Vec<Lit>>],
    lits: &[Lit],
    assigns: &mut [i8],
    propagations: &mut usize,
    max_propagations: usize,
) -> Result<bool, ProofCheckError> {
    let mut trail: Vec<u32> = Vec::with_capacity(lits.len() + 16);

    // Assume the negation of every literal in `lits`. If both `x` and `!x` are
    // present in `lits`, it is a tautology (trivially implied; not added).
    for &lit in lits {
        let var = lit.var() as usize;
        let current = assigns[var];
        // `assigns[v]` is 1 for true and -1 for false; a literal is never 0,
        // so its sign is its polarity.
        let want_var = -(lit.0.signum() as i8);
        if current == -want_var {
            for v in trail {
                assigns[v as usize] = 0;
            }
            return Ok(true);
        }
        if current == 0 {
            assigns[var] = want_var;
            trail.push(lit.var());
        }
    }

    loop {
        let mut progressed = false;
        for clause in active_clauses.iter().flatten() {
            let mut satisfied = false;
            let mut undef_count = 0usize;
            let mut unit_lit = Lit(0);
            for &lit in clause {
                let a = assigns[lit.var() as usize];
                let lval = if a == 0 {
                    0
                } else if a == lit.0.signum() as i8 {
                    1
                } else {
                    -1
                };
                if lval > 0 {
                    satisfied = true;
                    break;
                }
                if lval == 0 {
                    undef_count += 1;
                    unit_lit = lit;
                    // Two open literals: neither unit nor falsified.
                    if undef_count == 2 {
                        break;
                    }
                }
            }
            if satisfied {
                continue;
            }
            if undef_count == 0 {
                for v in trail {
                    assigns[v as usize] = 0;
                }
                return Ok(true);
            }
            if undef_count == 1 {
                *propagations += 1;
                if *propagations > max_propagations {
                    for v in trail {
                        assigns[v as usize] = 0;
                    }
                    return Err(ProofCheckError::ResourceLimitExceeded {
                        kind: "propagations",
                        limit: max_propagations,
                    });
                }
                let var = unit_lit.var() as usize;
                assigns[var] = unit_lit.0.signum() as i8;
                trail.push(unit_lit.var());
                progressed = true;
            }
        }
        if !progressed {
            for v in trail {
                assigns[v as usize] = 0;
            }
            return Ok(false);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertifiedQueryConfig {
    pub require_certificate: bool,
    pub conflict_budget: Option<u64>,
    pub proof_step_budget: Option<usize>,
    pub checker_limits: ProofCheckerLimits,
}

impl Default for CertifiedQueryConfig {
    fn default() -> Self {
        Self {
            require_certificate: true,
            conflict_budget: None,
            proof_step_budget: None,
            checker_limits: ProofCheckerLimits::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefutationCertificate {
    pub encoding_version: &'static str,
    pub solver_version: &'static str,
    pub checker_version: &'static str,
    pub tcb_scope: &'static str,
    pub assertions_debug: Vec<String>,
    pub assumptions_debug: Vec<String>,
    pub num_vars: u32,
    pub dimacs_cnf: String,
    pub cnf_sha256: String,
    pub assumption_lits: Vec<Lit>,
    pub drat_proof: String,
    pub drat_sha256: String,
    pub conflict_budget: Option<u64>,
    pub proof_step_budget: Option<usize>,
    pub check_report: CheckedRefutationReport,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertifiedVerdict {
    Sat,
    UnsatCertified(Box<RefutationCertificate>),
    UnsatUnchecked { reason: String },
    Unsupported { reasons: Vec<String> },
    BudgetExhausted { stage: &'static str },
    CertificateCheckFailed { error: ProofCheckError },
}

/// Why `expr` is outside the pure-bitvector certificate scope, if it is.
fn collect_pure_bv_unsupported(expr: &SymExpr, unsupported: &mut Vec<String>) {
    expr.visit_preorder(&mut |node| {
        match node.get_sort() {
            Sort::Array { .. } => unsupported.push(format!(
                "array sort unsupported in pure BV: {:?}",
                node.get_sort()
            )),
            Sort::Float(_) => unsupported.push(format!(
                "float sort unsupported in pure BV: {:?}",
                node.get_sort()
            )),
            Sort::BitVector(_) => {}
        }
        match node {
            SymExpr::ArraySelect { .. } | SymExpr::ArrayStore { .. } => {
                unsupported
                    .push("array theory operation outside pure-BV certificate scope".to_string());
            }
            SymExpr::FAdd(..)
            | SymExpr::FSub(..)
            | SymExpr::FMul(..)
            | SymExpr::FDiv(..)
            | SymExpr::FNeg(_)
            | SymExpr::FAbs(_)
            | SymExpr::FSqrt(_)
            | SymExpr::FEq(..)
            | SymExpr::FNeq(..)
            | SymExpr::FLt(..)
            | SymExpr::FLe(..)
            | SymExpr::FIsNan(_)
            | SymExpr::FConvert { .. }
            | SymExpr::FpEval { .. }
            | SymExpr::FpBitcast { .. } => {
                unsupported
                    .push("floating-point operation outside pure-BV certificate scope".to_string());
            }
            _ => {}
        }
    });
}

fn validation_error_summary(err: &ValidationError) -> String {
    format!("{err:?}")
}

/// Evaluate a bounded pure bitvector query on a fresh solver, and on UNSAT
/// optionally log and independently verify a DRAT/RUP refutation certificate.
pub fn solve_pure_bv_certified(
    assertions: &[SymExpr],
    assumptions: &[SymExpr],
    config: &CertifiedQueryConfig,
) -> CertifiedVerdict {
    let mut unsupported_reasons: Vec<String> = Vec::new();
    for expr in assertions.iter().chain(assumptions.iter()) {
        collect_pure_bv_unsupported(expr, &mut unsupported_reasons);
    }
    if !unsupported_reasons.is_empty() {
        unsupported_reasons.sort();
        unsupported_reasons.dedup();
        return CertifiedVerdict::Unsupported {
            reasons: unsupported_reasons,
        };
    }

    // Every variable occurs in the assertions or assumptions themselves, so
    // there are no separately declared nodes to check.
    if let Err(err) = validate_query_with_nodes(assertions, assumptions, &HashMap::new()) {
        return CertifiedVerdict::Unsupported {
            reasons: vec![validation_error_summary(&err)],
        };
    }

    let mut bv = crate::theory::bitvector::BvTheorySolver::new();
    for expr in assertions {
        bv.assert_expr(expr);
    }

    let mut assumption_lits: Vec<Lit> = Vec::with_capacity(assumptions.len());
    let mut extra_empty_clause = false;
    for expr in assumptions {
        let bits = bv.aig.lower_expr(expr);
        if bits.len() != 1 {
            return CertifiedVerdict::Unsupported {
                reasons: vec![format!(
                    "assumption is {} bits wide, expected 1",
                    bits.len()
                )],
            };
        }
        match bits[0] {
            crate::aig::AigLit::TRUE => {}
            crate::aig::AigLit::FALSE => extra_empty_clause = true,
            aig_lit => assumption_lits.push(bv.cnf.get_cnf_lit(aig_lit)),
        }
    }

    bv.aig.to_cnf(&mut bv.cnf);
    if !bv.unsupported().is_empty() {
        return CertifiedVerdict::Unsupported {
            reasons: bv.unsupported().to_vec(),
        };
    }

    let mut input_clauses = std::mem::take(&mut bv.cnf.clauses);
    if extra_empty_clause {
        input_clauses.push(Clause(vec![]));
    }
    let num_vars = bv.cnf.num_vars();
    let dimacs_cnf = to_dimacs_cnf(&input_clauses, num_vars);
    let cnf_sha256 = sha256_hex(dimacs_cnf.as_bytes());

    let mut sat = SatSolver::new();
    sat.set_conflict_budget(config.conflict_budget);
    sat.enable_proof_logging(config.proof_step_budget);

    let mut added_ok = true;
    for clause in &input_clauses {
        if !sat.add_clause(clause.0.clone()) {
            added_ok = false;
            break;
        }
    }

    let outcome = if !added_ok {
        Some(false)
    } else {
        sat.solve_limited(None, &assumption_lits)
    };

    match outcome {
        None => CertifiedVerdict::BudgetExhausted {
            stage: "sat_search",
        },
        Some(true) => CertifiedVerdict::Sat,
        Some(false) => {
            if let Some(reason) = sat.proof_tainted_reason() {
                if config.require_certificate {
                    return CertifiedVerdict::Unsupported {
                        reasons: vec![reason.to_string()],
                    };
                }
                return CertifiedVerdict::UnsatUnchecked {
                    reason: reason.to_string(),
                };
            }
            let Some(proof) = sat.proof() else {
                let reason = "proof logger disabled".to_string();
                return if config.require_certificate {
                    CertifiedVerdict::CertificateCheckFailed {
                        error: ProofCheckError::MissingEmptyClause,
                    }
                } else {
                    CertifiedVerdict::UnsatUnchecked { reason }
                };
            };
            if proof.truncated {
                return if config.require_certificate {
                    CertifiedVerdict::BudgetExhausted {
                        stage: "proof_logging",
                    }
                } else {
                    CertifiedVerdict::UnsatUnchecked {
                        reason: "DRAT proof step budget exceeded".to_string(),
                    }
                };
            }

            let drat_proof = proof.to_drat_text();
            let drat_sha256 = sha256_hex(drat_proof.as_bytes());
            match verify_drat_rup_proof(
                &dimacs_cnf,
                &assumption_lits,
                &drat_proof,
                config.checker_limits,
            ) {
                Ok(check_report) => {
                    CertifiedVerdict::UnsatCertified(Box::new(RefutationCertificate {
                        encoding_version: ENCODING_VERSION,
                        solver_version: SOLVER_VERSION,
                        checker_version: CHECKER_VERSION,
                        tcb_scope: TCB_SCOPE_STATEMENT,
                        assertions_debug: assertions.iter().map(|e| format!("{e:?}")).collect(),
                        assumptions_debug: assumptions.iter().map(|e| format!("{e:?}")).collect(),
                        num_vars,
                        dimacs_cnf,
                        cnf_sha256,
                        assumption_lits,
                        drat_proof,
                        drat_sha256,
                        conflict_budget: config.conflict_budget,
                        proof_step_budget: config.proof_step_budget,
                        check_report,
                    }))
                }
                Err(error) => {
                    if config.require_certificate {
                        CertifiedVerdict::CertificateCheckFailed { error }
                    } else {
                        CertifiedVerdict::UnsatUnchecked {
                            reason: error.to_string(),
                        }
                    }
                }
            }
        }
    }
}

// ── LBD / Glue tracking ─────────────────────────────────────────────────────
//
// Inspired by Z3's sat_gc.cpp (gc_glue / gc_half pattern).
// LBD (Literal Block Distance) = number of distinct decision levels in a clause.
// Clauses with LBD ≤ 2 are considered "glue" and kept forever.
// All other learned clauses are candidates for GC after a conflict threshold.
//
/// Metadata attached to each learned clause.
#[derive(Debug, Clone)]
pub struct LearnedMeta {
    /// LBD at the time of learning (lower = higher quality)
    pub lbd: u32,
    /// Number of times this clause has been used in conflict analysis (activity)
    pub activity: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LBool {
    True,
    False,
    Undef,
}

impl LBool {
    pub fn not(self) -> Self {
        match self {
            LBool::True => LBool::False,
            LBool::False => LBool::True,
            LBool::Undef => LBool::Undef,
        }
    }
}

#[derive(Debug, Clone)]
struct VarData {
    reason: Option<usize>, // index of the clause that forced this assignment
    level: u32,
}

#[derive(Debug, Clone)]
pub struct Watcher {
    pub clause_idx: usize,
    pub blocker: Lit, // used for fast check without accessing the clause
}

#[derive(Debug, Clone)]
struct VarOrder {
    heap: Vec<usize>,    // heap[i] = var, 1-indexed for easy math
    indices: Vec<usize>, // indices[var] = position in heap, 0 if not in heap
}

impl VarOrder {
    fn new() -> Self {
        Self {
            heap: vec![0],
            indices: vec![0],
        }
    }

    fn ensure_var(&mut self, var: usize) {
        while self.indices.len() <= var {
            self.indices.push(0);
        }
    }

    fn in_heap(&self, var: usize) -> bool {
        var < self.indices.len() && self.indices[var] != 0
    }

    fn insert(&mut self, var: usize, activity: &[f64]) {
        if self.in_heap(var) {
            return;
        }
        let idx = self.heap.len();
        self.heap.push(var);
        self.indices[var] = idx;
        self.percolate_up(idx, activity);
    }

    fn update(&mut self, var: usize, activity: &[f64]) {
        if self.in_heap(var) {
            self.percolate_up(self.indices[var], activity);
        }
    }

    fn pop_max(&mut self, activity: &[f64]) -> Option<usize> {
        if self.heap.len() <= 1 {
            return None;
        }
        let max_var = self.heap[1];
        self.indices[max_var] = 0;

        let last = self.heap.pop()?;
        if self.heap.len() > 1 {
            self.heap[1] = last;
            self.indices[last] = 1;
            self.percolate_down(1, activity);
        }
        Some(max_var)
    }

    fn percolate_up(&mut self, mut i: usize, activity: &[f64]) {
        let var = self.heap[i];
        let act = activity[var];
        while i > 1 {
            let parent = i / 2;
            let parent_var = self.heap[parent];
            if activity[parent_var] >= act {
                break;
            }
            self.heap[i] = parent_var;
            self.indices[parent_var] = i;
            i = parent;
        }
        self.heap[i] = var;
        self.indices[var] = i;
    }

    fn percolate_down(&mut self, mut i: usize, activity: &[f64]) {
        let var = self.heap[i];
        let act = activity[var];
        let len = self.heap.len();
        while i * 2 < len {
            let mut child = i * 2;
            if child + 1 < len && activity[self.heap[child + 1]] > activity[self.heap[child]] {
                child += 1;
            }
            if act >= activity[self.heap[child]] {
                break;
            }
            let child_var = self.heap[child];
            self.heap[i] = child_var;
            self.indices[child_var] = i;
            i = child;
        }
        self.heap[i] = var;
        self.indices[var] = i;
    }
}

/// A Conflict-Driven Clause Learning (CDCL) SAT Solver core.
/// What happened to a theory propagation clause at the current assignment.
enum AttachPropagation {
    /// Installed and its implied literal enqueued.
    Applied,
    /// Its implied literal is already true; nothing to do.
    AlreadyTrue,
    /// It is not unit under the current assignment (or cannot serve as a
    /// propagation reason); leave it for the theory to propose again.
    NotUnit,
    /// Every literal was false; the installed clause index is a conflict.
    Conflict(usize),
}

pub struct SatSolver {
    /// The formula clauses (original + learned)
    pub clauses: Vec<Clause>,

    /// Value assignment for each variable (1-indexed)
    assigns: Vec<LBool>,
    analysis_profiling: bool,
    analysis_ns: u64,
    analysis_reason_literals: u64,
    // Reuse conflict-analysis marks; only touched variables are cleared.
    analysis_seen: Vec<bool>,
    /// Meta-data for each variable (reason, level)
    vardata: Vec<VarData>,

    /// Watch lists: lit.index() -> list of clauses watching this literal.
    /// A clause watches 2 literals. If one becomes false, we must find another or propagate.
    watches: Vec<Vec<Watcher>>,

    /// Assignment trail (stack of assigned literals)
    trail: Vec<Lit>,
    /// Indices into the trail marking the start of each decision level
    trail_lim: Vec<usize>,

    /// Index in `trail` of the next literal to propagate
    qhead: usize,
    /// False once the clause set is known unsatisfiable at level 0.
    ///
    /// Sticky, as in MiniSat: `add_clause` returning `false` is a fact about
    /// every later question. Callers dropped that return value -- the
    /// bit-vector layer's loader stopped at the first `false` and discarded
    /// the clauses after it, and `Solver::assert` ignored it -- so the next
    /// `solve` ran on a partial clause set and answered SAT.
    ok: bool,

    /// VSIDS Variable Activity (for decision heuristic)
    activity: Vec<f64>,
    var_inc: f64,

    order: VarOrder,
    phase: Vec<LBool>,

    // ── Clause DB / LBD Garbage Collection ───────────────────────────────────
    // Reference: Z3 sat_gc.cpp gc_glue / gc_half pattern
    //
    /// One entry per clause, parallel to `clauses`: `Some` for a clause learned
    /// from a conflict, which collection may delete; `None` for an input
    /// clause or a theory lemma, which it must never touch.
    ///
    /// This used to be a boundary index, `learned_start`, with metadata only
    /// for learned clauses -- and nothing ever set the boundary. Collection
    /// paired the i-th learned clause's metadata with clause `i`, which was an
    /// input clause, and deleted input clauses: pigeonhole problems came back
    /// SAT, and so did bit-vector problems from five bits up.
    clause_meta: Vec<Option<LearnedMeta>>,
    /// Conflict counter since the last GC run.
    conflicts_since_gc: u32,
    /// Conflicts over this solver's lifetime, every search counted.
    total_conflicts: u64,
    /// GC fires when conflicts_since_gc >= gc_threshold; threshold grows after each GC.
    gc_threshold: u32,
    /// Conflicts one search may spend before it gives up without a verdict.
    conflict_budget: Option<u64>,
    /// Conflicts between restarts are `RESTART_UNIT` times the Luby
    /// sequence; `None` turns restarts off.
    restart_unit: Option<u64>,
    /// Opt-in DRAT proof logger (disabled unless `enable_proof_logging` is called).
    proof_log: Option<DratProof>,
    proof_step_budget: Option<usize>,
    /// Set if an unsupported / non-pure-CNF mechanism (e.g. a theory oracle) ran.
    proof_tainted: Option<String>,
}

/// Conflicts per Luby unit. MiniSat's default.
const RESTART_UNIT: u64 = 100;

/// When to restart: the `k`-th restart (from 0) comes `unit * luby(k)`
/// conflicts after the one before it, the first after `unit`.
struct RestartSchedule {
    unit: Option<u64>,
    done: u64,
    next_at: Option<u64>,
}

impl RestartSchedule {
    fn new(unit: Option<u64>) -> Self {
        Self {
            unit,
            done: 0,
            next_at: unit.map(|unit| unit * luby(0)),
        }
    }

    /// Whether a restart is due once `conflicts` conflicts have happened; a
    /// due restart schedules the next.
    fn due(&mut self, conflicts: u64) -> bool {
        if !self.next_at.is_some_and(|at| conflicts >= at) {
            return false;
        }
        self.done += 1;
        self.next_at = self.unit.map(|unit| conflicts + unit * luby(self.done));
        true
    }
}

/// The `i`-th term (from 0) of the Luby sequence 1, 1, 2, 1, 1, 2, 4, 1, ...
fn luby(mut i: u64) -> u64 {
    // Find the finite subsequence that contains index `i`, and its size.
    let (mut size, mut seq) = (1u64, 0u32);
    while size <= i {
        seq += 1;
        size = 2 * size + 1;
    }
    while size - 1 != i {
        // `size` is `2^k - 1`: the halves around the middle term.
        size >>= 1;
        seq -= 1;
        i %= size;
    }
    1u64 << seq
}

impl Default for SatSolver {
    fn default() -> Self {
        Self::new()
    }
}

impl SatSolver {
    pub fn new() -> Self {
        Self {
            clauses: vec![],
            assigns: vec![LBool::Undef], // 0 is unused
            analysis_profiling: false,
            analysis_ns: 0,
            analysis_reason_literals: 0,
            analysis_seen: Vec::new(),
            vardata: vec![VarData {
                reason: None,
                level: 0,
            }],
            watches: vec![],
            trail: vec![],
            trail_lim: vec![],
            qhead: 0,
            ok: true,
            activity: vec![0.0],
            var_inc: 1.0,
            order: VarOrder::new(),
            phase: vec![LBool::False],
            clause_meta: vec![],
            conflicts_since_gc: 0,
            total_conflicts: 0,
            gc_threshold: 100,
            conflict_budget: None,
            restart_unit: Some(RESTART_UNIT),
            proof_log: None,
            proof_step_budget: None,
            proof_tainted: None,
        }
    }

    /// Enable opt-in DRAT proof recording with an optional maximum number of recorded steps.
    pub fn enable_proof_logging(&mut self, step_budget: Option<usize>) {
        self.proof_log = Some(DratProof::default());
        self.proof_step_budget = step_budget;
        self.proof_tainted = None;
    }

    pub fn proof(&self) -> Option<&DratProof> {
        self.proof_log.as_ref()
    }

    pub fn proof_tainted_reason(&self) -> Option<&str> {
        self.proof_tainted.as_deref()
    }

    fn record_proof_step(&mut self, step: DratStep) {
        let Some(log) = self.proof_log.as_mut() else {
            return;
        };
        if log.truncated {
            return;
        }
        if let Some(budget) = self.proof_step_budget {
            if log.steps.len() >= budget {
                log.truncated = true;
                return;
            }
        }
        log.steps.push(step);
    }

    /// Ensure internal structures are large enough for the given variable.
    fn ensure_var(&mut self, var: u32) {
        let var = var as usize;
        while self.assigns.len() <= var {
            self.assigns.push(LBool::Undef);
            self.vardata.push(VarData {
                reason: None,
                level: 0,
            });
            self.activity.push(0.0);
            self.phase.push(LBool::False);

            // Watch lists for var and !var
            self.watches.push(vec![]);
            self.watches.push(vec![]);

            let new_var = self.assigns.len() - 1;
            self.order.ensure_var(new_var);
            self.order.insert(new_var, &self.activity);
        }
    }

    pub fn value_lit(&self, lit: Lit) -> LBool {
        // CNF vars are often 1-indexed; never panic on sparse indices.
        let val = self
            .assigns
            .get(lit.var() as usize)
            .copied()
            .unwrap_or(LBool::Undef);
        if lit.is_negated() {
            val.not()
        } else {
            val
        }
    }

    /// Returns the assigned value of a CNF variable (1-indexed). Returns Undef if not assigned.
    pub fn get_var_value(&self, var: u32) -> LBool {
        self.assigns
            .get(var as usize)
            .copied()
            .unwrap_or(LBool::Undef)
    }

    pub fn decision_level(&self) -> u32 {
        self.trail_lim.len() as u32
    }

    fn enqueue(&mut self, lit: Lit, reason: Option<usize>) -> bool {
        let val = self.value_lit(lit);
        if val != LBool::Undef {
            return val == LBool::True;
        }

        // Unassigned, including a variable past the end of `assigns`, which
        // `ensure_var` adds unassigned (with its `vardata`).
        let var = lit.var() as usize;
        self.ensure_var(lit.var());
        self.assigns[var] = if lit.is_negated() {
            LBool::False
        } else {
            LBool::True
        };
        self.vardata[var] = VarData {
            reason,
            level: self.decision_level(),
        };
        self.trail.push(lit);
        true
    }

    /// Add a clause to the solver. Returns false if the formula becomes trivially UNSAT.
    pub fn add_clause(&mut self, lits: Vec<Lit>) -> bool {
        if !self.ok {
            return false;
        }
        // Public additions are permanent constraints, not part of the last model.
        self.cancel_until(0);
        let accepted = self.add_clause_inner(lits);
        if !accepted && self.decision_level() == 0 {
            self.ok = false;
            self.record_proof_step(DratStep::Add(vec![]));
        }
        accepted
    }

    /// Install a theory implication clause `[implied, reasons...]` that is
    /// unit under the current assignment and enqueue `implied` with the
    /// clause as its reason. `implied` goes at index 0, which conflict
    /// analysis expects of a reason clause.
    fn attach_propagation(&mut self, clause: &[Lit]) -> AttachPropagation {
        let Some(&implied) = clause.first() else {
            return AttachPropagation::NotUnit;
        };
        if matches!(self.value_lit(implied), LBool::True) {
            return AttachPropagation::AlreadyTrue;
        }
        let reasons_false = clause[1..]
            .iter()
            .all(|&lit| matches!(self.value_lit(lit), LBool::False));
        if !reasons_false {
            return AttachPropagation::NotUnit;
        }
        if matches!(self.value_lit(implied), LBool::False) {
            // Every literal is false: it is a conflict of the current state.
            return match self.attach_conflict(clause) {
                Some(index) => AttachPropagation::Conflict(index),
                None => AttachPropagation::NotUnit,
            };
        }
        let mut reasons: Vec<Lit> = Vec::with_capacity(clause.len().saturating_sub(1));
        for &lit in &clause[1..] {
            if lit == implied || lit == implied.not() || reasons.contains(&lit) {
                if lit == implied.not() {
                    // A tautology implies nothing.
                    return AttachPropagation::NotUnit;
                }
                continue;
            }
            reasons.push(lit);
        }
        if reasons.is_empty() {
            return AttachPropagation::NotUnit;
        }
        for var in std::iter::once(implied.var()).chain(reasons.iter().map(|lit| lit.var())) {
            self.ensure_var(var);
        }
        // Watch the implied literal and the highest-level reason: the two
        // most likely to be unassigned again first after a backtrack.
        reasons.sort_by_key(|&lit| std::cmp::Reverse(self.vardata[lit.var() as usize].level));
        let second = reasons[0];
        let mut lits = Vec::with_capacity(reasons.len() + 1);
        lits.push(implied);
        lits.extend(reasons);
        let index = self.clauses.len();
        self.clauses.push(Clause(lits));
        self.clause_meta.push(None);
        self.watches[implied.not().index()].push(Watcher {
            clause_idx: index,
            blocker: second,
        });
        self.watches[second.not().index()].push(Watcher {
            clause_idx: index,
            blocker: implied,
        });
        if self.enqueue(implied, Some(index)) {
            AttachPropagation::Applied
        } else {
            AttachPropagation::NotUnit
        }
    }

    /// Install a theory lemma that the current assignment falsifies, and
    /// return it as the conflict to analyse.
    ///
    /// The search is first taken back to the level of the lemma's latest
    /// literal, where conflict analysis expects its conflict to sit; the two
    /// latest literals are the ones watched. `None` when the lemma is not a
    /// conflict of the current assignment (a literal is not false, or it has
    /// fewer than two distinct literals), so that the caller installs it the
    /// ordinary way.
    fn attach_conflict(&mut self, clause: &[Lit]) -> Option<usize> {
        let mut lits = clause.to_vec();
        lits.sort_by_key(|l| l.0);
        lits.dedup();
        if lits.len() < 2
            || lits
                .iter()
                .any(|l| lits.binary_search_by_key(&-l.0, |m| m.0).is_ok())
            || lits.iter().any(|&l| {
                (l.var() as usize) >= self.assigns.len() || self.value_lit(l) != LBool::False
            })
        {
            return None;
        }
        lits.sort_by_key(|l| std::cmp::Reverse(self.vardata[l.var() as usize].level));
        let top = self.vardata[lits[0].var() as usize].level;
        self.cancel_until(top);
        let index = self.clauses.len();
        let (first, second) = (lits[0], lits[1]);
        self.clauses.push(Clause(lits));
        self.clause_meta.push(None);
        self.watches[first.not().index()].push(Watcher {
            clause_idx: index,
            blocker: second,
        });
        self.watches[second.not().index()].push(Watcher {
            clause_idx: index,
            blocker: first,
        });
        if top == 0 {
            self.ok = false;
        }
        Some(index)
    }

    fn add_clause_inner(&mut self, mut lits: Vec<Lit>) -> bool {
        for lit in &lits {
            self.ensure_var(lit.var());
        }

        debug_assert_eq!(self.decision_level(), 0);

        // Simplify clause (remove duplicates, handle True/False if any)
        lits.sort_by_key(|l| l.0);
        lits.dedup();

        // A clause holding a literal and its negation is always true.
        if lits
            .iter()
            .any(|l| lits.binary_search_by_key(&-l.0, |m| m.0).is_ok())
        {
            return true;
        }

        // At level 0 an assignment is permanent, so a clause can be read against
        // it: a true literal satisfies the clause for good, and a false literal
        // can never help it.
        //
        // This used to attach watches to the first two literals without
        // looking. The solver adds each assertion's unit clause before the
        // Tseitin clauses that connect assertions, so a connecting clause could
        // arrive with *both* watched literals already false at level 0 --
        // falsified -- and neither variable would ever be assigned again to
        // trigger its watches. `x == 0` followed by `x + x != 0` came back SAT.
        if self.decision_level() == 0 {
            if lits
                .iter()
                .any(|&lit| matches!(self.value_lit(lit), LBool::True))
            {
                return true;
            }
            lits.retain(|&lit| !matches!(self.value_lit(lit), LBool::False));
        }

        if lits.is_empty() {
            return false;
        } else if lits.len() == 1 {
            // Unit clause at decision level 0: enqueue + BCP so Tseitin chains fire.
            if !self.enqueue(lits[0], None) {
                return false;
            }
            if self.propagate().is_some() {
                return false;
            }
            return true;
        }

        let c_idx = self.clauses.len();
        let lit0 = lits[0];
        let lit1 = lits[1];

        self.clauses.push(Clause(lits));
        self.clause_meta.push(None);

        self.watches[lit0.not().index()].push(Watcher {
            clause_idx: c_idx,
            blocker: lit1,
        });
        self.watches[lit1.not().index()].push(Watcher {
            clause_idx: c_idx,
            blocker: lit0,
        });

        true
    }

    /// Unit propagation (Boolean Constraint Propagation).
    /// Returns Some(clause_idx) if a conflict is found, otherwise None.
    ///
    /// Watch lists follow MiniSat: clauses are attached under `watches[~lit]` for
    /// each watched `lit`, and when `p` is assigned true we scan `watches[p]`
    /// (clauses that had `~p` as a watched literal — now false).
    fn propagate(&mut self) -> Option<usize> {
        while self.qhead < self.trail.len() {
            let p = self.trail[self.qhead];
            self.qhead += 1;

            // `p` became true ⇒ `!p` became false. Registration uses watches[~watched],
            // so the list to process is watches[p] (not watches[~p]).
            let false_lit = p.not();
            let mut i = 0;

            // Drain watchers: need simultaneous access to clauses + other watch lists.
            let mut ws = std::mem::take(&mut self.watches[p.index()]);
            let mut j = 0;
            let mut conflict = None;

            while i < ws.len() {
                let w = ws[i].clone();
                i += 1;

                if self.value_lit(w.blocker) == LBool::True {
                    ws[j] = w;
                    j += 1;
                    continue;
                }

                let c_idx = w.clause_idx;
                let mut c0 = self.clauses[c_idx].0[0];
                let mut c1 = self.clauses[c_idx].0[1];

                // Ensure false_lit is at index 1
                if c0 == false_lit {
                    c0 = c1;
                    c1 = false_lit;
                    self.clauses[c_idx].0[0] = c0;
                    self.clauses[c_idx].0[1] = c1;
                }

                // If c0 is true, blocker was just wrong, update it and continue.
                if self.value_lit(c0) == LBool::True {
                    let mut new_w = w.clone();
                    new_w.blocker = c0;
                    ws[j] = new_w;
                    j += 1;
                    continue;
                }

                // Look for a new literal to watch
                let mut found_new_watch = false;
                let c_len = self.clauses[c_idx].0.len();
                for k in 2..c_len {
                    let ck = self.clauses[c_idx].0[k];
                    if self.value_lit(ck) != LBool::False {
                        // Found new watch!
                        self.clauses[c_idx].0[1] = ck;
                        self.clauses[c_idx].0[k] = false_lit;
                        self.watches[ck.not().index()].push(Watcher {
                            clause_idx: c_idx,
                            blocker: c0,
                        });
                        found_new_watch = true;
                        break;
                    }
                }

                if found_new_watch {
                    continue; // we didn't keep it in the current list
                }

                // Could not find a new watch. This means clause is unit or empty (conflict).
                ws[j] = w.clone();
                j += 1;

                if self.value_lit(c0) == LBool::False {
                    // CONFLICT
                    conflict = Some(w.clause_idx);

                    // Copy remaining watches back
                    while i < ws.len() {
                        ws[j] = ws[i].clone();
                        j += 1;
                        i += 1;
                    }
                    break;
                } else {
                    // UNIT: Enqueue the first literal
                    self.enqueue(c0, Some(w.clause_idx));
                }
            }

            ws.truncate(j);
            self.watches[p.index()] = ws;

            if conflict.is_some() {
                return conflict;
            }
        }
        None
    }

    /// Analyze a conflict to find a learned clause and a backtrack level (1UIP).
    fn analyze(&mut self, mut confl: usize) -> (Vec<Lit>, u32) {
        let started = self.analysis_profiling.then(std::time::Instant::now);
        let mut reason_literals = 0u64;
        let mut learned = vec![Lit(0)]; // Placeholder for the asserting literal
        let mut path_c = 0;
        let mut seen = std::mem::take(&mut self.analysis_seen);
        seen.resize(self.assigns.len(), false);
        let mut p = Lit(0);
        let mut idx = self.trail.len() - 1;
        let mut backtrack_level = 0;

        loop {
            let len = self.clauses[confl].0.len();
            reason_literals += len as u64;
            // Iterate all literals in the reason clause except the one that is true (if p!=0)
            let start = if p.0 == 0 { 0 } else { 1 };

            for j in start..len {
                // Bumping VSIDS never mutates the clause database. Copy only
                // the current literal, not the complete reason clause.
                let q = self.clauses[confl].0[j];
                let v = q.var() as usize;

                if !seen[v] && self.vardata[v].level != 0 {
                    self.var_bump_activity(v);
                    seen[v] = true;
                    if self.vardata[v].level >= self.decision_level() {
                        path_c += 1;
                    } else {
                        learned.push(q);
                        backtrack_level = backtrack_level.max(self.vardata[v].level);
                    }
                }
            }

            // Select next literal to look at: the most recent trail literal
            // this analysis has marked.
            //
            // The decrement used to come *before* the `seen` test, so finding
            // the marked literal at `trail[0]` subtracted from zero -- a panic
            // in debug, and in release a wrap that was harmless only because
            // the loop broke before using the wrapped index. It takes a
            // problem big enough for analysis to walk to the bottom of the
            // trail, which nothing tested until the brute-force and pigeonhole
            // checks.
            while !seen[self.trail[idx].var() as usize] {
                idx -= 1;
            }
            p = self.trail[idx];
            idx = idx.saturating_sub(1);

            seen[p.var() as usize] = false;
            path_c -= 1;

            if path_c == 0 {
                break;
            }
            // 1UIP invariant: while current-level literals remain on the
            // path, the literal just resolved was implied, so it has a
            // reason. Stopping here instead would learn a clause whose
            // asserting literal is not a UIP -- an unsound clause and a
            // possible false UNSAT -- so a violation must stay loud.
            confl = self.vardata[p.var() as usize]
                .reason
                .expect("1UIP: an implied literal on the conflict path has a reason");
        }

        learned[0] = p.not();
        // Current-level marks were cleared as they were popped from the trail.
        // Every remaining mark belongs to a lower-level learned literal.
        for lit in &learned[1..] {
            seen[lit.var() as usize] = false;
        }
        self.analysis_seen = seen;

        // Decay activities
        self.var_decay_activity();
        self.conflicts_since_gc += 1;

        if learned.len() == 1 {
            backtrack_level = 0;
        }

        if let Some(started) = started {
            self.analysis_ns += started.elapsed().as_nanos() as u64;
            self.analysis_reason_literals += reason_literals;
        }
        (learned, backtrack_level)
    }

    /// Compute LBD (Literal Block Distance) of a clause: number of distinct decision levels.
    fn compute_lbd(&self, lits: &[Lit]) -> u32 {
        let mut levels: Vec<u32> = lits
            .iter()
            .map(|l| self.vardata[l.var() as usize].level)
            .filter(|&lvl| lvl != 0)
            .collect();
        levels.sort_unstable();
        levels.dedup();
        levels.len() as u32
    }

    /// LBD-based garbage collection for learned clauses.
    /// Inspired by Z3 sat_gc.cpp gc_glue / gc_half:
    /// - Sort learned clauses by (lbd ASC, size ASC)
    /// - Evict the worst half; never evict glue clauses (lbd <= 2)
    /// - Update watch lists to point to new clause indices
    fn gc_learned(&mut self) {
        debug_assert_eq!(self.clause_meta.len(), self.clauses.len());
        let mut learned: Vec<(u32, usize)> = self
            .clause_meta
            .iter()
            .enumerate()
            .filter_map(|(i, meta)| meta.as_ref().map(|m| (m.lbd, i)))
            .collect();
        if learned.len() < 10 {
            return;
        }
        let learned_count = learned.len();

        // A clause that is the reason for a current assignment is locked:
        // conflict analysis will read it. Deleting it would turn an implied
        // literal into what looks like a decision.
        let locked: std::collections::HashSet<usize> = self
            .trail
            .iter()
            .filter_map(|lit| {
                self.vardata
                    .get(lit.var() as usize)
                    .and_then(|data| data.reason)
            })
            .collect();

        // Low LBD first; keep the better half.
        learned.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
        let to_keep: std::collections::HashSet<usize> = learned[..learned_count / 2]
            .iter()
            .map(|(_, idx)| *idx)
            .collect();

        let total = self.clauses.len();
        let mut new_clauses: Vec<Clause> = Vec::with_capacity(total);
        let mut new_meta: Vec<Option<LearnedMeta>> = Vec::with_capacity(total);
        let mut index_map: Vec<Option<usize>> = vec![None; total];
        for i in 0..total {
            let keep = match &self.clause_meta[i] {
                None => true,
                Some(meta) => meta.lbd <= 2 || to_keep.contains(&i) || locked.contains(&i),
            };
            if keep {
                index_map[i] = Some(new_clauses.len());
                new_clauses.push(self.clauses[i].clone());
                new_meta.push(self.clause_meta[i].clone());
            } else {
                let evicted_clause = self.clauses[i].0.clone();
                self.record_proof_step(DratStep::Delete(evicted_clause));
            }
        }

        let evicted = total - new_clauses.len();
        tracing::debug!(
            "gc_learned: evicted {} of {} learned clauses",
            evicted,
            learned_count
        );

        // Remap watch lists
        for ws in &mut self.watches {
            ws.retain(|w| index_map[w.clause_idx].is_some());
            for w in ws.iter_mut() {
                // `retain` above kept only watches of surviving clauses; a
                // stale index here would point a watch at another clause.
                w.clause_idx = index_map[w.clause_idx]
                    .expect("gc_learned: retained watch names a surviving clause");
            }
        }

        // Remap reason pointers in vardata
        for vd in &mut self.vardata {
            if let Some(r) = vd.reason {
                vd.reason = index_map.get(r).copied().flatten();
            }
        }

        self.clauses = new_clauses;
        self.clause_meta = new_meta;
        self.conflicts_since_gc = 0;
        self.gc_threshold = (self.gc_threshold * 12 / 10).max(50); // grow by 20%
    }

    fn cancel_until(&mut self, level: u32) {
        if self.decision_level() > level {
            let limit = self.trail_lim[level as usize];
            for c in (limit..self.trail.len()).rev() {
                let v = self.trail[c].var() as usize;

                // Phase saving: remember the last assigned polarity before unassigning
                self.phase[v] = self.assigns[v];

                self.assigns[v] = LBool::Undef;
                self.vardata[v].reason = None;

                // Re-insert unassigned variable back into the heap
                self.order.insert(v, &self.activity);
            }
            self.trail.truncate(limit);
            self.trail_lim.truncate(level as usize);
            self.qhead = self.trail.len();
        }
    }

    fn var_bump_activity(&mut self, var: usize) {
        self.activity[var] += self.var_inc;
        if self.activity[var] > 1e100 {
            // Rescale
            for act in &mut self.activity {
                *act *= 1e-100;
            }
            self.var_inc *= 1e-100;
        }
        self.order.update(var, &self.activity);
    }

    fn var_decay_activity(&mut self) {
        self.var_inc *= 1.05; // 1 / 0.95
    }

    fn pick_branch_lit(&mut self) -> Option<Lit> {
        while let Some(var) = self.order.pop_max(&self.activity) {
            if self.assigns[var] == LBool::Undef {
                let p = self.phase[var];
                // Phase saving: if previously True, try True (inverted=false).
                // If False (or Undef default), try False (inverted=true).
                let inverted = p == LBool::False;
                return Some(Lit::new(var as u32, inverted));
            }
        }
        None
    }

    pub fn solve(&mut self) -> bool {
        self.solve_with_assumptions(None, &[])
    }

    pub fn solve_with_theory(&mut self, theory: Option<&mut dyn crate::theory::Theory>) -> bool {
        self.solve_with_assumptions(theory, &[])
    }

    fn restore_assumptions(&mut self, assumptions: &[Lit]) -> bool {
        self.cancel_until(0);
        if self.propagate().is_some() {
            self.ok = false;
            self.record_proof_step(DratStep::Add(vec![]));
            return false;
        }
        for &lit in assumptions {
            self.trail_lim.push(self.trail.len());
            if !self.enqueue(lit, None) || self.propagate().is_some() {
                self.record_proof_step(DratStep::Add(vec![]));
                return false;
            }
        }
        true
    }

    /// Solve without a conflict budget: always a verdict.
    pub fn solve_with_assumptions(
        &mut self,
        theory: Option<&mut dyn crate::theory::Theory>,
        assumptions: &[Lit],
    ) -> bool {
        self.solve_with_remaining_budget(theory, assumptions, &mut None)
            .expect("a search without a budget ends in a verdict")
    }

    /// Enable observational profiling (off by default).
    pub fn set_analysis_profiling(&mut self, enabled: bool) {
        self.analysis_profiling = enabled;
    }

    pub(crate) fn analysis_profiling(&self) -> bool {
        self.analysis_profiling
    }

    /// Cumulative conflict analysis wall time and visited reason literals.
    pub fn analysis_stats(&self) -> (u64, u64) {
        (self.analysis_ns, self.analysis_reason_literals)
    }

    /// Conflicts over this solver's lifetime, every search counted. A
    /// caller measures one query as the difference across it.
    #[must_use]
    pub fn total_conflicts(&self) -> u64 {
        self.total_conflicts
    }

    /// Stop a search after this many conflicts and report no verdict.
    /// `None`, the default, searches until there is one.
    ///
    /// Counted in conflicts, not seconds, so that the same problem gets the
    /// same answer on a loaded machine.
    pub fn set_conflict_budget(&mut self, budget: Option<u64>) {
        self.conflict_budget = budget;
    }

    pub(crate) fn conflict_budget(&self) -> Option<u64> {
        self.conflict_budget
    }

    /// Restart every `unit` times the Luby sequence in conflicts; `None`
    /// never restarts. On by default, at [`RESTART_UNIT`].
    pub(crate) fn restart_unit(&self) -> Option<u64> {
        self.restart_unit
    }

    pub fn set_restart_unit(&mut self, unit: Option<u64>) {
        self.restart_unit = unit.filter(|&unit| unit > 0);
    }

    /// Solve under `assumptions`: `Some(true)` with a model, `Some(false)`
    /// when there is none, and `None` when the conflict budget ran out first.
    ///
    /// Giving up leaves the solver usable: the trail is unwound to level 0
    /// and the clauses learned so far stay, each implied by the clause set.
    pub fn solve_limited(
        &mut self,
        theory: Option<&mut dyn crate::theory::Theory>,
        assumptions: &[Lit],
    ) -> Option<bool> {
        let mut remaining = self.conflict_budget;
        self.solve_with_remaining_budget(theory, assumptions, &mut remaining)
    }

    /// Charge search conflicts against a budget shared by the caller's refinements.
    pub(crate) fn solve_with_remaining_budget(
        &mut self,
        mut theory: Option<&mut dyn crate::theory::Theory>,
        assumptions: &[Lit],
        remaining: &mut Option<u64>,
    ) -> Option<bool> {
        if !self.ok {
            return Some(false);
        }
        if theory.is_some() && self.proof_log.is_some() {
            self.proof_tainted = Some(
                "theory solver / memory oracle is outside pure-CNF RUP proof scope".to_string(),
            );
        }
        if !self.restore_assumptions(assumptions) {
            return Some(false);
        }
        // Conflicts in this search, for the restart schedule; the budget
        // is charged separately, against `remaining`.
        let mut conflicts: u64 = 0;
        // Restarts: give up the current decisions -- never the assumptions,
        // which sit at levels `1..=assumptions.len()` -- every so many
        // conflicts. Learned clauses, activities and saved phases stay, so
        // the search resumes near where it was, minus the early decisions
        // that conflict analysis has since learned were bad. There were none
        // before, and a satisfiable problem whose first decisions went wrong
        // could spend its whole budget below them.
        let mut restarts = RestartSchedule::new(self.restart_unit);

        loop {
            let mut confl_opt = self.propagate();

            // If BCP found no conflict, ask the Theory if we have one
            if confl_opt.is_none() {
                if let Some(th) = &mut theory {
                    // Extract current assignments as a list of True literals for the theory to check
                    let assignments: Vec<Lit> = self.trail.clone();

                    if let crate::theory::TheoryStatus::Lemmas(lemmas) = th.check(&assignments) {
                        if !lemmas.is_empty() {
                            // Charge theory conflict/lemma work against the
                            // caller's shared budget before installing it so
                            // theory loops cannot run unbounded under a budget.
                            if let Some(left) = remaining.as_mut() {
                                if *left == 0 {
                                    self.cancel_until(0);
                                    return None;
                                }
                                *left -= 1;
                            }
                            // A lemma every literal of which is false right now
                            // is a conflict of the search itself: analyse it
                            // where it stands, as a clause BCP had found,
                            // instead of throwing the decisions away.
                            if let [clause] = lemmas.as_slice() {
                                if let Some(index) = self.attach_conflict(clause) {
                                    confl_opt = Some(index);
                                }
                            }
                        }
                        if confl_opt.is_none() && !lemmas.is_empty() {
                            // Theory clauses are permanent constraints. Install at root
                            // using the same simplification/watching path as input clauses,
                            // then replay every query assumption before resuming search.
                            for clause in lemmas {
                                if !self.add_clause(clause) {
                                    return Some(false);
                                }
                            }
                            if !self.restore_assumptions(assumptions) {
                                return Some(false);
                            }
                            continue;
                        }
                    }
                    if confl_opt.is_none() {
                        let mut applied = false;
                        for clause in th.propagate(&assignments) {
                            match self.attach_propagation(&clause) {
                                AttachPropagation::Applied => applied = true,
                                AttachPropagation::AlreadyTrue | AttachPropagation::NotUnit => {}
                                AttachPropagation::Conflict(index) => {
                                    confl_opt = Some(index);
                                    break;
                                }
                            }
                        }
                        if applied && confl_opt.is_none() {
                            continue;
                        }
                    }
                }
            }

            if let Some(confl) = confl_opt {
                // Conflict
                if self.decision_level() <= assumptions.len() as u32 {
                    self.record_proof_step(DratStep::Add(vec![]));
                    return Some(false); // Root or assumption level conflict -> UNSAT
                }
                conflicts += 1;
                self.total_conflicts += 1;
                if let Some(remaining) = remaining {
                    if *remaining == 0 {
                        self.cancel_until(0);
                        return None;
                    }
                    *remaining -= 1;
                }

                let (learned_clause, mut backtrack_level) = self.analyze(confl);

                // Every assumption sits at decision level `1..=assumptions.len() < decision_level()`.
                // A conflict at `decision_level() > assumptions.len()` therefore retains at
                // least one literal `< decision_level()` whenever any assumption contributed to it:
                // - A unit learned clause (`len == 1`) depends only on level-0 facts and can
                //   safely be installed at root before replaying `assumptions`.
                // - A multi-literal clause preserves any contributing assumption negated in
                //   `learned_clause[1..]`, so clamping `backtrack_level` to `assumptions.len()`
                //   keeps the clause conditional on those assumptions instead of aborting early.
                if learned_clause.len() == 1 {
                    self.record_proof_step(DratStep::Add(learned_clause.clone()));
                    self.cancel_until(0);
                    if !self.enqueue(learned_clause[0], None) || self.propagate().is_some() {
                        self.ok = false;
                        self.record_proof_step(DratStep::Add(vec![]));
                        return Some(false);
                    }
                    if !assumptions.is_empty() && !self.restore_assumptions(assumptions) {
                        return Some(false);
                    }
                } else {
                    // Do not backtrack past assumptions.
                    backtrack_level = backtrack_level.max(assumptions.len() as u32);

                    // Capture the conflict's decision levels and highest-level watched literal
                    // before unassigning its trail.
                    let learned_lbd = self.compute_lbd(&learned_clause);
                    // The second watch is a literal of the highest level after
                    // the asserting one, the first to come unassigned again.
                    let max_i = (1..learned_clause.len())
                        .max_by_key(|&i| self.vardata[learned_clause[i].var() as usize].level)
                        .expect("a learned clause here has two or more literals");

                    self.cancel_until(backtrack_level);

                    let c_idx = self.clauses.len();
                    let mut final_clause = learned_clause.clone();
                    final_clause.swap(1, max_i);
                    self.record_proof_step(DratStep::Add(final_clause.clone()));

                    let lit0 = final_clause[0];
                    let lit1 = final_clause[1];

                    self.clauses.push(Clause(final_clause));
                    self.clause_meta.push(Some(LearnedMeta {
                        lbd: learned_lbd,
                        activity: 0,
                    }));

                    self.watches[lit0.not().index()].push(Watcher {
                        clause_idx: c_idx,
                        blocker: lit1,
                    });
                    self.watches[lit1.not().index()].push(Watcher {
                        clause_idx: c_idx,
                        blocker: lit0,
                    });

                    // BCP will flip the asserting literal.
                    if !self.enqueue(lit0, Some(c_idx)) {
                        self.record_proof_step(DratStep::Add(vec![]));
                        return Some(false);
                    }
                }

                // GC: evict poor-quality learned clauses to bound memory usage
                if self.conflicts_since_gc >= self.gc_threshold {
                    self.gc_learned();
                }
            } else {
                if restarts.due(conflicts) {
                    self.cancel_until(assumptions.len() as u32);
                    continue;
                }
                // No conflict, make a decision
                if let Some(next_lit) = self.pick_branch_lit() {
                    self.trail_lim.push(self.trail.len());
                    self.enqueue(next_lit, None);
                } else {
                    // All variables assigned -> SAT!
                    return Some(true);
                }
            }
        }
    }
}

#[cfg(test)]
mod retention_regressions {
    use super::*;

    #[test]
    fn the_luby_sequence_is_the_luby_sequence() {
        let first: Vec<u64> = (0..15).map(luby).collect();
        assert_eq!(first, [1, 1, 2, 1, 1, 2, 4, 1, 1, 2, 1, 1, 2, 4, 8]);
    }

    #[test]
    fn garbage_collection_keeps_every_glue_clause() {
        let mut sat = SatSolver::new();
        sat.ensure_var(64);
        for i in 0..24 {
            sat.clauses
                .push(Clause(vec![Lit::new(i + 1, false), Lit::new(i + 2, false)]));
            sat.clause_meta.push(Some(LearnedMeta {
                lbd: if i < 18 { 2 } else { 9 },
                activity: 0,
            }));
        }
        sat.gc_learned();
        assert_eq!(
            sat.clause_meta
                .iter()
                .flatten()
                .filter(|m| m.lbd <= 2)
                .count(),
            18
        );
    }

    #[test]
    fn learned_lbd_counts_levels_before_backtracking() {
        let mut sat = SatSolver::new();
        sat.add_clause(vec![
            Lit::new(1, false),
            Lit::new(2, false),
            Lit::new(3, false),
            Lit::new(4, false),
        ]);
        sat.add_clause(vec![
            Lit::new(1, false),
            Lit::new(2, false),
            Lit::new(3, false),
            Lit::new(4, true),
        ]);
        for (var, bumps) in [(1, 12), (2, 8), (3, 4)] {
            for _ in 0..bumps {
                sat.var_bump_activity(var);
            }
        }
        assert_eq!(sat.analysis_stats(), (0, 0));
        sat.set_analysis_profiling(true);
        assert!(sat.solve());
        assert!(sat.analysis_stats().1 > 0, "a reason clause was visited");
        assert!(
            sat.analysis_seen.iter().all(|marked| !marked),
            "learned lower-level marks must not leak into the next conflict"
        );
        assert!(
            sat.clause_meta.iter().flatten().any(|m| m.lbd == 3),
            "the first learned clause spans three decision levels"
        );
    }

    #[test]
    fn successive_searches_charge_the_same_remaining_budget() {
        let one_conflict = || {
            let mut sat = SatSolver::new();
            let a = Lit::new(1, false);
            let b = Lit::new(2, false);
            sat.add_clause(vec![a, b]);
            sat.add_clause(vec![a, b.not()]);
            sat.var_bump_activity(1);
            sat
        };

        let mut remaining = Some(1);
        let mut first = one_conflict();
        assert_eq!(
            first.solve_with_remaining_budget(None, &[], &mut remaining),
            Some(true)
        );
        assert_eq!(remaining, Some(0));

        let mut second = one_conflict();
        assert_eq!(
            second.solve_with_remaining_budget(None, &[], &mut remaining),
            None
        );
        assert!(second.solve());
    }

    #[test]
    fn assumption_solve_backtracking_below_assumptions_does_not_abort_sat() {
        // Assumptions are [lit(1, false), lit(2, false)] at decision levels 1 and 2.
        // Default branch phase picks lit(3, true) at level 3, triggering conflict:
        // [3, ¬4] propagates ¬4 at level 3, and [¬1, 3, 4] conflicts with ¬1 (level 1).
        // 1-UIP learns [3, ¬1] with backtrack_level = 1 < 2, even though 1=T, 2=T, 3=T is SAT.
        let mut sat = SatSolver::new();
        sat.add_clause(vec![Lit::new(2, false), Lit::new(2, true)]);
        sat.add_clause(vec![Lit::new(3, false), Lit::new(4, true)]);
        sat.add_clause(vec![
            Lit::new(1, true),
            Lit::new(3, false),
            Lit::new(4, false),
        ]);
        for (var, bumps) in [(3, 20), (4, 5)] {
            for _ in 0..bumps {
                sat.var_bump_activity(var);
            }
        }

        let assumptions = [Lit::new(1, false), Lit::new(2, false)];
        assert!(
            sat.solve_with_assumptions(None, &assumptions),
            "SAT query aborted prematurely on learned clause backtracking below assumptions"
        );
        assert_eq!(sat.get_var_value(1), LBool::True);
        assert_eq!(sat.get_var_value(2), LBool::True);
        assert_eq!(sat.get_var_value(3), LBool::True);

        // Learned clause [3, ¬1] remains valid when 1 is assumed false and 3 is forced false.
        assert!(sat.solve_with_assumptions(None, &[Lit::new(1, true), Lit::new(3, true)]));
        assert_eq!(sat.get_var_value(3), LBool::False);
        assert_eq!(sat.get_var_value(4), LBool::False);
    }

    #[test]
    fn unit_learned_clause_at_depth_above_assumptions_is_installed_globally() {
        let mut sat = SatSolver::new();
        sat.add_clause(vec![Lit::new(1, false), Lit::new(1, true)]);
        sat.add_clause(vec![Lit::new(2, false), Lit::new(2, true)]);
        // Together these entail global unit `3 = True`, discovered when 3=False is decided at level 3.
        sat.add_clause(vec![Lit::new(3, false), Lit::new(4, false)]);
        sat.add_clause(vec![Lit::new(3, false), Lit::new(4, true)]);
        sat.var_bump_activity(3);

        assert!(sat.solve_with_assumptions(None, &[Lit::new(1, false), Lit::new(2, false)]));
        assert_eq!(sat.get_var_value(3), LBool::True);
        assert!(sat.solve());
    }

    /// `n` learned, non-glue clauses over fresh variables, none of them a
    /// reason for anything.
    fn solver_with_learned(n: u32) -> SatSolver {
        let mut sat = SatSolver::new();
        sat.ensure_var(2 * n + 2);
        for i in 0..n {
            sat.clauses.push(Clause(vec![
                Lit::new(2 * i + 1, false),
                Lit::new(2 * i + 2, false),
            ]));
            sat.clause_meta.push(Some(LearnedMeta {
                lbd: 3 + i,
                activity: 0,
            }));
        }
        sat
    }

    #[test]
    fn garbage_collection_waits_for_ten_learned_clauses_and_keeps_the_better_half() {
        let mut sat = solver_with_learned(9);
        sat.gc_learned();
        assert_eq!(sat.clauses.len(), 9, "fewer than ten: nothing collected");
        assert_eq!(sat.gc_threshold, 100, "and the threshold is untouched");

        let mut sat = solver_with_learned(11);
        sat.gc_learned();
        let kept: Vec<u32> = sat
            .clause_meta
            .iter()
            .map(|m| m.as_ref().unwrap().lbd)
            .collect();
        assert_eq!(kept, [3, 4, 5, 6, 7], "the five lowest-LBD of eleven");
        assert_eq!(sat.gc_threshold, 120, "the threshold grows by a fifth");

        let mut sat = solver_with_learned(10);
        sat.gc_threshold = 10;
        sat.gc_learned();
        assert_eq!(sat.clauses.len(), 5);
        assert_eq!(sat.gc_threshold, 50, "but never below fifty");
    }

    #[test]
    fn variable_activity_is_bumped_decayed_and_rescaled_past_1e100() {
        let mut sat = SatSolver::new();
        sat.ensure_var(3);
        sat.var_bump_activity(1);
        assert_eq!(sat.activity[1], 1.0);
        sat.var_decay_activity();
        assert_eq!(sat.var_inc, 1.05);
        sat.var_bump_activity(1);
        assert_eq!(sat.activity[1], 2.05);

        // Reaching 1e100 exactly is not past it.
        let mut sat = SatSolver::new();
        sat.ensure_var(3);
        sat.var_inc = 1e100;
        sat.var_bump_activity(2);
        assert_eq!(sat.activity[2], 1e100);
        assert_eq!(sat.var_inc, 1e100);

        // Past it, every activity and the increment shrink by 1e100.
        sat.activity[3] = 4e100;
        sat.var_bump_activity(2);
        let close = |a: f64, b: f64| (a - b).abs() <= 1e-12 * b.abs();
        assert!(close(sat.activity[2], 2.0), "{}", sat.activity[2]);
        assert!(close(sat.activity[3], 4.0), "{}", sat.activity[3]);
        assert!(close(sat.var_inc, 1.0), "{}", sat.var_inc);
    }

    /// The two-watched-literal invariant: a clause of two or more literals
    /// is watched exactly twice, on the negations of its first two literals.
    /// Checked after searches with many conflicts, backjumps, restarts and
    /// collections, where losing a watch would not show in the answer until a
    /// clause went unwatched altogether.
    #[test]
    fn every_clause_keeps_its_two_watches() {
        let mut state = 0x0A7C_4E55_0000_0001u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..300 {
            let n = 10 + (next() % 15) as u32;
            let mut sat = SatSolver::new();
            sat.set_restart_unit(Some(1 + next() % 3));
            sat.gc_threshold = 10;
            for _ in 0..(n * 4 + (next() % u64::from(n)) as u32) {
                let clause: Vec<Lit> = (0..3)
                    .map(|_| Lit::new(1 + (next() % u64::from(n)) as u32, next() % 2 == 0))
                    .collect();
                if !sat.add_clause(clause) {
                    break;
                }
            }
            let _ = sat.solve();
            let mut count = vec![0usize; sat.clauses.len()];
            for (lit_index, ws) in sat.watches.iter().enumerate() {
                for w in ws {
                    let c = &sat.clauses[w.clause_idx].0;
                    assert!(
                        c[..2].iter().any(|l| l.not().index() == lit_index),
                        "clause {} is watched on a literal that is not one of its first two",
                        w.clause_idx
                    );
                    count[w.clause_idx] += 1;
                }
            }
            for (i, c) in sat.clauses.iter().enumerate() {
                if c.0.len() >= 2 {
                    assert_eq!(count[i], 2, "clause {i} {:?}", c.0);
                }
            }
        }
    }

    #[test]
    fn restarts_come_at_the_unit_times_the_luby_sequence() {
        let points = |unit: Option<u64>| {
            let mut schedule = RestartSchedule::new(unit);
            (0..=40).filter(|&c| schedule.due(c)).collect::<Vec<u64>>()
        };
        // Gaps of 3 x (1, 1, 2, 1, 1, 2, 4, ...).
        assert_eq!(points(Some(3)), [3, 6, 12, 15, 18, 24, 36, 39]);
        assert_eq!(
            points(Some(1)),
            [1, 2, 4, 5, 6, 8, 12, 13, 14, 16, 17, 18, 20, 24, 32, 33, 34, 36, 37, 38, 40]
        );
        assert_eq!(points(None), Vec::<u64>::new());
        // A restart missed by a few conflicts is late, not skipped.
        let mut schedule = RestartSchedule::new(Some(10));
        assert!(!schedule.due(9));
        assert!(schedule.due(13));
        assert!(!schedule.due(22));
        assert!(schedule.due(23));
    }

    #[test]
    fn a_restart_unit_of_zero_means_no_restarts() {
        let mut sat = SatSolver::new();
        assert_eq!(sat.restart_unit(), Some(RESTART_UNIT));
        sat.set_restart_unit(Some(7));
        assert_eq!(sat.restart_unit(), Some(7));
        sat.set_restart_unit(Some(1));
        assert_eq!(sat.restart_unit(), Some(1));
        sat.set_restart_unit(Some(0));
        assert_eq!(sat.restart_unit(), None);
        sat.set_restart_unit(None);
        assert_eq!(sat.restart_unit(), None);
    }

    /// The decision heap against a sort: it pops every variable it holds, most
    /// active first, after any mix of inserts, raised activities and pops.
    #[test]
    fn the_decision_heap_pops_the_most_active_variable() {
        let mut state = 0x5EED_0F_4EA9u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..200 {
            let n = 1 + (next() % 40) as usize;
            let mut activity: Vec<f64> = (0..=n).map(|_| (next() % 50) as f64).collect();
            let mut heap = VarOrder::new();
            heap.ensure_var(n);
            assert!(!heap.in_heap(n + 1), "a variable past the index table");
            for v in 1..=n {
                heap.insert(v, &activity);
                heap.insert(v, &activity); // twice is once
            }
            for _ in 0..n / 2 {
                let v = 1 + (next() as usize % n);
                activity[v] += (next() % 100) as f64;
                heap.update(v, &activity);
            }
            let mut popped = Vec::new();
            while let Some(v) = heap.pop_max(&activity) {
                assert!(!heap.in_heap(v));
                popped.push(v);
            }
            let mut want: Vec<usize> = (1..=n).collect();
            want.sort_by(|&a, &b| activity[b].total_cmp(&activity[a]));
            assert_eq!(
                popped.iter().map(|&v| activity[v]).collect::<Vec<_>>(),
                want.iter().map(|&v| activity[v]).collect::<Vec<_>>()
            );
            popped.sort_unstable();
            assert_eq!(popped, (1..=n).collect::<Vec<_>>());
        }
    }
}
