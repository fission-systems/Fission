//! Tests for the Lean obligation exporter and checker.
//!
//! The tests without Lean check what the exporter states and refuses, and
//! how the checker classifies comparator's output. The tests marked
//! `#[ignore = "needs Lean ..."]` run Lean itself; `formal/README.md` says
//! how to install the toolchain, and `FISSION_LAKE` points them at a `lake`
//! other than `~/.elan/bin/lake`.

use super::*;
use crate::formal::expr::{BinaryOp, BitExpr as E, Location, lift};
use fission_emulator::pcode::eval::StepResult;
use fission_emulator::{Evaluator, MachineState};
use fission_pcode_ir::pcode::optimizer::OptimizationRules;
use fission_pcode_ir::{PcodeOp, PcodeOpcode, Varnode};
use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::Instant;

use BinaryOp as B;

pub(super) fn input(index: usize, bits: u32) -> E {
    E::Input { index, bits }
}
pub(super) fn constant(value: u64, bits: u32) -> E {
    E::Constant { value, bits }
}
pub(super) fn bin(op: BinaryOp, left: E, right: E, bits: u32) -> E {
    E::binary(op, left, right, bits)
}
pub(super) fn mask(bits: u32) -> u64 {
    if bits >= 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    }
}

/// `x0 << 2 == x0 * 4` at 32 bits: true, and closed by the kernel prover.
pub(super) fn shift_is_multiply() -> ProofObligation {
    ProofObligation {
        description: "x << 2 == x * 4".into(),
        input_bits: vec![32],
        lhs: bin(B::ShiftLeft, input(0, 32), constant(2, 32), 32),
        rhs: bin(B::Mul, input(0, 32), constant(4, 32), 32),
        artifact_digest: digest(b"shift_is_multiply"),
    }
}

/// `(x ^ y) + 2 * (x & y) == x + y` at 32 bits: true, but it mixes bitwise
/// and arithmetic operations, which only bit-blasting decides.
pub(super) fn mixed_boolean_arithmetic() -> ProofObligation {
    let (x, y) = (input(0, 32), input(1, 32));
    ProofObligation {
        description: "(x ^ y) + 2 * (x & y) == x + y".into(),
        input_bits: vec![32, 32],
        lhs: bin(
            B::Add,
            bin(B::Xor, x.clone(), y.clone(), 32),
            bin(
                B::Mul,
                constant(2, 32),
                bin(B::And, x.clone(), y.clone(), 32),
                32,
            ),
            32,
        ),
        rhs: bin(B::Add, x, y, 32),
        artifact_digest: digest(b"mixed_boolean_arithmetic"),
    }
}

/// `x | 0x80 == x` at 8 bits: false (`x = 0` is a counterexample).
fn false_claim() -> ProofObligation {
    ProofObligation {
        description: "x | 0x80 == x".into(),
        input_bits: vec![8],
        lhs: bin(B::Or, input(0, 8), constant(0x80, 8), 8),
        rhs: input(0, 8),
        artifact_digest: digest(b"false_claim"),
    }
}

// ---------------------------------------------------------------------------
// Without Lean
// ---------------------------------------------------------------------------

#[test]
fn export_is_deterministic_and_binds_the_artifact() {
    let obligation = shift_is_multiply();
    let first = export_challenge(&obligation).unwrap();
    let second = export_challenge(&obligation.clone()).unwrap();
    assert_eq!(first, second);
    assert_eq!(first.statement_digest, digest(first.source.as_bytes()));
    assert!(
        first
            .source
            .contains("theorem obligation : ∀ (x0 : BitVec 32), lhs x0 = rhs x0 := by\n  sorry\n")
    );
    assert!(
        first
            .source
            .contains("(Fission.PCode.shl x0 (0x2#32) : BitVec 32)")
    );

    let mut other = obligation.clone();
    other.artifact_digest = digest(b"another artifact");
    let moved = export_challenge(&other).unwrap();
    assert_ne!(moved.statement_digest, first.statement_digest);

    let mut described = obligation;
    described.description = "a different description".into();
    assert_ne!(
        export_challenge(&described).unwrap().statement_digest,
        first.statement_digest
    );
}

#[test]
fn constants_are_masked_to_their_width_and_closed_claims_have_no_binders() {
    let obligation = ProofObligation {
        description: "constant".into(),
        input_bits: vec![],
        lhs: constant(0x1ff, 8),
        rhs: constant(u64::MAX, 8),
        artifact_digest: digest(b"constant"),
    };
    let challenge = export_challenge(&obligation).unwrap();
    assert!(
        challenge
            .source
            .contains("def lhs : BitVec 8 :=\n  (0xff#8)\n")
    );
    assert!(
        challenge
            .source
            .contains("def rhs : BitVec 8 :=\n  (0xff#8)\n")
    );
    assert!(
        challenge
            .source
            .contains("theorem obligation : lhs = rhs := by\n")
    );
    let wide = ProofObligation {
        lhs: constant(u64::MAX, 64),
        rhs: constant(u64::MAX, 64),
        ..obligation
    };
    assert!(
        export_challenge(&wide)
            .unwrap()
            .source
            .contains("(0xffffffffffffffff#64)")
    );
}

#[test]
fn a_description_cannot_end_the_header_comment() {
    let mut obligation = shift_is_multiply();
    obligation.description = "-/ axiom cheat : False /-".into();
    let challenge = export_challenge(&obligation).unwrap();
    let header_end = challenge.source.find("-/\nimport FissionFormal").unwrap();
    assert_eq!(challenge.source[..header_end].matches("-/").count(), 0);
}

#[test]
fn export_refuses_what_it_cannot_state() {
    let base = shift_is_multiply();
    let with = |lhs: E, rhs: E, input_bits: Vec<u32>| ProofObligation {
        lhs,
        rhs,
        input_bits,
        ..base.clone()
    };
    let cases = [
        (
            with(input(0, 32), input(0, 32), vec![0]),
            ExportError::WidthRange(0),
        ),
        (
            with(constant(0, 65), constant(0, 65), vec![]),
            ExportError::WidthRange(65),
        ),
        (
            with(input(1, 32), input(1, 32), vec![32]),
            ExportError::UnknownInput(1),
        ),
        (
            with(input(0, 16), input(0, 16), vec![32]),
            ExportError::InputWidth {
                index: 0,
                declared: 32,
                used: 16,
            },
        ),
        (
            with(
                bin(B::Add, input(0, 32), constant(1, 16), 32),
                input(0, 32),
                vec![32],
            ),
            ExportError::OperandWidths {
                op: "add",
                left: 32,
                right: 16,
                result: 32,
            },
        ),
        (
            with(
                bin(B::Equal, input(0, 32), constant(1, 16), 1),
                constant(0, 1),
                vec![32],
            ),
            ExportError::OperandWidths {
                op: "eq",
                left: 32,
                right: 16,
                result: 1,
            },
        ),
        (
            with(input(0, 32), constant(0, 16), vec![32]),
            ExportError::SideWidths { lhs: 32, rhs: 16 },
        ),
    ];
    for (obligation, expected) in cases {
        assert_eq!(export_challenge(&obligation), Err(expected));
    }
}

#[test]
fn a_stale_manifest_is_reported_before_any_tool_runs() {
    // The lake path does not exist: reaching the tool checks would report
    // `ToolMissing`, so `Stale` shows the check came first.
    let checker = LeanChecker {
        formal_dir: PathBuf::from("/nonexistent/formal"),
        lake: PathBuf::from("/nonexistent/lake"),
        timeout: Duration::from_secs(1),
    };
    let obligation = shift_is_multiply();
    let challenge = export_challenge(&obligation).unwrap();
    let manifest = ProofManifest::for_challenge(&challenge, &obligation, AxiomProfile::Strict);
    let solution = Prover::Kernel.solve(&challenge);

    let mut moved = obligation.clone();
    moved.artifact_digest = digest(b"the artifact changed");
    assert_eq!(checker.check(&moved, &manifest, &solution), Verdict::Stale);

    let mut changed = obligation.clone();
    changed.rhs = bin(B::Mul, input(0, 32), constant(5, 32), 32);
    assert_eq!(
        checker.check(&changed, &manifest, &solution),
        Verdict::Stale
    );

    for edit in [
        |m: &mut ProofManifest| m.semantics_version = "fission-pcode-semantics/1".into(),
        |m: &mut ProofManifest| m.toolchain = "leanprover/lean4:v4.35.0".into(),
        // The statement digest already covers the artifact; the manifest's
        // own artifact field is checked too.
        |m: &mut ProofManifest| m.artifact_digest = digest(b"another artifact"),
    ] {
        let mut old = manifest.clone();
        edit(&mut old);
        assert_eq!(checker.check(&obligation, &old, &solution), Verdict::Stale);
    }

    assert!(matches!(
        checker.check(&obligation, &manifest, &solution),
        Verdict::ToolMissing(_)
    ));
}

#[test]
fn comparator_config_names_the_theorem_and_the_strict_axioms() {
    let config = comparator_config(AxiomProfile::Strict);
    assert_eq!(
        config,
        "{\"challenge_module\": \"Challenge\", \"solution_module\": \"Solution\", \
         \"theorem_names\": [\"Fission.Obligation.obligation\"], \
         \"permitted_axioms\": [\"propext\", \"Quot.sound\", \"Classical.choice\"]}\n"
    );
}

#[test]
fn classify_keeps_the_outcomes_apart() {
    // Output lines as comparator 4.36 prints them.
    assert_eq!(
        classify(Some(0), "Your solution is okay!\n"),
        Verdict::Proved
    );
    assert_eq!(classify(Some(124), ""), Verdict::Timeout);
    assert_eq!(classify(Some(137), ""), Verdict::Timeout);
    let reason = |verdict: Verdict| match verdict {
        Verdict::Rejected { reason, .. } => reason,
        other => panic!("expected a rejection, got {other:?}"),
    };
    assert_eq!(
        reason(classify(
            Some(1),
            "error: Illegal axiom detected: 'sorryAx'\n"
        )),
        Rejection::IllegalAxiom("sorryAx".into())
    );
    assert_eq!(
        reason(classify(
            Some(1),
            "error: Const does not match between challenge and target 'Fission.Obligation.lhs'\n"
        )),
        Rejection::StatementMismatch
    );
    assert_eq!(
        reason(classify(
            Some(1),
            "error: Challenge and solution theorem statement do not match: 'Fission.Obligation.obligation'\n"
        )),
        Rejection::StatementMismatch
    );
    assert_eq!(
        reason(classify(
            Some(1),
            "error: Solution.lean:20:3: unknown tactic\nerror: build failed\n"
        )),
        Rejection::BuildFailed
    );
    assert_eq!(
        reason(classify(
            Some(1),
            "Running nanoda kernel on solution\nnanoda kernel rejected the solution\n\
             Running Lean default kernel on solution\nerror: nanoda exited with 1\n"
        )),
        Rejection::KernelRejected("nanoda".into())
    );
    assert_eq!(
        reason(classify(
            Some(1),
            "error: Invalid JSON: offset 37: unexpected end of input\n"
        )),
        Rejection::BadExport
    );
    assert_eq!(
        reason(classify(Some(1), "something unexpected\n")),
        Rejection::Other
    );
    // A zero exit that still printed an error is not a proof.
    assert!(matches!(
        classify(Some(0), "error: Illegal axiom detected: 'x'\n"),
        Verdict::Rejected { .. }
    ));
    assert_eq!(
        reason(classify(
            Some(1),
            "error: build failed\nerror: Child exited with 1\n"
        )),
        Rejection::BuildFailed
    );
    assert_eq!(
        reason(classify(Some(1), "error: Child exited with 1\n")),
        Rejection::Other
    );
    assert_eq!(
        reason(classify(Some(1), "error: nanoda exited with 1\n")),
        Rejection::KernelRejected("nanoda".into())
    );
    for exit in [None, Some(2), Some(126), Some(139)] {
        for output in ["", "error: build failed", "Illegal axiom detected: 'x'"] {
            assert!(matches!(classify(exit, output), Verdict::CheckerError(_)));
        }
    }
}

// ---------------------------------------------------------------------------
// Expressions: random ones, and Fission's own rewrites
// ---------------------------------------------------------------------------

/// xorshift64*, so every run sees the same cases.
pub(super) struct Rng(pub(super) u64);
impl Rng {
    pub(super) fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    pub(super) fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.below(items.len() as u64) as usize]
    }
    /// A value of `bits` bits, biased towards the edges.
    pub(super) fn value(&mut self, bits: u32) -> u64 {
        let m = mask(bits);
        let edge = [
            0,
            1,
            2,
            m,
            m >> 1,
            (m >> 1) + 1,
            u64::from(bits),
            u64::from(bits) - 1,
        ];
        if self.below(3) == 0 {
            self.pick(&edge) & m
        } else {
            self.next() & m
        }
    }
}

/// Every opcode [`lift`] admits; the random programs use each of them.
const LIFTED_OPCODES: [PcodeOpcode; 27] = [
    PcodeOpcode::Copy,
    PcodeOpcode::IntAdd,
    PcodeOpcode::IntSub,
    PcodeOpcode::IntMult,
    PcodeOpcode::IntAnd,
    PcodeOpcode::IntOr,
    PcodeOpcode::IntXor,
    PcodeOpcode::IntEqual,
    PcodeOpcode::IntNotEqual,
    PcodeOpcode::IntLess,
    PcodeOpcode::IntLessEqual,
    PcodeOpcode::IntSLess,
    PcodeOpcode::IntSLessEqual,
    PcodeOpcode::IntLeft,
    PcodeOpcode::IntRight,
    PcodeOpcode::IntZExt,
    PcodeOpcode::IntSExt,
    PcodeOpcode::SubPiece,
    PcodeOpcode::IntNegate,
    PcodeOpcode::Int2Comp,
    PcodeOpcode::BoolNegate,
    PcodeOpcode::BoolAnd,
    PcodeOpcode::BoolOr,
    PcodeOpcode::BoolXor,
    PcodeOpcode::IntCarry,
    PcodeOpcode::IntSCarry,
    PcodeOpcode::IntSBorrow,
];

const SIZES: [u32; 4] = [1, 2, 4, 8];

/// Registers of a random program: each slot has one size, so no two
/// locations overlap.
struct Registers(Vec<Varnode>);

impl Registers {
    fn fresh(&mut self, size: u32) -> Varnode {
        let r = register(0x100 + 0x10 * self.0.len() as u64, size);
        self.0.push(r.clone());
        r
    }
    /// A register of `size` bytes, existing or new.
    fn register(&mut self, rng: &mut Rng, size: u32) -> Varnode {
        let existing: Vec<Varnode> = self.0.iter().filter(|r| r.size == size).cloned().collect();
        if existing.is_empty() || rng.below(3) == 0 {
            self.fresh(size)
        } else {
            existing[rng.below(existing.len() as u64) as usize].clone()
        }
    }
    /// An operand of `size` bytes: a register or a constant.
    fn operand(&mut self, rng: &mut Rng, size: u32) -> Varnode {
        if rng.below(4) == 0 {
            Varnode::constant(rng.value(size * 8) as i64, size)
        } else {
            self.register(rng, size)
        }
    }
}

/// A random straight-line program in the lifted fragment, and the register
/// its last operation writes.
fn random_program(rng: &mut Rng, length: usize) -> (Vec<PcodeOp>, Varnode) {
    let mut regs = Registers(Vec::new());
    let mut ops = Vec::new();
    let mut output = None;
    for _ in 0..length {
        let opcode = rng.pick(&LIFTED_OPCODES);
        let s = rng.pick(&SIZES);
        let t = rng.pick(&SIZES);
        let (inputs, out_size) = match opcode {
            PcodeOpcode::Copy | PcodeOpcode::IntNegate | PcodeOpcode::Int2Comp => {
                (vec![regs.operand(rng, s)], s)
            }
            PcodeOpcode::IntLeft | PcodeOpcode::IntRight => {
                let count = if rng.below(2) == 0 {
                    Varnode::constant(rng.below(u64::from(s * 8) + 3) as i64, t)
                } else {
                    regs.operand(rng, t)
                };
                (vec![regs.operand(rng, s), count], s)
            }
            PcodeOpcode::IntZExt | PcodeOpcode::IntSExt => {
                let (lo, hi) = (s.min(t), s.max(t));
                (vec![regs.operand(rng, lo)], hi)
            }
            PcodeOpcode::SubPiece => {
                let (lo, hi) = (s.min(t), s.max(t));
                let offset = rng.below(u64::from(hi) + 1) as i64;
                (
                    vec![regs.operand(rng, hi), Varnode::constant(offset, 4)],
                    lo,
                )
            }
            PcodeOpcode::BoolNegate => (vec![regs.operand(rng, 1)], 1),
            PcodeOpcode::BoolAnd | PcodeOpcode::BoolOr | PcodeOpcode::BoolXor => {
                (vec![regs.operand(rng, 1), regs.operand(rng, 1)], 1)
            }
            PcodeOpcode::IntEqual
            | PcodeOpcode::IntNotEqual
            | PcodeOpcode::IntLess
            | PcodeOpcode::IntLessEqual
            | PcodeOpcode::IntSLess
            | PcodeOpcode::IntSLessEqual
            | PcodeOpcode::IntCarry
            | PcodeOpcode::IntSCarry
            | PcodeOpcode::IntSBorrow => (vec![regs.operand(rng, s), regs.operand(rng, s)], 1),
            _ => (vec![regs.operand(rng, s), regs.operand(rng, s)], s),
        };
        let out = regs.register(rng, out_size);
        ops.push(PcodeOp {
            seq_num: ops.len() as u32,
            opcode,
            address: 0x401000,
            output: Some(out.clone()),
            inputs,
            asm_mnemonic: None,
        });
        output = Some(out);
    }
    (ops, output.expect("length is at least 1"))
}

const VALUE_SPACE: u64 = 2;

fn register(offset: u64, size: u32) -> Varnode {
    Varnode {
        space_id: VALUE_SPACE,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

/// A one-byte operation writing the register at 0x40.
fn byte_op(opcode: PcodeOpcode, inputs: Vec<Varnode>) -> PcodeOp {
    PcodeOp {
        seq_num: 0,
        opcode,
        address: 0x401000,
        output: Some(register(0x40, 1)),
        inputs,
        asm_mnemonic: None,
    }
}

/// The value `ops` leave in `output`, lifted.
fn lift_ops(ops: &[PcodeOp], output: &Varnode) -> Result<Lifted, String> {
    lift(ops, &[VALUE_SPACE], Location::of(output)).map_err(|e| e.to_string())
}

/// `fission-emulator`'s P-code interpreter: the oracle ADR 0021 names. One
/// machine serves many runs; every run writes all its inputs first, and a
/// straight-line program writes every other location before reading it.
pub(super) struct Machine {
    state: MachineState,
    solver: fission_solver::Solver,
}

impl Machine {
    pub(super) fn new() -> Self {
        Self {
            state: MachineState::new(),
            solver: fission_solver::Solver::new(),
        }
    }

    /// What the interpreter leaves in `output` after running `ops` with
    /// `inputs` holding `values`.
    pub(super) fn run(
        &mut self,
        ops: &[PcodeOp],
        inputs: &[Location],
        values: &[u64],
        output: Location,
    ) -> Result<u64, String> {
        for (location, value) in inputs.iter().zip(values) {
            let bytes = value.to_le_bytes();
            self.state
                .write_space(
                    location.space_id,
                    location.offset,
                    &bytes[..location.size as usize],
                )
                .map_err(|e| e.to_string())?;
        }
        let mut evaluator = Evaluator::concrete(&mut self.state, &mut self.solver);
        for op in ops {
            match evaluator.step(op).map_err(|e| e.to_string())? {
                StepResult::Next => {}
                _ => return Err(format!("{:?} changed control flow", op.opcode)),
            }
            if let Some(opcode) = evaluator.unimplemented {
                return Err(format!("the interpreter does not implement {opcode:?}"));
            }
        }
        let bytes = self
            .state
            .read_space(output.space_id, output.offset, output.size as usize)
            .map_err(|e| e.to_string())?;
        Ok(bytes
            .iter()
            .enumerate()
            .fold(0, |v, (i, b)| v | (u64::from(*b) << (i * 8))))
    }
}

/// [`Machine::run`] on a fresh machine.
pub(super) fn execute(
    ops: &[PcodeOp],
    inputs: &[Location],
    values: &[u64],
    output: Location,
) -> Result<u64, String> {
    Machine::new().run(ops, inputs, values, output)
}

/// The obligation that `rewritten` computes what `original` computes, both
/// lifted from P-code. The two share input numbering by location.
fn rewrite_obligation(original: &PcodeOp, rewritten: &PcodeOp) -> Result<ProofObligation, String> {
    let before = lift_ops(
        std::slice::from_ref(original),
        original.output.as_ref().ok_or("no output")?,
    )?;
    let after = lift_ops(
        std::slice::from_ref(rewritten),
        rewritten.output.as_ref().ok_or("no output")?,
    )?;
    if before.output != after.output {
        return Err("the rewrite writes another location".into());
    }
    let map = after
        .inputs
        .iter()
        .map(|input| {
            before
                .inputs
                .iter()
                .position(|b| b == input)
                .ok_or_else(|| format!("rewrite reads {input:?} which the original does not"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let artifact = format!("{original:?} => {rewritten:?}");
    Ok(ProofObligation {
        description: format!(
            "OptimizationRules::try_optimize: {:?} => {:?}",
            original.opcode, rewritten.opcode
        ),
        input_bits: before.inputs.iter().map(|i| i.size * 8).collect(),
        lhs: before.expr,
        rhs: after.expr.renumber(&map),
        artifact_digest: digest(artifact.as_bytes()),
    })
}

/// Operand shapes for one binary operation at `size` bytes.
fn operand_shapes(opcode: PcodeOpcode, size: u32) -> Vec<(Varnode, Varnode)> {
    let bits = size * 8;
    let m = mask(bits);
    let x = register(0x10, size);
    let y = register(0x20, size);
    let c = |v: u64| Varnode::constant(v as i64, size);
    let mut interesting = vec![
        0,
        1,
        2,
        m,
        m >> 1,
        (m >> 1) + 1,
        u64::from(bits - 1),
        u64::from(bits),
        0x5a5a_5a5a_5a5a_5a5a & m,
    ];
    if matches!(
        opcode,
        PcodeOpcode::BoolAnd | PcodeOpcode::BoolOr | PcodeOpcode::BoolXor
    ) {
        interesting = vec![0, 1];
    }
    let mut shapes = vec![(x.clone(), y.clone()), (x.clone(), x.clone())];
    for &v in &interesting {
        shapes.push((x.clone(), c(v)));
        shapes.push((c(v), x.clone()));
    }
    // Constant folding: a sample of pairs, the same for every run.
    for (i, &a) in interesting.iter().enumerate() {
        for &b in interesting.iter().skip(i % 3).step_by(3) {
            shapes.push((c(a), c(b)));
        }
    }
    shapes
}

pub(super) struct Rewrite {
    pub(super) original: PcodeOp,
    pub(super) rewritten: PcodeOp,
}

/// Every rewrite `OptimizationRules::try_optimize` makes on the operand
/// shapes above, and the operations it rewrote that Verify cannot
/// reconstruct (by reason).
pub(super) fn optimizer_rewrites() -> (Vec<(Rewrite, ProofObligation)>, BTreeMap<String, usize>) {
    let rules = OptimizationRules::new();
    let mut out = Vec::new();
    let mut skipped = BTreeMap::new();
    let opcodes = [
        PcodeOpcode::IntXor,
        PcodeOpcode::IntAnd,
        PcodeOpcode::IntOr,
        PcodeOpcode::IntAdd,
        PcodeOpcode::IntSub,
        PcodeOpcode::IntMult,
        PcodeOpcode::IntDiv,
        PcodeOpcode::IntRem,
        PcodeOpcode::IntLeft,
        PcodeOpcode::IntRight,
        PcodeOpcode::IntSRight,
        PcodeOpcode::IntEqual,
        PcodeOpcode::IntNotEqual,
        PcodeOpcode::IntLess,
        PcodeOpcode::IntSLess,
        PcodeOpcode::IntLessEqual,
        PcodeOpcode::IntSLessEqual,
        PcodeOpcode::BoolAnd,
        PcodeOpcode::BoolOr,
        PcodeOpcode::BoolXor,
    ];
    for opcode in opcodes {
        let boolean = matches!(
            opcode,
            PcodeOpcode::BoolAnd | PcodeOpcode::BoolOr | PcodeOpcode::BoolXor
        );
        let comparison = matches!(
            opcode,
            PcodeOpcode::IntEqual
                | PcodeOpcode::IntNotEqual
                | PcodeOpcode::IntLess
                | PcodeOpcode::IntSLess
                | PcodeOpcode::IntLessEqual
                | PcodeOpcode::IntSLessEqual
        );
        let sizes: &[u32] = if boolean { &[1] } else { &[1, 2, 4, 8] };
        for &size in sizes {
            let out_size = if comparison { 1 } else { size };
            for (a, b) in operand_shapes(opcode, size) {
                let original = PcodeOp {
                    seq_num: 0,
                    opcode,
                    address: 0x401000,
                    output: Some(register(0x40, out_size)),
                    inputs: vec![a, b],
                    asm_mnemonic: None,
                };
                let Some(rewritten) = rules.try_optimize(&original) else {
                    continue;
                };
                match rewrite_obligation(&original, &rewritten) {
                    Ok(obligation) => out.push((
                        Rewrite {
                            original,
                            rewritten,
                        },
                        obligation,
                    )),
                    Err(reason) => {
                        let reason = reason.split(" at ").next().unwrap_or(&reason).to_string();
                        let key = format!("{opcode:?}: {}", reason.split(':').next().unwrap_or(""));
                        *skipped.entry(key).or_default() += 1;
                    }
                }
            }
        }
    }
    (out, skipped)
}

/// Exhaustive at small widths, sampled otherwise: inputs on which the
/// emulator's interpreter runs the two sides of `rewrite` to different
/// values, if it finds any.
pub(super) fn counterexample(
    rewrite: &Rewrite,
    obligation: &ProofObligation,
    rng: &mut Rng,
) -> Option<Vec<u64>> {
    let original = std::slice::from_ref(&rewrite.original);
    let rewritten = std::slice::from_ref(&rewrite.rewritten);
    let output = Location::of(rewrite.original.output.as_ref()?);
    let inputs = lift(original, &[VALUE_SPACE], output).ok()?.inputs;
    let mut machine = Machine::new();
    let mut check = |values: &[u64]| {
        machine.run(original, &inputs, values, output)
            != machine.run(rewritten, &inputs, values, output)
    };
    let total: u32 = obligation.input_bits.iter().sum();
    if total <= 16 {
        for packed in 0u64..(1u64 << total) {
            let mut shift = 0;
            let values: Vec<u64> = obligation
                .input_bits
                .iter()
                .map(|&bits| {
                    let v = (packed >> shift) & mask(bits);
                    shift += bits;
                    v
                })
                .collect();
            if check(&values) {
                return Some(values);
            }
        }
        return None;
    }
    for _ in 0..20_000 {
        let values: Vec<u64> = obligation
            .input_bits
            .iter()
            .map(|&b| rng.value(b))
            .collect();
        if check(&values) {
            return Some(values);
        }
    }
    None
}

#[test]
fn the_optimizer_corpus_is_stable_and_states_cleanly() {
    let (rewrites, skipped) = optimizer_rewrites();
    assert!(rewrites.len() > 100, "{} rewrites", rewrites.len());
    let again = optimizer_rewrites().0;
    let digests = |r: &[(Rewrite, ProofObligation)]| -> Vec<String> {
        r.iter()
            .map(|(_, o)| export_challenge(o).unwrap().statement_digest)
            .collect()
    };
    assert_eq!(digests(&rewrites), digests(&again));
    eprintln!(
        "FVI inventory {}",
        digest(digests(&rewrites).join("\n").as_bytes())
    );
    let mut rng = Rng(0x1348);
    let refuted: Vec<_> = rewrites
        .iter()
        .filter_map(|(r, o)| counterexample(r, o, &mut rng).map(|cx| (r.original.clone(), cx)))
        .collect();
    eprintln!(
        "optimizer corpus: {} rewrites stated, {} refuted by the evaluator, skipped {skipped:?}",
        rewrites.len(),
        refuted.len()
    );
    for (op, cx) in &refuted {
        eprintln!("  refuted: {:?} {:?} at {cx:x?}", op.opcode, op.inputs);
    }
}

#[test]
fn lift_follows_definitions_and_shares_inputs() {
    // t = x + 1; out = t * x: x is read twice but is one input.
    let x = register(0x10, 4);
    let t = register(0x20, 4);
    let out = register(0x30, 4);
    let op = |opcode, inputs: Vec<Varnode>, output: &Varnode| PcodeOp {
        seq_num: 0,
        opcode,
        address: 0x401000,
        output: Some(output.clone()),
        inputs,
        asm_mnemonic: None,
    };
    let ops = [
        op(
            PcodeOpcode::IntAdd,
            vec![x.clone(), Varnode::constant(1, 4)],
            &t,
        ),
        op(PcodeOpcode::IntMult, vec![t.clone(), x.clone()], &out),
    ];
    let lifted = lift_ops(&ops, &out).unwrap();
    assert_eq!(lifted.inputs, vec![Location::of(&x)]);
    assert_eq!(
        lifted.expr,
        bin(
            B::Mul,
            bin(B::Add, input(0, 32), constant(1, 32), 32),
            input(0, 32),
            32
        )
    );
    for values in [[0u64], [7], [0xffff_ffff]] {
        let expected = (values[0].wrapping_add(1).wrapping_mul(values[0])) & mask(32);
        assert_eq!(
            execute(&ops, &lifted.inputs, &values, lifted.output),
            Ok(expected)
        );
    }
}

#[test]
fn lift_refuses_what_is_outside_the_fragment() {
    let x = register(0x10, 4);
    let out = register(0x30, 4);
    let op = |opcode, inputs: Vec<Varnode>, output: Varnode| PcodeOp {
        seq_num: 0,
        opcode,
        address: 0x401000,
        output: Some(output),
        inputs,
        asm_mnemonic: None,
    };
    let memory = Varnode {
        space_id: 1,
        ..x.clone()
    };
    let refusal = |ops: &[PcodeOp], output: &Varnode| lift_ops(ops, output).unwrap_err();
    let cases: Vec<(Vec<PcodeOp>, Varnode, &str)> = vec![
        (
            vec![op(PcodeOpcode::PopCount, vec![x.clone()], out.clone())],
            out.clone(),
            "PopCount is not in the fragment",
        ),
        (
            vec![op(
                PcodeOpcode::IntSRight,
                vec![x.clone(), x.clone()],
                out.clone(),
            )],
            out.clone(),
            "IntSRight is not in the fragment",
        ),
        (
            vec![op(PcodeOpcode::Copy, vec![memory], out.clone())],
            out.clone(),
            "space 1 is not a value space",
        ),
        (
            vec![
                op(PcodeOpcode::Copy, vec![register(0x12, 2)], out.clone()),
                op(PcodeOpcode::Copy, vec![x.clone()], register(0x40, 4)),
            ],
            out.clone(),
            "overlap",
        ),
        (
            vec![op(
                PcodeOpcode::IntAdd,
                vec![x.clone(), register(0x20, 2)],
                out.clone(),
            )],
            out.clone(),
            "operand sizes differ",
        ),
        (
            vec![op(PcodeOpcode::IntZExt, vec![x.clone()], register(0x40, 2))],
            register(0x40, 2),
            "extension narrows",
        ),
        (
            vec![op(
                PcodeOpcode::SubPiece,
                vec![x.clone(), x.clone()],
                register(0x40, 2),
            )],
            register(0x40, 2),
            "SUBPIECE offset is not a constant",
        ),
        (
            vec![op(
                PcodeOpcode::Copy,
                vec![register(0x50, 16)],
                register(0x70, 16),
            )],
            register(0x70, 16),
            "outside 1..=8 bytes",
        ),
        (
            vec![op(PcodeOpcode::Copy, vec![x.clone()], out.clone())],
            register(0x80, 4),
            "no op writes the output",
        ),
    ];
    for (ops, output, expected) in cases {
        let message = refusal(&ops, &output).to_string();
        assert!(message.contains(expected), "{expected}: got {message}");
    }
}

// ---------------------------------------------------------------------------
// With Lean
// ---------------------------------------------------------------------------

pub(super) fn lean_checker() -> Option<LeanChecker> {
    let lake = std::env::var_os("FISSION_LAKE")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".elan/bin/lake")))?;
    lake.exists().then(|| LeanChecker {
        formal_dir: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../formal"),
        lake,
        timeout: Duration::from_secs(300),
    })
}

pub(super) fn require_lean() -> LeanChecker {
    lean_checker().expect("Lean is not installed; see formal/README.md or set FISSION_LAKE")
}

/// Build the semantics library and elaborate `source` against it, as
/// `lake env lean` does. Returns the exit status and output.
pub(super) fn run_lean(checker: &LeanChecker, source: &str) -> (bool, String) {
    let build = Command::new(&checker.lake)
        .arg("build")
        .current_dir(&checker.formal_dir)
        .output()
        .expect("lake build");
    assert!(
        build.status.success(),
        "{}",
        String::from_utf8_lossy(&build.stdout)
    );
    let dir = fission_util::tempdir::tempdir().unwrap();
    let file = dir.path().join("Check.lean");
    std::fs::write(&file, source).unwrap();
    let out = Command::new(&checker.lake)
        .args(["env", "lean"])
        .arg(&file)
        .current_dir(&checker.formal_dir)
        .output()
        .expect("lake env lean");
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

/// The lifted expressions mean in Lean what `fission-emulator`'s P-code
/// interpreter computes: random straight-line programs over every lifted
/// opcode are run in the interpreter, and the kernel (`decide`) checks the
/// Lean term at the same inputs gives the same value. Seeded wrong
/// expectations show the check is not vacuous: each must fail, and nothing
/// else may.
#[test]
#[ignore = "needs Lean 4.36 (formal/README.md)"]
fn lean_semantics_agree_with_the_emulator() {
    let checker = require_lean();
    let mut rng = Rng(0x5eed_1348);
    let mut source = String::from("import FissionFormal\n\nnamespace Fission.Correspondence\n\n");
    let mut wrong = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    let cases = 4000;
    let mut line_of_case = BTreeMap::new();
    for case in 0..cases {
        let length = 1 + rng.below(5) as usize;
        let (ops, out) = random_program(&mut rng, length);
        seen.extend(ops.iter().map(|op| format!("{:?}", op.opcode)));
        let lifted = lift_ops(&ops, &out).expect("generated programs are in the fragment");
        let (expr, bits) = (lifted.expr, out.size * 8);
        let inputs: Vec<u32> = lifted.inputs.iter().map(|l| l.size * 8).collect();
        let values: Vec<u64> = inputs.iter().map(|&b| rng.value(b)).collect();
        let mut expected = execute(&ops, &lifted.inputs, &values, lifted.output)
            .expect("the emulator runs it")
            & mask(bits);
        if case % 100 == 7 {
            expected = (expected ^ 1) & mask(bits);
            wrong.push(case);
        }
        let body = term(&expr, &inputs).expect("generated expressions are well formed");
        let binders: String = inputs
            .iter()
            .enumerate()
            .map(|(i, b)| format!(" (x{i} : BitVec {b})"))
            .collect();
        let args: String = values
            .iter()
            .zip(&inputs)
            .map(|(v, b)| format!(" ({v:#x}#{b})"))
            .collect();
        let _ = writeln!(source, "def e{case}{binders} : BitVec {bits} :=\n  {body}");
        line_of_case.insert(source.lines().count() + 1, case);
        let _ = writeln!(
            source,
            "theorem c{case} : e{case}{args} = ({expected:#x}#{bits}) := by decide\n"
        );
    }
    source.push_str("end Fission.Correspondence\n");
    let started = Instant::now();
    let (_, output) = run_lean(&checker, &source);
    let mut failed: Vec<usize> = output
        .lines()
        .filter(|l| l.contains(": error:"))
        .filter_map(|l| {
            let line: usize = l.split(':').nth(1)?.parse().ok()?;
            line_of_case.get(&line).copied()
        })
        .collect();
    failed.sort_unstable();
    failed.dedup();
    let errors = output.lines().filter(|l| l.contains(": error:")).count();
    eprintln!(
        "correspondence: {cases} cases, {} seeded wrong, {} rejected, {errors} errors, {:.1}s",
        wrong.len(),
        failed.len(),
        started.elapsed().as_secs_f64()
    );
    assert_eq!(seen.len(), LIFTED_OPCODES.len(), "opcodes used: {seen:?}");
    assert_eq!(failed, wrong, "{output}");
    assert_eq!(errors, wrong.len(), "{output}");
}

pub(super) fn verdict_of(
    checker: &LeanChecker,
    obligation: &ProofObligation,
    solution: &str,
) -> Verdict {
    let challenge = export_challenge(obligation).unwrap();
    let manifest = ProofManifest::for_challenge(&challenge, obligation, AxiomProfile::Strict);
    checker.check(obligation, &manifest, solution)
}

pub(super) fn rejection(verdict: Verdict) -> Rejection {
    match verdict {
        Verdict::Rejected { reason, .. } => reason,
        other => panic!("expected a rejection, got {other:?}"),
    }
}

/// What an untrusted solution can try, and what the checker answers.
#[test]
#[ignore = "needs Lean 4.36 (formal/README.md)"]
fn the_checker_accepts_proofs_and_refuses_everything_else() {
    let checker = require_lean();
    let honest = shift_is_multiply();
    let challenge = export_challenge(&honest).unwrap();
    let with_proof = |proof: &str| solution_with_proof(&challenge, proof);

    // A kernel-checked proof is accepted.
    assert_eq!(
        verdict_of(&checker, &honest, &Prover::Kernel.solve(&challenge)),
        Verdict::Proved
    );
    // `bv_decide` here closes the goal while normalising, before any SAT
    // call, so its proof has no native axiom and is accepted too.
    assert_eq!(
        verdict_of(&checker, &honest, &Prover::NativeBitBlast.solve(&challenge)),
        Verdict::Proved
    );

    // The challenge itself (its proof is `sorry`).
    assert_eq!(
        rejection(verdict_of(&checker, &honest, &challenge.source)),
        Rejection::IllegalAxiom("sorryAx".into())
    );
    // An axiom of the solution's own.
    let cheat = with_proof("  exact cheat\n").replacen(
        "theorem obligation",
        "axiom cheat : ∀ (x0 : BitVec 32), lhs x0 = rhs x0\n\ntheorem obligation",
        1,
    );
    assert_eq!(
        rejection(verdict_of(&checker, &honest, &cheat)),
        Rejection::IllegalAxiom("Fission.Obligation.cheat".into())
    );
    // A different right-hand side the proof can close.
    let swapped = Prover::Kernel.solve(&challenge).replacen(
        "(Fission.PCode.mul x0 (0x4#32) : BitVec 32)",
        "(Fission.PCode.shl x0 (0x2#32) : BitVec 32)",
        1,
    );
    assert_eq!(
        rejection(verdict_of(&checker, &honest, &swapped)),
        Rejection::StatementMismatch
    );
    // A weaker theorem under the same name.
    let weaker =
        with_proof("  intro x0\n  rfl\n").replacen("lhs x0 = rhs x0", "lhs x0 = lhs x0", 1);
    assert_eq!(
        rejection(verdict_of(&checker, &honest, &weaker)),
        Rejection::StatementMismatch
    );
    // Not Lean.
    assert_eq!(
        rejection(verdict_of(
            &checker,
            &honest,
            &with_proof("  this is not a tactic\n")
        )),
        Rejection::BuildFailed
    );

    // Bit-blasting a mixed boolean-arithmetic identity needs the SAT
    // solver; its proof rests on a native axiom the strict profile refuses.
    let mba = mixed_boolean_arithmetic();
    let mba_challenge = export_challenge(&mba).unwrap();
    match rejection(verdict_of(
        &checker,
        &mba,
        &Prover::NativeBitBlast.solve(&mba_challenge),
    )) {
        Rejection::IllegalAxiom(axiom) => assert!(
            axiom.contains("_native.bv_decide.ax"),
            "unexpected axiom {axiom}"
        ),
        other => panic!("expected the native axiom, got {other:?}"),
    }
    assert_eq!(
        rejection(verdict_of(
            &checker,
            &mba,
            &Prover::Kernel.solve(&mba_challenge)
        )),
        Rejection::BuildFailed
    );
    // `native_decide` on a closed claim: the same kind of axiom.
    let closed = ProofObligation {
        description: "0x7f + 1 == 0x80".into(),
        input_bits: vec![],
        lhs: bin(B::Add, constant(0x7f, 8), constant(1, 8), 8),
        rhs: constant(0x80, 8),
        artifact_digest: digest(b"closed"),
    };
    let closed_challenge = export_challenge(&closed).unwrap();
    assert!(matches!(
        rejection(verdict_of(
            &checker,
            &closed,
            &solution_with_proof(&closed_challenge, "  native_decide\n")
        )),
        Rejection::IllegalAxiom(_)
    ));
    assert_eq!(
        verdict_of(&checker, &closed, &Prover::Kernel.solve(&closed_challenge)),
        Verdict::Proved
    );

    // A false claim: neither prover proves it, and the evaluator finds why.
    let false_claim = false_claim();
    let false_challenge = export_challenge(&false_claim).unwrap();
    for prover in [Prover::Kernel, Prover::NativeBitBlast] {
        assert_eq!(
            rejection(verdict_of(
                &checker,
                &false_claim,
                &prover.solve(&false_challenge)
            )),
            Rejection::BuildFailed,
            "{}",
            prover.name()
        );
    }
    let x = register(0x10, 1);
    let false_rewrite = Rewrite {
        original: byte_op(
            PcodeOpcode::IntOr,
            vec![x.clone(), Varnode::constant(0x80, 1)],
        ),
        rewritten: byte_op(PcodeOpcode::Copy, vec![x]),
    };
    assert_eq!(
        counterexample(&false_rewrite, &false_claim, &mut Rng(1)),
        Some(vec![0])
    );

    // A solution that never finishes building.
    let spinning = LeanChecker {
        timeout: Duration::from_secs(20),
        ..checker.clone()
    };
    let spin = with_proof("  sorry\n").replacen(
        "theorem obligation",
        "#eval show IO Unit from do\n  while true do IO.sleep 1000\n\ntheorem obligation",
        1,
    );
    let started = Instant::now();
    assert_eq!(verdict_of(&spinning, &honest, &spin), Verdict::Timeout);
    assert!(started.elapsed() < Duration::from_secs(60));
}

/// How many of Fission's own rewrites each prover discharges under the
/// strict profile, and what a check costs. Prints a table; asserts that no
/// verdict contradicts the evaluator. `FISSION_FORMAL_LIMIT` checks an even
/// sample of that many rewrites instead of all of them.
#[test]
#[ignore = "needs Lean 4.36 (formal/README.md); runs for minutes"]
fn optimizer_rewrites_through_the_checker() {
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    enum Outcome {
        Kernel,
        /// `bv_decide` closed it without a SAT call, so no native axiom.
        NativeClean,
        NativeRefused,
        Neither,
    }
    struct Record {
        opcode: String,
        outcome: Outcome,
        refuted: Option<Vec<u64>>,
        kernel_seconds: f64,
        native_seconds: Option<f64>,
        detail: String,
    }

    let checker = require_lean();
    let (rewrites, skipped) = optimizer_rewrites();
    let limit: usize = std::env::var("FISSION_FORMAL_LIMIT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(usize::MAX)
        .clamp(1, rewrites.len());
    let step = (rewrites.len() / limit).max(1);
    let only = std::env::var("FISSION_FORMAL_ONLY").ok();
    let sample: Vec<&(Rewrite, ProofObligation)> = rewrites
        .iter()
        .filter(|(r, _)| {
            only.as_deref().is_none_or(|o| {
                format!("{:?}<{}>", r.original.opcode, r.original.inputs[0].size) == o
            })
        })
        .step_by(step)
        .collect();
    let workers = std::thread::available_parallelism().map_or(2, |n| n.get().clamp(1, 3));
    let next = std::sync::atomic::AtomicUsize::new(0);
    let records: Mutex<Vec<Record>> = Mutex::new(Vec::new());
    let started = Instant::now();
    std::thread::scope(|scope| {
        for worker in 0..workers {
            let (sample, next, records, checker) = (&sample, &next, &records, &checker);
            scope.spawn(move || {
                let mut rng = Rng(0xc0ffee + worker as u64);
                loop {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some((rewrite, obligation)) = sample.get(i) else {
                        break;
                    };
                    let challenge = export_challenge(obligation).unwrap();
                    let refuted = counterexample(rewrite, obligation, &mut rng);
                    let t = Instant::now();
                    let kernel = verdict_of(checker, obligation, &Prover::Kernel.solve(&challenge));
                    let kernel_seconds = t.elapsed().as_secs_f64();
                    assert!(
                        matches!(kernel, Verdict::Proved | Verdict::Rejected { .. }),
                        "incomplete kernel check at {i}: {kernel:?}"
                    );
                    let (outcome, native_seconds, detail) = if kernel == Verdict::Proved {
                        (Outcome::Kernel, None, String::new())
                    } else {
                        let t = Instant::now();
                        let native = verdict_of(
                            checker,
                            obligation,
                            &Prover::NativeBitBlast.solve(&challenge),
                        );
                        let seconds = Some(t.elapsed().as_secs_f64());
                        assert!(
                            matches!(native, Verdict::Proved | Verdict::Rejected { .. }),
                            "incomplete fallback at {i}: {native:?}"
                        );
                        match native {
                            // Accepted under the strict profile: the
                            // native prover's preprocessing closed it.
                            Verdict::Proved => (Outcome::NativeClean, seconds, String::new()),
                            Verdict::Rejected {
                                reason: Rejection::IllegalAxiom(_),
                                ..
                            } => (Outcome::NativeRefused, seconds, String::new()),
                            other => (Outcome::Neither, seconds, format!("{kernel:?} / {other:?}")),
                        }
                    };
                    eprintln!(
                        "FVI case {i} {} {outcome:?} {}",
                        challenge.statement_digest,
                        refuted.is_some()
                    );
                    eprintln!(
                        "checked {:?}<{}> {outcome:?} refuted={} kernel {kernel_seconds:.2}s",
                        rewrite.original.opcode,
                        rewrite.original.inputs[0].size,
                        refuted.is_some()
                    );
                    records.lock().unwrap().push(Record {
                        opcode: format!(
                            "{:?}<{}>",
                            rewrite.original.opcode, rewrite.original.inputs[0].size
                        ),
                        outcome,
                        refuted,
                        kernel_seconds,
                        native_seconds,
                        detail: format!(
                            "{:?} => {:?} {:?}: {detail}",
                            rewrite.original.inputs,
                            rewrite.rewritten.opcode,
                            rewrite.rewritten.inputs
                        ),
                    });
                }
            });
        }
    });
    let wall = started.elapsed().as_secs_f64();
    let records = records.into_inner().unwrap();

    let mut table: BTreeMap<&str, [usize; 5]> = BTreeMap::new();
    for r in &records {
        let row = table.entry(r.opcode.as_str()).or_default();
        row[r.outcome as usize] += 1;
        row[4] += usize::from(r.refuted.is_some());
    }
    eprintln!("rewrite              kernel  bv_decide-clean  bv_decide-refused  neither  refuted");
    for (opcode, row) in &table {
        eprintln!(
            "{opcode:<20} {:>6}  {:>15}  {:>17}  {:>7}  {:>7}",
            row[0], row[1], row[2], row[3], row[4]
        );
    }
    let count = |o: Outcome| records.iter().filter(|r| r.outcome == o).count();
    let refuted = records.iter().filter(|r| r.refuted.is_some()).count();
    eprintln!(
        "total: {} rewrites checked of {} stated; kernel {}, bv_decide clean {}, bv_decide refused {}, neither {}, refuted {refuted}; skipped {skipped:?}",
        records.len(),
        rewrites.len(),
        count(Outcome::Kernel),
        count(Outcome::NativeClean),
        count(Outcome::NativeRefused),
        count(Outcome::Neither)
    );
    let mut kernel: Vec<f64> = records.iter().map(|r| r.kernel_seconds).collect();
    let mut native: Vec<f64> = records.iter().filter_map(|r| r.native_seconds).collect();
    let quantiles = |v: &mut Vec<f64>| {
        v.sort_by(f64::total_cmp);
        if v.is_empty() {
            return "n/a".to_string();
        }
        let at = |q: f64| v[((v.len() - 1) as f64 * q).round() as usize];
        format!(
            "p50 {:.2}s p90 {:.2}s max {:.2}s (n={})",
            at(0.5),
            at(0.9),
            at(1.0),
            v.len()
        )
    };
    eprintln!("kernel check latency: {}", quantiles(&mut kernel));
    eprintln!("native check latency: {}", quantiles(&mut native));
    eprintln!("wall {wall:.0}s with {workers} workers");
    for r in records
        .iter()
        .filter(|r| r.outcome != Outcome::Kernel || r.refuted.is_some())
    {
        eprintln!(
            "  {} {:?} refuted={:x?}: {}",
            r.opcode, r.outcome, r.refuted, r.detail
        );
    }

    // A proof of a claim the evaluator refutes would mean the Lean library
    // and the evaluator disagree, or the checker accepted a bad proof.
    let contradictions: Vec<&Record> = records
        .iter()
        .filter(|r| r.refuted.is_some() && r.outcome != Outcome::Neither)
        .collect();
    assert!(
        contradictions.is_empty(),
        "{} proved but refuted",
        contradictions.len()
    );
}

/// `refute` states that the two sides differ at `values`; the kernel
/// decides it from the Lean definitions, independently of the emulator
/// that found the values.
fn refutation(challenge: &Challenge, obligation: &ProofObligation, values: &[u64]) -> String {
    let head = &challenge.source[..challenge.source.find("theorem obligation").unwrap()];
    let args: String = values
        .iter()
        .zip(&obligation.input_bits)
        .map(|(v, b)| format!(" ({v:#x}#{b})"))
        .collect();
    format!("{head}theorem refute : lhs{args} ≠ rhs{args} := by decide\n\nend Fission.Obligation\n")
}

/// Wrong rewrites: real optimizer output with a defect put in, and one the
/// optimizer makes that holds only for P-code booleans. None is accepted,
/// and each counterexample the emulator finds is reproduced by Lean's
/// kernel from the library's definitions.
#[test]
#[ignore = "needs Lean 4.36 (formal/README.md)"]
fn wrong_rewrites_are_refused_and_their_counterexamples_reproduced() {
    let checker = require_lean();
    let rules = OptimizationRules::new();
    let op = |opcode, inputs: Vec<Varnode>, out_size| PcodeOp {
        seq_num: 0,
        opcode,
        address: 0x401000,
        output: Some(register(0x40, out_size)),
        inputs,
        asm_mnemonic: None,
    };
    let c = |v: i64, size| Varnode::constant(v, size);
    let x = register(0x10, 1);

    // Signedness: folding a signed comparison with the unsigned rule.
    let unsigned_fold = {
        let folded = rules
            .try_optimize(&op(PcodeOpcode::IntLess, vec![c(-1, 1), c(0, 1)], 1))
            .expect("the optimizer folds a constant comparison");
        let mut original = op(PcodeOpcode::IntSLess, vec![c(-1, 1), c(0, 1)], 1);
        original.output = folded.output.clone();
        (original, folded)
    };
    // Width: a folded addition whose result was not truncated to the width
    // (`0xff + 1` as 1 instead of 0).
    let add = op(PcodeOpcode::IntAdd, vec![c(0xff, 1), c(1, 1)], 1);
    let mut wrong_add = rules.try_optimize(&add).expect("folds");
    wrong_add.inputs[0] = c(1, 1);
    // An identity with the wrong constant: `x | 0x80 => x`.
    let or = op(PcodeOpcode::IntOr, vec![x.clone(), c(0x80, 1)], 1);
    let or_as_copy = op(PcodeOpcode::Copy, vec![x.clone()], 1);
    // The optimizer's own `V && V => V`, which holds only when V is 0 or 1.
    let and = op(PcodeOpcode::BoolAnd, vec![x.clone(), x.clone()], 1);
    let and_rewritten = rules
        .try_optimize(&and)
        .expect("the optimizer rewrites V && V");

    let cases = [
        ("signed comparison folded as unsigned", unsigned_fold),
        ("fold without truncation", (add, wrong_add)),
        ("x | 0x80 => x", (or, or_as_copy)),
        ("BoolAnd(V, V) => V outside 0/1", (and, and_rewritten)),
    ];
    for (name, (original, rewritten)) in cases {
        let obligation = rewrite_obligation(&original, &rewritten).expect(name);
        let output = Location::of(original.output.as_ref().unwrap());
        let inputs = lift(std::slice::from_ref(&original), &[VALUE_SPACE], output)
            .unwrap()
            .inputs;
        let run =
            |ops: &PcodeOp, vs: &[u64]| execute(std::slice::from_ref(ops), &inputs, vs, output);
        let challenge = export_challenge(&obligation).unwrap();
        for prover in [Prover::Kernel, Prover::NativeBitBlast] {
            let verdict = verdict_of(&checker, &obligation, &prover.solve(&challenge));
            assert!(
                matches!(verdict, Verdict::Rejected { .. }),
                "{name}: {} gave {verdict:?}",
                prover.name()
            );
        }
        let rewrite = Rewrite {
            original: original.clone(),
            rewritten: rewritten.clone(),
        };
        let values = counterexample(&rewrite, &obligation, &mut Rng(7))
            .unwrap_or_else(|| panic!("{name}: the emulator finds no counterexample"));
        let (ok, output) = run_lean(&checker, &refutation(&challenge, &obligation, &values));
        assert!(ok && !output.contains("error"), "{name}: {output}");
        // And the refutation is not vacuous: at a point where the sides
        // agree (if there is one), the same check fails.
        if let Some(agree) = (0..=0xffu64)
            .map(|v| vec![v; obligation.input_bits.len()])
            .find(|vs| run(&original, vs) == run(&rewritten, vs))
        {
            let (ok, _) = run_lean(&checker, &refutation(&challenge, &obligation, &agree));
            assert!(
                !ok,
                "{name}: refutation at agreeing input {agree:x?} was accepted"
            );
        }
        eprintln!(
            "{name}: refused by both provers; counterexample {values:x?} reproduced by the kernel"
        );
    }
}
