//! Regression tests for `IntrinsicRegistry::validate_against_backend` when the backend that
//! verified a declaration differs from the backend actually available (#1237 review finding 1).
//!
//! These build the declaration by hand (no per-ISA table), so they exercise only the
//! backend-reconciliation contract owned by `fission-pcode-ir`.

use fission_pcode_ir::optimizer::passes::DeadCodeEliminator;
use fission_pcode_ir::space::{REGISTER_SPACE_ID, UNIQUE_SPACE_ID};
use fission_pcode_ir::{
    BackendIntrinsicCapabilities, CheckedIntrinsicOutcome, ContractViolation,
    ImplementationAvailability, IntrinsicDeclaration, IntrinsicEffects, IntrinsicIdentity,
    IntrinsicRegistry, IntrinsicScope, IntrinsicSignature, IntrinsicValueKind,
    IntrinsicWidthConstraint, OperandDecl, PcodeBasicBlock, PcodeFunction, PcodeOp, PcodeOpcode,
    SemanticBackend, SemanticProvenance, Varnode,
};
use fission_pcode_ir::{PcodeOptimizer, PcodeOptimizerConfig};
use std::collections::BTreeMap;

const USEROP_ID: u32 = 42;

fn uniq(offset: u64, size: u32) -> Varnode {
    Varnode {
        space_id: UNIQUE_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

fn reg(offset: u64, size: u32) -> Varnode {
    Varnode {
        space_id: REGISTER_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

fn scope() -> IntrinsicScope {
    IntrinsicScope::new("x86:LE:64:default", "spec-1")
}

fn verified_by(backend: SemanticBackend) -> IntrinsicDeclaration {
    IntrinsicDeclaration {
        identity: IntrinsicIdentity {
            scope: scope(),
            userop_id: USEROP_ID,
            name: "crc32".to_string(),
        },
        signature: IntrinsicSignature {
            inputs: vec![
                OperandDecl {
                    name: "acc".to_string(),
                    kind: IntrinsicValueKind::BitVector,
                    width: IntrinsicWidthConstraint::ExactBytes(4),
                },
                OperandDecl {
                    name: "data".to_string(),
                    kind: IntrinsicValueKind::BitVector,
                    width: IntrinsicWidthConstraint::ExactBytes(4),
                },
            ],
            output: Some(OperandDecl {
                name: "crc".to_string(),
                kind: IntrinsicValueKind::BitVector,
                width: IntrinsicWidthConstraint::ExactBytes(4),
            }),
        },
        effects: IntrinsicEffects::pure_total(),
        provenance: SemanticProvenance::VerifiedImplementation {
            backend,
            witness: "unit".to_string(),
        },
        availability: ImplementationAvailability::Verified { backend },
    }
}

fn registry_claiming_backend_a() -> IntrinsicRegistry {
    let mut registry = IntrinsicRegistry::new(
        SemanticBackend::Concrete,
        scope(),
        BTreeMap::from([(USEROP_ID, "crc32".to_string())]),
    );
    registry
        .register(verified_by(SemanticBackend::Concrete))
        .unwrap();
    registry
}

fn dead_crc_function() -> PcodeFunction {
    let crc = PcodeOp {
        seq_num: 0,
        opcode: PcodeOpcode::CallOther,
        address: 0x1000,
        output: Some(uniq(0, 4)),
        inputs: vec![
            Varnode::constant(i64::from(USEROP_ID), 4),
            uniq(8, 4),
            uniq(16, 4),
        ],
        asm_mnemonic: None,
    };
    // Space 3 alone is ambiguous between legacy unique space and Rust-Sleigh
    // runtime RAM space; supply a legacy register return input just like real
    // lifted p-code so DCE knows space 3 is temporary here.
    let ret = PcodeOp {
        seq_num: 1,
        opcode: PcodeOpcode::Return,
        address: 0x1004,
        output: None,
        inputs: vec![reg(0, 8)],
        asm_mnemonic: None,
    };
    PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: Vec::new(),
            ops: vec![crc, ret],
        }],
    }
}

/// The declaration claims verification by `backend-a`; the backend we actually have verifies
/// `backend-b`. The witness for `backend-a` says nothing about `backend-b`, so the declaration
/// must stop being proof-eligible, remain internally consistent, and never be eliminable.
#[test]
fn backend_mismatch_downgrades_provenance_and_is_not_proof_eligible() {
    let mut registry = registry_claiming_backend_a();
    assert!(registry.declaration(USEROP_ID).unwrap().is_proof_eligible());

    let mut other_backend = BackendIntrinsicCapabilities::new();
    other_backend
        .register(
            SemanticBackend::Symbolic,
            "x86",
            "crc32",
            ImplementationAvailability::Verified {
                backend: SemanticBackend::Symbolic,
            },
        )
        .unwrap();
    let issues = registry.validate_against_backend(&other_backend);
    assert!(
        matches!(
            issues.as_slice(),
            [ContractViolation::UnsupportedForProof { name }] if name == "crc32"
        ),
        "mismatch must be reported as unsupported for proof: {issues:?}"
    );

    let decl = registry.declaration(USEROP_ID).unwrap();
    assert!(
        !decl.is_proof_eligible(),
        "an UnsupportedForProof declaration must not stay proof-eligible: {decl:?}"
    );
    decl.validate()
        .expect("the downgraded declaration must stay internally consistent");

    match registry.check_pcode_op(&scope(), &dead_crc_function().blocks[0].ops[0].clone()) {
        CheckedIntrinsicOutcome::Resolved(call) => {
            assert!(!call.proof_eligible);
            assert!(!call.eliminable_when_unused);
        }
        other => panic!("expected a resolved but non-proof-eligible call, got {other:?}"),
    }
}

/// Same mismatch, observed through the optimizer consumer: the dead CallOther must be kept.
#[test]
fn backend_mismatch_keeps_dead_callother_in_dce() {
    let mut registry = registry_claiming_backend_a();
    let mut other_backend = BackendIntrinsicCapabilities::new();
    other_backend
        .register(
            SemanticBackend::Symbolic,
            "x86",
            "crc32",
            ImplementationAvailability::Verified {
                backend: SemanticBackend::Symbolic,
            },
        )
        .unwrap();
    registry.validate_against_backend(&other_backend);

    let mut func = dead_crc_function();
    let mut modified = false;
    DeadCodeEliminator::new().eliminate_with_intrinsics(
        &mut func,
        &mut modified,
        Some((&registry, &scope())),
    );
    assert!(!modified);
    assert_eq!(func.blocks[0].ops.len(), 2, "CallOther must survive");
}

/// Control: a backend that verifies the *same* backend leaves the declaration intact, so the
/// downgrade is specific to the mismatch and not a blanket downgrade.
#[test]
fn matching_verified_backend_keeps_proof_eligibility() {
    let mut registry = registry_claiming_backend_a();
    let mut same_backend = BackendIntrinsicCapabilities::new();
    same_backend
        .register(
            SemanticBackend::Concrete,
            "x86",
            "crc32",
            ImplementationAvailability::Verified {
                backend: SemanticBackend::Concrete,
            },
        )
        .unwrap();
    assert!(registry.validate_against_backend(&same_backend).is_empty());
    assert!(registry.declaration(USEROP_ID).unwrap().is_proof_eligible());

    let mut func = dead_crc_function();
    let mut modified = false;
    DeadCodeEliminator::new().eliminate_with_intrinsics(
        &mut func,
        &mut modified,
        Some((&registry, &scope())),
    );
    assert!(modified);
    assert_eq!(func.blocks[0].ops.len(), 1, "only Return remains");
}

fn verified_backend_a() -> BackendIntrinsicCapabilities {
    let mut caps = BackendIntrinsicCapabilities::new();
    caps.register(
        SemanticBackend::Concrete,
        "x86",
        "crc32",
        ImplementationAvailability::Verified {
            backend: SemanticBackend::Concrete,
        },
    )
    .unwrap();
    caps
}

/// The optimizer driver is the consumer production code wires the registry into: a dead,
/// verified-pure `CallOther` is removed only when the driver was given the registry, and a
/// driver without one (the default) keeps it.
#[test]
fn optimizer_driver_consults_registry_for_dead_callother() {
    let mut registry = registry_claiming_backend_a();
    assert!(
        registry
            .validate_against_backend(&verified_backend_a())
            .is_empty()
    );

    let mut without = dead_crc_function();
    PcodeOptimizer::new(PcodeOptimizerConfig::default()).optimize(&mut without);
    assert_eq!(without.blocks[0].ops.len(), 2, "no registry: barrier kept");

    let mut with = dead_crc_function();
    PcodeOptimizer::new(PcodeOptimizerConfig::default())
        .with_intrinsics(registry)
        .optimize(&mut with);
    assert_eq!(
        with.blocks[0].ops.len(),
        1,
        "verified pure CallOther removed"
    );
    assert_eq!(with.blocks[0].ops[0].opcode, PcodeOpcode::Return);
}

/// A registry whose scope differs from the one the driver was built with cannot exist (the
/// driver adopts the registry's own scope), but a registry downgraded by a backend mismatch must
/// make the driver keep the op.
#[test]
fn optimizer_driver_keeps_callother_after_backend_mismatch() {
    let mut registry = registry_claiming_backend_a();
    let mut other = BackendIntrinsicCapabilities::new();
    other
        .register(
            SemanticBackend::Symbolic,
            "x86",
            "crc32",
            ImplementationAvailability::Verified {
                backend: SemanticBackend::Symbolic,
            },
        )
        .unwrap();
    registry.validate_against_backend(&other);

    let mut func = dead_crc_function();
    PcodeOptimizer::new(PcodeOptimizerConfig::default())
        .with_intrinsics(registry)
        .optimize(&mut func);
    assert_eq!(func.blocks[0].ops.len(), 2);
}

// ---------------------------------------------------------------------------------------------
// Backends are independent (P-code+ P0-3a): what one verifies says nothing about another.
// ---------------------------------------------------------------------------------------------

fn verified_on(backend: SemanticBackend) -> BackendIntrinsicCapabilities {
    let mut caps = BackendIntrinsicCapabilities::new();
    caps.register(
        backend,
        "x86",
        "crc32",
        ImplementationAvailability::Verified { backend },
    )
    .unwrap();
    caps
}

/// `Verified` on one backend leaves every other backend at `DeclaredOnly`, for the exact language
/// id and through the family fallback alike, and answers `any_verified_on` for that backend only.
#[test]
fn verification_on_one_backend_is_invisible_to_every_other() {
    for verified in SemanticBackend::ALL {
        let caps = verified_on(verified);
        for asked in SemanticBackend::ALL {
            let expected = if asked == verified {
                ImplementationAvailability::Verified { backend: verified }
            } else {
                ImplementationAvailability::DeclaredOnly
            };
            for language in ["x86:LE:64:default", "x86"] {
                assert_eq!(
                    caps.availability_on(asked, language, "crc32"),
                    expected,
                    "verified on {verified}, asked {asked}, language {language}"
                );
            }
            assert_eq!(caps.any_verified_on(asked), asked == verified);
            assert_eq!(
                caps.supports_verified_on(asked, "x86:LE:64:default", "crc32"),
                asked == verified
            );
        }
    }
}

/// A table entry cannot speak for a different backend than the one it is filed under.
#[test]
fn capability_entry_naming_another_backend_is_rejected() {
    let mut caps = BackendIntrinsicCapabilities::new();
    let err = caps
        .register(
            SemanticBackend::Symbolic,
            "x86",
            "crc32",
            ImplementationAvailability::Verified {
                backend: SemanticBackend::Concrete,
            },
        )
        .unwrap_err();
    assert!(matches!(
        err,
        ContractViolation::BackendMismatch {
            expected: SemanticBackend::Symbolic,
            found: SemanticBackend::Concrete,
            ..
        }
    ));
    assert!(!caps.any_verified_on(SemanticBackend::Symbolic));
    assert!(!caps.any_verified_on(SemanticBackend::Concrete));
}

/// A registry belongs to one backend: a declaration that claims verification by another is
/// refused outright rather than carried along.
#[test]
fn registry_rejects_declaration_for_another_backend() {
    let mut registry = IntrinsicRegistry::new(
        SemanticBackend::Symbolic,
        scope(),
        BTreeMap::from([(USEROP_ID, "crc32".to_string())]),
    );
    let err = registry
        .register(verified_by(SemanticBackend::Concrete))
        .unwrap_err();
    assert!(matches!(
        err,
        ContractViolation::BackendMismatch {
            expected: SemanticBackend::Symbolic,
            found: SemanticBackend::Concrete,
            ..
        }
    ));
    assert!(registry.declaration(USEROP_ID).is_none());
}

/// A Concrete-verified declaration stays proof eligible when Concrete is verified, and is
/// downgraded when only *Symbolic* is: independent backends, no promotion across them.
#[test]
fn concrete_claim_survives_concrete_evidence_but_not_symbolic_evidence() {
    let mut kept = registry_claiming_backend_a();
    assert!(
        kept.validate_against_backend(&verified_on(SemanticBackend::Concrete))
            .is_empty()
    );
    assert!(kept.declaration(USEROP_ID).unwrap().is_proof_eligible());

    let mut downgraded = registry_claiming_backend_a();
    let issues = downgraded.validate_against_backend(&verified_on(SemanticBackend::Symbolic));
    assert_eq!(issues.len(), 1);
    let decl = downgraded.declaration(USEROP_ID).unwrap();
    assert!(!decl.is_proof_eligible());
    assert_eq!(decl.availability, ImplementationAvailability::DeclaredOnly);
    decl.validate().unwrap();
}
