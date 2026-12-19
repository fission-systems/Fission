//! Built-in typed declarations for the SLEIGH userops (`CALLOTHER`) Fission models.
//!
//! The declaration *types*, the effect algebra and the registry live in the ISA-agnostic leaf
//! crate `fission-pcode-ir`. Which userop of which architecture family has which signature is
//! per-ISA data (ADR 0009), so that table is owned here, next to the `.sla` tables it describes.
//!
//! Userops outside the table stay unmentioned and therefore resolve to an explicit
//! [`fission_pcode_ir::CheckedIntrinsicOutcome::OpaqueBarrier`].

use fission_pcode_ir::{
    language_family, BackendIntrinsicCapabilities, ImplementationAvailability,
    IntrinsicControlEffect, IntrinsicDeclaration, IntrinsicEffects, IntrinsicEnvironmentEffect,
    IntrinsicIdentity, IntrinsicMemoryEffect, IntrinsicOrderingEffect, IntrinsicRegisterEffect,
    IntrinsicRegistry, IntrinsicScope, IntrinsicSignature, IntrinsicValueKind,
    IntrinsicWidthConstraint, OperandDecl, SemanticBackend, SemanticProvenance,
};
use std::collections::BTreeMap;

/// x86 `CRC32` instruction polynomial (Castagnoli, normal form), fixed by the instruction.
pub const X86_CRC32_POLY: u32 = 0x1EDC_6F41;
/// AArch64 `crcpoly` operand for `CRC32{B,H,W,X}` (IEEE 802.3, normal form), per
/// `AARCH64base.sinc` `crcpoly: "" is b_12=0`.
pub const AARCH64_CRC32_POLY: u32 = 0x04C1_1DB7;
/// AArch64 `crcpoly` operand for `CRC32C{B,H,W,X}` (Castagnoli, normal form), per
/// `AARCH64base.sinc` `crcpoly: "c" is b_12=1`.
pub const AARCH64_CRC32C_POLY: u32 = 0x1EDC_6F41;

/// Does this `CALLOTHER` enter the kernel?
///
/// Every architecture's SLEIGH spec names its own: x86 has `syscall` and
/// `sysenter`, aarch64's `svc` lifts to `CallSupervisor`, and ARM32's to
/// `software_interrupt`. A supervisor call reads its arguments from registers
/// the p-code never names as inputs, so anything that asks which registers an
/// op consumes -- the emulator's syscall router, the decompiler's parameter
/// count -- must read this one list.
#[must_use]
pub fn is_supervisor_call_userop(name: &str) -> bool {
    name == "sysenter"
        || name == "CallSupervisor"
        || name == "software_interrupt"
        || name.eq_ignore_ascii_case("syscall")
        || name.contains("syscall")
}

fn promote_with_backend(
    language_id: &str,
    name: &str,
    backend: SemanticBackend,
    capabilities: &BackendIntrinsicCapabilities,
    documented_ref: &str,
) -> (SemanticProvenance, ImplementationAvailability) {
    let avail = capabilities.availability_on(backend, language_id, name);
    match &avail {
        ImplementationAvailability::Verified { backend: b } => (
            SemanticProvenance::VerifiedImplementation {
                backend: *b,
                witness: documented_ref.to_string(),
            },
            avail,
        ),
        _ => (
            SemanticProvenance::ExternallyDocumented {
                reference: documented_ref.to_string(),
            },
            avail,
        ),
    }
}

/// Build the version-scoped built-in declaration registry for a compiled SLEIGH userop table.
///
/// Any userop in `userops` outside the typed prototype subset stays unmentioned and therefore
/// resolves cleanly to [`CheckedIntrinsicOutcome::OpaqueBarrier`].
#[must_use]
pub fn build_default_intrinsic_registry(
    backend: SemanticBackend,
    scope: IntrinsicScope,
    userops: &BTreeMap<u32, String>,
    capabilities: &BackendIntrinsicCapabilities,
) -> IntrinsicRegistry {
    let mut registry = IntrinsicRegistry::new(backend, scope.clone(), userops.clone());
    let family = language_family(&scope.language_id);

    for (&id, name) in userops {
        let maybe_decl = match (family, name.as_str()) {
            ("x86", "crc32") => {
                let (provenance, availability) = promote_with_backend(
                    &scope.language_id,
                    name,
                    backend,
                    capabilities,
                    &format!(
                        "Intel SDM Vol. 2 CRC32: fixed Castagnoli polynomial {X86_CRC32_POLY:#010x}"
                    ),
                );
                Some(IntrinsicDeclaration {
                    identity: IntrinsicIdentity {
                        scope: scope.clone(),
                        userop_id: id,
                        name: name.clone(),
                    },
                    signature: IntrinsicSignature {
                        inputs: vec![
                            OperandDecl {
                                name: "acc".to_string(),
                                kind: IntrinsicValueKind::BitVector,
                                width: IntrinsicWidthConstraint::OneOfBytes(vec![4, 8]),
                            },
                            OperandDecl {
                                name: "data".to_string(),
                                kind: IntrinsicValueKind::BitVector,
                                width: IntrinsicWidthConstraint::OneOfBytes(vec![1, 2, 4, 8]),
                            },
                        ],
                        output: Some(OperandDecl {
                            name: "crc".to_string(),
                            kind: IntrinsicValueKind::BitVector,
                            width: IntrinsicWidthConstraint::MatchesOperand(0),
                        }),
                    },
                    effects: IntrinsicEffects::pure_total(),
                    provenance,
                    availability,
                })
            }
            ("x86", "rdtsc") => {
                let (provenance, availability) = promote_with_backend(
                    &scope.language_id,
                    name,
                    backend,
                    capabilities,
                    "Intel SDM Vol. 2 RDTSC",
                );
                Some(IntrinsicDeclaration {
                    identity: IntrinsicIdentity {
                        scope: scope.clone(),
                        userop_id: id,
                        name: name.clone(),
                    },
                    signature: IntrinsicSignature {
                        inputs: Vec::new(),
                        output: Some(OperandDecl {
                            name: "tsc".to_string(),
                            kind: IntrinsicValueKind::UnsignedInt,
                            width: IntrinsicWidthConstraint::ExactBytes(8),
                        }),
                    },
                    effects: IntrinsicEffects {
                        memory: IntrinsicMemoryEffect::None,
                        registers: IntrinsicRegisterEffect::OutputOnly,
                        control: IntrinsicControlEffect::MayFault,
                        environment: IntrinsicEnvironmentEffect::ReadsHardwareState,
                        ordering: IntrinsicOrderingEffect::None,
                    },
                    provenance,
                    availability,
                })
            }
            ("x86", "LOCK") | ("x86", "UNLOCK") => {
                let (provenance, availability) = promote_with_backend(
                    &scope.language_id,
                    name,
                    backend,
                    capabilities,
                    "Intel SDM Vol. 2 LOCK/UNLOCK bus serialization",
                );
                Some(IntrinsicDeclaration {
                    identity: IntrinsicIdentity {
                        scope: scope.clone(),
                        userop_id: id,
                        name: name.clone(),
                    },
                    signature: IntrinsicSignature {
                        inputs: Vec::new(),
                        output: None,
                    },
                    effects: IntrinsicEffects {
                        memory: IntrinsicMemoryEffect::None,
                        registers: IntrinsicRegisterEffect::OutputOnly,
                        control: IntrinsicControlEffect::TotalNoTrap,
                        environment: IntrinsicEnvironmentEffect::Deterministic,
                        ordering: IntrinsicOrderingEffect::SeqCst,
                    },
                    provenance,
                    availability,
                })
            }
            ("x86", "syscall") => {
                let (provenance, availability) = promote_with_backend(
                    &scope.language_id,
                    name,
                    backend,
                    capabilities,
                    "x86 SYSCALL supervisor transition",
                );
                Some(IntrinsicDeclaration {
                    identity: IntrinsicIdentity {
                        scope: scope.clone(),
                        userop_id: id,
                        name: name.clone(),
                    },
                    signature: IntrinsicSignature {
                        inputs: Vec::new(),
                        output: None,
                    },
                    effects: IntrinsicEffects {
                        memory: IntrinsicMemoryEffect::ReadsAndWritesGlobal,
                        registers: IntrinsicRegisterEffect::ClobbersArchitecturalState,
                        control: IntrinsicControlEffect::MayTrapOrExit,
                        environment: IntrinsicEnvironmentEffect::ExternalSideEffect,
                        ordering: IntrinsicOrderingEffect::SeqCst,
                    },
                    provenance,
                    availability,
                })
            }
            ("AARCH64", "crc32b") | ("AARCH64", "crc32w") => {
                let (provenance, availability) = promote_with_backend(
                    &scope.language_id,
                    name,
                    backend,
                    capabilities,
                    &format!(
                        "ARMv8-A CRC32{{B,W}}/CRC32C{{B,W}}: the polynomial is the third operand \
                         (`crcpoly`: {AARCH64_CRC32_POLY:#010x} for CRC32, \
                         {AARCH64_CRC32C_POLY:#010x} for CRC32C), not fixed by the userop"
                    ),
                );
                Some(IntrinsicDeclaration {
                    identity: IntrinsicIdentity {
                        scope: scope.clone(),
                        userop_id: id,
                        name: name.clone(),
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
                            OperandDecl {
                                name: "poly".to_string(),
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
                    provenance,
                    availability,
                })
            }
            ("AARCH64", "DataMemoryBarrier") => {
                let (provenance, availability) = promote_with_backend(
                    &scope.language_id,
                    name,
                    backend,
                    capabilities,
                    "ARMv8-A DMB DataMemoryBarrier",
                );
                Some(IntrinsicDeclaration {
                    identity: IntrinsicIdentity {
                        scope: scope.clone(),
                        userop_id: id,
                        name: name.clone(),
                    },
                    signature: IntrinsicSignature {
                        inputs: vec![
                            OperandDecl {
                                name: "domain".to_string(),
                                kind: IntrinsicValueKind::UnsignedInt,
                                width: IntrinsicWidthConstraint::RangeBytes { min: 1, max: 4 },
                            },
                            OperandDecl {
                                name: "types".to_string(),
                                kind: IntrinsicValueKind::UnsignedInt,
                                width: IntrinsicWidthConstraint::RangeBytes { min: 1, max: 4 },
                            },
                        ],
                        output: None,
                    },
                    effects: IntrinsicEffects {
                        memory: IntrinsicMemoryEffect::None,
                        registers: IntrinsicRegisterEffect::OutputOnly,
                        control: IntrinsicControlEffect::TotalNoTrap,
                        environment: IntrinsicEnvironmentEffect::Deterministic,
                        ordering: IntrinsicOrderingEffect::SeqCst,
                    },
                    provenance,
                    availability,
                })
            }
            ("AARCH64", "CallSupervisor") => {
                let (provenance, availability) = promote_with_backend(
                    &scope.language_id,
                    name,
                    backend,
                    capabilities,
                    "ARMv8-A SVC supervisor exception",
                );
                Some(IntrinsicDeclaration {
                    identity: IntrinsicIdentity {
                        scope: scope.clone(),
                        userop_id: id,
                        name: name.clone(),
                    },
                    signature: IntrinsicSignature {
                        inputs: vec![OperandDecl {
                            name: "imm16".to_string(),
                            kind: IntrinsicValueKind::UnsignedInt,
                            width: IntrinsicWidthConstraint::ExactBytes(2),
                        }],
                        output: None,
                    },
                    effects: IntrinsicEffects {
                        memory: IntrinsicMemoryEffect::ReadsAndWritesGlobal,
                        registers: IntrinsicRegisterEffect::ClobbersArchitecturalState,
                        control: IntrinsicControlEffect::MayTrapOrExit,
                        environment: IntrinsicEnvironmentEffect::ExternalSideEffect,
                        ordering: IntrinsicOrderingEffect::SeqCst,
                    },
                    provenance,
                    availability,
                })
            }
            _ => None,
        };

        if let Some(decl) = maybe_decl {
            let _ = registry.register(decl);
        }
    }

    registry
}
