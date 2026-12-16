//! Explicit typed scalar return observation against a real guest call.
//!
//! The caller supplies an independently known fixed prototype and raw ABI
//! arguments. A return agreement is **not** VerifyOutcome::Equivalent: this
//! narrowly observes a single return value, not the callee's memory effects,
//! saved registers, calls, FP control state, or an independently recovered
//! signature in a stripped binary.

use anyhow::{Context, Result, ensure};
use fission_emulator::RunOutcome;
use fission_emulator::arch::typed_abi::{AbiType, AbiValue};
use fission_midend_core::ir::{HirFunction, NirType};
use fission_midend_prehir::PreHirFunction;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use crate::emu_driver::{EmulatorHarness, TypedCallOutcome};
use crate::eval::{self, World};

#[derive(Debug)]
pub enum TypedScalarReturnObservation {
    Returned {
        machine: AbiValue,
        prehir: AbiValue,
        hir: AbiValue,
    },
    NonReturning(RunOutcome),
}

impl TypedScalarReturnObservation {
    /// Only the declared return carrier for this one input agreed.
    pub fn return_agrees(&self) -> bool {
        matches!(self, Self::Returned { machine, prehir, hir } if machine == prehir && machine == hir)
    }
}

fn scalar_type(ty: &NirType) -> Option<AbiType> {
    Some(match ty {
        NirType::Bool | NirType::Int { bits: 8, .. } => AbiType::I8,
        NirType::Int { bits: 16, .. } => AbiType::I16,
        NirType::Int { bits: 32, .. } => AbiType::I32,
        NirType::Int { bits: 64, .. } | NirType::Ptr(_) => AbiType::I64,
        NirType::Float { bits: 32 } => AbiType::F32,
        NirType::Float { bits: 64 } => AbiType::F64,
        _ => return None,
    })
}

fn check_signature<'a>(
    params: impl Iterator<Item = &'a NirType>,
    ret: &NirType,
    args: &[AbiValue],
    return_type: AbiType,
) -> Result<()> {
    let params = params.collect::<Vec<_>>();
    ensure!(
        params.len() == args.len(),
        "typed return observation: argument count differs from the supplied prototype"
    );
    for (index, (ty, arg)) in params.into_iter().zip(args).enumerate() {
        ensure!(
            scalar_type(ty) == Some(arg.ty),
            "typed return observation: argument {index} has a different ABI carrier"
        );
        if matches!(ty, NirType::Bool) {
            ensure!(arg.bits <= 1, "typed return observation: non-boolean input");
        }
        ensure!(
            AbiValue::new(arg.ty, arg.bits).is_some(),
            "typed return observation: argument does not fit its ABI carrier"
        );
    }
    ensure!(
        scalar_type(ret) == Some(return_type),
        "typed return observation: tree return type has a different ABI carrier"
    );
    Ok(())
}

fn tree_return(run: &eval::Run, ty: AbiType) -> Result<AbiValue> {
    let raw = run
        .ret
        .ok_or_else(|| anyhow::anyhow!("typed return observation: tree did not return a value"))?;
    let mask = (1u128 << (8 * ty.bytes())) - 1;
    let bits = raw as u64 as u128 & mask;
    Ok(AbiValue { ty, bits })
}

fn check_prototypes(
    prehir: &PreHirFunction,
    hir: &HirFunction,
    args: &[AbiValue],
    return_type: AbiType,
) -> Result<()> {
    ensure!(
        prehir.variadic_fixed_arity.is_none()
            && hir.variadic_fixed_arity.is_none()
            && !hir.has_unknown_arity_prototype,
        "typed return observation: variadic or unknown prototype"
    );
    ensure!(
        hir.is_64bit && prehir.is_64bit && !hir.is_big_endian && !prehir.is_big_endian,
        "typed return observation: only little-endian 64-bit scalar trees are supported"
    );
    check_signature(
        prehir.params.iter().map(|p| &p.ty),
        &prehir.return_type,
        args,
        return_type,
    )?;
    check_signature(
        hir.params.iter().map(|p| &p.ty),
        &hir.return_type,
        args,
        return_type,
    )?;
    Ok(())
}

/// Compare the raw return bits of independently supplied scalar ABI values
/// in PreHIR, HIR and the real machine. Both tree signatures must match the
/// external prototype's register/stack carrier classes before any execution.
/// This currently accepts only scalar f32/f64 and integer/pointer carriers;
/// the 128-bit machine API exists, but vectors have no typed tree value yet.
///
/// The tree evaluator has no call stubs or external memory in this mode.
/// A body that needs those returns an error. This API is deliberately not
/// plugged into the existing full ground-truth verdict pipeline.
pub fn observe_typed_scalar_return(
    harness: &mut EmulatorHarness,
    address: u64,
    prehir: &PreHirFunction,
    hir: &HirFunction,
    args: &[AbiValue],
    return_type: AbiType,
) -> Result<TypedScalarReturnObservation> {
    check_prototypes(prehir, hir, args, return_type)?;
    let raw = args
        .iter()
        .map(|arg| arg.bits as u64 as i64)
        .collect::<Vec<_>>();
    let world = World::default();
    let prehir = tree_return(
        &eval::prehir::run_typed_scalar(prehir, &raw, &world)?,
        return_type,
    )?;
    let hir = tree_return(
        &eval::hir::run_typed_scalar(hir, &raw, &world)?,
        return_type,
    )?;

    match harness.call_typed(address, args, Some(return_type))? {
        TypedCallOutcome::Returned(Some(machine)) => Ok(TypedScalarReturnObservation::Returned {
            machine,
            prehir,
            hir,
        }),
        TypedCallOutcome::Returned(None) => {
            anyhow::bail!("typed return observation: machine returned no value")
        }
        TypedCallOutcome::Other(outcome) => Ok(TypedScalarReturnObservation::NonReturning(outcome)),
    }
}

/// For a single caller-specified, bounded memory observation. Values and
/// write footprints are compared independently, including same-value stores.
#[derive(Debug, PartialEq, Eq)]
pub struct TypedScalarEffects {
    pub returned: AbiValue,
    pub memory: BTreeMap<u64, u8>,
    pub written: BTreeSet<u64>,
    pub read: BTreeSet<u64>,
}

#[derive(Debug)]
pub enum TypedScalarEffectObservation {
    // Boxed: three byte maps dwarf the non-returning variant.
    Returned {
        machine: Box<TypedScalarEffects>,
        prehir: Box<TypedScalarEffects>,
        hir: Box<TypedScalarEffects>,
    },
    NonReturning(RunOutcome),
}

impl TypedScalarEffectObservation {
    /// Agreement only on this input and explicitly declared ranges, not
    /// VerifyOutcome::Equivalent or a general effect/termination proof.
    pub fn observed_effects_agree(&self) -> bool {
        matches!(self, Self::Returned { machine, prehir, hir } if machine == prehir && machine == hir)
    }
}

const MAX_OBSERVED_BYTES: usize = 64 * 1024;

pub(crate) fn observed_addresses(ranges: &[Range<u64>]) -> Result<BTreeSet<u64>> {
    let mut addresses = BTreeSet::new();
    for range in ranges {
        let len = range
            .end
            .checked_sub(range.start)
            .context("reversed typed memory range")?;
        ensure!(
            len <= MAX_OBSERVED_BYTES as u64,
            "typed memory observation range too large"
        );
        for address in range.clone() {
            addresses.insert(address);
            ensure!(
                addresses.len() <= MAX_OBSERVED_BYTES,
                "typed memory observation too large"
            );
        }
    }
    ensure!(
        !addresses.is_empty(),
        "typed memory observation needs nonempty ranges"
    );
    Ok(addresses)
}

fn tree_effects(
    run: &eval::Run,
    return_type: AbiType,
    image: &[(u64, u8)],
) -> Result<TypedScalarEffects> {
    ensure!(
        run.calls.is_empty() && !run.ended_in_no_return,
        "typed memory tree is not a leaf"
    );
    let mut memory: BTreeMap<_, _> = image.iter().copied().collect();
    let mut written = BTreeSet::new();
    for (&addr, &byte) in &run.writes {
        let previous = memory.get_mut(&addr).with_context(|| {
            format!("typed memory tree write outside declared ranges at {addr:#x}")
        })?;
        *previous = byte;
        written.insert(addr);
    }
    ensure!(
        run.reads.iter().all(|addr| memory.contains_key(addr)),
        "typed memory tree read outside declared ranges"
    );
    Ok(TypedScalarEffects {
        returned: tree_return(run, return_type)?,
        memory,
        written,
        read: run.reads.clone(),
    })
}

/// Compare typed scalar return, final bytes and distinct read/write footprints on
/// independently supplied ranges of mapped memory. Both trees read the same
/// unseeded initial bytes that the machine receives. Tree reads outside the
/// supplied memory, reported writes outside it, calls, userops and syscalls
/// are refused. The exact synthetic return-address slot is the sole read
/// exemption; access order and multiplicity are not compared.
/// This intentionally cannot exclude private stack writes or verify complete
/// process state, FP status effects, or all admissible inputs.
pub fn observe_typed_scalar_effects(
    harness: &mut EmulatorHarness,
    address: u64,
    prehir: &PreHirFunction,
    hir: &HirFunction,
    args: &[AbiValue],
    return_type: AbiType,
    ranges: &[Range<u64>],
) -> Result<TypedScalarEffectObservation> {
    check_prototypes(prehir, hir, args, return_type)?;
    let addresses = observed_addresses(ranges)?;
    let image = harness.typed_observation_image(&addresses)?;
    let raw = args
        .iter()
        .map(|arg| arg.bits as u64 as i64)
        .collect::<Vec<_>>();
    let world = World {
        image: &image,
        ..World::default()
    };
    let prehir = tree_effects(
        &eval::prehir::run_typed_scalar(prehir, &raw, &world)?,
        return_type,
        &image,
    )?;
    let hir = tree_effects(
        &eval::hir::run_typed_scalar(hir, &raw, &world)?,
        return_type,
        &image,
    )?;
    let (outcome, written, read) =
        harness.call_typed_observed_leaf(address, args, return_type, &addresses)?;
    match outcome {
        TypedCallOutcome::Returned(Some(returned)) => {
            let memory = addresses
                .iter()
                .map(|&addr| {
                    let bytes = harness.read_memory(addr, 1)?;
                    Ok((
                        addr,
                        *bytes
                            .first()
                            .context("typed memory read returned no byte")?,
                    ))
                })
                .collect::<Result<BTreeMap<_, _>>>()?;
            let machine = TypedScalarEffects {
                returned,
                memory,
                written,
                read,
            };
            Ok(TypedScalarEffectObservation::Returned {
                machine: Box::new(machine),
                prehir: Box::new(prehir),
                hir: Box::new(hir),
            })
        }
        TypedCallOutcome::Returned(None) => anyhow::bail!("typed memory machine returned no value"),
        TypedCallOutcome::Other(outcome) => Ok(TypedScalarEffectObservation::NonReturning(outcome)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_footprint_detects_same_value_store_and_refuses_outside_writes() {
        let image = [(0x10, 0), (0x11, 2)];
        let mut run = eval::Run {
            ret: Some(0),
            ..Default::default()
        };
        let no_write = tree_effects(&run, AbiType::F32, &image).unwrap();
        run.writes.insert(0x10, 0);
        let wrote = tree_effects(&run, AbiType::F32, &image).unwrap();
        assert_eq!(no_write.memory, wrote.memory);
        assert_ne!(no_write, wrote);
        run.reads.insert(0x11);
        let read = tree_effects(&run, AbiType::F32, &image).unwrap();
        assert_ne!(wrote, read);
        run.reads.insert(0x12);
        assert!(tree_effects(&run, AbiType::F32, &image).is_err());
        run.reads.clear();
        run.writes.insert(0x12, 0);
        assert!(tree_effects(&run, AbiType::F32, &image).is_err());
        assert_eq!(
            observed_addresses(&[0x10..0x12, 0x11..0x13]).unwrap(),
            BTreeSet::from([0x10, 0x11, 0x12])
        );
        let too_large = 0..(MAX_OBSERVED_BYTES as u64 + 1);
        assert!(observed_addresses(std::slice::from_ref(&too_large)).is_err());
    }

    #[test]
    fn supplied_carrier_is_not_inferred_from_the_tree_under_test() {
        let fp = NirType::Float { bits: 64 };
        let int = NirType::Int {
            bits: 64,
            signed: false,
        };
        let arg = AbiValue::new(AbiType::F64, 1.0f64.to_bits().into()).unwrap();
        assert!(check_signature([&fp].into_iter(), &fp, &[arg], AbiType::F64).is_ok());
        assert!(check_signature([&int].into_iter(), &fp, &[arg], AbiType::F64).is_err());
        assert!(check_signature([&fp].into_iter(), &int, &[arg], AbiType::F64).is_err());
        assert!(check_signature([].into_iter(), &fp, &[arg], AbiType::F64).is_err());
    }
}
