//! Explicit typed scalar return observation against a real guest call.
//!
//! The caller supplies an independently known fixed prototype and raw ABI
//! arguments. A return agreement is **not** VerifyOutcome::Equivalent: this
//! narrowly observes a single return value, not the callee's memory effects,
//! saved registers, calls, FP control state, or an independently recovered
//! signature in a stripped binary.

use anyhow::{Result, ensure};
use fission_emulator::RunOutcome;
use fission_emulator::arch::typed_abi::{AbiType, AbiValue};
use fission_midend_core::ir::{HirFunction, NirType};
use fission_midend_prehir::PreHirFunction;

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

fn tree_return(run: eval::Run, ty: AbiType) -> Result<AbiValue> {
    let raw = run
        .ret
        .ok_or_else(|| anyhow::anyhow!("typed return observation: tree did not return a value"))?;
    let mask = (1u128 << (8 * ty.bytes())) - 1;
    let bits = raw as u64 as u128 & mask;
    Ok(AbiValue { ty, bits })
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
    let raw = args
        .iter()
        .map(|arg| arg.bits as u64 as i64)
        .collect::<Vec<_>>();
    let world = World::default();
    let prehir = tree_return(
        eval::prehir::run_typed_scalar(prehir, &raw, &world)?,
        return_type,
    )?;
    let hir = tree_return(eval::hir::run_typed_scalar(hir, &raw, &world)?, return_type)?;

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

#[cfg(test)]
mod tests {
    use super::*;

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
