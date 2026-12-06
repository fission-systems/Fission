//! Decompile-one-function + snapshot-capture helper shared by every
//! verification tier. Wraps the same `decompile_with_rust_sleigh_with_facts`
//! call used by every other verification tier and consumes the typed render
//! artifacts returned by that call.

use fission_decompiler::{HirFunction, PreHirFunction, RustSleighDecompileConfig};
use fission_loader::loader::{FunctionInfo, LoadedBinary};
use fission_static::analysis::decomp::facts::FactStore;

/// Both IR snapshots for one function, captured from the same real
/// production decompile pass every other Fission entry point (CLI, tests)
/// goes through -- not a separate/parallel decompile path.
pub struct PreHirHirPair {
    pub prehir: PreHirFunction,
    pub hir: HirFunction,
    /// The globals the printed code declares, and the string literals it
    /// spells.
    pub globals: Vec<fission_decompiler::PrintedGlobal>,
    /// Each stack slot's offset from the canonical frame address, by name;
    /// a slot whose place in the frame is not proven is absent.
    pub frame_offsets: std::collections::BTreeMap<String, i64>,
    /// The callees the printed code calls with a declared prototype.
    pub declared_callees: std::collections::BTreeSet<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum DecompileError {
    #[error("decompile failed: {0}")]
    Decompile(String),
    #[error("decompile succeeded but PreHIR snapshot was not captured")]
    MissingPreHirSnapshot,
    #[error("decompile succeeded but HIR snapshot was not captured")]
    MissingHirSnapshot,
    #[error("decompile succeeded but typed render output was not captured")]
    MissingRenderOutput,
}

/// Decompile `func` in `binary` and return its PreHIR and HIR
/// (final structured) snapshots. A missing snapshot after a successful
/// decompile is treated as an error, not silently skipped -- every real
/// production decompile of a function produces both.
pub fn decompile_one(
    binary: &LoadedBinary,
    facts: &FactStore,
    func: &FunctionInfo,
) -> Result<PreHirHirPair, DecompileError> {
    let config = RustSleighDecompileConfig::cli_defaults();
    let result = fission_decompiler::decompile_with_rust_sleigh_with_facts(
        binary,
        facts,
        func.address,
        &func.name,
        &config,
        None,
        None,
    )
    .map_err(DecompileError::Decompile)?;

    let output = result
        .render_output
        .ok_or(DecompileError::MissingRenderOutput)?;
    let mut prehir = output.prehir.ok_or(DecompileError::MissingPreHirSnapshot)?;
    // The printed tree, not the earlier `hir_function` snapshot: type hints,
    // global recovery and presentation all run after that snapshot and all
    // change what the printed code computes.
    let hir = output
        .printed_hir
        .ok_or(DecompileError::MissingHirSnapshot)?;
    adopt_declared_return_signedness(&mut prehir, &hir);
    Ok(PreHirHirPair {
        prehir,
        hir,
        globals: output.printed_globals,
        frame_offsets: output.stack_slot_cfa_offsets,
        declared_callees: output.declared_callees,
    })
}

/// The PreHIR snapshot is taken before the signature overlay (debug info or a
/// matched prototype) retypes the printed tree, so the two trees can disagree
/// on the *declared* signedness of a return of the same width -- `uint f()`
/// before the overlay, `int f()` after it. The machine returns one register
/// image either way; the declaration is an external fact about how callers
/// read that image, not something either tree computed.
///
/// When the printed tree's return type was declared by such an overlay
/// (`surface_return_type_name` is set) and differs from PreHIR's inferred one
/// only in signedness, PreHIR adopts the declared signedness, so the tiers
/// compare the two trees under the signature the printed code states. Without
/// a declaration the difference stays a genuine divergence, and parameters are
/// left alone: their signedness decides how the body's comparisons, divisions
/// and widenings evaluate, so a retyped parameter is a change to compare.
fn adopt_declared_return_signedness(prehir: &mut PreHirFunction, hir: &HirFunction) {
    use fission_midend_core::ir::NirType;

    if hir.surface_return_type_name.is_none() || prehir.surface_return_type_name.is_some() {
        return;
    }
    if let (
        NirType::Int {
            bits: pre_bits,
            signed: pre_signed,
        },
        NirType::Int {
            bits: hir_bits,
            signed: hir_signed,
        },
    ) = (&prehir.return_type, &hir.return_type)
        && pre_bits == hir_bits
        && pre_signed != hir_signed
    {
        prehir.return_type = hir.return_type.clone();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fission_midend_core::ir::NirType;

    fn int(signed: bool) -> NirType {
        NirType::Int { bits: 32, signed }
    }

    fn pair(pre: NirType, hir: NirType, declared: Option<&str>) -> (PreHirFunction, HirFunction) {
        let prehir = PreHirFunction {
            return_type: pre,
            ..Default::default()
        };
        let hir = HirFunction {
            return_type: hir,
            surface_return_type_name: declared.map(str::to_string),
            ..Default::default()
        };
        (prehir, hir)
    }

    #[test]
    fn declared_return_signedness_is_adopted_by_prehir() {
        let (mut prehir, hir) = pair(int(false), int(true), Some("int"));
        adopt_declared_return_signedness(&mut prehir, &hir);
        assert_eq!(prehir.return_type, int(true));
    }

    #[test]
    fn undeclared_return_signedness_change_stays_a_difference() {
        let (mut prehir, hir) = pair(int(false), int(true), None);
        adopt_declared_return_signedness(&mut prehir, &hir);
        assert_eq!(prehir.return_type, int(false));
    }

    #[test]
    fn a_declared_return_of_another_width_is_not_adopted() {
        let (mut prehir, mut hir) = pair(int(false), int(true), Some("long"));
        hir.return_type = NirType::Int {
            bits: 64,
            signed: true,
        };
        adopt_declared_return_signedness(&mut prehir, &hir);
        assert_eq!(prehir.return_type, int(false));
    }
}
