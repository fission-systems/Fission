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
    /// The binary's own debug info (DWARF or PDB) declares this function
    /// `void`. Only that source licenses leaving the return register out of a
    /// comparison: a `void` the decompiler inferred, took from a signature
    /// database or from a user signature is the thing under test, and a
    /// wrongly dropped return value must still be seen.
    pub debug_info_declares_void: bool,
    /// Raw return type string declared by the binary's own debug info (DWARF or
    /// PDB), when non-empty. Used alongside `hir.surface_return_type_name` to
    /// distinguish an explicit debug-info signedness overlay (`PreHIR` uint vs
    /// `HIR` int) from an ungrounded signedness flip inside the decompiler.
    pub debug_info_return_type: Option<String>,
}

impl PreHirHirPair {
    /// Whether `self.prehir` and `self.hir` differ on return type solely
    /// because debug info declared a non-void integer return type at the same
    /// bit width (`PreHIR` machine-inferred signedness vs `HIR` debug-overlay
    /// signedness).
    pub fn debug_info_overrides_return_signedness(&self) -> bool {
        self.debug_info_overrides_return_signedness_for(&self.hir)
    }

    /// Same check parameterized over an arbitrary candidate `hir` (for example,
    /// during mutation testing against `pair.prehir`).
    pub fn debug_info_overrides_return_signedness_for(&self, hir: &HirFunction) -> bool {
        let Some(debug_ret) = self.debug_info_return_type.as_deref() else {
            return false;
        };
        if debug_ret == "void" {
            return false;
        }
        let Some(surface) = hir.surface_return_type_name.as_deref().map(str::trim) else {
            return false;
        };
        if surface != debug_ret {
            return false;
        }
        matches!(
            (&self.prehir.return_type, &hir.return_type),
            (
                fission_midend_core::ir::NirType::Int {
                    bits: pre_bits,
                    signed: pre_signed,
                },
                fission_midend_core::ir::NirType::Int {
                    bits: hir_bits,
                    signed: hir_signed,
                },
            ) if pre_bits == hir_bits && pre_signed != hir_signed
        )
    }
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
    let prehir = output.prehir.ok_or(DecompileError::MissingPreHirSnapshot)?;
    // The printed tree, not the earlier `hir_function` snapshot: type hints,
    // global recovery and presentation all run after that snapshot and all
    // change what the printed code computes.
    let hir = output
        .printed_hir
        .ok_or(DecompileError::MissingHirSnapshot)?;
    let debug_info_return_type = facts
        .preferred_debug_function(func.address)
        .and_then(|debug| debug.return_type.as_deref())
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_string);
    let debug_info_declares_void = debug_info_return_type.as_deref() == Some("void");
    Ok(PreHirHirPair {
        prehir,
        hir,
        globals: output.printed_globals,
        frame_offsets: output.stack_slot_cfa_offsets,
        declared_callees: output.declared_callees,
        debug_info_declares_void,
        debug_info_return_type,
    })
}
