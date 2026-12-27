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
    /// The name the printed code spells for each variable `prehir` and `hir`
    /// name differently: what a report shows a reader of that code.
    pub surface_names: std::collections::BTreeMap<String, String>,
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
    /// What the lift both trees were built from leaves out of the function.
    /// Agreement between the trees says nothing about the missing
    /// instructions.
    pub incomplete_lift: Option<fission_decompiler::IncompleteLift>,
}

impl PreHirHirPair {
    /// Why an agreeing result cannot be reported as equivalence: the trees
    /// were built from only part of the function.
    pub fn agreement_is_vacuous(&self) -> Option<String> {
        self.incomplete_lift
            .as_ref()
            .map(|incomplete| format!("incomplete lift: {}", incomplete.message))
    }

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
        // The overlay rewrites the NIR return type only for the integer
        // spellings it recognises. For any other debug type name the HIR
        // signedness still comes from inference, so a flip there is not
        // grounded in the debug info and must stay a difference. Require the
        // HIR type to be exactly what the debug spelling implies.
        let Some((debug_bits, debug_signed)) = overlaid_integer_return_type(debug_ret) else {
            return false;
        };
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
            ) if pre_bits == hir_bits
                && pre_signed != hir_signed
                && *hir_bits == debug_bits
                && *hir_signed == debug_signed
        )
    }
}

/// The integer return types the builder's debug-info overlay writes into the
/// NIR return type, keyed by the debug spelling. This mirrors
/// `surface_integer_return_type` in fission-pcode's builder (`type_hints.rs`),
/// which this crate does not depend on; a spelling missing here only makes the
/// exemption above narrower (the difference is reported), never wider.
fn overlaid_integer_return_type(type_name: &str) -> Option<(u32, bool)> {
    let normalized = type_name
        .trim()
        .trim_start_matches("const ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    if normalized.contains('*') {
        return None;
    }
    Some(match normalized.as_str() {
        "int" | "signed int" => (32, true),
        "unsigned int" | "uint" | "dword" | "undefined4" => (32, false),
        "short" | "signed short" => (16, true),
        "unsigned short" | "word" | "undefined2" => (16, false),
        "char" | "signed char" => (8, true),
        "unsigned char" | "byte" | "undefined1" => (8, false),
        _ => return None,
    })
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

    let incomplete_lift = result.incomplete_lift;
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
        surface_names: output.surface_names,
        debug_info_declares_void,
        debug_info_return_type,
        incomplete_lift,
    })
}

#[cfg(test)]
mod tests {
    use super::PreHirHirPair;
    use fission_decompiler::{HirFunction, PreHirFunction};
    use fission_midend_core::ir::NirType;

    fn int(bits: u32, signed: bool) -> NirType {
        NirType::Int { bits, signed }
    }

    /// PreHIR returns `pre`, HIR returns `hir` with surface name `surface`,
    /// and debug info declares `debug`.
    fn pair(
        debug: Option<&str>,
        surface: Option<&str>,
        pre: NirType,
        hir: NirType,
    ) -> PreHirHirPair {
        PreHirHirPair {
            prehir: PreHirFunction {
                return_type: pre,
                ..Default::default()
            },
            hir: HirFunction {
                return_type: hir,
                surface_return_type_name: surface.map(str::to_string),
                ..Default::default()
            },
            globals: Vec::new(),
            frame_offsets: Default::default(),
            declared_callees: Default::default(),
            surface_names: Default::default(),
            debug_info_declares_void: false,
            debug_info_return_type: debug.map(str::to_string),
            incomplete_lift: None,
        }
    }

    #[test]
    fn a_debug_int_overlay_licenses_the_signedness_difference() {
        let p = pair(Some("int"), Some("int"), int(32, false), int(32, true));
        assert!(p.debug_info_overrides_return_signedness());
    }

    /// The overlay does not rewrite `unsigned long`, so HIR's signedness came
    /// from inference: a flip there is a decompiler difference to report.
    #[test]
    fn a_spelling_the_overlay_does_not_write_licenses_nothing() {
        let p = pair(
            Some("unsigned long"),
            Some("unsigned long"),
            int(64, false),
            int(64, true),
        );
        assert!(!p.debug_info_overrides_return_signedness());
    }

    /// HIR disagrees with what the debug spelling implies.
    #[test]
    fn hir_signedness_must_be_the_debug_types() {
        let p = pair(
            Some("unsigned int"),
            Some("unsigned int"),
            int(32, true),
            int(32, false),
        );
        assert!(p.debug_info_overrides_return_signedness());
        let flipped = pair(
            Some("unsigned int"),
            Some("unsigned int"),
            int(32, false),
            int(32, true),
        );
        assert!(!flipped.debug_info_overrides_return_signedness());
    }

    #[test]
    fn void_missing_or_mismatched_debug_info_licenses_nothing() {
        for (debug, surface) in [
            (None, Some("int")),
            (Some("void"), Some("void")),
            (Some("int"), None),
            (Some("int"), Some("short")),
        ] {
            let p = pair(debug, surface, int(32, false), int(32, true));
            assert!(
                !p.debug_info_overrides_return_signedness(),
                "{debug:?}/{surface:?}"
            );
        }
    }

    #[test]
    fn width_or_equal_signedness_differences_are_not_signedness_overlays() {
        let wider = pair(Some("int"), Some("int"), int(64, false), int(32, true));
        assert!(!wider.debug_info_overrides_return_signedness());
        let same = pair(Some("int"), Some("int"), int(32, true), int(32, true));
        assert!(!same.debug_info_overrides_return_signedness());
    }
}
