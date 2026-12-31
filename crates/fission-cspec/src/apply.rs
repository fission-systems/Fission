//! Apply Ghidra `.cspec` data from `crates/fission-sleigh/specs/languages` onto [`NirRenderOptions`].
//!
//! Production binaries get `(language_id, compiler_spec_id)` from the loader and a register
//! map from SLEIGH; unit tests supply a minimal [`SlaRegisterMap`] for the target arch.

use super::loader::load_cspec_for_pair;
use super::register_model::{apply_register_model_for_options, register_model_for_language};
use super::{ResolvedPrototype, SlaRegisterMap};
use crate::{CallingConvention, NirRenderOptions};

/// Root of the checked-in Ghidra language tree (`crates/fission-sleigh/specs/languages`).
///
/// Honors the `FISSION_SLEIGH_SPEC_DIR` override so this crate resolves to the same tree as
/// `fission-sleigh` / `fission-core`. The override may point at either the specs root (which
/// contains `languages/`) or the `languages/` directory itself.
pub fn sleigh_languages_root() -> std::path::PathBuf {
    fission_core::resource_roots::find_sleigh_specs_root().join("languages")
}

/// Default `(language_id, compiler_spec_id)` for preview/tests when no binary load spec exists.
pub fn default_cspec_pair(options: &NirRenderOptions) -> Option<(String, String)> {
    // A Generic-ABI language (an imported processor with no table here) is
    // described only by its own `.cspec`. The others keep the pair their
    // calling convention names, as before the import.
    if options.calling_convention == CallingConvention::Generic {
        let lang = options.language_id.as_deref()?;
        let cspec = options
            .compiler_spec_id
            .clone()
            .unwrap_or_else(|| "default".to_string());
        return Some((lang.to_string(), cspec));
    }
    let fmt = options.format.to_ascii_uppercase();
    let pair = match options.calling_convention {
        CallingConvention::WindowsX64 => ("x86:LE:64:default", "windows"),
        CallingConvention::SystemVAmd64 => ("x86:LE:64:default", "gcc"),
        CallingConvention::X86_32 => (
            "x86:LE:32:default",
            if fmt.contains("PE") { "windows" } else { "gcc" },
        ),
        CallingConvention::AArch64 => {
            if options.is_big_endian {
                ("AARCH64:BE:64:v8A", "default")
            } else {
                ("AARCH64:LE:64:v8A", "default")
            }
        }
        CallingConvention::Arm32 => ("ARM:LE:32:v7", "default"),
        CallingConvention::PowerPc32 => ("PowerPC:BE:32:default", "default"),
        CallingConvention::PowerPc64 => ("PowerPC:BE:64:default", "default"),
        CallingConvention::LoongArch32 => ("Loongarch:LE:32:ilp32d", "default"),
        CallingConvention::LoongArch64 => ("Loongarch:LE:64:lp64d", "default"),
        CallingConvention::Mips32 => {
            if options.is_big_endian {
                ("MIPS:BE:32:default", "default")
            } else {
                ("MIPS:LE:32:default", "default")
            }
        }
        CallingConvention::Mips64 => {
            if options.is_big_endian {
                ("MIPS:BE:64:default", "default")
            } else {
                ("MIPS:LE:64:default", "default")
            }
        }
        CallingConvention::RiscV32 => ("RISCV:LE:32:default", "gcc"),
        CallingConvention::RiscV64 => ("RISCV:LE:64:default", "gcc"),
        CallingConvention::Generic => unreachable!("handled above"),
    };
    Some((pair.0.to_string(), pair.1.to_string()))
}

pub(crate) fn language_id_for_options(options: &NirRenderOptions) -> Option<String> {
    options
        .language_id
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| default_cspec_pair(options).map(|(lang, _)| lang))
}

fn cspec_pair_for_options(options: &NirRenderOptions) -> Option<(String, String)> {
    if let (Some(lang), Some(cspec)) = (
        options.language_id.as_deref().filter(|s| !s.is_empty()),
        options
            .compiler_spec_id
            .as_deref()
            .filter(|s| !s.is_empty()),
    ) {
        return Some((lang.to_string(), cspec.to_string()));
    }
    default_cspec_pair(options)
}

/// Populate cspec parameter, return, stack-pointer, and unaffected-register fields on
/// `options` from `proto`.
pub fn apply_resolved_proto_to_options(options: &mut NirRenderOptions, proto: &ResolvedPrototype) {
    options.cspec_param_offsets = Some(proto.int_param_offsets.clone());
    if proto.float_param_offsets.is_empty() {
        options.cspec_float_param_offsets = None;
        options.cspec_float_param_regs = None;
        options.cspec_float_shares_int_slots = false;
    } else {
        options.cspec_float_param_offsets = Some(proto.float_param_offsets.clone());
        options.cspec_float_param_regs = Some(proto.float_param_regs.clone());
        options.cspec_float_shares_int_slots = proto.float_shares_int_slots;
    }
    options.cspec_stack_arg_base = proto.stack_arg_base;
    options.cspec_stack_pointer_offset = proto.stack_pointer_offset;
    options.cspec_unaffected_offsets = proto.unaffected_offsets.clone();
    options.cspec_extrapop = proto.extrapop;
    options.cspec_return_offset = proto.return_offset;
    options.cspec_float_return_offset = proto.float_return_offset;
    options.cspec_return_second_offset = proto.return_second_offset;
    options.cspec_return_live_outs = proto.return_live_outs.clone();
}

/// Registers `(offset, size)` a callee may hand a result back in: the default
/// prototype's output entries, join pieces included (`EDX:EAX`, `r1:r0`), and
/// on x86 the x87 and full SSE registers the spec's output list does not name.
///
/// `None` when the compiler spec does not say, so a caller that is proving a
/// result unused must then assume it is used.
#[must_use]
pub fn return_output_registers(options: &NirRenderOptions) -> Option<Vec<(u64, u32)>> {
    let mut outputs: Vec<(u64, u32)> = options
        .cspec_return_live_outs
        .as_ref()?
        .iter()
        .copied()
        .filter(|(offset, _)| {
            !options.cspec_unaffected_offsets.contains(offset)
                && options.cspec_stack_pointer_offset != Some(*offset)
        })
        .collect();
    if options.calling_convention.is_x86() {
        let registers = options.sla_register_map.as_ref()?;
        outputs.extend(
            registers
                .iter()
                .filter(|(_, name)| {
                    ["st0", "st1", "xmm0", "xmm1"]
                        .iter()
                        .any(|register| name.eq_ignore_ascii_case(register))
                })
                .map(|(&storage, _)| storage),
        );
    }
    outputs.sort_unstable();
    outputs.dedup();
    (!outputs.is_empty()).then_some(outputs)
}

/// Load `.cspec` for `options.calling_convention` and populate cspec override fields.
///
/// Returns `true` when a prototype was resolved and applied.
pub fn apply_cspec_for_options(options: &mut NirRenderOptions, reg_map: &SlaRegisterMap) -> bool {
    let Some((language_id, compiler_spec_id)) = cspec_pair_for_options(options) else {
        return false;
    };
    apply_cspec_for_pair(options, &language_id, &compiler_spec_id, reg_map)
}

/// Load `.cspec` for an explicit Ghidra pair and populate cspec override fields.
pub fn apply_cspec_for_pair(
    options: &mut NirRenderOptions,
    language_id: &str,
    compiler_spec_id: &str,
    reg_map: &SlaRegisterMap,
) -> bool {
    let languages_root = sleigh_languages_root();
    let Some(resolved) =
        load_cspec_for_pair(&languages_root, language_id, compiler_spec_id, reg_map)
    else {
        return false;
    };
    options.cspec_alloca_probe_targets = resolved.callfixup_targets("alloca_probe");
    options.cspec_return_thunk_targets = resolved.callfixup_targets("x86_return_thunk");
    let Some(proto) = resolved.default_proto.as_ref() else {
        return false;
    };
    apply_resolved_proto_to_options(options, proto);
    true
}

/// Integer parameter register offsets from `.cspec` (empty when not loaded).
pub(crate) fn int_param_offsets(options: &NirRenderOptions) -> &[u64] {
    options.cspec_param_offsets.as_deref().unwrap_or(&[])
}

/// Ensure cspec fields are populated when missing.
pub(crate) fn ensure_cspec(options: &mut NirRenderOptions, reg_map: &SlaRegisterMap) {
    ensure_sla_register_map(options);
    if options.cspec_param_offsets.is_some() && options.cspec_stack_pointer_offset.is_some() {
        return;
    }
    let map = options
        .sla_register_map
        .as_ref()
        .map(|offset_map| sla_register_map_from_offset_map(offset_map))
        .unwrap_or_else(|| reg_map.clone());
    let _ = apply_cspec_for_options(options, &map);
}

/// Populate `sla_register_map` from the checked-in SLA register model when absent.
pub(crate) fn ensure_sla_register_map(options: &mut NirRenderOptions) {
    if options.sla_register_map.is_none() {
        let _ = apply_register_model_for_options(options);
    }
}

/// Inverted `(offset,size)→name` map as name→`(offset,size)` for cspec resolution.
pub(crate) fn sla_name_index(options: &NirRenderOptions) -> Option<SlaRegisterMap> {
    options
        .sla_register_map
        .as_ref()
        .map(|map| sla_register_map_from_offset_map(map))
}

/// Cached SLA register model for the preview/default language pair.
pub(crate) fn register_model(
    options: &NirRenderOptions,
) -> Option<std::sync::Arc<super::register_model::RegisterModel>> {
    language_id_for_options(options)
        .and_then(|lang| register_model_for_language(&lang))
        .or_else(|| {
            default_cspec_pair(options).and_then(|(lang, _)| register_model_for_language(&lang))
        })
}

pub(crate) fn sla_register_map_from_offset_map(
    map: &std::collections::HashMap<(u64, u32), String>,
) -> SlaRegisterMap {
    let mut name_index: SlaRegisterMap = SlaRegisterMap::default();
    super::register_model::add_register_aliases(&mut name_index, map);
    name_index
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::HashMap;

    #[test]
    fn return_output_registers_are_the_outputs_without_preserved_registers() {
        let mut options = NirRenderOptions {
            cspec_return_live_outs: Some(vec![(0, 4), (4, 4), (8, 4), (16, 4)]),
            cspec_unaffected_offsets: vec![16],
            cspec_stack_pointer_offset: Some(8),
            ..Default::default()
        };
        assert_eq!(
            return_output_registers(&options),
            Some(vec![(0, 4), (4, 4)])
        );
        options.cspec_return_live_outs = None;
        assert_eq!(return_output_registers(&options), None);
    }

    #[test]
    fn empty_int_param_offsets_still_populates_cspec_param_offsets_for_x86_32() {
        let mut options = NirRenderOptions {
            calling_convention: CallingConvention::X86_32,
            format: "PE".to_string(),
            is_64bit: false,
            pointer_size: 4,
            ..Default::default()
        };
        let proto = ResolvedPrototype {
            return_live_outs: None,
            name: "__stdcall".to_string(),
            int_param_offsets: Vec::new(),
            float_param_offsets: Vec::new(),
            float_param_regs: Vec::new(),
            float_shares_int_slots: false,
            return_offset: Some(0x00),
            return_second_offset: None,
            float_return_offset: None,
            stack_pointer_offset: Some(0x10),
            stack_arg_base: Some(4),
            extrapop: None,
            unaffected_offsets: vec![0x10, 0x14],
            killedbycall_offsets: vec![0x00],
        };
        apply_resolved_proto_to_options(&mut options, &proto);
        assert_eq!(options.cspec_param_offsets, Some(Vec::new()));
        assert_eq!(options.cspec_extrapop, None);
        // Now `ensure_cspec` must preserve the already-applied explicit prototype.
        options.cspec_stack_arg_base = Some(42);
        ensure_cspec(&mut options, &SlaRegisterMap::default());
        assert_eq!(options.cspec_stack_arg_base, Some(42));
    }

    /// `rdx` is the second return register of the SysV prototype alone: Go
    /// returns its second word in `rbx`, and Win64 returns one register.
    #[test]
    fn the_second_return_register_is_the_prototypes_own() {
        let language = "x86:LE:64:default";
        let model = crate::register_model::register_model_for_language(language).expect("model");
        let reg_map = model.to_sla_register_map();
        for (compiler, second) in [("gcc", Some(0x10)), ("golang", None), ("windows", None)] {
            let resolved =
                load_cspec_for_pair(&sleigh_languages_root(), language, compiler, &reg_map)
                    .unwrap_or_else(|| panic!("{compiler}: no cspec"));
            let proto = resolved.default_proto.expect("default prototype");
            assert_eq!(proto.return_offset, Some(0), "{compiler}");
            assert_eq!(proto.return_second_offset, second, "{compiler}");
        }
    }

    #[test]
    fn sla_register_map_from_offset_map_populates_aliases() {
        let mut offset_map = std::collections::HashMap::new();
        offset_map.insert((0x00, 4), "r0".to_string());
        offset_map.insert((0x78, 4), "s8".to_string());
        let sla = sla_register_map_from_offset_map(&offset_map);
        assert_eq!(sla.get("ZERO"), Some(&(0x00, 4)));
        assert_eq!(sla.get("FP"), Some(&(0x78, 4)));
        assert_eq!(sla.get("S8"), Some(&(0x78, 4)));
    }
}
