use crate::engine::NirEngineMode;
use crate::rust_sleigh::decode::render_pcode_text;
use crate::rust_sleigh::return_address_thunk::fold_return_address_calls;
use crate::rust_sleigh::{
    RustSleighDecompileConfig, RustSleighDecompileResult, RustSleighPipelineEvidence,
};
use crate::types::NirSelection;
use crate::{NirRenderOptions, PcodeFunction};
use fission_loader::loader::LoadedBinary;
use fission_static::analysis::decomp::facts::FactStore;

pub(crate) fn should_retry_with_strict_indirect_stop(error: &str) -> bool {
    let lower = error.to_ascii_lowercase();
    lower.contains("unsupported pcode pattern")
        || lower.contains("nir_unsupported")
        || lower.contains("unsupported opcode")
}

/// Attempt to resolve the `.cspec` and `.pspec` specs for `binary` and inject
/// Ghidra-style overrides into `options`.
///
/// Uses the Ghidra-style `.ldefs` index to resolve the exact `.cspec` and `.pspec`
/// filenames for the binary's `(language_id, compiler_spec_id)` pair — covering all
/// architectures in `crates/fission-sleigh/specs/languages/`.
///
/// ## `.cspec` populates:
/// - `cspec_param_offsets` — integer parameter register REGISTER-space offsets
/// - `cspec_stack_arg_base` — stack argument base offset
/// - `sla_register_map` — inverted SLA `(offset, size)` → name for all registers
/// - `cspec_alloca_probe_targets` — names covered by the compiler's stack-probe callfixup
///
/// ## `.pspec` populates:
/// - `pspec_programcounter` — authoritative PC register name (`RIP`, `pc`, …)
/// - `pspec_tracked_context` — register constants (e.g. `DF=0` on x86-64)
/// - `pspec_hidden_registers` — internal SLEIGH context variables to suppress
///
/// Best-effort: if any spec is unavailable, options are returned unchanged.
pub(crate) fn apply_spec_overrides(binary: &LoadedBinary, options: &mut NirRenderOptions) {
    let Some(load_spec) = binary.load_spec() else {
        return;
    };

    let language_id = load_spec.pair.language_id.as_str();
    let compiler_spec_id = load_spec.pair.compiler_spec_id.as_str();

    // Step 1: register name → (offset, size) table used for cspec name resolution.
    //
    // Sourced from the checked-in `.slaspec` register model under
    // `crates/fission-sleigh/specs/languages`. We deliberately do NOT read Ghidra's packaged `.sla`
    // (`vendor/`): `vendor/` is a reference-only corpus and must not be a production
    // dependency. `crate::seed_nir_render_options` via `seed_nir_render_options` seeds `sla_register_map`
    // from the same model via `ensure_sla_register_map()`; we keep that map when present.
    let Some(model) = fission_pcode::midend::cspec::register_model_for_language(language_id) else {
        return;
    };
    let reg_map = model.to_sla_register_map();
    if options.sla_register_map.is_none() {
        options.sla_register_map = Some(model.to_offset_map().into_iter().collect());
    }

    let languages_root = fission_sleigh::compiler::sleigh_languages_root();

    // Step 3: Ghidra-style exact .cspec lookup via .ldefs index.
    if let Some(resolved) = fission_pcode::midend::cspec::loader::load_cspec_for_pair(
        &languages_root,
        language_id,
        compiler_spec_id,
        &reg_map,
    ) {
        options.cspec_alloca_probe_targets = resolved.callfixup_targets("alloca_probe");
        options.cspec_return_thunk_targets = resolved.callfixup_targets("x86_return_thunk");
        options.cspec_callother_noops = resolved.callother_noops().into_iter().collect();
        let register_bits = |bits: &fission_pcode::midend::cspec::CspecRegisterBits| {
            (bits.register.clone(), bits.mask, bits.value)
        };
        options.cspec_entry_register_bits = resolved
            .register_state
            .entry
            .iter()
            .map(register_bits)
            .collect();
        options.cspec_call_return_register_bits = resolved
            .register_state
            .call_return
            .iter()
            .map(|state| state.iter().map(register_bits).collect())
            .collect();
        if let Some(proto) = resolved.default_proto.as_ref() {
            fission_pcode::midend::cspec::apply::apply_resolved_proto_to_options(options, proto);
        }
    }

    // Step 4: Ghidra-style .pspec lookup via the same .ldefs index.
    //
    // `.pspec` is language-level (not compiler-variant-level), but the `.ldefs` index
    // stores `processorspec="..."` per language, so any compiler_spec_id that maps to
    // the same language_id yields the same pspec.  We use the first hit.
    if let Some(pspec) = fission_pcode::midend::cspec::pspec::load_pspec_for_pair(
        &languages_root,
        language_id,
        compiler_spec_id,
    ) {
        if let Some(pc) = pspec.programcounter {
            options.pspec_programcounter = Some(pc);
        }
        if !pspec.tracked_set.is_empty() {
            options.pspec_tracked_context = pspec.tracked_set;
        }
        if !pspec.hidden_registers.is_empty() {
            options.pspec_hidden_registers = pspec.hidden_registers.into_iter().collect();
        }
        if !pspec.incidental_copy_registers.is_empty() {
            options.pspec_incidental_copy_registers =
                pspec.incidental_copy_registers.into_iter().collect();
        }
    }
}

/// The names `binary`'s compiler spec lists under its `x86_return_thunk`
/// callfixup, without leading underscores. A jump to one is a `ret`.
pub fn return_thunk_targets(binary: &LoadedBinary) -> Vec<String> {
    let mut options = crate::seed_nir_render_options(binary);
    apply_spec_overrides(binary, &mut options);
    options.cspec_return_thunk_targets
}

#[cfg(test)]
mod tests {
    use super::{apply_spec_overrides, finish_rust_sleigh_render};
    use crate::engine::NirEngineMode;
    use crate::rust_sleigh::{RustSleighDecompileConfig, RustSleighPipelineEvidence};
    use crate::{PcodeBasicBlock, PcodeFunction, PcodeOp, PcodeOpcode};
    use fission_core::architecture::{
        BinaryLoadSpec, CompilerSpecId, GhidraLanguageId, LanguageCompilerSpecPair,
    };
    use fission_loader::loader::{DataBuffer, LoadedBinary, LoadedBinaryBuilder};
    use fission_static::analysis::decomp::facts::FactStore;

    /// An output language's refusal is about the printed syntax, not the
    /// lift: it must not set off the strict re-decode, which would print a
    /// different (truncated) lift in its place.
    #[test]
    fn an_output_language_refusal_does_not_retry_the_lift() {
        use crate::{
            MlilPreviewError, OutputLanguage, RenderSurfaceError, UnsupportedOutputLanguage,
        };
        for refusal in [
            RenderSurfaceError::PythonLimit("python: block nesting exceeds CPython's limit"),
            RenderSurfaceError::Unsupported(UnsupportedOutputLanguage(OutputLanguage::Python)),
        ] {
            let message = refusal.into_preview_error().to_string();
            assert!(
                !super::should_retry_with_strict_indirect_stop(&message),
                "{message}"
            );
        }
        assert!(super::should_retry_with_strict_indirect_stop(
            &MlilPreviewError::UnsupportedPattern("x").to_string()
        ));
    }

    #[test]
    fn apply_spec_overrides_carries_alloca_probe_targets_into_render_options() {
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../fission-emulator/fixtures/win_x64_exit.exe");
        let binary = LoadedBinary::from_file(fixture).expect("load Win64 PE fixture");
        let mut options = crate::seed_nir_render_options(&binary);

        apply_spec_overrides(&binary, &mut options);

        assert!(
            options
                .cspec_alloca_probe_targets
                .iter()
                .any(|target| target
                    .trim_start_matches('_')
                    .eq_ignore_ascii_case("chkstk_ms")),
            "Windows x64 cspec alloca_probe targets were not propagated: {:?}; load spec: {:?}",
            options.cspec_alloca_probe_targets,
            binary.load_spec().map(|spec| &spec.pair)
        );
    }

    #[test]
    fn apply_spec_overrides_keeps_an_existing_sla_register_map() {
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../fission-emulator/fixtures/win_x64_exit.exe");
        let binary = LoadedBinary::from_file(fixture).expect("load Win64 PE fixture");
        let mut options = crate::seed_nir_render_options(&binary);
        let mut map = options.sla_register_map.take().unwrap_or_default();
        map.insert((u64::MAX, 1), "sentinel".to_string());
        options.sla_register_map = Some(map);

        apply_spec_overrides(&binary, &mut options);

        assert_eq!(
            options
                .sla_register_map
                .as_ref()
                .and_then(|map| map.get(&(u64::MAX, 1)))
                .map(String::as_str),
            Some("sentinel"),
            "apply_spec_overrides must not overwrite a caller-supplied SLA register map"
        );
    }

    #[test]
    fn finish_rust_sleigh_render_falls_back_to_pcode_dump_on_nir_architecture_unsupported() {
        let load_spec = BinaryLoadSpec {
            format: "ELF".to_string(),
            image_base: 0x1000,
            pair: LanguageCompilerSpecPair {
                language_id: GhidraLanguageId("x86:LE:32:default".to_string()),
                compiler_spec_id: CompilerSpecId("default".to_string()),
            },
            preferred: true,
            source: "test".to_string(),
        };
        let binary =
            LoadedBinaryBuilder::new("elf32.bin".to_string(), DataBuffer::Heap(vec![0xc3; 0x20]))
                .format("ELF")
                .is_64bit(false)
                .load_spec(load_spec)
                .build()
                .expect("build 32-bit ELF fixture");
        let pcode = PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: Vec::new(),
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0x1000,
                    output: None,
                    inputs: Vec::new(),
                    asm_mnemonic: Some("RET".to_string()),
                }],
            }],
        };
        let config = RustSleighDecompileConfig {
            nir_mode: NirEngineMode::Nir,
            pe_x64_only: true,
            ..RustSleighDecompileConfig::cli_defaults()
        };
        let mut evidence = RustSleighPipelineEvidence::new(0x1000, 0x20, 64);
        let result = finish_rust_sleigh_render(
            &binary,
            &FactStore::default(),
            0x1000,
            "sub_1000",
            &config,
            &pcode,
            Default::default(),
            &mut evidence,
        )
        .expect("unsupported architecture should fall back to pcode dump rather than failing");

        assert!(result.fell_back);
        assert_eq!(
            result.fallback_reason.as_deref(),
            Some("nir_unsupported_arch:pcode_dump")
        );
        assert_eq!(
            result
                .evidence
                .pipeline_stage_status
                .get("nir_render")
                .map(String::as_str),
            Some("pcode_dump_arch_unsupported")
        );
    }
}

pub(crate) fn finish_rust_sleigh_render(
    binary: &LoadedBinary,
    fact_store: &FactStore,
    entry_address: u64,
    name: &str,
    config: &RustSleighDecompileConfig,
    pcode: &PcodeFunction,
    userops: std::collections::HashMap<u32, String>,
    evidence: &mut RustSleighPipelineEvidence,
) -> Result<RustSleighDecompileResult, String> {
    let mut options = crate::seed_nir_render_options(binary);
    options.pe_x64_only = config.pe_x64_only;
    options.conservative_irreducible_fallback = config.conservative_irreducible_fallback;
    options.resource_limits = config.resource_limits;
    options.output_language = config.output_language;
    options.shared_translation_unit = config.shared_translation_unit;
    super::set_userops(&mut options, userops);
    apply_spec_overrides(binary, &mut options);
    if options.calling_convention == fission_pcode::CallingConvention::X86_32
        && options
            .cspec_param_offsets
            .as_deref()
            .is_some_and(|offsets| offsets.is_empty())
        && entry_address != binary.entry_point
        && !binary.user_signatures.contains_key(&entry_address)
    {
        let register_namer = fission_pcode::RegisterNamer::from_options(&options);
        let inferred = fission_pcode::infer_x86_32_register_param_offsets(pcode, &register_namer);
        if !inferred.is_empty() {
            options.cspec_param_offsets = Some(inferred);
        }
    }

    let folded = fold_return_address_calls(binary, pcode, &options);
    let pcode = folded.as_ref().map_or(pcode, |folded| &folded.function);

    let (selection, learned_facts) =
        select_nir_output_from_prebuilt_pcode_with_learned_facts_and_isolation(
            pcode,
            binary,
            fact_store,
            entry_address,
            name,
            config.nir_mode,
            config.nir_timeout_ms,
            options,
            config.subprocess_isolation,
        )
        .map_err(|e| format!("rust_sleigh routing failed: {e}"))?;

    evidence.nir_fallback_kind = selection.fallback_kind.map(|s| s.to_string());
    evidence.nir_fallback_kind_refined = selection.fallback_kind_refined.map(|s| s.to_string());
    evidence.nir_fallback_reason_summary = selection.fallback_reason.clone();

    if let Some(code) = selection.nir_code {
        evidence
            .pipeline_stage_status
            .insert("nir_render".into(), "success".into());
        let knowledge_provenance = crate::knowledge::function_knowledge_records(
            binary,
            fact_store,
            entry_address,
            selection.hint_stats.as_ref(),
            Some(&code),
        );
        return Ok(RustSleighDecompileResult {
            code,
            render_output: selection.render_output,
            fell_back: selection.fell_back,
            fallback_reason: selection.fallback_reason,
            build_stats: selection.build_stats,
            hint_stats: selection.hint_stats,
            knowledge_provenance,
            evidence: evidence.clone(),
            learned_facts,
            incomplete_lift: None,
        });
    }

    let fallback_reason = selection.fallback_reason.unwrap_or_else(|| {
        "nir skipped: function not supported by Fission NIR builder".to_string()
    });
    let lower = fallback_reason.to_ascii_lowercase();
    let is_unsupported_arch = lower.contains("unsupported architecture in mlil-preview")
        || matches!(
            selection.fallback_kind_refined,
            Some("nir_architecture_unsupported" | "preview_architecture_unsupported")
        );
    if is_unsupported_arch {
        evidence
            .pipeline_stage_status
            .insert("nir_render".into(), "pcode_dump_arch_unsupported".into());
        let code = render_pcode_text(name, pcode);
        let knowledge_provenance = crate::knowledge::function_knowledge_records(
            binary,
            fact_store,
            entry_address,
            None,
            Some(&code),
        );
        return Ok(RustSleighDecompileResult {
            code,
            render_output: None,
            fell_back: true,
            fallback_reason: Some("nir_unsupported_arch:pcode_dump".to_string()),
            build_stats: None,
            hint_stats: None,
            knowledge_provenance,
            evidence: evidence.clone(),
            learned_facts,
            incomplete_lift: None,
        });
    }

    evidence
        .pipeline_stage_status
        .insert("nir_render".into(), "failed".into());
    Err(format!("rust_sleigh render failed: {fallback_reason}"))
}

pub fn select_nir_output_from_prebuilt_pcode(
    pcode: &PcodeFunction,
    binary: &LoadedBinary,
    address: u64,
    name: &str,
    mode: NirEngineMode,
    timeout_ms: Option<u64>,
    options: NirRenderOptions,
) -> Result<NirSelection, String> {
    let fact_store = FactStore::from_binary_without_signature_matches(binary);
    select_nir_output_from_prebuilt_pcode_with_facts(
        pcode,
        binary,
        &fact_store,
        address,
        name,
        mode,
        timeout_ms,
        options,
    )
}

pub fn select_nir_output_from_prebuilt_pcode_with_facts(
    pcode: &PcodeFunction,
    binary: &LoadedBinary,
    fact_store: &FactStore,
    address: u64,
    name: &str,
    mode: NirEngineMode,
    timeout_ms: Option<u64>,
    options: NirRenderOptions,
) -> Result<NirSelection, String> {
    crate::routing::select_nir_output_from_pcode_with_facts(
        pcode,
        binary,
        &fact_store,
        address,
        name,
        mode,
        timeout_ms,
        options,
    )
}

/// Like [`select_nir_output_from_prebuilt_pcode_with_facts`], but also
/// surfaces the [`FactStore`] the render pass learned along the way -- see
/// [`crate::routing::select_nir_output_from_pcode_with_learned_facts`].
fn select_nir_output_from_prebuilt_pcode_with_learned_facts_and_isolation(
    pcode: &PcodeFunction,
    binary: &LoadedBinary,
    fact_store: &FactStore,
    address: u64,
    name: &str,
    mode: NirEngineMode,
    timeout_ms: Option<u64>,
    options: NirRenderOptions,
    subprocess_isolation: bool,
) -> Result<(NirSelection, Option<FactStore>), String> {
    crate::routing::select_nir_output_from_pcode_with_learned_facts_and_isolation(
        pcode,
        binary,
        fact_store,
        address,
        name,
        mode,
        timeout_ms,
        options,
        subprocess_isolation,
    )
}
