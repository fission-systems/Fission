use crate::engine::NirEngineMode;
use crate::rust_sleigh::decode::render_pcode_text;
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

    let folded_pcode = fold_return_address_thunk_calls(binary, pcode, &options);
    let pcode = folded_pcode.as_ref().unwrap_or(pcode);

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

/// Fold direct calls whose callee does nothing but load its return address
/// from `[sp]` into a register and return (for example GCC's i386
/// `__x86.get_pc_thunk.*` helpers, recognized purely by lifted p-code shape
/// so stripped thunks fold too).
///
/// Replaces the caller's `sp -= ptr_size; *[sp] = ret_addr; call target`
/// sequence with `dst_reg = ret_addr`. Returns `None` when no call folded.
fn fold_return_address_thunk_calls(
    binary: &LoadedBinary,
    pcode: &PcodeFunction,
    options: &NirRenderOptions,
) -> Option<PcodeFunction> {
    use fission_pcode::{PcodeOp, PcodeOpcode};
    let sp_offset = options.cspec_stack_pointer_offset?;
    let ptr_size = options.pointer_size;
    if ptr_size == 0 {
        return None;
    }

    let has_call = pcode
        .blocks
        .iter()
        .flat_map(|b| &b.ops)
        .any(|op| op.opcode == PcodeOpcode::Call);
    if !has_call {
        return None;
    }

    let mut cache: std::collections::HashMap<u64, Option<fission_pcode::Varnode>> =
        std::collections::HashMap::new();
    let mut folded: Option<PcodeFunction> = None;

    for (block_idx, block) in pcode.blocks.iter().enumerate() {
        let mut i = 2;
        let mut replacements: Vec<(usize, PcodeOp)> = Vec::new();
        while i < block.ops.len() {
            let call = &block.ops[i];
            if call.opcode != PcodeOpcode::Call {
                i += 1;
                continue;
            }
            let Some(target_vn) = call.inputs.first() else {
                i += 1;
                continue;
            };
            if target_vn.is_constant || target_vn.space_id != 3 || target_vn.offset == 0 {
                i += 1;
                continue;
            }
            let store = &block.ops[i - 1];
            let sub = &block.ops[i - 2];
            let Some(ret_addr) =
                match_return_address_push_before_call(sub, store, call, sp_offset, ptr_size)
            else {
                i += 1;
                continue;
            };
            let target = target_vn.offset;
            let dst_reg = cache
                .entry(target)
                .or_insert_with(|| {
                    if binary
                        .function_at_exact(target)
                        .is_some_and(|f| f.size > 16)
                    {
                        return None;
                    }
                    let (callee, _) = super::decode::decode_rust_sleigh_pcode_without_userops(
                        binary,
                        "thunk_probe",
                        target,
                        16,
                        4,
                        false,
                        false,
                        None,
                    )
                    .ok()?;
                    match_return_address_thunk_dest(&callee, sp_offset, ptr_size)
                })
                .clone();
            let Some(dst_reg) = dst_reg else {
                i += 1;
                continue;
            };
            replacements.push((
                i - 2,
                PcodeOp {
                    seq_num: call.seq_num,
                    address: call.address,
                    opcode: PcodeOpcode::Copy,
                    output: Some(dst_reg),
                    inputs: vec![fission_pcode::Varnode::constant(ret_addr as i64, ptr_size)],
                    asm_mnemonic: None,
                },
            ));
            i += 1;
        }
        if !replacements.is_empty() {
            let out = folded.get_or_insert_with(|| pcode.clone());
            let ops = &mut out.blocks[block_idx].ops;
            for (start, copy_op) in replacements.into_iter().rev() {
                ops.splice(start..start + 3, std::iter::once(copy_op));
            }
        }
    }

    folded
}

fn match_return_address_push_before_call(
    sub: &fission_pcode::PcodeOp,
    store: &fission_pcode::PcodeOp,
    call: &fission_pcode::PcodeOp,
    sp_offset: u64,
    ptr_size: u32,
) -> Option<u64> {
    use fission_pcode::PcodeOpcode;
    use fission_pcode::space::is_register_space_id;
    if sub.address != call.address || store.address != call.address {
        return None;
    }
    let is_sp = |vn: &fission_pcode::Varnode| {
        !vn.is_constant
            && is_register_space_id(vn.space_id)
            && vn.offset == sp_offset
            && vn.size == ptr_size
    };
    if sub.opcode != PcodeOpcode::IntSub
        || !sub.output.as_ref().is_some_and(is_sp)
        || !sub.inputs.first().is_some_and(is_sp)
        || !sub
            .inputs
            .get(1)
            .is_some_and(|c| c.is_constant && c.constant_val as u64 == u64::from(ptr_size))
    {
        return None;
    }
    if store.opcode != PcodeOpcode::Store
        || !store.inputs.get(1).is_some_and(is_sp)
        || !store.inputs.get(2).is_some_and(|c| c.is_constant)
    {
        return None;
    }
    let ret_addr = store.inputs[2].constant_val as u64;
    (ret_addr > call.address && ret_addr - call.address <= 16).then_some(ret_addr)
}

fn match_return_address_thunk_dest(
    callee: &PcodeFunction,
    sp_offset: u64,
    ptr_size: u32,
) -> Option<fission_pcode::Varnode> {
    use fission_pcode::PcodeOpcode;
    use fission_pcode::space::{is_register_space_id, is_unique_space_id};
    if callee.blocks.len() != 1 {
        return None;
    }
    let ops = &callee.blocks[0].ops;
    let is_sp = |vn: &fission_pcode::Varnode| {
        !vn.is_constant
            && is_register_space_id(vn.space_id)
            && vn.offset == sp_offset
            && vn.size == ptr_size
    };
    let (dst, rest) = match ops.as_slice() {
        [load, copy, rest @ ..]
            if load.opcode == PcodeOpcode::Load
                && load.inputs.get(1).is_some_and(is_sp)
                && copy.opcode == PcodeOpcode::Copy
                && load.output.as_ref().is_some_and(|t| {
                    is_unique_space_id(t.space_id)
                        && t.size == ptr_size
                        && copy.inputs.first() == Some(t)
                }) =>
        {
            (copy.output.clone()?, rest)
        }
        [load, rest @ ..]
            if load.opcode == PcodeOpcode::Load && load.inputs.get(1).is_some_and(is_sp) =>
        {
            (load.output.clone()?, rest)
        }
        _ => return None,
    };
    if dst.is_constant
        || !is_register_space_id(dst.space_id)
        || dst.size != ptr_size
        || dst.offset == sp_offset
    {
        return None;
    }
    let [ret_load, sp_add, ret_op] = rest else {
        return None;
    };
    if ret_load.opcode != PcodeOpcode::Load || !ret_load.inputs.get(1).is_some_and(is_sp) {
        return None;
    }
    let ret_val = ret_load.output.as_ref()?;
    if sp_add.opcode != PcodeOpcode::IntAdd
        || !sp_add.output.as_ref().is_some_and(is_sp)
        || !sp_add.inputs.first().is_some_and(is_sp)
        || !sp_add
            .inputs
            .get(1)
            .is_some_and(|c| c.is_constant && c.constant_val as u64 == u64::from(ptr_size))
    {
        return None;
    }
    if ret_op.opcode != PcodeOpcode::Return || ret_op.inputs.first() != Some(ret_val) {
        return None;
    }
    Some(dst)
}

#[cfg(test)]
mod return_address_thunk_tests {
    use super::match_return_address_thunk_dest;
    use fission_pcode::space::{RUST_SLEIGH_REGISTER_SPACE_ID, RUST_SLEIGH_UNIQUE_SPACE_ID};
    use fission_pcode::{PcodeBasicBlock, PcodeFunction, PcodeOp, PcodeOpcode, Varnode};

    #[test]
    fn recognizes_return_address_thunk_pcode_shape() {
        let sp = Varnode {
            space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
            offset: 0x10,
            size: 4,
            is_constant: false,
            constant_val: 0,
        };
        let eax = Varnode {
            space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
            offset: 0x0,
            size: 4,
            is_constant: false,
            constant_val: 0,
        };
        let tmp = Varnode {
            space_id: RUST_SLEIGH_UNIQUE_SPACE_ID,
            offset: 0x100,
            size: 4,
            is_constant: false,
            constant_val: 0,
        };
        let pc = Varnode {
            space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
            offset: 0x284,
            size: 4,
            is_constant: false,
            constant_val: 0,
        };
        let thunk = PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0x1158,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        address: 0x1158,
                        opcode: PcodeOpcode::Load,
                        output: Some(tmp.clone()),
                        inputs: vec![Varnode::constant(3, 4), sp.clone()],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        address: 0x1158,
                        opcode: PcodeOpcode::Copy,
                        output: Some(eax.clone()),
                        inputs: vec![tmp],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 2,
                        address: 0x115b,
                        opcode: PcodeOpcode::Load,
                        output: Some(pc.clone()),
                        inputs: vec![Varnode::constant(3, 8), sp.clone()],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 3,
                        address: 0x115b,
                        opcode: PcodeOpcode::IntAdd,
                        output: Some(sp),
                        inputs: vec![
                            Varnode {
                                space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
                                offset: 0x10,
                                size: 4,
                                is_constant: false,
                                constant_val: 0,
                            },
                            Varnode::constant(4, 4),
                        ],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 4,
                        address: 0x115b,
                        opcode: PcodeOpcode::Return,
                        output: None,
                        inputs: vec![pc],
                        asm_mnemonic: None,
                    },
                ],
            }],
        };
        assert_eq!(match_return_address_thunk_dest(&thunk, 0x10, 4), Some(eax));
    }
}
