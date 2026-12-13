//! Recover the `main` callback passed by an ELF entry stub to `__libc_start_main`.
//!
//! Shared between `function_discovery` (which seeds and names `main` in `LoadedBinary`)
//! and `FactStore` (which attaches parameter/return type hints to it).

use std::collections::{BTreeSet, HashSet};

use fission_cspec::{RegisterNamer, register_model_for_language};
use fission_loader::loader::LoadedBinary;
use fission_pcode_ir::{PcodeFunction, PcodeOp, PcodeOpcode, Varnode};

pub(crate) fn is_libc_start_main_symbol(name: &str) -> bool {
    name.trim().split('@').next() == Some("__libc_start_main")
}

pub(crate) fn entry_register_namer(binary: &LoadedBinary) -> Option<RegisterNamer> {
    let load_spec = binary.load_spec()?;
    let register_model = register_model_for_language(load_spec.pair.language_id.as_str())?;
    let mut options = fission_cspec::seed_nir_render_options(binary);
    let register_map = register_model.to_sla_register_map();
    if !fission_cspec::apply::apply_cspec_for_pair(
        &mut options,
        load_spec.pair.language_id.as_str(),
        load_spec.pair.compiler_spec_id.as_str(),
        &register_map,
    ) {
        return None;
    }
    let namer = RegisterNamer::from_options(&options);
    (!namer.int_param_offsets.is_empty()).then_some(namer)
}

fn preceding_definition<'a>(
    ops: &'a [PcodeOp],
    before: usize,
    value: &Varnode,
) -> Option<(usize, &'a PcodeOp)> {
    ops[..before]
        .iter()
        .enumerate()
        .rev()
        .find(|(_, op)| op.output.as_ref() == Some(value))
}

fn mask_for_size(value: u64, size: u32) -> u64 {
    match size {
        0 => 0,
        1..=7 => value & ((1u64 << (size * 8)) - 1),
        _ => value,
    }
}

fn resolve_constant_before(
    ops: &[PcodeOp],
    before: usize,
    value: &Varnode,
    depth: usize,
) -> Option<u64> {
    if value.is_constant {
        return Some(value.offset);
    }
    if depth == 0 {
        return None;
    }
    let (definition_index, definition) = preceding_definition(ops, before, value)?;
    let out_size = definition
        .output
        .as_ref()
        .map_or(value.size, |output| output.size);
    match definition.opcode {
        PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt | PcodeOpcode::IntSExt => {
            resolve_constant_before(ops, definition_index, definition.inputs.first()?, depth - 1)
                .map(|v| mask_for_size(v, out_size))
        }
        PcodeOpcode::IntAdd => {
            let lhs = resolve_constant_before(
                ops,
                definition_index,
                definition.inputs.first()?,
                depth - 1,
            )?;
            let rhs = resolve_constant_before(
                ops,
                definition_index,
                definition.inputs.get(1)?,
                depth - 1,
            )?;
            Some(mask_for_size(lhs.wrapping_add(rhs), out_size))
        }
        PcodeOpcode::IntSub => {
            let lhs = resolve_constant_before(
                ops,
                definition_index,
                definition.inputs.first()?,
                depth - 1,
            )?;
            let rhs = resolve_constant_before(
                ops,
                definition_index,
                definition.inputs.get(1)?,
                depth - 1,
            )?;
            Some(mask_for_size(lhs.wrapping_sub(rhs), out_size))
        }
        _ => None,
    }
}

fn resolves_to_import_slot_before(
    ops: &[PcodeOp],
    before: usize,
    value: &Varnode,
    import_slots: &HashSet<u64>,
    depth: usize,
) -> bool {
    if !value.is_constant && import_slots.contains(&value.offset) {
        return true;
    }
    if depth == 0 || value.is_constant {
        return false;
    }
    let Some((definition_index, definition)) = preceding_definition(ops, before, value) else {
        return false;
    };
    match definition.opcode {
        PcodeOpcode::Load => {
            let Some(pointer) = definition.inputs.get(1) else {
                return false;
            };
            if pointer.is_constant && import_slots.contains(&pointer.offset) {
                return true;
            }
            if let Some(const_addr) = resolve_constant_before(ops, definition_index, pointer, depth)
                && import_slots.contains(&const_addr)
            {
                return true;
            }
            resolves_to_import_slot_before(ops, definition_index, pointer, import_slots, depth - 1)
        }
        PcodeOpcode::Copy | PcodeOpcode::Cast => definition.inputs.iter().any(|input| {
            resolves_to_import_slot_before(ops, definition_index, input, import_slots, depth - 1)
        }),
        _ => false,
    }
}

/// Prove one unique runtime callback using only same-block reaching
/// definitions. Keeping the proof block-local deliberately declines startup
/// variants that need phi/path reasoning instead of guessing across CFG joins.
pub(crate) fn runtime_callback_from_entry_pcode(
    pcode: &PcodeFunction,
    register_namer: &RegisterNamer,
    import_slots: &HashSet<u64>,
    allowed_targets: Option<&HashSet<u64>>,
) -> Option<u64> {
    let mut callbacks = BTreeSet::new();
    for block in &pcode.blocks {
        for (call_index, call) in block.ops.iter().enumerate() {
            if !matches!(call.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd)
                || !call.inputs.first().is_some_and(|target| {
                    resolves_to_import_slot_before(&block.ops, call_index, target, import_slots, 8)
                })
            {
                continue;
            }

            let (definition_index, definition) = block.ops[..call_index]
                .iter()
                .enumerate()
                .rev()
                .find(|(_, op)| {
                op.output.as_ref().is_some_and(|output| {
                    register_namer
                        .register_name_with_param_owned(output.offset, output.size)
                        .is_some_and(|(_, param_index)| {
                            param_index == Some(0) && output.size >= register_namer.pointer_size
                        })
                })
            })?;
            let callback = resolve_constant_before(
                &block.ops,
                definition_index + 1,
                definition.output.as_ref()?,
                8,
            )?;
            if allowed_targets.is_none_or(|allowed| allowed.contains(&callback)) {
                callbacks.insert(callback);
            }
        }
    }
    (callbacks.len() == 1).then(|| *callbacks.first().expect("one callback"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use fission_pcode_ir::PcodeBasicBlock;

    fn namer_x64() -> RegisterNamer {
        let options = fission_cspec::NirRenderOptions {
            is_64bit: true,
            pointer_size: 8,
            format: "ELF64".into(),
            calling_convention: fission_core::CallingConvention::SystemVAmd64,
            cspec_param_offsets: Some(vec![56, 48, 16, 8, 128, 136]),
            ..Default::default()
        };
        RegisterNamer::from_options(&options)
    }

    fn reg(offset: u64, size: u32) -> Varnode {
        Varnode {
            space_id: 4,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        }
    }

    fn uniq(offset: u64, size: u32) -> Varnode {
        Varnode {
            space_id: 2,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        }
    }

    #[test]
    fn resolves_constant_load_got_call_and_split_add_callback() {
        let callback = 0x100150c_u64;
        let got_slot = 0x10027a0_u64;
        let target_tmp = uniq(0x100, 8);
        let addr_hi = uniq(0x110, 8);
        let pcode = PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0x10014e0,
                successors: Vec::new(),
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Copy,
                        address: 0x10014f8,
                        output: Some(addr_hi.clone()),
                        inputs: vec![Varnode::constant(0x1001000, 8)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::IntAdd,
                        address: 0x10014fc,
                        output: Some(reg(56, 8)),
                        inputs: vec![addr_hi, Varnode::constant(0x50c, 8)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::Load,
                        address: 0x1001504,
                        output: Some(target_tmp.clone()),
                        inputs: vec![
                            Varnode::constant(3, 8),
                            Varnode::constant(got_slot as i64, 8),
                        ],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 3,
                        opcode: PcodeOpcode::CallInd,
                        address: 0x1001504,
                        output: None,
                        inputs: vec![target_tmp],
                        asm_mnemonic: None,
                    },
                ],
            }],
        };

        assert_eq!(
            runtime_callback_from_entry_pcode(
                &pcode,
                &namer_x64(),
                &HashSet::from([got_slot]),
                None,
            ),
            Some(callback)
        );
    }
}
