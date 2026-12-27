//! Backend C: P-code interpreter backend executing lowered
//! [`fission_pcode_ir::PcodeFunction`]s directly (no native codegen required).

use std::collections::BTreeMap;

use fission_pcode_ir::pcode::{PcodeOpcode, Varnode};
use serde::Serialize;

use crate::diagnostic::{CompilerError, Diagnostic, Span};
use crate::lowering::pcode::{LoweredFunction, LoweredModule, lower_module_to_pcode};
use crate::semantic_ir::SemanticModule;

use super::{
    ArtifactKind, BackendCapabilities, CodegenBackend, CodegenOptions, CompilationEvidence,
    CompiledArtifact, VerificationLevel,
};

pub const DEFAULT_STEP_BUDGET: usize = 50_000;
pub const DEFAULT_CALL_DEPTH_LIMIT: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ExecOutcome {
    Value { value: u64, signed_value: i64 },
    Void,
    Fault { reason: String },
    StepLimit,
    CallDepthLimit,
    Unsupported { reason: String },
}

#[derive(Default)]
pub struct InterpreterBackend;

impl CodegenBackend for InterpreterBackend {
    fn name(&self) -> &'static str {
        "pcode-interpreter"
    }

    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities {
            supports_execution: true,
            supports_object_emission: false,
            supports_llvm_ir: false,
        }
    }

    fn compile(
        &self,
        module: &SemanticModule,
        _options: &CodegenOptions,
    ) -> Result<CompiledArtifact, CompilerError> {
        let lowered = lower_module_to_pcode(module)?;
        let bytes = serde_json::to_vec_pretty(&lowered).map_err(|err| {
            CompilerError::single(Diagnostic::error(
                "BACKEND_SERIALIZE",
                format!("failed to serialize lowered P-code module: {err}"),
                Span::synthetic(&module.name),
            ))
        })?;
        Ok(CompiledArtifact {
            backend: self.name(),
            kind: ArtifactKind::PcodeJson,
            bytes,
            evidence: CompilationEvidence {
                level: VerificationLevel::V0Structural,
                note: "V0 structural validation and PcodeFunction::validate passed; run tests for V1/V3".to_string(),
                checked_runs: 0,
            },
        })
    }
}

/// Execute `fn_name` in a lowered P-code module on concrete integer arguments.
pub fn execute_pcode(
    module: &LoweredModule,
    fn_name: &str,
    args: &[i64],
    step_budget: usize,
) -> ExecOutcome {
    let mut steps = 0usize;
    exec_fn(module, fn_name, args, &mut steps, step_budget, 0)
}

fn exec_fn(
    module: &LoweredModule,
    fn_name: &str,
    args: &[i64],
    steps: &mut usize,
    step_budget: usize,
    depth: usize,
) -> ExecOutcome {
    if depth > DEFAULT_CALL_DEPTH_LIMIT {
        return ExecOutcome::CallDepthLimit;
    }
    let Some(func) = module.functions.iter().find(|f| f.name == fn_name) else {
        return ExecOutcome::Fault {
            reason: format!("unknown_function:{fn_name}"),
        };
    };
    if args.len() != func.params.len() {
        return ExecOutcome::Fault {
            reason: format!(
                "arity_mismatch:expected_{}_got_{}",
                func.params.len(),
                args.len()
            ),
        };
    }

    let mut state: BTreeMap<(u64, u64), u64> = BTreeMap::new();
    for (param, &raw) in func.params.iter().zip(args.iter()) {
        write_vn(&mut state, &param.varnode, raw as u64);
    }

    let mut cur_block = func.entry_block;
    loop {
        let Some(block) = func.pcode.blocks.iter().find(|b| b.index == cur_block) else {
            return ExecOutcome::Fault {
                reason: format!("missing_block:{cur_block}"),
            };
        };
        let mut next_block: Option<u32> = None;
        let mut pending_call_result: Option<u64> = None;
        let mut pending_call_valid = false;

        let ops = &block.ops;
        let mut idx = 0usize;
        while idx < ops.len() {
            *steps += 1;
            if *steps > step_budget {
                return ExecOutcome::StepLimit;
            }
            let op = &ops[idx];
            match op.opcode {
                PcodeOpcode::Call => {
                    let target = read_vn(&state, &op.inputs[0]);
                    let Some(callee) = func.call_targets.get(&target) else {
                        return ExecOutcome::Fault {
                            reason: format!("unknown_call_target:0x{target:x}"),
                        };
                    };
                    let mut call_args = Vec::with_capacity(op.inputs.len().saturating_sub(1));
                    for arg_vn in &op.inputs[1..] {
                        call_args.push(read_vn(&state, arg_vn) as i64);
                    }
                    match exec_fn(module, callee, &call_args, steps, step_budget, depth + 1) {
                        ExecOutcome::Value { value, .. } => {
                            pending_call_result = Some(value);
                            pending_call_valid = true;
                        }
                        ExecOutcome::Void => {
                            pending_call_result = None;
                            pending_call_valid = false;
                        }
                        other => return other,
                    }
                }
                PcodeOpcode::Copy => {
                    if let Some(out) = &op.output {
                        let val = if pending_call_valid {
                            pending_call_valid = false;
                            pending_call_result.take().unwrap_or(0)
                        } else {
                            read_vn(&state, &op.inputs[0])
                        };
                        write_vn(&mut state, out, val);
                    }
                }
                PcodeOpcode::Branch => {
                    let target = read_vn(&state, &op.inputs[0]) as u32;
                    next_block = Some(target);
                    break;
                }
                PcodeOpcode::CBranch => {
                    let target = read_vn(&state, &op.inputs[0]) as u32;
                    let cond = read_vn(&state, &op.inputs[1]);
                    if cond != 0 {
                        next_block = Some(target);
                        break;
                    }
                }
                PcodeOpcode::Return => {
                    return match &func.return_slot {
                        Some(slot) => {
                            let raw = mask_bytes(read_vn(&state, slot), slot.size);
                            let signed_value = func.return_type.sign_extend_i64(raw);
                            let value = func.return_type.truncate_u64(raw);
                            ExecOutcome::Value {
                                value,
                                signed_value,
                            }
                        }
                        None => ExecOutcome::Void,
                    };
                }
                other => {
                    let Some(out) = &op.output else {
                        return ExecOutcome::Unsupported {
                            reason: format!("missing_output:{other:?}"),
                        };
                    };
                    let val = match eval_data_op(other, out.size, &op.inputs, &state) {
                        Ok(v) => v,
                        Err(outcome) => return outcome,
                    };
                    write_vn(&mut state, out, val);
                }
            }
            idx += 1;
        }
        if let Some(next) = next_block {
            cur_block = next;
        } else {
            return ExecOutcome::Fault {
                reason: "block_fell_through_without_terminator".to_string(),
            };
        }
    }
}

fn eval_data_op(
    opcode: PcodeOpcode,
    out_size: u32,
    inputs: &[Varnode],
    state: &BTreeMap<(u64, u64), u64>,
) -> Result<u64, ExecOutcome> {
    let a = read_vn(state, &inputs[0]);
    let a_size = inputs[0].size;
    let b = inputs.get(1).map_or(0, |v| read_vn(state, v));
    let val = match opcode {
        PcodeOpcode::IntAdd => a.wrapping_add(b),
        PcodeOpcode::IntSub => a.wrapping_sub(b),
        PcodeOpcode::IntMult => a.wrapping_mul(b),
        PcodeOpcode::IntSDiv => {
            let sa = sext_bytes(a, a_size);
            let sb = sext_bytes(b, inputs[1].size);
            if sb == 0 {
                return Err(ExecOutcome::Fault {
                    reason: "divide_by_zero".to_string(),
                });
            }
            if sa == min_signed_bytes(a_size) && sb == -1 {
                return Err(ExecOutcome::Fault {
                    reason: "signed_div_overflow".to_string(),
                });
            }
            sa.wrapping_div(sb) as u64
        }
        PcodeOpcode::IntDiv => {
            let ub = mask_bytes(b, inputs[1].size);
            if ub == 0 {
                return Err(ExecOutcome::Fault {
                    reason: "divide_by_zero".to_string(),
                });
            }
            mask_bytes(a, a_size) / ub
        }
        PcodeOpcode::IntSRem => {
            let sa = sext_bytes(a, a_size);
            let sb = sext_bytes(b, inputs[1].size);
            if sb == 0 {
                return Err(ExecOutcome::Fault {
                    reason: "divide_by_zero".to_string(),
                });
            }
            if sa == min_signed_bytes(a_size) && sb == -1 {
                return Err(ExecOutcome::Fault {
                    reason: "signed_div_overflow".to_string(),
                });
            }
            sa.wrapping_rem(sb) as u64
        }
        PcodeOpcode::IntRem => {
            let ub = mask_bytes(b, inputs[1].size);
            if ub == 0 {
                return Err(ExecOutcome::Fault {
                    reason: "divide_by_zero".to_string(),
                });
            }
            mask_bytes(a, a_size) % ub
        }
        PcodeOpcode::IntAnd => a & b,
        PcodeOpcode::IntOr => a | b,
        PcodeOpcode::IntXor => a ^ b,
        PcodeOpcode::IntLeft => a.wrapping_shl((b & shift_mask(out_size)) as u32),
        PcodeOpcode::IntRight => {
            mask_bytes(a, a_size).wrapping_shr((b & shift_mask(a_size)) as u32)
        }
        PcodeOpcode::IntSRight => {
            sext_bytes(a, a_size).wrapping_shr((b & shift_mask(a_size)) as u32) as u64
        }
        PcodeOpcode::Int2Comp => a.wrapping_neg(),
        PcodeOpcode::IntNegate => !a,
        PcodeOpcode::BoolNegate => u64::from(a == 0),
        PcodeOpcode::IntEqual => u64::from(mask_bytes(a, a_size) == mask_bytes(b, inputs[1].size)),
        PcodeOpcode::IntNotEqual => {
            u64::from(mask_bytes(a, a_size) != mask_bytes(b, inputs[1].size))
        }
        PcodeOpcode::IntSLess => u64::from(sext_bytes(a, a_size) < sext_bytes(b, inputs[1].size)),
        PcodeOpcode::IntLess => u64::from(mask_bytes(a, a_size) < mask_bytes(b, inputs[1].size)),
        PcodeOpcode::IntSLessEqual => {
            u64::from(sext_bytes(a, a_size) <= sext_bytes(b, inputs[1].size))
        }
        PcodeOpcode::IntLessEqual => {
            u64::from(mask_bytes(a, a_size) <= mask_bytes(b, inputs[1].size))
        }
        PcodeOpcode::IntZExt => mask_bytes(a, a_size),
        PcodeOpcode::IntSExt => sext_bytes(a, a_size) as u64,
        PcodeOpcode::SubPiece => {
            let shift_bits = b.saturating_mul(8);
            mask_bytes(a.wrapping_shr(shift_bits as u32), out_size)
        }
        other => {
            return Err(ExecOutcome::Unsupported {
                reason: format!("opcode:{other:?}"),
            });
        }
    };
    Ok(mask_bytes(val, out_size))
}

fn read_vn(state: &BTreeMap<(u64, u64), u64>, vn: &Varnode) -> u64 {
    if vn.is_constant {
        mask_bytes(vn.constant_val as u64, vn.size)
    } else {
        mask_bytes(
            state.get(&(vn.space_id, vn.offset)).copied().unwrap_or(0),
            vn.size,
        )
    }
}

fn write_vn(state: &mut BTreeMap<(u64, u64), u64>, vn: &Varnode, value: u64) {
    state.insert((vn.space_id, vn.offset), mask_bytes(value, vn.size));
}

fn min_signed_bytes(size: u32) -> i64 {
    match size {
        0 => 0,
        1..=7 => -(1i64 << (size * 8 - 1)),
        _ => i64::MIN,
    }
}

fn shift_mask(size_bytes: u32) -> u64 {
    let bits = u64::from(size_bytes).saturating_mul(8);
    if bits == 0 { 0 } else { bits - 1 }
}

fn mask_bytes(value: u64, size: u32) -> u64 {
    match size {
        0 => 0,
        1..=7 => value & ((1u64 << (size * 8)) - 1),
        _ => value,
    }
}

fn sext_bytes(value: u64, size: u32) -> i64 {
    match size {
        0 => 0,
        1..=7 => {
            let bits = size * 8;
            let shift = 64 - bits;
            (((mask_bytes(value, size)) << shift) as i64) >> shift
        }
        _ => value as i64,
    }
}

/// Convenience helper for comparing lowered function signature directly.
pub fn lowered_param_count(func: &LoweredFunction) -> usize {
    func.params.len()
}
