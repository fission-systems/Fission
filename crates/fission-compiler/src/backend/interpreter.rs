//! Backend C: P-code interpreter backend executing lowered
//! [`fission_pcode_ir::PcodeFunction`]s directly (no native codegen required).

use std::collections::BTreeMap;

use fission_pcode_ir::pcode::{PcodeOpcode, Varnode};
use serde::Serialize;

use crate::diagnostic::{CompilerError, Diagnostic, Span};
use crate::lowering::pcode::{
    FrameAlloc, LoweredFunction, LoweredGlobal, LoweredModule, lower_module_to_pcode,
};
use crate::semantic_ir::{MemoryModel, SemanticModule};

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

#[derive(Debug, Clone)]
struct Allocation {
    id: u64,
    base: u64,
    size: u64,
    alive: bool,
}

#[derive(Debug)]
struct MemoryState {
    next_addr: u64,
    next_alloc_id: u64,
    allocs: Vec<Allocation>,
    /// Initialized bytes only; absent byte inside a live allocation triggers
    /// `uninitialized_memory_read`.
    bytes: BTreeMap<u64, u8>,
    /// Pointer provenance persisted for pointer-sized stores (enables `int **pp`
    /// round-trips under `MemoryModel::StrictProvenance`).
    ptr_provs: BTreeMap<u64, u64>,
    /// Global variable base address -> allocation ID (for `StrictProvenance`).
    global_alloc_ids: BTreeMap<u64, u64>,
    big_endian: bool,
    strict_provenance: bool,
}

impl MemoryState {
    fn new(memory_model: MemoryModel, big_endian: bool) -> Self {
        Self {
            // Leave low addresses unmapped so null dereferences fault cleanly.
            next_addr: 0x0010_0000,
            next_alloc_id: 1,
            allocs: Vec::new(),
            bytes: BTreeMap::new(),
            ptr_provs: BTreeMap::new(),
            global_alloc_ids: BTreeMap::new(),
            big_endian,
            strict_provenance: memory_model == MemoryModel::StrictProvenance,
        }
    }

    fn init_globals(&mut self, globals: &[LoweredGlobal]) {
        for g in globals {
            let id = self.next_alloc_id;
            self.next_alloc_id += 1;
            self.allocs.push(Allocation {
                id,
                base: g.addr,
                size: g.size,
                alive: true,
            });
            self.global_alloc_ids.insert(g.addr, id);
            match &g.init_bytes {
                Some(data) => {
                    for (idx, &byte) in data.iter().enumerate() {
                        self.bytes.insert(g.addr.saturating_add(idx as u64), byte);
                    }
                }
                None => {
                    for idx in 0..g.size {
                        self.bytes.insert(g.addr.saturating_add(idx), 0);
                    }
                }
            }
        }
    }

    fn alloc_frame(
        &mut self,
        frame_allocs: &[FrameAlloc],
        frame_size: u64,
    ) -> (u64, BTreeMap<u64, u64>) {
        let base = self.next_addr;
        let step = frame_size.div_ceil(16).saturating_mul(16).max(16);
        self.next_addr = self.next_addr.saturating_add(step).saturating_add(16);
        let mut by_offset = BTreeMap::new();
        for fa in frame_allocs {
            let id = self.next_alloc_id;
            self.next_alloc_id += 1;
            self.allocs.push(Allocation {
                id,
                base: base.saturating_add(fa.offset),
                size: fa.size,
                alive: true,
            });
            by_offset.insert(fa.offset, id);
        }
        (base, by_offset)
    }

    fn free_frame(&mut self, by_offset: &BTreeMap<u64, u64>) {
        for &id in by_offset.values() {
            if let Some(alloc) = self.allocs.iter_mut().find(|a| a.id == id) {
                alloc.alive = false;
                for offset in 0..alloc.size {
                    let a = alloc.base.saturating_add(offset);
                    self.bytes.remove(&a);
                    self.ptr_provs.remove(&a);
                }
            }
        }
    }

    fn validate_access(&self, addr: u64, size: u32, prov: Option<u64>) -> Result<(), ExecOutcome> {
        if addr == 0 {
            return Err(ExecOutcome::Fault {
                reason: "null_dereference".to_string(),
            });
        }
        let end = addr
            .checked_add(u64::from(size))
            .ok_or_else(|| ExecOutcome::Fault {
                reason: "out_of_bounds_memory_access".to_string(),
            })?;
        // Prefer matching a live allocation first; otherwise report use-after-return
        // if the address belonged to a dead stack frame.
        let mut saw_dead = false;
        for alloc in self.allocs.iter().rev() {
            let a_end = alloc.base.saturating_add(alloc.size);
            if addr >= alloc.base && end <= a_end {
                if !alloc.alive {
                    saw_dead = true;
                    continue;
                }
                if self.strict_provenance && prov != Some(alloc.id) {
                    return Err(ExecOutcome::Fault {
                        reason: "provenance_violation".to_string(),
                    });
                }
                return Ok(());
            }
        }
        if saw_dead {
            Err(ExecOutcome::Fault {
                reason: "use_after_return".to_string(),
            })
        } else {
            Err(ExecOutcome::Fault {
                reason: "out_of_bounds_memory_access".to_string(),
            })
        }
    }

    fn load(
        &self,
        addr: u64,
        size: u32,
        prov: Option<u64>,
    ) -> Result<(u64, Option<u64>), ExecOutcome> {
        self.validate_access(addr, size, prov)?;
        let mut acc = 0u64;
        for i in 0..u64::from(size) {
            let Some(&b) = self.bytes.get(&addr.saturating_add(i)) else {
                return Err(ExecOutcome::Fault {
                    reason: "uninitialized_memory_read".to_string(),
                });
            };
            if self.big_endian {
                acc = (acc << 8) | u64::from(b);
            } else {
                acc |= u64::from(b) << (i * 8);
            }
        }
        let val_prov = if size == 8 {
            self.ptr_provs.get(&addr).copied()
        } else {
            None
        };
        Ok((mask_bytes(acc, size), val_prov))
    }

    fn store(
        &mut self,
        addr: u64,
        size: u32,
        value: u64,
        addr_prov: Option<u64>,
        val_prov: Option<u64>,
    ) -> Result<(), ExecOutcome> {
        self.validate_access(addr, size, addr_prov)?;
        let v = mask_bytes(value, size);
        for i in 0..u64::from(size) {
            let a = addr.saturating_add(i);
            let byte = if self.big_endian {
                let shift = (u64::from(size) - 1 - i) * 8;
                ((v >> shift) & 0xFF) as u8
            } else {
                ((v >> (i * 8)) & 0xFF) as u8
            };
            self.bytes.insert(a, byte);
            self.ptr_provs.remove(&a);
        }
        if size == 8
            && let Some(p) = val_prov
        {
            self.ptr_provs.insert(addr, p);
        }
        Ok(())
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
    let mut mem = MemoryState::new(module.memory_model, module.big_endian);
    mem.init_globals(&module.globals);
    let arg_provs = vec![None; args.len()];
    let (outcome, _prov) = exec_fn(
        module,
        fn_name,
        args,
        &arg_provs,
        &mut mem,
        &mut steps,
        step_budget,
        0,
    );
    outcome
}

#[allow(clippy::too_many_arguments)]
fn exec_fn(
    module: &LoweredModule,
    fn_name: &str,
    args: &[i64],
    arg_provs: &[Option<u64>],
    mem: &mut MemoryState,
    steps: &mut usize,
    step_budget: usize,
    depth: usize,
) -> (ExecOutcome, Option<u64>) {
    if depth > DEFAULT_CALL_DEPTH_LIMIT {
        return (ExecOutcome::CallDepthLimit, None);
    }
    let Some(func) = module.functions.iter().find(|f| f.name == fn_name) else {
        return (
            ExecOutcome::Fault {
                reason: format!("unknown_function:{fn_name}"),
            },
            None,
        );
    };
    if args.len() != func.params.len() {
        return (
            ExecOutcome::Fault {
                reason: format!(
                    "arity_mismatch:expected_{}_got_{}",
                    func.params.len(),
                    args.len()
                ),
            },
            None,
        );
    }

    let mut state: BTreeMap<(u64, u64), u64> = BTreeMap::new();
    let mut prov_state: BTreeMap<(u64, u64), Option<u64>> = BTreeMap::new();
    for ((param, &raw), &prov) in func.params.iter().zip(args.iter()).zip(arg_provs.iter()) {
        write_vn(
            &mut state,
            &mut prov_state,
            &param.varnode,
            raw as u64,
            prov,
        );
    }

    let frame_alloc_ids = if let Some(frame_vn) = &func.frame_base_slot {
        let (base, by_offset) = mem.alloc_frame(&func.frame_allocs, func.frame_size);
        write_vn(&mut state, &mut prov_state, frame_vn, base, None);
        by_offset
    } else {
        BTreeMap::new()
    };

    let (outcome, ret_prov) = run_fn_blocks(
        module,
        func,
        &mut state,
        &mut prov_state,
        &frame_alloc_ids,
        mem,
        steps,
        step_budget,
        depth,
    );

    if !frame_alloc_ids.is_empty() {
        mem.free_frame(&frame_alloc_ids);
    }
    (outcome, ret_prov)
}

#[allow(clippy::too_many_arguments)]
fn run_fn_blocks(
    module: &LoweredModule,
    func: &LoweredFunction,
    state: &mut BTreeMap<(u64, u64), u64>,
    prov_state: &mut BTreeMap<(u64, u64), Option<u64>>,
    frame_alloc_ids: &BTreeMap<u64, u64>,
    mem: &mut MemoryState,
    steps: &mut usize,
    step_budget: usize,
    depth: usize,
) -> (ExecOutcome, Option<u64>) {
    let mut cur_block = func.entry_block;
    loop {
        let Some(block) = func.pcode.blocks.iter().find(|b| b.index == cur_block) else {
            return (
                ExecOutcome::Fault {
                    reason: format!("missing_block:{cur_block}"),
                },
                None,
            );
        };
        let mut next_block: Option<u32> = None;
        let mut pending_call_result: Option<(u64, Option<u64>)> = None;
        let mut pending_call_valid = false;

        let ops = &block.ops;
        let mut idx = 0usize;
        while idx < ops.len() {
            *steps += 1;
            if *steps > step_budget {
                return (ExecOutcome::StepLimit, None);
            }
            let op = &ops[idx];
            match op.opcode {
                PcodeOpcode::Call | PcodeOpcode::CallInd => {
                    let target = read_vn(state, &op.inputs[0]);
                    let callee = match resolve_call(
                        module, func, cur_block, op.seq_num, op.opcode, target,
                    ) {
                        Ok(callee) => callee,
                        Err(fault) => return (fault, None),
                    };
                    let mut call_args = Vec::with_capacity(op.inputs.len().saturating_sub(1));
                    let mut call_provs = Vec::with_capacity(op.inputs.len().saturating_sub(1));
                    for arg_vn in &op.inputs[1..] {
                        call_args.push(read_vn(state, arg_vn) as i64);
                        call_provs.push(read_prov(prov_state, arg_vn));
                    }
                    let (call_out, call_prov) = exec_fn(
                        module,
                        callee,
                        &call_args,
                        &call_provs,
                        mem,
                        steps,
                        step_budget,
                        depth + 1,
                    );
                    match call_out {
                        ExecOutcome::Value { value, .. } => {
                            pending_call_result = Some((value, call_prov));
                            pending_call_valid = true;
                        }
                        ExecOutcome::Void => {
                            pending_call_result = None;
                            pending_call_valid = false;
                        }
                        other => return (other, None),
                    }
                }
                PcodeOpcode::Copy => {
                    if let Some(out) = &op.output {
                        let (val, prov) = if pending_call_valid {
                            pending_call_valid = false;
                            pending_call_result.take().unwrap_or((0, None))
                        } else {
                            let src = &op.inputs[0];
                            let v = read_vn(state, src);
                            let p = if src.is_constant {
                                mem.global_alloc_ids.get(&v).copied()
                            } else {
                                read_prov(prov_state, src)
                            };
                            (v, p)
                        };
                        write_vn(state, prov_state, out, val, prov);
                    }
                }
                PcodeOpcode::Load => {
                    let Some(out) = &op.output else {
                        return (
                            ExecOutcome::Unsupported {
                                reason: "missing_output:Load".to_string(),
                            },
                            None,
                        );
                    };
                    let addr_vn = &op.inputs[1];
                    let addr = read_vn(state, addr_vn);
                    let prov = read_prov(prov_state, addr_vn);
                    let (val, val_prov) = match mem.load(addr, out.size, prov) {
                        Ok(v) => v,
                        Err(fault) => return (fault, None),
                    };
                    write_vn(state, prov_state, out, val, val_prov);
                }
                PcodeOpcode::Store => {
                    let addr_vn = &op.inputs[1];
                    let val_vn = &op.inputs[2];
                    let addr = read_vn(state, addr_vn);
                    let addr_prov = read_prov(prov_state, addr_vn);
                    let val = read_vn(state, val_vn);
                    let val_prov = read_prov(prov_state, val_vn);
                    if let Err(fault) = mem.store(addr, val_vn.size, val, addr_prov, val_prov) {
                        return (fault, None);
                    }
                }
                PcodeOpcode::Branch => {
                    let target = read_vn(state, &op.inputs[0]) as u32;
                    next_block = Some(target);
                    break;
                }
                PcodeOpcode::CBranch => {
                    let target = read_vn(state, &op.inputs[0]) as u32;
                    let cond = read_vn(state, &op.inputs[1]);
                    if cond != 0 {
                        next_block = Some(target);
                        break;
                    }
                }
                PcodeOpcode::Return => {
                    return match &func.return_slot {
                        Some(slot) => {
                            let raw = mask_bytes(read_vn(state, slot), slot.size);
                            let prov = read_prov(prov_state, slot);
                            let signed_value = func.return_type.sign_extend_i64(raw);
                            let value = func.return_type.truncate_u64(raw);
                            (
                                ExecOutcome::Value {
                                    value,
                                    signed_value,
                                },
                                prov,
                            )
                        }
                        None => (ExecOutcome::Void, None),
                    };
                }
                other => {
                    let Some(out) = &op.output else {
                        return (
                            ExecOutcome::Unsupported {
                                reason: format!("missing_output:{other:?}"),
                            },
                            None,
                        );
                    };
                    let val = match eval_data_op(other, out.size, &op.inputs, state) {
                        Ok(v) => v,
                        Err(outcome) => return (outcome, None),
                    };
                    let prov = derive_data_prov(
                        other,
                        &op.inputs,
                        func.frame_base_slot.as_ref(),
                        frame_alloc_ids,
                        prov_state,
                    );
                    write_vn(state, prov_state, out, val, prov);
                }
            }
            idx += 1;
        }
        if let Some(next) = next_block {
            cur_block = next;
        } else {
            return (
                ExecOutcome::Fault {
                    reason: "block_fell_through_without_terminator".to_string(),
                },
                None,
            );
        }
    }
}

/// Name of the function a call op transfers to. An indirect call also checks
/// that the target has the signature the pointer's type promised.
fn resolve_call<'a>(
    module: &LoweredModule,
    func: &'a LoweredFunction,
    block: u32,
    seq: u32,
    opcode: PcodeOpcode,
    target: u64,
) -> Result<&'a String, ExecOutcome> {
    let fault = |reason: String| ExecOutcome::Fault { reason };
    let indirect = opcode == PcodeOpcode::CallInd;
    if indirect && target == 0 {
        return Err(fault("null_function_pointer".to_string()));
    }
    let callee = func
        .call_targets
        .get(&target)
        .ok_or_else(|| fault(format!("unknown_call_target:0x{target:x}")))?;
    if indirect {
        let expected = func
            .indirect_calls
            .iter()
            .find(|site| site.block == block && site.seq == seq)
            .and_then(|site| module.signatures.get(site.signature as usize));
        let found = module.functions.iter().find(|f| &f.name == callee);
        let matches = expected.zip(found).is_some_and(|(expected, found)| {
            expected.ret == found.return_type
                && expected
                    .params
                    .iter()
                    .eq(found.params.iter().map(|p| &p.ty))
        });
        if !matches {
            return Err(fault("indirect_call_signature_mismatch".to_string()));
        }
    }
    Ok(callee)
}

fn derive_data_prov(
    opcode: PcodeOpcode,
    inputs: &[Varnode],
    frame_base_slot: Option<&Varnode>,
    frame_alloc_ids: &BTreeMap<u64, u64>,
    prov_state: &BTreeMap<(u64, u64), Option<u64>>,
) -> Option<u64> {
    if opcode == PcodeOpcode::IntAdd && inputs.len() == 2 {
        // Fresh `StackAlloc` lowering emits `IntAdd(frame_base_slot, const(offset))`.
        if let Some(fb) = frame_base_slot
            && inputs[0].space_id == fb.space_id
            && inputs[0].offset == fb.offset
            && !inputs[0].is_constant
            && inputs[1].is_constant
        {
            return frame_alloc_ids
                .get(&(inputs[1].constant_val as u64))
                .copied();
        }
        // Propagate provenance across pointer offset arithmetic (`base + scaled`).
        let lp = read_prov(prov_state, &inputs[0]);
        let rp = read_prov(prov_state, &inputs[1]);
        return lp.or(rp);
    }
    None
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

fn read_prov(prov_state: &BTreeMap<(u64, u64), Option<u64>>, vn: &Varnode) -> Option<u64> {
    if vn.is_constant {
        None
    } else {
        prov_state.get(&(vn.space_id, vn.offset)).copied().flatten()
    }
}

fn write_vn(
    state: &mut BTreeMap<(u64, u64), u64>,
    prov_state: &mut BTreeMap<(u64, u64), Option<u64>>,
    vn: &Varnode,
    value: u64,
    prov: Option<u64>,
) {
    state.insert((vn.space_id, vn.offset), mask_bytes(value, vn.size));
    prov_state.insert((vn.space_id, vn.offset), prov);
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
