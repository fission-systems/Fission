//! L2 [`SemanticModule`] → L1 [`fission_pcode_ir::PcodeFunction`] lowering.
//!
//! Uses `fission_pcode_ir::space::RUST_SLEIGH_UNIQUE_SPACE_ID` for virtual
//! SSA/slot varnodes (stride 8 bytes so values never overlap) and validates
//! every emitted function with [`PcodeFunction::validate`].

use std::collections::BTreeMap;

use fission_pcode_ir::pcode::{PcodeBasicBlock, PcodeFunction, PcodeOp, PcodeOpcode, Varnode};
use fission_pcode_ir::space::RUST_SLEIGH_UNIQUE_SPACE_ID;
use serde::Serialize;

use crate::diagnostic::{CompilerError, Diagnostic};
use crate::semantic_ir::{
    BinOp, BlockId, DataLayout, FnSignature, GlobalVar, MemoryModel, ScalarType, SemanticFunction,
    SemanticModule, SemanticOp, SemanticTerminator, StructLayout, UnOp, ValueId,
};

const SLOT_STRIDE: u64 = 8;
/// Address space ID representing flat byte-addressed RAM in emitted P-code.
pub const RAM_SPACE_ID: u64 = 0;
/// Base RAM address for module globals (well above `NULL = 0` and below stack `0x0010_0000`).
pub const GLOBAL_BASE_ADDR: u64 = 0x0001_0000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FrameAlloc {
    /// Byte offset from the function's frame base pointer.
    pub offset: u64,
    /// Exact requested byte size (used for bounds checking).
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LoweredGlobal {
    pub name: String,
    pub addr: u64,
    pub size: u64,
    /// `None` means zero-initialized BSS storage.
    pub init_bytes: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LoweredParam {
    pub name: String,
    pub ty: ScalarType,
    pub varnode: Varnode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LoweredFunction {
    pub name: String,
    pub params: Vec<LoweredParam>,
    pub return_type: ScalarType,
    pub entry_block: u32,
    pub pcode: PcodeFunction,
    /// Block index map (`BlockId` -> dense `PcodeBasicBlock::index`).
    pub block_map: BTreeMap<u32, u32>,
    /// Virtual call target index for direct function calls inside this module.
    pub call_targets: BTreeMap<u64, String>,
    /// Slot holding each `ValueId` lowered during compilation.
    pub value_slots: BTreeMap<u32, Varnode>,
    /// Scratch slot carrying a function's return value inside P-code.
    pub return_slot: Option<Varnode>,
    /// Virtual slot holding the runtime base pointer of this frame's stack allocations.
    pub frame_base_slot: Option<Varnode>,
    /// Exact stack allocations inside this function's frame.
    pub frame_allocs: Vec<FrameAlloc>,
    /// Total 8-byte-aligned size of this function's stack frame.
    pub frame_size: u64,
    /// Signature expected by each `CallInd` op.
    pub indirect_calls: Vec<IndirectCallSite>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct IndirectCallSite {
    pub block: u32,
    pub seq: u32,
    /// Index into [`LoweredModule::signatures`].
    pub signature: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LoweredModule {
    pub name: String,
    pub memory_model: MemoryModel,
    pub big_endian: bool,
    pub globals: Vec<LoweredGlobal>,
    pub functions: Vec<LoweredFunction>,
    pub fn_addresses: BTreeMap<String, u64>,
    pub signatures: Vec<FnSignature>,
}

/// Lower every function in `module` into validated `PcodeFunction`s.
pub fn lower_module_to_pcode(module: &SemanticModule) -> Result<LoweredModule, CompilerError> {
    let mut fn_addresses = BTreeMap::new();
    let mut call_targets = BTreeMap::new();
    for (idx, func) in module.functions.iter().enumerate() {
        let addr = 0x1000u64 + (idx as u64) * 0x100;
        fn_addresses.insert(func.name.clone(), addr);
        call_targets.insert(addr, func.name.clone());
    }

    let mut globals = Vec::with_capacity(module.globals.len());
    let mut global_addrs: BTreeMap<String, u64> = BTreeMap::new();
    let mut global_cursor = GLOBAL_BASE_ADDR;
    for g in &module.globals {
        let align = u64::from(g.align_bytes.max(1));
        let rem = global_cursor % align;
        if rem != 0 {
            global_cursor = global_cursor.saturating_add(align - rem);
        }
        let addr = global_cursor;
        global_addrs.insert(g.name.clone(), addr);
        globals.push(LoweredGlobal {
            name: g.name.clone(),
            addr,
            size: g.total_bytes,
            init_bytes: relocated_init_bytes(g, &fn_addresses, module.contract.target_layout)?,
        });
        // Leave a 16-byte guard gap between globals so OOB accesses fault cleanly.
        let step = g.total_bytes.div_ceil(16).saturating_mul(16).max(16);
        global_cursor = global_cursor.saturating_add(step).saturating_add(16);
    }

    let mut lowered_fns = Vec::with_capacity(module.functions.len());
    for (idx, func) in module.functions.iter().enumerate() {
        let base_addr = 0x1000u64 + (idx as u64) * 0x100;
        lowered_fns.push(lower_function(
            func,
            base_addr,
            module.contract.target_layout,
            &module.structs,
            &global_addrs,
            &fn_addresses,
            &call_targets,
        )?);
    }

    Ok(LoweredModule {
        name: module.name.clone(),
        memory_model: module.contract.memory_model,
        big_endian: module.contract.target_layout.big_endian,
        globals,
        functions: lowered_fns,
        fn_addresses,
        signatures: module.signatures.clone(),
    })
}

/// The global's initial image with every function address written in.
fn relocated_init_bytes(
    global: &GlobalVar,
    fn_addresses: &BTreeMap<String, u64>,
    layout: DataLayout,
) -> Result<Option<Vec<u8>>, CompilerError> {
    if global.relocs.is_empty() {
        return Ok(global.init_bytes.clone());
    }
    let width = layout.pointer_bytes as usize;
    let mut bytes = global.init_bytes.clone().unwrap_or_default();
    for reloc in &global.relocs {
        let start = reloc.offset as usize;
        let slot = bytes.get_mut(start..start.saturating_add(width));
        let (Some(&address), Some(slot)) = (fn_addresses.get(&reloc.symbol), slot) else {
            return Err(CompilerError::single(Diagnostic::error(
                "LOWER_BAD_RELOC",
                format!(
                    "cannot relocate `{}` against `{}`",
                    global.name, reloc.symbol
                ),
                global.span.clone(),
            )));
        };
        let encoded = address.to_le_bytes();
        slot.copy_from_slice(&encoded[..width.min(8)]);
        if layout.big_endian {
            slot.reverse();
        }
    }
    Ok(Some(bytes))
}

fn lower_function(
    func: &SemanticFunction,
    base_addr: u64,
    layout: DataLayout,
    structs: &[StructLayout],
    global_addrs: &BTreeMap<String, u64>,
    fn_addresses: &BTreeMap<String, u64>,
    call_targets: &BTreeMap<u64, String>,
) -> Result<LoweredFunction, CompilerError> {
    let ptr_bytes = layout.pointer_bytes.max(1);
    let mut value_types: BTreeMap<ValueId, ScalarType> = BTreeMap::new();
    for param in &func.params {
        value_types.insert(param.value, param.ty);
    }
    for block in &func.blocks {
        for op in &block.ops {
            if let Some((dest, ty)) = op.dest() {
                value_types.entry(dest).or_insert(ty);
            }
        }
    }

    let has_stack_allocs = func.blocks.iter().any(|b| {
        b.ops.iter().any(|op| {
            matches!(
                op,
                SemanticOp::StackAlloc { .. } | SemanticOp::StructAlloc { .. }
            )
        })
    });

    let mut value_slots: BTreeMap<u32, Varnode> = BTreeMap::new();
    let slot_of = |id: ValueId, ty: ScalarType, slots: &mut BTreeMap<u32, Varnode>| -> Varnode {
        let vn = Varnode {
            space_id: RUST_SLEIGH_UNIQUE_SPACE_ID,
            offset: u64::from(id.0) * SLOT_STRIDE,
            size: ty.byte_size_with_layout(layout).max(1),
            is_constant: false,
            constant_val: 0,
        };
        slots.insert(id.0, vn.clone());
        vn
    };

    let mut temp_index = value_types
        .keys()
        .map(|v| v.0)
        .max()
        .map_or(1, |m| m.saturating_add(1));
    let mut alloc_temp = |size: u32| -> Varnode {
        let offset = u64::from(temp_index) * SLOT_STRIDE;
        temp_index += 1;
        Varnode {
            space_id: RUST_SLEIGH_UNIQUE_SPACE_ID,
            offset,
            size: size.max(1),
            is_constant: false,
            constant_val: 0,
        }
    };

    let return_slot = if func.return_type == ScalarType::Void {
        None
    } else {
        Some(alloc_temp(func.return_type.byte_size_with_layout(layout)))
    };
    let frame_base_slot = if has_stack_allocs {
        Some(alloc_temp(ptr_bytes))
    } else {
        None
    };
    let mut frame_allocs: Vec<FrameAlloc> = Vec::new();
    let mut frame_cursor: u64 = 0;

    let mut params = Vec::with_capacity(func.params.len());
    for param in &func.params {
        params.push(LoweredParam {
            name: param.name.clone(),
            ty: param.ty,
            varnode: slot_of(param.value, param.ty, &mut value_slots),
        });
    }

    let mut block_map: BTreeMap<u32, u32> = BTreeMap::new();
    for (dense, block) in func.blocks.iter().enumerate() {
        block_map.insert(block.id.0, dense as u32);
    }

    let lookup_vn = |id: ValueId,
                     value_types: &BTreeMap<ValueId, ScalarType>,
                     value_slots: &mut BTreeMap<u32, Varnode>|
     -> Result<(Varnode, ScalarType), CompilerError> {
        let ty = value_types.get(&id).copied().ok_or_else(|| {
            CompilerError::single(Diagnostic::error(
                "LOWER_UNDEF_VALUE",
                format!("undefined value {:?} in `{}`", id, func.name),
                func.span.clone(),
            ))
        })?;
        let vn = value_slots.entry(id.0).or_insert_with(|| Varnode {
            space_id: RUST_SLEIGH_UNIQUE_SPACE_ID,
            offset: u64::from(id.0) * SLOT_STRIDE,
            size: ty.byte_size_with_layout(layout).max(1),
            is_constant: false,
            constant_val: 0,
        });
        Ok((vn.clone(), ty))
    };

    let mut indirect_calls = Vec::new();
    let mut pcode_blocks = Vec::with_capacity(func.blocks.len());
    for (dense_idx, block) in func.blocks.iter().enumerate() {
        let block_addr = base_addr + (dense_idx as u64) * 0x10;
        let mut ops = Vec::new();
        let mut seq = 0u32;
        let mut push_op = |opcode: PcodeOpcode, output: Option<Varnode>, inputs: Vec<Varnode>| {
            ops.push(PcodeOp {
                seq_num: seq,
                opcode,
                address: block_addr,
                output,
                inputs,
                asm_mnemonic: None,
            });
            seq += 1;
            seq - 1
        };

        for op in &block.ops {
            match op {
                SemanticOp::Const { dest, ty, bits } => {
                    let out = slot_of(*dest, *ty, &mut value_slots);
                    let src = Varnode::constant(ty.truncate_u64(*bits) as i64, out.size);
                    push_op(PcodeOpcode::Copy, Some(out), vec![src]);
                }
                SemanticOp::Copy { dest, ty, src } => {
                    let out = slot_of(*dest, *ty, &mut value_slots);
                    let (in_vn, _) = lookup_vn(*src, &value_types, &mut value_slots)?;
                    push_op(PcodeOpcode::Copy, Some(out), vec![in_vn]);
                }
                SemanticOp::Binary {
                    dest,
                    ty,
                    kind,
                    lhs,
                    rhs,
                } => {
                    let out = slot_of(*dest, *ty, &mut value_slots);
                    let (lv, _) = lookup_vn(*lhs, &value_types, &mut value_slots)?;
                    let (rv, _) = lookup_vn(*rhs, &value_types, &mut value_slots)?;
                    let opcode = match kind {
                        BinOp::Add => PcodeOpcode::IntAdd,
                        BinOp::Sub => PcodeOpcode::IntSub,
                        BinOp::Mul => PcodeOpcode::IntMult,
                        BinOp::SDiv => PcodeOpcode::IntSDiv,
                        BinOp::UDiv => PcodeOpcode::IntDiv,
                        BinOp::SRem => PcodeOpcode::IntSRem,
                        BinOp::URem => PcodeOpcode::IntRem,
                        BinOp::And => PcodeOpcode::IntAnd,
                        BinOp::Or => PcodeOpcode::IntOr,
                        BinOp::Xor => PcodeOpcode::IntXor,
                        BinOp::Shl => PcodeOpcode::IntLeft,
                        BinOp::LShr => PcodeOpcode::IntRight,
                        BinOp::AShr => PcodeOpcode::IntSRight,
                        BinOp::Eq => PcodeOpcode::IntEqual,
                        BinOp::Ne => PcodeOpcode::IntNotEqual,
                        BinOp::SLt => PcodeOpcode::IntSLess,
                        BinOp::ULt => PcodeOpcode::IntLess,
                        BinOp::SLe => PcodeOpcode::IntSLessEqual,
                        BinOp::ULe => PcodeOpcode::IntLessEqual,
                    };
                    push_op(opcode, Some(out), vec![lv, rv]);
                }
                SemanticOp::Unary {
                    dest,
                    ty,
                    kind,
                    src,
                } => {
                    let out = slot_of(*dest, *ty, &mut value_slots);
                    let (sv, _) = lookup_vn(*src, &value_types, &mut value_slots)?;
                    let opcode = match kind {
                        UnOp::Neg => PcodeOpcode::Int2Comp,
                        UnOp::BitNot => PcodeOpcode::IntNegate,
                        UnOp::BoolNot => PcodeOpcode::BoolNegate,
                    };
                    push_op(opcode, Some(out), vec![sv]);
                }
                SemanticOp::Cast {
                    dest,
                    from,
                    to,
                    src,
                } => {
                    let out = slot_of(*dest, *to, &mut value_slots);
                    let (sv, _) = lookup_vn(*src, &value_types, &mut value_slots)?;
                    if *to == ScalarType::Bool && from.bits() > 1 {
                        return Err(CompilerError::single(Diagnostic::error(
                            "LOWER_AMBIGUOUS_BOOL_CAST",
                            "refusing ambiguous multi-bit narrowing cast to bool",
                            func.span.clone(),
                        )));
                    }
                    let from_bytes = from.byte_size_with_layout(layout).max(1);
                    let to_bytes = to.byte_size_with_layout(layout).max(1);
                    if to_bytes > from_bytes {
                        let opcode = if from.is_signed() {
                            PcodeOpcode::IntSExt
                        } else {
                            PcodeOpcode::IntZExt
                        };
                        push_op(opcode, Some(out), vec![sv]);
                    } else if to_bytes < from_bytes {
                        let zero_off = Varnode::constant(0, 4);
                        push_op(PcodeOpcode::SubPiece, Some(out), vec![sv, zero_off]);
                    } else if from.is_pointer() != to.is_pointer() {
                        // Crossing between pointer and integer strips provenance in
                        // strict-provenance execution (same-size Copy preserves it
                        // for legitimate `Ptr -> Ptr` casts such as `(uint8_t *)&v`).
                        let all_ones = Varnode::constant(-1, to_bytes);
                        push_op(PcodeOpcode::IntAnd, Some(out), vec![sv, all_ones]);
                    } else {
                        push_op(PcodeOpcode::Copy, Some(out), vec![sv]);
                    }
                }
                SemanticOp::Select {
                    dest,
                    ty,
                    cond,
                    when_true,
                    when_false,
                } => {
                    // Encode select branchlessly in pure integer P-code:
                    // mask = -zext(cond); out = (when_true & mask) | (when_false & ~mask)
                    let out = slot_of(*dest, *ty, &mut value_slots);
                    let (cv, _) = lookup_vn(*cond, &value_types, &mut value_slots)?;
                    let (tv, _) = lookup_vn(*when_true, &value_types, &mut value_slots)?;
                    let (fv, _) = lookup_vn(*when_false, &value_types, &mut value_slots)?;
                    let sz = out.size;
                    let ext = alloc_temp(sz);
                    if cv.size < sz {
                        push_op(PcodeOpcode::IntZExt, Some(ext.clone()), vec![cv]);
                    } else {
                        push_op(PcodeOpcode::Copy, Some(ext.clone()), vec![cv]);
                    }
                    let mask = alloc_temp(sz);
                    push_op(PcodeOpcode::Int2Comp, Some(mask.clone()), vec![ext]);
                    let nmask = alloc_temp(sz);
                    push_op(
                        PcodeOpcode::IntNegate,
                        Some(nmask.clone()),
                        vec![mask.clone()],
                    );
                    let tpart = alloc_temp(sz);
                    push_op(PcodeOpcode::IntAnd, Some(tpart.clone()), vec![tv, mask]);
                    let fpart = alloc_temp(sz);
                    push_op(PcodeOpcode::IntAnd, Some(fpart.clone()), vec![fv, nmask]);
                    push_op(PcodeOpcode::IntOr, Some(out), vec![tpart, fpart]);
                }
                SemanticOp::StackAlloc {
                    dest,
                    ptr_ty,
                    elem_ty,
                    count,
                } => {
                    let elem_size = u64::from(elem_ty.byte_size_with_layout(layout).max(1));
                    let exact_size = elem_size.checked_mul(*count).ok_or_else(|| {
                        CompilerError::single(Diagnostic::error(
                            "LOWER_ALLOC_OVERFLOW",
                            "stack allocation size overflow",
                            func.span.clone(),
                        ))
                    })?;
                    let offset = frame_cursor;
                    frame_allocs.push(FrameAlloc {
                        offset,
                        size: exact_size,
                    });
                    // Keep allocations 8-byte aligned so neighboring slots never collide.
                    let aligned_step = exact_size.div_ceil(8).saturating_mul(8).max(8);
                    frame_cursor = frame_cursor.saturating_add(aligned_step);
                    let out = slot_of(*dest, *ptr_ty, &mut value_slots);
                    let base_vn = frame_base_slot
                        .clone()
                        .expect("frame_base_slot present when StackAlloc exists");
                    let off_vn = Varnode::constant(offset as i64, ptr_bytes);
                    push_op(PcodeOpcode::IntAdd, Some(out), vec![base_vn, off_vn]);
                }
                SemanticOp::StructAlloc {
                    dest,
                    ptr_ty,
                    struct_id,
                    count,
                } => {
                    let st = structs.get(*struct_id as usize).ok_or_else(|| {
                        CompilerError::single(Diagnostic::error(
                            "LOWER_BAD_STRUCT_ID",
                            format!("unknown struct id {struct_id}"),
                            func.span.clone(),
                        ))
                    })?;
                    let exact_size =
                        u64::from(st.total_bytes)
                            .checked_mul(*count)
                            .ok_or_else(|| {
                                CompilerError::single(Diagnostic::error(
                                    "LOWER_ALLOC_OVERFLOW",
                                    "struct stack allocation size overflow",
                                    func.span.clone(),
                                ))
                            })?;
                    let align = u64::from(st.align_bytes.max(1));
                    let rem = frame_cursor % align;
                    if rem != 0 {
                        frame_cursor = frame_cursor.saturating_add(align - rem);
                    }
                    let offset = frame_cursor;
                    frame_allocs.push(FrameAlloc {
                        offset,
                        size: exact_size,
                    });
                    let aligned_step = exact_size.div_ceil(8).saturating_mul(8).max(8);
                    frame_cursor = frame_cursor.saturating_add(aligned_step);
                    let out = slot_of(*dest, *ptr_ty, &mut value_slots);
                    let base_vn = frame_base_slot
                        .clone()
                        .expect("frame_base_slot present when StructAlloc exists");
                    let off_vn = Varnode::constant(offset as i64, ptr_bytes);
                    push_op(PcodeOpcode::IntAdd, Some(out), vec![base_vn, off_vn]);
                }
                SemanticOp::GlobalAddr { dest, ptr_ty, name } => {
                    let Some(&addr) = global_addrs.get(name) else {
                        return Err(CompilerError::single(Diagnostic::error(
                            "LOWER_UNKNOWN_GLOBAL",
                            format!("unknown global `{name}`"),
                            func.span.clone(),
                        )));
                    };
                    let out = slot_of(*dest, *ptr_ty, &mut value_slots);
                    push_op(
                        PcodeOpcode::Copy,
                        Some(out),
                        vec![Varnode::constant(addr as i64, ptr_bytes)],
                    );
                }
                SemanticOp::FieldAddr {
                    dest,
                    ptr_ty,
                    base,
                    byte_offset,
                } => {
                    let out = slot_of(*dest, *ptr_ty, &mut value_slots);
                    let (bv, _) = lookup_vn(*base, &value_types, &mut value_slots)?;
                    if *byte_offset == 0 {
                        push_op(PcodeOpcode::Copy, Some(out), vec![bv]);
                    } else {
                        push_op(
                            PcodeOpcode::IntAdd,
                            Some(out),
                            vec![bv, Varnode::constant(i64::from(*byte_offset), ptr_bytes)],
                        );
                    }
                }
                SemanticOp::PtrAdd {
                    dest,
                    ptr_ty,
                    base,
                    index,
                    stride_bytes,
                } => {
                    let out = slot_of(*dest, *ptr_ty, &mut value_slots);
                    let (bv, _) = lookup_vn(*base, &value_types, &mut value_slots)?;
                    let (iv, idx_ty) = lookup_vn(*index, &value_types, &mut value_slots)?;
                    let idx_ptr = if iv.size == ptr_bytes {
                        iv
                    } else {
                        let tmp = alloc_temp(ptr_bytes);
                        if iv.size < ptr_bytes {
                            let ext_op = if idx_ty.is_signed() {
                                PcodeOpcode::IntSExt
                            } else {
                                PcodeOpcode::IntZExt
                            };
                            push_op(ext_op, Some(tmp.clone()), vec![iv]);
                        } else {
                            push_op(
                                PcodeOpcode::SubPiece,
                                Some(tmp.clone()),
                                vec![iv, Varnode::constant(0, 4)],
                            );
                        }
                        tmp
                    };
                    let scaled = if *stride_bytes == 1 {
                        idx_ptr
                    } else {
                        let tmp = alloc_temp(ptr_bytes);
                        push_op(
                            PcodeOpcode::IntMult,
                            Some(tmp.clone()),
                            vec![idx_ptr, Varnode::constant(*stride_bytes as i64, ptr_bytes)],
                        );
                        tmp
                    };
                    push_op(PcodeOpcode::IntAdd, Some(out), vec![bv, scaled]);
                }
                SemanticOp::Load { dest, ty, addr } => {
                    let out = slot_of(*dest, *ty, &mut value_slots);
                    let (av, _) = lookup_vn(*addr, &value_types, &mut value_slots)?;
                    push_op(
                        PcodeOpcode::Load,
                        Some(out),
                        vec![Varnode::constant(RAM_SPACE_ID as i64, 4), av],
                    );
                }
                SemanticOp::Store { addr, value, .. } => {
                    let (av, _) = lookup_vn(*addr, &value_types, &mut value_slots)?;
                    let (vv, _) = lookup_vn(*value, &value_types, &mut value_slots)?;
                    push_op(
                        PcodeOpcode::Store,
                        None,
                        vec![Varnode::constant(RAM_SPACE_ID as i64, 4), av, vv],
                    );
                }
                SemanticOp::Call {
                    dest,
                    ret_ty,
                    callee,
                    args,
                } => {
                    let Some(&target_addr) = fn_addresses.get(callee) else {
                        return Err(CompilerError::single(Diagnostic::error(
                            "LOWER_UNKNOWN_CALLEE",
                            format!("cannot lower call to unknown function `{callee}`"),
                            func.span.clone(),
                        )));
                    };
                    let mut inputs = Vec::with_capacity(1 + args.len());
                    inputs.push(Varnode::constant(target_addr as i64, 8));
                    for &arg in args {
                        let (vn, _) = lookup_vn(arg, &value_types, &mut value_slots)?;
                        inputs.push(vn);
                    }
                    push_op(PcodeOpcode::Call, None, inputs);
                    if let Some(dest) = dest {
                        let out = slot_of(*dest, *ret_ty, &mut value_slots);
                        let carrier = call_result_carrier(*ret_ty, layout);
                        push_op(PcodeOpcode::Copy, Some(out), vec![carrier]);
                    }
                }
                SemanticOp::FuncAddr { dest, ptr_ty, name } => {
                    let Some(&addr) = fn_addresses.get(name) else {
                        return Err(CompilerError::single(Diagnostic::error(
                            "LOWER_UNKNOWN_CALLEE",
                            format!("cannot take the address of unknown function `{name}`"),
                            func.span.clone(),
                        )));
                    };
                    let out = slot_of(*dest, *ptr_ty, &mut value_slots);
                    let src = Varnode::constant(addr as i64, out.size);
                    push_op(PcodeOpcode::Copy, Some(out), vec![src]);
                }
                SemanticOp::CallIndirect {
                    dest,
                    ret_ty,
                    sig,
                    callee,
                    args,
                } => {
                    let mut inputs = Vec::with_capacity(1 + args.len());
                    for &value in std::iter::once(callee).chain(args) {
                        let (vn, _) = lookup_vn(value, &value_types, &mut value_slots)?;
                        inputs.push(vn);
                    }
                    let call_seq = push_op(PcodeOpcode::CallInd, None, inputs);
                    indirect_calls.push(IndirectCallSite {
                        block: dense_idx as u32,
                        seq: call_seq,
                        signature: *sig,
                    });
                    if let Some(dest) = dest {
                        let out = slot_of(*dest, *ret_ty, &mut value_slots);
                        let carrier = call_result_carrier(*ret_ty, layout);
                        push_op(PcodeOpcode::Copy, Some(out), vec![carrier]);
                    }
                }
            }
        }

        let mut successors = Vec::new();
        match &block.terminator {
            SemanticTerminator::Jump { target } => {
                let target_idx = map_block(target, &block_map, &func.span)?;
                successors.push(target_idx);
                push_op(
                    PcodeOpcode::Branch,
                    None,
                    vec![Varnode::constant(i64::from(target_idx), 8)],
                );
            }
            SemanticTerminator::Branch {
                cond,
                then_block,
                else_block,
            } => {
                let t_idx = map_block(then_block, &block_map, &func.span)?;
                let e_idx = map_block(else_block, &block_map, &func.span)?;
                let (cv, _) = lookup_vn(*cond, &value_types, &mut value_slots)?;
                successors.push(t_idx);
                successors.push(e_idx);
                push_op(
                    PcodeOpcode::CBranch,
                    None,
                    vec![Varnode::constant(i64::from(t_idx), 8), cv],
                );
                push_op(
                    PcodeOpcode::Branch,
                    None,
                    vec![Varnode::constant(i64::from(e_idx), 8)],
                );
            }
            SemanticTerminator::Return { value } => {
                if let (Some(val), Some(ret_vn)) = (value, &return_slot) {
                    let (sv, _) = lookup_vn(*val, &value_types, &mut value_slots)?;
                    push_op(PcodeOpcode::Copy, Some(ret_vn.clone()), vec![sv]);
                }
                push_op(PcodeOpcode::Return, None, vec![Varnode::constant(0, 8)]);
            }
        }

        pcode_blocks.push(PcodeBasicBlock {
            index: dense_idx as u32,
            start_address: block_addr,
            successors,
            ops,
        });
    }

    let pcode = PcodeFunction {
        blocks: pcode_blocks,
    };
    if let Err(err) = pcode.validate() {
        return Err(CompilerError::single(Diagnostic::error(
            "LOWER_INVALID_PCODE",
            format!(
                "lowered P-code for `{}` failed validation: {err}",
                func.name
            ),
            func.span.clone(),
        )));
    }

    let entry_block = map_block(&func.entry, &block_map, &func.span)?;
    Ok(LoweredFunction {
        name: func.name.clone(),
        params,
        return_type: func.return_type,
        entry_block,
        pcode,
        block_map,
        call_targets: call_targets.clone(),
        value_slots,
        return_slot,
        frame_base_slot,
        frame_allocs,
        frame_size: frame_cursor,
        indirect_calls,
    })
}

/// Placeholder source of the `Copy` after a call; the interpreter substitutes
/// the callee's return value.
fn call_result_carrier(ret_ty: ScalarType, layout: DataLayout) -> Varnode {
    Varnode::constant(0, ret_ty.byte_size_with_layout(layout).max(1))
}

fn map_block(
    id: &BlockId,
    block_map: &BTreeMap<u32, u32>,
    span: &crate::diagnostic::Span,
) -> Result<u32, CompilerError> {
    block_map.get(&id.0).copied().ok_or_else(|| {
        CompilerError::single(Diagnostic::error(
            "LOWER_BAD_BLOCK",
            format!("missing lowered block for {:?}", id),
            span.clone(),
        ))
    })
}
