//! Target-independent lowering: every value lives in an 8-byte stack slot,
//! extended to 64 bits according to its type, and each semantic op loads its
//! operands, computes and stores.
//!
//! Frame, from the stack pointer upwards: outgoing stack arguments, value
//! slots, stack allocations, return address. Incoming stack arguments start at
//! `sp + frame`.

use std::collections::BTreeMap;

use crate::diagnostic::{CompilerError, Diagnostic, Span};
use crate::semantic_ir::{
    BinOp, IntegerModel, ScalarType, SemanticFunction, SemanticModule, SemanticOp,
    SemanticTerminator, UnOp, ValueId,
};

use super::asm::{Alu, Assembler, Cmp, Label, Reg};
use super::elf::{Object, Section, Symbol};

const ARG_REGISTERS: usize = 8;
const MAX_FRAME: u64 = 1 << 30;

fn error(code: &str, message: impl Into<String>, span: &Span) -> CompilerError {
    CompilerError::single(Diagnostic::error(code, message.into(), span.clone()))
}

/// `(bits, signed)` of a value of type `ty`.
fn shape(ty: ScalarType) -> (u32, bool) {
    match ty {
        ScalarType::Bool => (8, false),
        _ if ty.is_pointer() => (64, false),
        _ => (u32::from(ty.bits()), ty.is_signed()),
    }
}

/// The 64-bit slot image of `bits` read as `ty`.
fn normalize(ty: ScalarType, bits: u64) -> u64 {
    ty.sign_extend_i64(bits) as u64
}

/// Assemble `module` into a relocatable object.
pub(super) fn assemble<A: Assembler>(
    module: &SemanticModule,
    mut asm: A,
) -> Result<Object, CompilerError> {
    let module_span = Span::synthetic(&module.name);
    let layout = module.contract.target_layout;
    if layout.pointer_bytes != 8 || layout.big_endian {
        return Err(error(
            "NATIVE_UNSUPPORTED_LAYOUT",
            "native backends require the little-endian LP64 layout",
            &module_span,
        ));
    }
    if module.contract.integer_model != IntegerModel::Wrapping {
        return Err(error(
            "NATIVE_UNSUPPORTED_INT_MODEL",
            "native backends implement `IntegerModel::Wrapping` only",
            &module_span,
        ));
    }

    let mut object = Object::new(A::ELF_MACHINE, A::ELF_FLAGS);
    for func in &module.functions {
        let start = asm.code().offset();
        FunctionLowering::new(module, func, &mut asm)?.lower()?;
        let end = asm.code().offset();
        object
            .symbols
            .push(Symbol::function(&func.name, start, end - start));
    }
    let code = asm.finish().ok_or_else(|| {
        error(
            "NATIVE_BRANCH_RANGE",
            "a branch target is out of range",
            &module_span,
        )
    })?;
    object.text = code.words.iter().flat_map(|w| w.to_le_bytes()).collect();
    object.text_relocs = code.relocs;
    for local in code.locals {
        object
            .symbols
            .push(Symbol::local(&local.name, local.offset));
    }
    place_globals(module, &mut object, A::RELOC_ABS64);
    Ok(object)
}

fn place_globals(module: &SemanticModule, object: &mut Object, abs64: u32) {
    for global in module.globals.iter().filter(|g| !g.is_extern) {
        let align = u64::from(global.align_bytes.max(1));
        object.data_align = object.data_align.max(align);
        let (section, offset) = match &global.init_bytes {
            Some(bytes) => {
                let offset = (object.data.len() as u64).next_multiple_of(align);
                object.data.resize(offset as usize, 0);
                object.data.extend_from_slice(bytes);
                (Section::Data, offset)
            }
            None => {
                let offset = object.bss_size.next_multiple_of(align);
                object.bss_size = offset + global.total_bytes;
                (Section::Bss, offset)
            }
        };
        for reloc in &global.relocs {
            object.data_relocs.push(super::asm::Reloc {
                offset: offset + reloc.offset,
                kind: abs64,
                symbol: reloc.symbol.clone(),
            });
        }
        object.symbols.push(Symbol::object(
            &global.name,
            section,
            offset,
            global.total_bytes,
        ));
    }
}

struct FunctionLowering<'a, A> {
    module: &'a SemanticModule,
    func: &'a SemanticFunction,
    asm: &'a mut A,
    types: BTreeMap<ValueId, ScalarType>,
    slots: BTreeMap<ValueId, u64>,
    /// Frame offset of each stack allocation, by the value holding its address.
    allocations: BTreeMap<ValueId, u64>,
    blocks: BTreeMap<u32, Label>,
    frame: u64,
}

impl<'a, A: Assembler> FunctionLowering<'a, A> {
    fn new(
        module: &'a SemanticModule,
        func: &'a SemanticFunction,
        asm: &'a mut A,
    ) -> Result<Self, CompilerError> {
        let mut types: BTreeMap<ValueId, ScalarType> =
            func.params.iter().map(|p| (p.value, p.ty)).collect();
        let mut outgoing = 0usize;
        for op in func.blocks.iter().flat_map(|b| &b.ops) {
            if let Some((dest, ty)) = op.dest() {
                types.entry(dest).or_insert(ty);
            }
            if let SemanticOp::Call { args, .. } | SemanticOp::CallIndirect { args, .. } = op {
                outgoing = outgoing.max(args.len().saturating_sub(ARG_REGISTERS));
            }
        }

        let mut cursor = 8 * outgoing as u64;
        let mut slots = BTreeMap::new();
        for &value in types.keys() {
            slots.insert(value, cursor);
            cursor += 8;
        }

        let too_large = || {
            error(
                "NATIVE_FRAME_TOO_LARGE",
                format!("stack frame of `{}` exceeds {MAX_FRAME} bytes", func.name),
                &func.span,
            )
        };
        let mut allocations = BTreeMap::new();
        for op in func.blocks.iter().flat_map(|b| &b.ops) {
            let (dest, size, count) = match op {
                SemanticOp::StackAlloc {
                    dest,
                    elem_ty,
                    count,
                    ..
                } => (dest, u64::from(shape(*elem_ty).0 / 8), count),
                SemanticOp::StructAlloc {
                    dest,
                    struct_id,
                    count,
                    ..
                } => (
                    dest,
                    u64::from(module.structs[*struct_id as usize].total_bytes),
                    count,
                ),
                _ => continue,
            };
            cursor = cursor.next_multiple_of(16);
            allocations.insert(*dest, cursor);
            cursor = size
                .checked_mul(*count)
                .and_then(|bytes| cursor.checked_add(bytes))
                .filter(|&end| end <= MAX_FRAME)
                .ok_or_else(too_large)?;
        }
        let frame = (cursor + 8).next_multiple_of(16);
        if frame > MAX_FRAME {
            return Err(too_large());
        }

        let blocks = func
            .blocks
            .iter()
            .map(|b| (b.id.0, asm.code().label()))
            .collect();
        Ok(Self {
            module,
            func,
            asm,
            types,
            slots,
            allocations,
            blocks,
            frame,
        })
    }

    fn lower(mut self) -> Result<(), CompilerError> {
        let func = self.func;
        self.asm.prologue(self.frame);
        for (index, param) in func.params.iter().enumerate() {
            let source = if index < ARG_REGISTERS {
                Reg::Arg(index as u8)
            } else {
                let offset = self.frame + 8 * (index - ARG_REGISTERS) as u64;
                self.asm.load_stack(Reg::T0, offset);
                Reg::T0
            };
            let (bits, signed) = shape(param.ty);
            self.asm.extend(Reg::T0, source, bits, signed);
            self.put(Reg::T0, param.value);
        }
        self.asm.jump(self.blocks[&func.entry.0]);
        for block in &func.blocks {
            let label = self.blocks[&block.id.0];
            self.asm.code().bind(label);
            for op in &block.ops {
                self.op(op)?;
            }
            self.terminator(&block.terminator);
        }
        Ok(())
    }

    fn get(&mut self, reg: Reg, value: ValueId) {
        self.asm.load_stack(reg, self.slots[&value]);
    }

    fn put(&mut self, reg: Reg, value: ValueId) {
        self.asm.store_stack(reg, self.slots[&value]);
    }

    /// Store `reg`, first reducing it to the range of `ty`.
    fn put_as(&mut self, reg: Reg, value: ValueId, ty: ScalarType) {
        let (bits, signed) = shape(ty);
        if bits < 64 {
            self.asm.extend(reg, reg, bits, signed);
        }
        self.put(reg, value);
    }

    fn trap_if_zero(&mut self, reg: Reg) {
        let ok = self.asm.code().label();
        self.asm.branch_if_nonzero(reg, ok);
        self.asm.trap();
        self.asm.code().bind(ok);
    }

    fn op(&mut self, op: &SemanticOp) -> Result<(), CompilerError> {
        match op {
            SemanticOp::Const { dest, ty, bits } => {
                self.asm.constant(Reg::T0, normalize(*ty, *bits));
                self.put(Reg::T0, *dest);
            }
            SemanticOp::Copy { dest, src, .. } => {
                self.get(Reg::T0, *src);
                self.put(Reg::T0, *dest);
            }
            SemanticOp::Unary {
                dest,
                ty,
                kind,
                src,
            } => {
                self.get(Reg::T0, *src);
                let (op, other) = match kind {
                    UnOp::Neg => (Alu::Sub, 0),
                    UnOp::BitNot => (Alu::Xor, u64::MAX),
                    UnOp::BoolNot => (Alu::Xor, 1),
                };
                self.asm.constant(Reg::T1, other);
                let (lhs, rhs) = if *kind == UnOp::Neg {
                    (Reg::T1, Reg::T0)
                } else {
                    (Reg::T0, Reg::T1)
                };
                self.asm.alu(op, Reg::T2, lhs, rhs);
                self.put_as(Reg::T2, *dest, *ty);
            }
            SemanticOp::Binary {
                dest,
                ty,
                kind,
                lhs,
                rhs,
            } => self.binary(*dest, *ty, *kind, *lhs, *rhs),
            SemanticOp::Cast {
                dest,
                from,
                to,
                src,
            } => {
                if *to == ScalarType::Bool && from.bits() > 1 {
                    return Err(error(
                        "NATIVE_AMBIGUOUS_BOOL_CAST",
                        "narrowing multi-bit integer to bool is ambiguous; compare with `!= 0`",
                        &self.func.span,
                    ));
                }
                self.get(Reg::T0, *src);
                self.put_as(Reg::T0, *dest, *to);
            }
            SemanticOp::Select {
                dest,
                cond,
                when_true,
                when_false,
                ..
            } => {
                let done = self.asm.code().label();
                self.get(Reg::T0, *cond);
                self.get(Reg::T1, *when_false);
                self.asm.branch_if_zero(Reg::T0, done);
                self.get(Reg::T1, *when_true);
                self.asm.code().bind(done);
                self.put(Reg::T1, *dest);
            }
            SemanticOp::StackAlloc { dest, .. } | SemanticOp::StructAlloc { dest, .. } => {
                self.asm.stack_address(Reg::T0, self.allocations[dest]);
                self.put(Reg::T0, *dest);
            }
            SemanticOp::GlobalAddr { dest, name, .. } | SemanticOp::FuncAddr { dest, name, .. } => {
                self.asm.symbol_address(Reg::T0, name);
                self.put(Reg::T0, *dest);
            }
            SemanticOp::FieldAddr {
                dest,
                base,
                byte_offset,
                ..
            } => {
                self.get(Reg::T0, *base);
                self.asm.constant(Reg::T1, u64::from(*byte_offset));
                self.asm.alu(Alu::Add, Reg::T2, Reg::T0, Reg::T1);
                self.put(Reg::T2, *dest);
            }
            SemanticOp::PtrAdd {
                dest,
                base,
                index,
                stride_bytes,
                ..
            } => {
                // The index slot is already extended by its own signedness.
                self.get(Reg::T1, *index);
                self.asm.multiply_constant(Reg::T2, Reg::T1, *stride_bytes);
                self.get(Reg::T0, *base);
                self.asm.alu(Alu::Add, Reg::T2, Reg::T0, Reg::T2);
                self.put(Reg::T2, *dest);
            }
            SemanticOp::Load { dest, ty, addr } => {
                let (bits, signed) = shape(*ty);
                self.get(Reg::T0, *addr);
                self.trap_if_zero(Reg::T0);
                self.asm.load(Reg::T1, Reg::T0, bits / 8, signed);
                self.put(Reg::T1, *dest);
            }
            SemanticOp::Store { ty, addr, value } => {
                self.get(Reg::T0, *addr);
                self.trap_if_zero(Reg::T0);
                self.get(Reg::T1, *value);
                self.asm.store(Reg::T1, Reg::T0, shape(*ty).0 / 8);
            }
            SemanticOp::Call {
                dest,
                ret_ty,
                callee,
                args,
            } => {
                let params: Vec<ScalarType> = self
                    .module
                    .functions
                    .iter()
                    .find(|f| &f.name == callee)
                    .ok_or_else(|| {
                        error(
                            "NATIVE_UNKNOWN_CALLEE",
                            format!("call to unknown function `{callee}`"),
                            &self.func.span,
                        )
                    })?
                    .params
                    .iter()
                    .map(|p| p.ty)
                    .collect();
                self.arguments(args, &params);
                self.asm.call(callee);
                self.result(*dest, *ret_ty);
            }
            SemanticOp::CallIndirect {
                dest,
                ret_ty,
                sig,
                callee,
                args,
            } => {
                let params = &self.module.signatures[*sig as usize].params;
                self.get(Reg::T0, *callee);
                self.trap_if_zero(Reg::T0);
                self.arguments(args, params);
                self.asm.call_register(Reg::T0);
                self.result(*dest, *ret_ty);
            }
        }
        Ok(())
    }

    /// Place call arguments. Leaves `T0`, which may hold the target, alone.
    fn arguments(&mut self, args: &[ValueId], params: &[ScalarType]) {
        for (index, (&arg, &ty)) in args.iter().zip(params).enumerate() {
            let reg = if index < ARG_REGISTERS {
                Reg::Arg(index as u8)
            } else {
                Reg::T1
            };
            self.get(reg, arg);
            self.asm.extend_for_abi(reg, shape(ty).0);
            if index >= ARG_REGISTERS {
                self.asm
                    .store_stack(reg, 8 * (index - ARG_REGISTERS) as u64);
            }
        }
    }

    fn result(&mut self, dest: Option<ValueId>, ty: ScalarType) {
        if let Some(dest) = dest {
            self.put_as(Reg::Arg(0), dest, ty);
        }
    }

    fn binary(&mut self, dest: ValueId, ty: ScalarType, kind: BinOp, lhs: ValueId, rhs: ValueId) {
        let operand = self.types.get(&lhs).copied().unwrap_or(ty);
        let (bits, _) = shape(operand);
        self.get(Reg::T0, lhs);
        self.get(Reg::T1, rhs);
        // Extend an operand the way this operation reads it.
        let read_as = |this: &mut Self, reg: Reg, signed: bool| {
            if bits < 64 {
                this.asm.extend(reg, reg, bits, signed);
            }
        };
        match kind {
            BinOp::Add => self.asm.alu(Alu::Add, Reg::T2, Reg::T0, Reg::T1),
            BinOp::Sub => self.asm.alu(Alu::Sub, Reg::T2, Reg::T0, Reg::T1),
            BinOp::And => self.asm.alu(Alu::And, Reg::T2, Reg::T0, Reg::T1),
            BinOp::Or => self.asm.alu(Alu::Or, Reg::T2, Reg::T0, Reg::T1),
            BinOp::Xor => self.asm.alu(Alu::Xor, Reg::T2, Reg::T0, Reg::T1),
            BinOp::Mul => self.asm.multiply(Reg::T2, Reg::T0, Reg::T1),
            BinOp::Shl | BinOp::LShr | BinOp::AShr => {
                let op = match kind {
                    BinOp::Shl => Alu::Shl,
                    BinOp::LShr => Alu::Shr,
                    _ => Alu::Sar,
                };
                read_as(self, Reg::T0, op == Alu::Sar);
                self.asm.constant(Reg::T2, u64::from(bits - 1));
                self.asm.alu(Alu::And, Reg::T1, Reg::T1, Reg::T2);
                self.asm.alu(op, Reg::T2, Reg::T0, Reg::T1);
            }
            BinOp::SDiv | BinOp::UDiv | BinOp::SRem | BinOp::URem => {
                let signed = matches!(kind, BinOp::SDiv | BinOp::SRem);
                read_as(self, Reg::T0, signed);
                read_as(self, Reg::T1, signed);
                self.trap_if_zero(Reg::T1);
                if signed {
                    self.trap_on_division_overflow(bits);
                }
                let remainder = matches!(kind, BinOp::SRem | BinOp::URem);
                self.asm
                    .divide(Reg::T2, Reg::T0, Reg::T1, signed, remainder);
            }
            BinOp::Eq | BinOp::Ne | BinOp::SLt | BinOp::ULt | BinOp::SLe | BinOp::ULe => {
                let cmp = match kind {
                    BinOp::Eq => Cmp::Eq,
                    BinOp::Ne => Cmp::Ne,
                    BinOp::SLt => Cmp::Lt,
                    BinOp::ULt => Cmp::Ltu,
                    BinOp::SLe => Cmp::Le,
                    _ => Cmp::Leu,
                };
                let signed = matches!(kind, BinOp::SLt | BinOp::SLe);
                read_as(self, Reg::T0, signed);
                read_as(self, Reg::T1, signed);
                self.asm.compare(cmp, Reg::T2, Reg::T0, Reg::T1);
            }
        }
        self.put_as(Reg::T2, dest, ty);
    }

    /// `MIN / -1` of a `bits`-wide signed operand in `T0` / `T1`.
    fn trap_on_division_overflow(&mut self, bits: u32) {
        let ok = self.asm.code().label();
        let min = u64::MAX << (bits - 1);
        self.asm.constant(Reg::Arg(0), min);
        self.asm.compare(Cmp::Eq, Reg::T2, Reg::T0, Reg::Arg(0));
        self.asm.constant(Reg::Arg(0), u64::MAX);
        self.asm.compare(Cmp::Eq, Reg::Arg(1), Reg::T1, Reg::Arg(0));
        self.asm.alu(Alu::And, Reg::T2, Reg::T2, Reg::Arg(1));
        self.asm.branch_if_zero(Reg::T2, ok);
        self.asm.trap();
        self.asm.code().bind(ok);
    }

    fn terminator(&mut self, terminator: &SemanticTerminator) {
        match terminator {
            SemanticTerminator::Jump { target } => self.asm.jump(self.blocks[&target.0]),
            SemanticTerminator::Branch {
                cond,
                then_block,
                else_block,
            } => {
                self.get(Reg::T0, *cond);
                self.asm.branch_if_zero(Reg::T0, self.blocks[&else_block.0]);
                self.asm.jump(self.blocks[&then_block.0]);
            }
            SemanticTerminator::Return { value } => {
                if let Some(value) = value {
                    self.get(Reg::Arg(0), *value);
                    self.asm
                        .extend_for_abi(Reg::Arg(0), shape(self.func.return_type).0);
                }
                self.asm.epilogue(self.frame);
            }
        }
    }
}
