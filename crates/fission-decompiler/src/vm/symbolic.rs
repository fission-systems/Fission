//! Symbolic p-code effect extraction for one VM handler stub.

use std::collections::HashMap;

use crate::{PcodeFunction, PcodeOp, PcodeOpcode, Varnode};

use super::{VmContextLayout, VmHandlerOp};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Base {
    Ctx,
    Vsp,
    Vip,
    Vreg,
    /// The native stack pointer used by x86 call/return scaffolding. Stores to
    /// the native stack (return-address pushes) are execution details of a
    /// handler stub, not VM memory effects.
    NativeStack,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum BinOp {
    Add,
    Sub,
    Xor,
    And,
    Or,
    Mul,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum CmpOp {
    Equal,
    NotEqual,
    Less,
    LessEqual,
    SLess,
    SLessEqual,
}

impl CmpOp {
    fn negate(self) -> Self {
        match self {
            Self::Equal => Self::NotEqual,
            Self::NotEqual => Self::Equal,
            Self::Less => Self::SLessEqual,
            Self::LessEqual => Self::SLess,
            Self::SLess => Self::LessEqual,
            Self::SLessEqual => Self::Less,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Sym {
    Const(u64),
    Base(Base),
    Off(Box<Sym>, i64),
    Not(Box<Sym>),
    Bin(BinOp, Box<Sym>, Box<Sym>),
    Cmp(CmpOp, Box<Sym>, Box<Sym>),
    Mem { addr: Box<Sym>, size: u32 },
    Unknown(u32),
}

/// Largest expression tree one symbolic value may hold. Values are trees, so a
/// stub such as repeated `add rax, rax` doubles one on every instruction. A
/// value over the budget becomes unknown, which no handler shape matches.
const MAX_SYM_NODES: usize = 1024;

/// Whether `sym` has at most `budget` nodes; stops walking once it does not.
fn fits_budget(sym: &Sym, budget: &mut usize) -> bool {
    let Some(rest) = budget.checked_sub(1) else {
        return false;
    };
    *budget = rest;
    match sym {
        Sym::Const(_) | Sym::Base(_) | Sym::Unknown(_) => true,
        Sym::Off(a, _) | Sym::Not(a) | Sym::Mem { addr: a, .. } => fits_budget(a, budget),
        Sym::Bin(_, a, b) | Sym::Cmp(_, a, b) => fits_budget(a, budget) && fits_budget(b, budget),
    }
}

fn mask_for_size(size: u32) -> u64 {
    if size >= 8 {
        u64::MAX
    } else if size == 0 {
        0
    } else {
        (1u64 << (size * 8)) - 1
    }
}

fn off(sym: Sym, delta: i64) -> Sym {
    if delta == 0 {
        return sym;
    }
    match sym {
        Sym::Const(value) => Sym::Const(value.wrapping_add(delta as u64)),
        Sym::Off(inner, existing) => Sym::Off(inner, existing.wrapping_add(delta)),
        other => Sym::Off(Box::new(other), delta),
    }
}

fn add(a: Sym, b: Sym) -> Sym {
    match (&a, &b) {
        (Sym::Const(x), Sym::Const(y)) => Sym::Const(x.wrapping_add(*y)),
        (Sym::Const(c), other) | (other, Sym::Const(c)) => off(other.clone(), *c as i64),
        _ => Sym::Bin(BinOp::Add, Box::new(a), Box::new(b)),
    }
}

fn sub(a: Sym, b: Sym) -> Sym {
    match (&a, &b) {
        (Sym::Const(x), Sym::Const(y)) => Sym::Const(x.wrapping_sub(*y)),
        (_, Sym::Const(c)) => off(a, -((*c) as i64)),
        _ => Sym::Bin(BinOp::Sub, Box::new(a), Box::new(b)),
    }
}

fn bin(opcode: PcodeOpcode, a: Sym, b: Sym) -> Sym {
    match opcode {
        PcodeOpcode::IntAdd => add(a, b),
        PcodeOpcode::IntSub => sub(a, b),
        PcodeOpcode::IntXor => {
            if a == b {
                Sym::Const(0)
            } else {
                Sym::Bin(BinOp::Xor, Box::new(a), Box::new(b))
            }
        }
        PcodeOpcode::IntAnd => {
            if a == b {
                a
            } else {
                Sym::Bin(BinOp::And, Box::new(a), Box::new(b))
            }
        }
        PcodeOpcode::IntOr => {
            if a == b {
                a
            } else {
                Sym::Bin(BinOp::Or, Box::new(a), Box::new(b))
            }
        }
        PcodeOpcode::IntMult => Sym::Bin(BinOp::Mul, Box::new(a), Box::new(b)),
        _ => Sym::Unknown(0),
    }
}

fn mem(addr: Sym, size: u32) -> Sym {
    Sym::Mem {
        addr: Box::new(addr),
        size,
    }
}

fn offset_of_base(sym: &Sym, expected: Base) -> Option<i64> {
    match sym {
        Sym::Base(base) if *base == expected => Some(0),
        Sym::Off(inner, delta) if matches!(&**inner, Sym::Base(base) if *base == expected) => {
            Some(*delta)
        }
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MemWrite {
    addr: Sym,
    size: u32,
    value: Sym,
}

struct Evaluator {
    registers: HashMap<(u64, u64), Sym>,
    ctx_memory: HashMap<u64, Sym>,
    mem_writes: Vec<MemWrite>,
    call_targets: Vec<Sym>,
    returned: bool,
    return_value: Sym,
    next_unknown: u32,
    rax_key: Option<(u64, u64)>,
}

impl Evaluator {
    fn new(
        register_map: &HashMap<String, (u64, u64, u32)>,
        layout: &VmContextLayout,
    ) -> Option<Self> {
        let lookup = |name: &str| -> Option<(u64, u64)> {
            register_map
                .iter()
                .find(|(known, _)| known.eq_ignore_ascii_case(name))
                .map(|(_, (space, offset, _))| (*space, *offset))
        };
        let ctx_key = lookup(&layout.ctx_register)?;
        let rax_key = lookup("RAX");
        let rsp_key = lookup("RSP");
        let mut registers = HashMap::new();
        if let Some(rsp) = rsp_key {
            registers.insert(rsp, Sym::Base(Base::NativeStack));
        }
        registers.insert(ctx_key, Sym::Base(Base::Ctx));
        let mut ctx_memory = HashMap::new();
        ctx_memory.insert(layout.vsp_offset, Sym::Base(Base::Vsp));
        ctx_memory.insert(layout.vip_offset, Sym::Base(Base::Vip));
        ctx_memory.insert(layout.vreg_offset, Sym::Base(Base::Vreg));
        Some(Self {
            registers,
            ctx_memory,
            mem_writes: Vec::new(),
            call_targets: Vec::new(),
            returned: false,
            return_value: Sym::Unknown(0),
            next_unknown: 1,
            rax_key,
        })
    }

    fn unknown(&mut self) -> Sym {
        let id = self.next_unknown;
        self.next_unknown = self.next_unknown.saturating_add(1);
        Sym::Unknown(id)
    }

    fn read(&mut self, vn: &Varnode) -> Sym {
        if vn.is_constant {
            let value = (vn.constant_val as u64) & mask_for_size(vn.size);
            return Sym::Const(value);
        }
        let key = (vn.space_id, vn.offset);
        if let Some(value) = self.registers.get(&key) {
            return value.clone();
        }
        let value = self.unknown();
        self.registers.insert(key, value.clone());
        value
    }

    fn write(&mut self, vn: &Varnode, value: Sym) {
        if vn.is_constant {
            return;
        }
        let value = if fits_budget(&value, &mut { MAX_SYM_NODES }) {
            value
        } else {
            self.unknown()
        };
        self.registers.insert((vn.space_id, vn.offset), value);
    }

    fn load(&mut self, addr: Sym, size: u32) -> Sym {
        if let Some(offset) = offset_of_base(&addr, Base::Ctx)
            && offset >= 0
            && let Some(stored) = self.ctx_memory.get(&(offset as u64))
        {
            return stored.clone();
        }
        mem(addr, size)
    }

    fn store(&mut self, addr: Sym, size: u32, value: Sym) {
        if offset_of_base(&addr, Base::NativeStack).is_some() {
            return;
        }
        if let Some(offset) = offset_of_base(&addr, Base::Ctx)
            && offset >= 0
        {
            self.ctx_memory.insert(offset as u64, value);
            return;
        }
        self.mem_writes.push(MemWrite { addr, size, value });
    }

    fn step(&mut self, op: &PcodeOp) -> bool {
        match op.opcode {
            PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt | PcodeOpcode::IntSExt => {
                let value = op
                    .inputs
                    .first()
                    .map(|vn| self.read(vn))
                    .unwrap_or_else(|| self.unknown());
                if let Some(out) = &op.output {
                    self.write(out, value);
                }
            }
            PcodeOpcode::IntAdd
            | PcodeOpcode::IntSub
            | PcodeOpcode::IntXor
            | PcodeOpcode::IntAnd
            | PcodeOpcode::IntOr
            | PcodeOpcode::IntMult => {
                if op.inputs.len() >= 2 {
                    let a = self.read(&op.inputs[0]);
                    let b = self.read(&op.inputs[1]);
                    let value = bin(op.opcode, a, b);
                    if let Some(out) = &op.output {
                        self.write(out, value);
                    }
                } else if let Some(out) = &op.output {
                    let value = self.unknown();
                    self.write(out, value);
                }
            }
            PcodeOpcode::IntEqual
            | PcodeOpcode::IntNotEqual
            | PcodeOpcode::IntLess
            | PcodeOpcode::IntLessEqual
            | PcodeOpcode::IntSLess
            | PcodeOpcode::IntSLessEqual => {
                let value = if op.inputs.len() >= 2 {
                    let a = self.read(&op.inputs[0]);
                    let b = self.read(&op.inputs[1]);
                    let cmp = match op.opcode {
                        PcodeOpcode::IntEqual => CmpOp::Equal,
                        PcodeOpcode::IntNotEqual => CmpOp::NotEqual,
                        PcodeOpcode::IntLess => CmpOp::Less,
                        PcodeOpcode::IntLessEqual => CmpOp::LessEqual,
                        PcodeOpcode::IntSLess => CmpOp::SLess,
                        PcodeOpcode::IntSLessEqual => CmpOp::SLessEqual,
                        _ => unreachable!(),
                    };
                    Sym::Cmp(cmp, Box::new(a), Box::new(b))
                } else {
                    self.unknown()
                };
                if let Some(out) = &op.output {
                    self.write(out, value);
                }
            }
            PcodeOpcode::BoolNegate => {
                let value = match op.inputs.first().map(|vn| self.read(vn)) {
                    Some(Sym::Cmp(which, a, b)) => Sym::Cmp(which.negate(), a, b),
                    Some(_) => self.unknown(),
                    None => self.unknown(),
                };
                if let Some(out) = &op.output {
                    self.write(out, value);
                }
            }
            PcodeOpcode::IntNegate => {
                let value = if let Some(input) = op.inputs.first() {
                    let a = self.read(input);
                    match a {
                        Sym::Const(v) => Sym::Const((!v) & mask_for_size(input.size)),
                        other => Sym::Not(Box::new(other)),
                    }
                } else {
                    self.unknown()
                };
                if let Some(out) = &op.output {
                    self.write(out, value);
                }
            }
            PcodeOpcode::Int2Comp => {
                let value = if let Some(input) = op.inputs.first() {
                    let a = self.read(input);
                    sub(Sym::Const(0), a)
                } else {
                    self.unknown()
                };
                if let Some(out) = &op.output {
                    self.write(out, value);
                }
            }
            PcodeOpcode::Load => {
                let size = op.output.as_ref().map_or(0, |vn| vn.size);
                let value = if op.inputs.len() >= 2 {
                    let addr = self.read(&op.inputs[1]);
                    self.load(addr, size)
                } else {
                    self.unknown()
                };
                if let Some(out) = &op.output {
                    self.write(out, value);
                }
            }
            PcodeOpcode::Store => {
                if op.inputs.len() >= 3 {
                    let addr = self.read(&op.inputs[1]);
                    let size = op.inputs[2].size;
                    let value = self.read(&op.inputs[2]);
                    self.store(addr, size, value);
                }
            }
            PcodeOpcode::Call | PcodeOpcode::CallInd => {
                let target = op
                    .inputs
                    .first()
                    .map(|vn| self.read(vn))
                    .unwrap_or_else(|| self.unknown());
                self.call_targets.push(target);
            }
            PcodeOpcode::Return => {
                self.returned = true;
                self.return_value = self
                    .rax_key
                    .and_then(|key| self.registers.get(&key).cloned())
                    .unwrap_or(Sym::Unknown(0));
                return false;
            }
            PcodeOpcode::Branch | PcodeOpcode::BranchInd | PcodeOpcode::CBranch => return false,
            PcodeOpcode::SubPiece => {
                // A subpiece of the same or narrower width whose byte offset is
                // zero is the value itself for this 64-bit handler slice; other
                // shapes are not needed by the modeled handlers.
                let value = if op.inputs.len() >= 2
                    && op.inputs[1].is_constant
                    && op.inputs[1].constant_val == 0
                {
                    let src = self.read(&op.inputs[0]);
                    if let Some(out) = &op.output {
                        if out.size == op.inputs[0].size {
                            src
                        } else {
                            self.unknown()
                        }
                    } else {
                        self.unknown()
                    }
                } else {
                    self.unknown()
                };
                if let Some(out) = &op.output {
                    self.write(out, value);
                }
            }
            _ => {
                if let Some(out) = &op.output {
                    let value = self.unknown();
                    self.write(out, value);
                }
            }
        }
        true
    }
}

fn stack_read(offset: i64) -> Sym {
    mem(off(Sym::Base(Base::Vsp), offset), 8)
}

fn delta_from_vsp(sym: &Sym) -> Option<i64> {
    offset_of_base(sym, Base::Vsp)
}

fn delta_from_vip(sym: &Sym) -> Option<i64> {
    offset_of_base(sym, Base::Vip)
}

fn is_addr(sym: &Sym, expected: &Sym) -> bool {
    sym == expected
}

fn single_ctx_field<'a>(eval: &'a Evaluator, offset: u64) -> Option<&'a Sym> {
    eval.ctx_memory.get(&offset)
}

/// Split `vip + constant` (in either operand order) into the constant delta and
/// the remaining expression.
fn split_vip_add(sym: &Sym) -> Option<(i64, &Sym)> {
    let Sym::Bin(BinOp::Add, a, b) = sym else {
        return None;
    };
    if let Some(delta) = offset_of_base(a, Base::Vip) {
        return Some((delta, b));
    }
    if let Some(delta) = offset_of_base(b, Base::Vip) {
        return Some((delta, a));
    }
    None
}

/// Match a width-byte relative operand loaded from the bytecode stream at VIP.
fn vip_relative_mem(sym: &Sym) -> Option<u32> {
    match sym {
        Sym::Mem { addr, size } if **addr == Sym::Base(Base::Vip) => Some(*size),
        _ => None,
    }
}

fn is_zero_test(sym: &Sym) -> bool {
    let stack = stack_read(0);
    let Sym::Cmp(CmpOp::Equal, a, b) = sym else {
        return false;
    };
    let zero = |value: &Sym| matches!(value, Sym::Const(0));
    (*a.as_ref() == stack && zero(b.as_ref())) || (*b.as_ref() == stack && zero(a.as_ref()))
}

/// Extract the handler's semantic operation from its lifted p-code. The match
/// is over symbolic effects on the configured VM context layout, not handler
/// addresses or opcode indices.
pub(super) fn extract_handler_op(
    pcode: &PcodeFunction,
    register_map: &HashMap<String, (u64, u64, u32)>,
    layout: &VmContextLayout,
) -> Result<VmHandlerOp, String> {
    let mut eval = Evaluator::new(register_map, layout).ok_or_else(|| {
        format!(
            "context register {} or RAX missing from the language register map",
            layout.ctx_register
        )
    })?;
    let mut stopped = false;
    for block in &pcode.blocks {
        for op in &block.ops {
            if !eval.step(op) {
                stopped = true;
                break;
            }
        }
        if stopped {
            break;
        }
    }

    let vsp = single_ctx_field(&eval, layout.vsp_offset)
        .cloned()
        .ok_or_else(|| "handler did not preserve the VM stack pointer context slot".to_string())?;
    let vip = single_ctx_field(&eval, layout.vip_offset)
        .cloned()
        .ok_or_else(|| {
            "handler did not preserve the VM instruction pointer context slot".to_string()
        })?;
    let vreg = single_ctx_field(&eval, layout.vreg_offset)
        .cloned()
        .ok_or_else(|| {
            "handler did not preserve the VM virtual register context slot".to_string()
        })?;
    let vsp_delta = delta_from_vsp(&vsp);
    let vip_delta = delta_from_vip(&vip);

    if eval.returned {
        let ok = vsp_delta == Some(8)
            && vip_delta == Some(0)
            && eval.return_value == stack_read(0)
            && eval.mem_writes.is_empty()
            && eval.call_targets.is_empty();
        return if ok {
            Ok(VmHandlerOp::Return)
        } else {
            Err(format!(
                "return handler did not match Return(vsp+8, RAX=stack[0], vip+0): vsp={vsp:?}, vip={vip:?}, rax={:?}, writes={:?}",
                eval.return_value, eval.mem_writes
            ))
        };
    }

    // Unconditional relative jump: VIP = (VIP + width) + *(width*)[VIP].
    if eval.call_targets.is_empty()
        && vsp_delta == Some(0)
        && vreg == Sym::Base(Base::Vreg)
        && eval.mem_writes.is_empty()
        && let Some((delta, tail)) = split_vip_add(&vip)
        && let Some(mem_width) = vip_relative_mem(tail)
        && delta > 0
        && delta == i64::from(mem_width)
        && (1..=8).contains(&mem_width)
    {
        return Ok(VmHandlerOp::JumpRel {
            width: mem_width as u8,
        });
    }

    // Conditional relative jump: pop condition, then
    // VIP = (VIP + width) + is_zero(stack[0]) * *(width*)[VIP].
    if eval.call_targets.is_empty()
        && vsp_delta == Some(8)
        && vreg == Sym::Base(Base::Vreg)
        && eval.mem_writes.is_empty()
        && let Some((delta, tail)) = split_vip_add(&vip)
        && let Sym::Bin(BinOp::Mul, factor_a, factor_b) = tail
        && delta > 0
    {
        for (factor, displacement) in [(factor_a, factor_b), (factor_b, factor_a)] {
            if let Some(mem_width) = vip_relative_mem(displacement)
                && delta == i64::from(mem_width)
                && (1..=8).contains(&mem_width)
                && is_zero_test(factor)
            {
                return Ok(VmHandlerOp::JumpIfZeroRel {
                    width: mem_width as u8,
                });
            }
        }
    }

    // Relative guest call: VIP advances past the width-byte operand and one
    // call effect targets (VIP + width) + *(width*)[VIP].
    if eval.call_targets.len() == 1
        && vsp_delta == Some(0)
        && vreg == Sym::Base(Base::Vreg)
        && eval.mem_writes.is_empty()
        && let Some(delta) = vip_delta
        && delta > 0
        && (1..=8).contains(&delta)
        && let Some((target_delta, target_tail)) = split_vip_add(&eval.call_targets[0])
        && target_delta == delta
        && vip_relative_mem(target_tail) == Some(delta as u32)
    {
        return Ok(VmHandlerOp::CallRel { width: delta as u8 });
    }

    if !eval.call_targets.is_empty() {
        return Err(format!(
            "handler contains an unmodeled call effect: targets={:?}, vsp={vsp:?}, vip={vip:?}",
            eval.call_targets
        ));
    }

    // Push-immediate: consume the next bytecode operand, advance VIP, and push it.
    if vsp_delta == Some(-8) && vip_delta == Some(8) && eval.mem_writes.len() == 1 {
        let write = &eval.mem_writes[0];
        if is_addr(&write.addr, &off(Sym::Base(Base::Vsp), -8)) {
            if let Sym::Mem { addr, size } = &write.value {
                if **addr == Sym::Base(Base::Vip) && *size == 8 {
                    return Ok(VmHandlerOp::PushImm { width: 8 });
                }
            }
        }
    }
    // Push virtual register.
    if vsp_delta == Some(-8) && vip_delta == Some(0) && eval.mem_writes.len() == 1 {
        let write = &eval.mem_writes[0];
        if is_addr(&write.addr, &off(Sym::Base(Base::Vsp), -8))
            && write.value == Sym::Base(Base::Vreg)
        {
            return Ok(VmHandlerOp::PushVreg);
        }
    }
    // Pop virtual register.
    if vsp_delta == Some(8)
        && vip_delta == Some(0)
        && vreg == stack_read(0)
        && eval.mem_writes.is_empty()
    {
        return Ok(VmHandlerOp::PopVreg);
    }
    // Binary stack operation: pop two values, push the result.
    if vsp_delta == Some(8) && vip_delta == Some(0) && eval.mem_writes.len() == 1 {
        let write = &eval.mem_writes[0];
        if is_addr(&write.addr, &off(Sym::Base(Base::Vsp), 8)) {
            let lhs = stack_read(0);
            let rhs = stack_read(8);
            let op = match &write.value {
                Sym::Bin(BinOp::Add, a, b)
                    if (**a == lhs && **b == rhs) || (**a == rhs && **b == lhs) =>
                {
                    Some(VmHandlerOp::Add)
                }
                Sym::Bin(BinOp::Sub, a, b) if **a == lhs && **b == rhs => Some(VmHandlerOp::Sub),
                Sym::Bin(BinOp::Xor, a, b)
                    if (**a == lhs && **b == rhs) || (**a == rhs && **b == lhs) =>
                {
                    Some(VmHandlerOp::Xor)
                }
                _ => None,
            };
            if let Some(op) = op {
                return Ok(op);
            }
        }
    }
    // Load64: replace the top-of-stack address with the 64-bit value it points to.
    if vsp_delta == Some(0) && vip_delta == Some(0) && eval.mem_writes.len() == 1 {
        let write = &eval.mem_writes[0];
        if is_addr(&write.addr, &Sym::Base(Base::Vsp)) && write.value == mem(stack_read(0), 8) {
            return Ok(VmHandlerOp::Load64);
        }
    }
    // Store64: pop value and address, store value at address, advance by 16.
    if vsp_delta == Some(16) && vip_delta == Some(0) && eval.mem_writes.len() == 1 {
        let write = &eval.mem_writes[0];
        if write.size == 8 && write.addr == stack_read(8) && write.value == stack_read(0) {
            return Ok(VmHandlerOp::Store64);
        }
    }

    Err(format!(
        "handler effects did not match a known VM operation: vsp={vsp:?}, vip={vip:?}, vreg={vreg:?}, writes={:?}, calls={:?}, returned={}",
        eval.mem_writes, eval.call_targets, eval.returned
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn register_map() -> HashMap<String, (u64, u64, u32)> {
        [("RAX", 0), ("RSP", 32), ("RBP", 40)]
            .into_iter()
            .map(|(name, offset)| (name.to_string(), (4, offset, 8)))
            .collect()
    }

    fn nodes(sym: &Sym) -> usize {
        1 + match sym {
            Sym::Const(_) | Sym::Base(_) | Sym::Unknown(_) => 0,
            Sym::Off(a, _) | Sym::Not(a) | Sym::Mem { addr: a, .. } => nodes(a),
            Sym::Bin(_, a, b) | Sym::Cmp(_, a, b) => nodes(a) + nodes(b),
        }
    }

    #[test]
    fn a_doubling_chain_stays_within_the_value_budget() {
        let rax = Varnode {
            space_id: 4,
            offset: 0,
            size: 8,
            is_constant: false,
            constant_val: 0,
        };
        let add = PcodeOp {
            seq_num: 0,
            opcode: PcodeOpcode::IntAdd,
            address: 0,
            output: Some(rax.clone()),
            inputs: vec![rax.clone(), rax.clone()],
            asm_mnemonic: None,
        };
        let mut eval = Evaluator::new(&register_map(), &VmContextLayout::default()).expect("eval");
        for _ in 0..16 {
            eval.step(&add);
        }
        let size = nodes(&eval.read(&rax));
        assert!(size <= 1024, "value grew to {size} nodes");
    }
}
