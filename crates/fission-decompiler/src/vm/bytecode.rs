//! Symbolic rolling-key transform compilation, VM entry evaluation, and
//! linear bytecode decoding for register-mapped stack VMs.
//!
//! Transforms are compiled directly from the lifted Rust-Sleigh p-code of the
//! shared opcode fetch tail, each operand-reading handler stub, and the VM
//! entry stub. Nothing here hardcodes keys, decryption formulas, opcode
//! indices, VIP directions, or protector-specific addresses.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::{PcodeOp, PcodeOpcode, Varnode};
use fission_loader::loader::LoadedBinary;

use super::reg_handler::{
    Base, BinOp, RAM_SPACE_ID, RegEvaluator, RegMapIndex, StepResult, Sym, VmRegisterAnalysis,
    VmRegisterHandlerOp, VmRegisterHandlerSemantics, VmRegisterLayout, contains_vip_mem,
    is_table_fetch_addr, lift_at, offset_of_base,
};
use super::{VmDevirtError, is_executable_addr};

const MAX_EXPR_DEPTH: usize = 64;
const MAX_ENTRY_BLOCKS: usize = 48;
const MAX_ENTRY_OPS: usize = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransformOp {
    Add,
    Sub,
    Xor,
    And,
    Or,
    Mul,
    Shl,
    Shr,
    Sar,
}

/// Pure, width-aware symbolic expression over `(raw, key)` used to decode an
/// encrypted VM opcode or operand and compute the updated rolling key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum VmExpr {
    Raw,
    Key,
    Const {
        value: u64,
    },
    Not {
        width: u8,
        inner: Box<VmExpr>,
    },
    Neg {
        width: u8,
        inner: Box<VmExpr>,
    },
    ZExt {
        src_width: u8,
        inner: Box<VmExpr>,
    },
    SExt {
        src_width: u8,
        inner: Box<VmExpr>,
    },
    Slice {
        byte_offset: u8,
        width: u8,
        inner: Box<VmExpr>,
    },
    Bin {
        kind: TransformOp,
        width: u8,
        lhs: Box<VmExpr>,
        rhs: Box<VmExpr>,
    },
}

fn width_mask(width: u8) -> u64 {
    if width >= 8 {
        u64::MAX
    } else if width == 0 {
        0
    } else {
        (1u64 << (u32::from(width) * 8)) - 1
    }
}

fn sign_extend_val(value: u64, src_width: u8) -> u64 {
    if src_width == 0 || src_width >= 8 {
        return value;
    }
    let shift = 64 - u32::from(src_width) * 8;
    (((value << shift) as i64) >> shift) as u64
}

impl VmExpr {
    /// Evaluate this expression with concrete `(raw, key)` inputs. Returns
    /// `None` if nesting exceeds [`MAX_EXPR_DEPTH`].
    pub fn eval(&self, raw: u64, key: u64) -> Option<u64> {
        self.eval_depth(raw, key, 0)
    }

    fn eval_depth(&self, raw: u64, key: u64, depth: usize) -> Option<u64> {
        if depth > MAX_EXPR_DEPTH {
            return None;
        }
        Some(match self {
            Self::Raw => raw,
            Self::Key => key,
            Self::Const { value } => *value,
            Self::Not { width, inner } => {
                (!inner.eval_depth(raw, key, depth + 1)?) & width_mask(*width)
            }
            Self::Neg { width, inner } => {
                inner.eval_depth(raw, key, depth + 1)?.wrapping_neg() & width_mask(*width)
            }
            Self::ZExt { src_width, inner } => {
                inner.eval_depth(raw, key, depth + 1)? & width_mask(*src_width)
            }
            Self::SExt { src_width, inner } => {
                sign_extend_val(inner.eval_depth(raw, key, depth + 1)?, *src_width)
            }
            Self::Slice {
                byte_offset,
                width,
                inner,
            } => {
                let v = inner.eval_depth(raw, key, depth + 1)?;
                let shifted = if *byte_offset >= 8 {
                    0
                } else {
                    v >> (u32::from(*byte_offset) * 8)
                };
                shifted & width_mask(*width)
            }
            Self::Bin {
                kind,
                width,
                lhs,
                rhs,
            } => {
                let a = lhs.eval_depth(raw, key, depth + 1)? & width_mask(*width);
                let b = rhs.eval_depth(raw, key, depth + 1)?;
                let shift_mask = if *width >= 8 { 63 } else { 31 };
                let result = match kind {
                    TransformOp::Add => a.wrapping_add(b),
                    TransformOp::Sub => a.wrapping_sub(b),
                    TransformOp::Xor => a ^ b,
                    TransformOp::And => a & b,
                    TransformOp::Or => a | b,
                    TransformOp::Mul => a.wrapping_mul(b),
                    TransformOp::Shl => a.wrapping_shl((b & shift_mask) as u32),
                    TransformOp::Shr => a.wrapping_shr((b & shift_mask) as u32),
                    TransformOp::Sar => {
                        let signed = sign_extend_val(a, *width) as i64;
                        (signed.wrapping_shr((b & shift_mask) as u32)) as u64
                    }
                };
                result & width_mask(*width)
            }
        })
    }

    pub fn uses_key(&self) -> bool {
        match self {
            Self::Key => true,
            Self::Raw | Self::Const { .. } => false,
            Self::Not { inner, .. }
            | Self::Neg { inner, .. }
            | Self::ZExt { inner, .. }
            | Self::SExt { inner, .. }
            | Self::Slice { inner, .. } => inner.uses_key(),
            Self::Bin { lhs, rhs, .. } => lhs.uses_key() || rhs.uses_key(),
        }
    }
}

/// Extracted opcode fetch + rolling-key decryption transform.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmOpcodeFetch {
    pub entry: u64,
    /// Offset from current `VIP` where the raw opcode byte is read (`0` for
    /// forward streams, `-1` for backward streams).
    pub byte_offset: i64,
    /// Signed `VIP` delta after reading one opcode byte (`+1` or `-1`).
    pub vip_step: i64,
    pub opcode_expr: VmExpr,
    pub key_update_expr: VmExpr,
    pub key_write_width: u8,
}

fn blend_key(old_key: u64, updated: u64, width: u8) -> u64 {
    match width {
        1 | 2 => {
            let mask = width_mask(width);
            (old_key & !mask) | (updated & mask)
        }
        4 => updated & 0xFFFF_FFFF,
        _ => updated,
    }
}

impl VmOpcodeFetch {
    pub fn decode_opcode(&self, raw_byte: u8, key: u64) -> Option<u8> {
        let value = self.opcode_expr.eval(u64::from(raw_byte), key)?;
        Some((value & 0xFF) as u8)
    }

    pub fn next_key(&self, raw_byte: u8, key: u64) -> Option<u64> {
        let updated = self.key_update_expr.eval(u64::from(raw_byte), key)?;
        Some(blend_key(key, updated, self.key_write_width))
    }
}

/// Extracted operand fetch + decryption transform for one `PushImm`, `LoadReg`,
/// or `StoreReg` handler.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmOperandTransform {
    pub operand_width: u8,
    pub byte_offset: i64,
    pub vip_delta: i64,
    pub value_expr: VmExpr,
    pub key_update_expr: VmExpr,
    pub key_write_width: u8,
}

impl VmOperandTransform {
    pub fn decode_value(&self, raw_operand: u64, key: u64) -> Option<u64> {
        let value = self.value_expr.eval(raw_operand, key)?;
        Some(value & width_mask(self.operand_width))
    }

    pub fn next_key(&self, raw_operand: u64, key: u64) -> Option<u64> {
        let updated = self.key_update_expr.eval(raw_operand, key)?;
        Some(blend_key(key, updated, self.key_write_width))
    }
}

/// Native guest register pushed onto the VM stack by a `vm_entry` stub.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmEntryRegSlot {
    pub register: String,
    pub space_id: u64,
    pub offset: u64,
    pub size: u8,
    /// Byte offset from VSP at entry to the first VM basic block.
    pub stack_offset: i64,
}

/// Concrete initial VM state extracted by symbolically evaluating a VM entry
/// stub starting at `entry_stub`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmEntryState {
    pub entry_stub: u64,
    pub vip_start: u64,
    pub key_start: u64,
    pub table_base: Option<u64>,
    pub fetch_tail: Option<u64>,
    pub blocks_traced: usize,
    pub ops_inspected: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entry_registers: Vec<VmEntryRegSlot>,
    /// Byte offset from VSP at entry to the first VM basic block of the slot
    /// holding the caller's return address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub return_slot: Option<i64>,
}

/// One decoded instruction from a register-mapped VM bytecode stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecodedVmInstruction {
    /// Address of the opcode byte in the guest image.
    pub address: u64,
    /// Decrypted opcode index into the handler table.
    pub opcode: u8,
    pub handler: u64,
    pub op: VmRegisterHandlerOp,
    /// Decrypted operand (immediate for `PushImm`, scratchpad byte offset for
    /// `LoadReg`/`StoreReg`), if the handler consumes one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operand: Option<u64>,
    pub key_before: u64,
    pub key_after: u64,
    /// Total raw bytes consumed (opcode + optional operand).
    pub size: u8,
}

/// Result of decoding a VM bytecode stream from a concrete entry state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecodedVmStream {
    pub entry: VmEntryState,
    pub opcode_fetch: VmOpcodeFetch,
    pub instructions: Vec<DecodedVmInstruction>,
    /// Why decoding stopped (`exit`, `dynamic_jump`, `unresolved_handler`,
    /// `budget_exhausted`, or a typed reason).
    pub stop_reason: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub limitations: Vec<String>,
}

/// Compile a `Sym` expression over a single `Mem(Vip + off, w)` leaf and
/// optional `Base(Key)` leaf into a pure [`VmExpr`].
pub(super) fn compile_sym_expr(
    sym: &Sym,
    expected_vip_offset: Option<i64>,
    expected_width: u8,
) -> Result<(VmExpr, Option<i64>, u8), String> {
    fn infer_vip_mem(sym: &Sym, out: &mut Option<(i64, u32)>) {
        match sym {
            Sym::Mem { addr, size } => {
                if let Some(off) = offset_of_base(addr, Base::Vip) {
                    if out.is_none() {
                        *out = Some((off, *size));
                    }
                } else {
                    infer_vip_mem(addr, out);
                }
            }
            Sym::Off(a, _)
            | Sym::Not(a)
            | Sym::Neg(a)
            | Sym::ZExt(a, _)
            | Sym::SExt(a, _)
            | Sym::Slice(a, _, _) => infer_vip_mem(a, out),
            Sym::Bin(_, a, b) => {
                infer_vip_mem(a, out);
                infer_vip_mem(b, out);
            }
            Sym::Const(_) | Sym::Base(_) | Sym::Flags | Sym::Unknown(_) => {}
        }
    }

    let mut found = None;
    infer_vip_mem(sym, &mut found);
    let vip_off = expected_vip_offset.or_else(|| found.map(|(off, _)| off));
    let width = if expected_width > 0 {
        expected_width
    } else {
        found.map_or(8, |(_, sz)| sz as u8)
    };

    fn go(sym: &Sym, vip_off: Option<i64>, depth: usize) -> Result<(VmExpr, u8), String> {
        if depth > MAX_EXPR_DEPTH {
            return Err("transform expression exceeds depth cap".to_string());
        }
        Ok(match sym {
            Sym::Const(v) => (VmExpr::Const { value: *v }, 8),
            Sym::Base(Base::Key) => (VmExpr::Key, 8),
            Sym::Mem { addr, size } => {
                if let Some(off) = offset_of_base(addr, Base::Vip) {
                    if let Some(expected) = vip_off
                        && off != expected
                    {
                        return Err(format!(
                            "transform references multiple VIP offsets ({expected} and {off})"
                        ));
                    }
                    (VmExpr::Raw, *size as u8)
                } else {
                    return Err(format!("transform reads non-VIP memory: {addr:?}"));
                }
            }
            Sym::Off(inner, delta) => {
                let (expr, w) = go(inner, vip_off, depth + 1)?;
                let kind = if *delta >= 0 {
                    TransformOp::Add
                } else {
                    TransformOp::Sub
                };
                let rhs = delta.unsigned_abs();
                (
                    VmExpr::Bin {
                        kind,
                        width: w,
                        lhs: Box::new(expr),
                        rhs: Box::new(VmExpr::Const { value: rhs }),
                    },
                    w,
                )
            }
            Sym::Not(inner) => {
                let (expr, w) = go(inner, vip_off, depth + 1)?;
                (
                    VmExpr::Not {
                        width: w,
                        inner: Box::new(expr),
                    },
                    w,
                )
            }
            Sym::Neg(inner) => {
                let (expr, w) = go(inner, vip_off, depth + 1)?;
                (
                    VmExpr::Neg {
                        width: w,
                        inner: Box::new(expr),
                    },
                    w,
                )
            }
            Sym::ZExt(inner, src_size) => {
                let (expr, _) = go(inner, vip_off, depth + 1)?;
                (
                    VmExpr::ZExt {
                        src_width: *src_size as u8,
                        inner: Box::new(expr),
                    },
                    8,
                )
            }
            Sym::SExt(inner, src_size) => {
                let (expr, _) = go(inner, vip_off, depth + 1)?;
                (
                    VmExpr::SExt {
                        src_width: *src_size as u8,
                        inner: Box::new(expr),
                    },
                    8,
                )
            }
            Sym::Slice(inner, byte_off, size) => {
                let (expr, _) = go(inner, vip_off, depth + 1)?;
                (
                    VmExpr::Slice {
                        byte_offset: *byte_off as u8,
                        width: *size as u8,
                        inner: Box::new(expr),
                    },
                    *size as u8,
                )
            }
            Sym::Bin(op, lhs, rhs) => {
                let (l, lw) = go(lhs, vip_off, depth + 1)?;
                let (r, rw) = go(rhs, vip_off, depth + 1)?;
                let kind = match op {
                    BinOp::Add => TransformOp::Add,
                    BinOp::Sub => TransformOp::Sub,
                    BinOp::Xor => TransformOp::Xor,
                    BinOp::And => TransformOp::And,
                    BinOp::Or => TransformOp::Or,
                    BinOp::Mul => TransformOp::Mul,
                    BinOp::Shl => TransformOp::Shl,
                    BinOp::Shr => TransformOp::Shr,
                    BinOp::Sar => TransformOp::Sar,
                    other => {
                        return Err(format!("unsupported transform operator {other:?}"));
                    }
                };
                let w = lw.min(rw).max(1);
                (
                    VmExpr::Bin {
                        kind,
                        width: w,
                        lhs: Box::new(l),
                        rhs: Box::new(r),
                    },
                    w,
                )
            }
            other => {
                return Err(format!("unsupported transform leaf: {other:?}"));
            }
        })
    }

    let (expr, _) = go(sym, vip_off, 0)?;
    Ok((expr, vip_off, width))
}

/// Extract the opcode fetch + rolling-key decryption transform by symbolically
/// executing each shared dispatch tail (from `analysis.shared_tails`) until
/// the `[table_base + index*8]` load.
pub fn extract_opcode_fetch(
    binary: &LoadedBinary,
    analysis: &VmRegisterAnalysis,
) -> Result<VmOpcodeFetch, VmDevirtError> {
    let Some(load_spec) = binary.load_spec() else {
        return Err(VmDevirtError::Unsupported(
            "opcode fetch extraction requires a load spec".to_string(),
        ));
    };
    let register_map = fission_sleigh::runtime::try_register_map_for_load_spec(load_spec)
        .map_err(|e| VmDevirtError::Unsupported(format!("register map: {e}")))?
        .ok_or_else(|| {
            VmDevirtError::Unsupported("language has no compiled register map".to_string())
        })?;
    let index = RegMapIndex::from_map(&register_map);
    let mut last_err = None;
    for &tail in &analysis.shared_tails {
        match try_extract_opcode_fetch_at(binary, &index, &analysis.registers, tail) {
            Ok(fetch) => return Ok(fetch),
            Err(err) => last_err = Some(err),
        }
    }
    Err(VmDevirtError::Unsupported(last_err.unwrap_or_else(|| {
        "no shared dispatch tail contains a decodable opcode fetch".to_string()
    })))
}

fn try_extract_opcode_fetch_at(
    binary: &LoadedBinary,
    index: &RegMapIndex,
    registers: &VmRegisterLayout,
    tail: u64,
) -> Result<VmOpcodeFetch, String> {
    let Some(mut eval) = RegEvaluator::new(index, registers) else {
        return Err("missing required VM registers in register map".to_string());
    };
    eval.enable_exact_flags();
    let key_slot = registers.key.as_deref().and_then(|name| index.key(name));
    let mut cur_addr = tail;
    let mut visited = HashSet::new();
    let mut blocks_traced = 0usize;
    let mut ops_inspected = 0usize;
    let mut table_index_sym: Option<Sym> = None;

    'trace: while blocks_traced < 16 {
        if !visited.insert(cur_addr) {
            break;
        }
        let pcode = lift_at(binary, cur_addr)?;
        if pcode.blocks.is_empty() {
            break;
        }
        let mut local_idx = pcode
            .blocks
            .iter()
            .position(|b| b.start_address == cur_addr)
            .unwrap_or(0);
        let mut local_seen = HashSet::new();
        let mut jumped_external = false;

        'local: while let Some(block) = pcode.blocks.get(local_idx) {
            if !local_seen.insert(local_idx) {
                break 'trace;
            }
            blocks_traced += 1;
            if blocks_traced > 16 {
                break 'trace;
            }
            let mut cbranch_target = None;
            for op in &block.ops {
                ops_inspected += 1;
                if ops_inspected > 2048 {
                    break 'trace;
                }
                if op.opcode == PcodeOpcode::Load && op.inputs.len() >= 2 {
                    let addr = eval.read(&op.inputs[1]);
                    if is_table_fetch_addr(&addr) {
                        // Extract index expression from `table_base + index * 8`.
                        table_index_sym = extract_table_index(&addr);
                        break 'trace;
                    }
                }
                match eval.step(op, block.start_address) {
                    StepResult::Continue => {}
                    StepResult::Fallthrough => {
                        if let Some(t) = op.inputs.first() {
                            cbranch_target = Some(t.offset);
                        }
                    }
                    StepResult::DirectBranch(target) => {
                        if let Some(pos) =
                            pcode.blocks.iter().position(|b| b.start_address == target)
                        {
                            local_idx = pos;
                            continue 'local;
                        }
                        cur_addr = target;
                        jumped_external = true;
                        break;
                    }
                    StepResult::Stop => break 'trace,
                }
            }
            if jumped_external {
                continue 'trace;
            }
            let next = block.successors.iter().copied().find(|&succ| {
                pcode
                    .blocks
                    .get(succ as usize)
                    .is_some_and(|b| Some(b.start_address) != cbranch_target)
            });
            if let Some(succ) = next {
                local_idx = succ as usize;
            } else {
                break 'trace;
            }
        }
        if !jumped_external {
            break;
        }
    }

    let Some(index_sym) = table_index_sym else {
        return Err(format!(
            "tail {tail:#x} did not reach a handler-table fetch"
        ));
    };
    if contains_vip_mem(&index_sym).is_none() {
        return Err(format!(
            "tail {tail:#x} table index does not depend on [VIP]: {index_sym:?}"
        ));
    }
    let (opcode_expr, vip_offset, _) = compile_sym_expr(&index_sym, None, 1)
        .map_err(|e| format!("tail {tail:#x} opcode expr failed: {e}; expr={index_sym:?}"))?;
    let byte_offset = vip_offset.ok_or_else(|| "missing VIP byte offset".to_string())?;
    let vip = eval
        .values
        .get(&eval.vip_key)
        .cloned()
        .unwrap_or(Sym::Base(Base::Vip));
    let vip_step = offset_of_base(&vip, Base::Vip)
        .ok_or_else(|| format!("tail {tail:#x} VIP update is not constant: {vip:?}"))?;
    if vip_step != 1 && vip_step != -1 {
        return Err(format!(
            "tail {tail:#x} has unexpected VIP step {vip_step} (expected +1 or -1)"
        ));
    }
    let (key_update_expr, key_write_width) = if let Some(slot) = key_slot {
        let key_sym = eval
            .values
            .get(&slot)
            .cloned()
            .unwrap_or(Sym::Base(Base::Key));
        let (expr, _, _) = compile_sym_expr(&key_sym, Some(byte_offset), 8)?;
        (expr, eval.key_write_width.unwrap_or(8))
    } else {
        (VmExpr::Key, 8)
    };
    Ok(VmOpcodeFetch {
        entry: tail,
        byte_offset,
        vip_step,
        opcode_expr,
        key_update_expr,
        key_write_width,
    })
}

fn extract_table_index(addr: &Sym) -> Option<Sym> {
    fn strip_scale(sym: &Sym) -> Sym {
        match sym {
            Sym::Bin(BinOp::Mul, a, b) if matches!(b.as_ref(), Sym::Const(8)) => (**a).clone(),
            Sym::Bin(BinOp::Mul, a, b) if matches!(a.as_ref(), Sym::Const(8)) => (**b).clone(),
            Sym::Bin(BinOp::Shl, a, b) if matches!(b.as_ref(), Sym::Const(3)) => (**a).clone(),
            other => other.clone(),
        }
    }
    match addr {
        Sym::Bin(BinOp::Add, a, b) => {
            if offset_of_base(a, Base::TableBase) == Some(0) {
                Some(strip_scale(b))
            } else if offset_of_base(b, Base::TableBase) == Some(0) {
                Some(strip_scale(a))
            } else {
                None
            }
        }
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct EntryRegTag {
    register: String,
    space_id: u64,
    offset: u64,
}

/// Concrete mini-evaluator for VM entry stubs: resolves constants, native
/// stack pushes/pops, RIP-relative reads from `binary`, and direct `jmp`
/// chains to recover `(vip_start, key_start, table_base)` plus saved guest
/// register origins on the entry stack.
struct ConcreteEntryEval<'a> {
    binary: &'a LoadedBinary,
    index: &'a RegMapIndex,
    regs: HashMap<(u64, u64), u64>,
    stack: BTreeMap<i64, u64>,
    reg_origins: HashMap<(u64, u64), EntryRegTag>,
    flag_bits: HashMap<(u64, u64), u32>,
    stack_origins: BTreeMap<i64, EntryRegTag>,
    rflags_tag: Option<EntryRegTag>,
    rsp_key: (u64, u64),
}

/// Native RSP at the entry stub: it points at the caller's return address.
const ENTRY_RSP: u64 = 0x0000_7FFF_0001_0000;

impl<'a> ConcreteEntryEval<'a> {
    fn new(binary: &'a LoadedBinary, index: &'a RegMapIndex) -> Option<Self> {
        let rsp_key = index.key("RSP")?;
        let mut regs = HashMap::new();
        // Start RSP at a synthetic aligned high address so pushes stay positive.
        regs.insert(rsp_key, ENTRY_RSP);
        let mut reg_origins = HashMap::new();
        let mut rflags_tag = None;
        for (&(space_id, offset), name) in &index.parent_names {
            if matches!(name.as_str(), "RSP" | "ESP" | "RIP" | "EIP") {
                continue;
            }
            let tag = EntryRegTag {
                register: name.clone(),
                space_id,
                offset,
            };
            if matches!(name.as_str(), "RFLAGS" | "EFLAGS" | "FLAGS") {
                rflags_tag = Some(tag.clone());
            }
            reg_origins.insert((space_id, offset), tag);
        }
        let mut flag_bits = HashMap::new();
        for (idx, &fk) in index.flag_keys.iter().enumerate() {
            if idx < 32 {
                flag_bits.insert(fk, 1u32 << idx);
            }
        }
        Some(Self {
            binary,
            index,
            regs,
            stack: BTreeMap::new(),
            reg_origins,
            flag_bits,
            stack_origins: BTreeMap::new(),
            rflags_tag,
            rsp_key,
        })
    }

    fn read_origin(&self, vn: &Varnode) -> Option<EntryRegTag> {
        if vn.is_constant {
            return None;
        }
        if let Some((parent, rel)) = self.index.lookup_parent(vn.space_id, vn.offset, vn.size)
            && rel == 0
            && vn.size == parent.parent_size
        {
            return self
                .reg_origins
                .get(&(parent.space, parent.base_offset))
                .cloned();
        }
        self.reg_origins.get(&(vn.space_id, vn.offset)).cloned()
    }

    fn read_flag_mask(&self, vn: &Varnode) -> u32 {
        if vn.is_constant {
            return 0;
        }
        self.flag_bits
            .get(&(vn.space_id, vn.offset))
            .copied()
            .unwrap_or(0)
    }

    fn write_origin(&mut self, vn: &Varnode, origin: Option<EntryRegTag>, flags: u32) {
        if vn.is_constant {
            return;
        }
        let key = if let Some((parent, rel)) =
            self.index.lookup_parent(vn.space_id, vn.offset, vn.size)
        {
            let pkey = (parent.space, parent.base_offset);
            if rel != 0 || vn.size != parent.parent_size {
                self.reg_origins.remove(&pkey);
                self.flag_bits.remove(&pkey);
                return;
            }
            pkey
        } else {
            (vn.space_id, vn.offset)
        };
        let resolved = origin.or_else(|| {
            if flags.count_ones() >= 4 {
                self.rflags_tag.clone()
            } else {
                None
            }
        });
        if let Some(tag) = resolved {
            self.reg_origins.insert(key, tag);
        } else {
            self.reg_origins.remove(&key);
        }
        if flags != 0 {
            self.flag_bits.insert(key, flags);
        } else {
            self.flag_bits.remove(&key);
        }
    }

    fn read_mem(&self, addr: u64, size: u32) -> Option<u64> {
        // Wider loads (SSE) and empty ones have no 64-bit value.
        if !(1..=8).contains(&size) {
            return None;
        }
        if let Some(val) = self.stack.get(&(addr as i64)) {
            return Some(*val & width_mask(size as u8));
        }
        // Check overlapping 8-byte stack slots.
        for (&slot_addr, &slot_val) in &self.stack {
            let slot_u = slot_addr as u64;
            if addr >= slot_u && addr - slot_u <= 8 - u64::from(size) {
                let shift = (addr - slot_u) * 8;
                return Some((slot_val >> shift) & width_mask(size as u8));
            }
        }
        let bytes = self.binary.view_bytes_exact(addr, size as usize)?;
        let mut raw = [0u8; 8];
        raw[..bytes.len()].copy_from_slice(bytes);
        Some(u64::from_le_bytes(raw) & width_mask(size as u8))
    }

    fn write_mem(&mut self, addr: u64, size: u32, value: u64) {
        let masked = value & width_mask(size as u8);
        if size == 8 {
            self.stack.insert(addr as i64, masked);
            return;
        }
        let base = addr & !7u64;
        let shift = (addr - base) * 8;
        let existing = self.stack.get(&(base as i64)).copied().unwrap_or(0);
        let clear = !(width_mask(size as u8) << shift);
        self.stack
            .insert(base as i64, (existing & clear) | (masked << shift));
    }

    fn read(&self, vn: &Varnode) -> u64 {
        if vn.is_constant {
            return (vn.constant_val as u64) & width_mask(vn.size as u8);
        }
        if let Some((parent, rel)) = self.index.lookup_parent(vn.space_id, vn.offset, vn.size) {
            let full = self
                .regs
                .get(&(parent.space, parent.base_offset))
                .copied()
                .unwrap_or(0);
            return (full >> (rel * 8)) & width_mask(vn.size as u8);
        }
        let stored = self.regs.get(&(vn.space_id, vn.offset)).copied();
        // A RIP-relative operand is lifted as a direct memory varnode, not as
        // a `Load`.
        if vn.space_id == RAM_SPACE_ID && stored.is_none() {
            return self.read_mem(vn.offset, vn.size).unwrap_or(0);
        }
        stored.unwrap_or(0) & width_mask(vn.size as u8)
    }

    fn write(&mut self, vn: &Varnode, value: u64) {
        if vn.is_constant {
            return;
        }
        let masked = value & width_mask(vn.size as u8);
        if let Some((parent, rel)) = self.index.lookup_parent(vn.space_id, vn.offset, vn.size) {
            let pkey = (parent.space, parent.base_offset);
            if rel == 0 && vn.size == parent.parent_size {
                self.regs.insert(pkey, masked);
                return;
            }
            if rel == 0 && vn.size == 4 && parent.parent_size == 8 {
                self.regs.insert(pkey, masked);
                return;
            }
            let existing = self.regs.get(&pkey).copied().unwrap_or(0);
            let clear = !(width_mask(vn.size as u8) << (rel * 8));
            self.regs
                .insert(pkey, (existing & clear) | (masked << (rel * 8)));
            return;
        }
        self.regs.insert((vn.space_id, vn.offset), masked);
    }

    fn step(&mut self, op: &PcodeOp, current_block_entry: u64) -> StepResult {
        match op.opcode {
            PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt => {
                let v = op.inputs.first().map_or(0, |vn| self.read(vn));
                let origin = op.inputs.first().and_then(|vn| self.read_origin(vn));
                let flags = op.inputs.first().map_or(0, |vn| self.read_flag_mask(vn));
                if let Some(out) = &op.output {
                    self.write(out, v);
                    self.write_origin(out, origin, flags);
                }
            }
            PcodeOpcode::IntSExt => {
                let v = op
                    .inputs
                    .first()
                    .map_or(0, |vn| sign_extend_val(self.read(vn), vn.size as u8));
                if let Some(out) = &op.output {
                    self.write(out, v);
                    self.write_origin(out, None, 0);
                }
            }
            PcodeOpcode::IntAdd
            | PcodeOpcode::IntSub
            | PcodeOpcode::IntXor
            | PcodeOpcode::IntAnd
            | PcodeOpcode::IntOr
            | PcodeOpcode::IntMult
            | PcodeOpcode::IntLeft
            | PcodeOpcode::IntRight
            | PcodeOpcode::IntSRight => {
                if op.inputs.len() >= 2 {
                    let a = self.read(&op.inputs[0]);
                    let b = self.read(&op.inputs[1]);
                    let w = op.output.as_ref().map_or(op.inputs[0].size, |o| o.size) as u8;
                    let shift_mask = if w >= 8 { 63 } else { 31 };
                    let v = match op.opcode {
                        PcodeOpcode::IntAdd => a.wrapping_add(b),
                        PcodeOpcode::IntSub => a.wrapping_sub(b),
                        PcodeOpcode::IntXor => a ^ b,
                        PcodeOpcode::IntAnd => a & b,
                        PcodeOpcode::IntOr => a | b,
                        PcodeOpcode::IntMult => a.wrapping_mul(b),
                        PcodeOpcode::IntLeft => a.wrapping_shl((b & shift_mask) as u32),
                        PcodeOpcode::IntRight => a.wrapping_shr((b & shift_mask) as u32),
                        PcodeOpcode::IntSRight => (sign_extend_val(a, w) as i64)
                            .wrapping_shr((b & shift_mask) as u32)
                            as u64,
                        _ => unreachable!(),
                    };
                    // `pushfq` builds RFLAGS by scaling/shifting and OR/adding
                    // individual flag bits (`zext(flag) << k` or `* (1 << k)`).
                    let flags = match op.opcode {
                        PcodeOpcode::IntOr
                        | PcodeOpcode::IntAdd
                        | PcodeOpcode::IntLeft
                        | PcodeOpcode::IntMult => {
                            self.read_flag_mask(&op.inputs[0]) | self.read_flag_mask(&op.inputs[1])
                        }
                        PcodeOpcode::IntAnd if op.inputs[1].is_constant => {
                            self.read_flag_mask(&op.inputs[0])
                        }
                        PcodeOpcode::IntAnd if op.inputs[0].is_constant => {
                            self.read_flag_mask(&op.inputs[1])
                        }
                        _ => 0,
                    };
                    if let Some(out) = &op.output {
                        self.write(out, v);
                        self.write_origin(out, None, flags);
                    }
                }
            }
            PcodeOpcode::IntNegate => {
                let v = op.inputs.first().map_or(0, |vn| !self.read(vn));
                if let Some(out) = &op.output {
                    self.write(out, v);
                    self.write_origin(out, None, 0);
                }
            }
            PcodeOpcode::Int2Comp => {
                let v = op
                    .inputs
                    .first()
                    .map_or(0, |vn| self.read(vn).wrapping_neg());
                if let Some(out) = &op.output {
                    self.write(out, v);
                    self.write_origin(out, None, 0);
                }
            }
            PcodeOpcode::SubPiece => {
                if op.inputs.len() >= 2 && op.inputs[1].is_constant {
                    let src = self.read(&op.inputs[0]);
                    let byte_off = op.inputs[1].constant_val as u32;
                    let v = if byte_off >= 8 {
                        0
                    } else {
                        src >> (byte_off * 8)
                    };
                    if let Some(out) = &op.output {
                        self.write(out, v);
                        self.write_origin(out, None, 0);
                    }
                }
            }
            PcodeOpcode::Load => {
                if op.inputs.len() >= 2 {
                    let addr = self.read(&op.inputs[1]);
                    let size = op.output.as_ref().map_or(8, |o| o.size);
                    let v = self.read_mem(addr, size).unwrap_or(0);
                    let origin = if size == 8 {
                        self.stack_origins.get(&(addr as i64)).cloned()
                    } else {
                        None
                    };
                    if let Some(out) = &op.output {
                        self.write(out, v);
                        self.write_origin(out, origin, 0);
                    }
                }
            }
            PcodeOpcode::Store => {
                if op.inputs.len() >= 3 {
                    let addr = self.read(&op.inputs[1]);
                    let size = op.inputs[2].size;
                    let v = self.read(&op.inputs[2]);
                    let origin = self.read_origin(&op.inputs[2]);
                    let flags = self.read_flag_mask(&op.inputs[2]);
                    let resolved = origin.or_else(|| {
                        if flags.count_ones() >= 4 {
                            self.rflags_tag.clone()
                        } else {
                            None
                        }
                    });
                    self.write_mem(addr, size, v);
                    if size == 8 {
                        if let Some(tag) = resolved {
                            self.stack_origins.insert(addr as i64, tag);
                        } else {
                            self.stack_origins.remove(&(addr as i64));
                        }
                    } else {
                        let base = (addr & !7u64) as i64;
                        self.stack_origins.remove(&base);
                    }
                }
            }
            PcodeOpcode::Branch => {
                if let Some(target_vn) = op.inputs.first() {
                    if target_vn.space_id == 3
                        && !target_vn.is_constant
                        && target_vn.offset != current_block_entry
                    {
                        return StepResult::DirectBranch(target_vn.offset);
                    }
                }
                return StepResult::Continue;
            }
            PcodeOpcode::CBranch => return StepResult::Fallthrough,
            PcodeOpcode::BranchInd | PcodeOpcode::Return => return StepResult::Stop,
            _ => {
                if let Some(out) = &op.output {
                    self.write(out, 0);
                    self.write_origin(out, None, 0);
                }
            }
        }
        StepResult::Continue
    }
}

/// Evaluate a VM entry stub concretely (with zero relocation delta at the
/// image's preferred base) to recover initial `(vip_start, key_start)` and
/// `table_base`.
pub fn extract_vm_entry(
    binary: &LoadedBinary,
    analysis: &VmRegisterAnalysis,
    entry_stub: u64,
) -> Result<VmEntryState, VmDevirtError> {
    let Some(load_spec) = binary.load_spec() else {
        return Err(VmDevirtError::Unsupported(
            "VM entry evaluation requires a load spec".to_string(),
        ));
    };
    let register_map = fission_sleigh::runtime::try_register_map_for_load_spec(load_spec)
        .map_err(|e| VmDevirtError::Unsupported(format!("register map: {e}")))?
        .ok_or_else(|| {
            VmDevirtError::Unsupported("language has no compiled register map".to_string())
        })?;
    let index = RegMapIndex::from_map(&register_map);
    let vip_key = index
        .key(&analysis.registers.vip)
        .ok_or_else(|| VmDevirtError::Unsupported("VIP register missing".to_string()))?;
    let key_slot = analysis
        .registers
        .key
        .as_deref()
        .and_then(|name| index.key(name));
    let table_slot = analysis
        .registers
        .table_base
        .as_deref()
        .and_then(|name| index.key(name));
    let shared_tails: BTreeSet<u64> = analysis.shared_tails.iter().copied().collect();

    let mut eval = ConcreteEntryEval::new(binary, &index)
        .ok_or_else(|| VmDevirtError::Unsupported("RSP register missing".to_string()))?;
    let mut cur_addr = entry_stub;
    let mut visited = HashSet::new();
    let mut blocks_traced = 0usize;
    let mut ops_inspected = 0usize;
    let mut fetch_tail = None;

    'trace: while blocks_traced < MAX_ENTRY_BLOCKS {
        if !visited.insert(cur_addr) || !is_executable_addr(binary, cur_addr) {
            break;
        }
        if cur_addr != entry_stub && shared_tails.contains(&cur_addr) {
            fetch_tail = Some(cur_addr);
            break;
        }
        let pcode = lift_at(binary, cur_addr)
            .map_err(|e| VmDevirtError::Unsupported(format!("entry lift at {cur_addr:#x}: {e}")))?;
        if pcode.blocks.is_empty() {
            break;
        }
        let mut local_idx = pcode
            .blocks
            .iter()
            .position(|b| b.start_address == cur_addr)
            .unwrap_or(0);
        let mut local_seen = HashSet::new();
        let mut jumped_external = false;

        'local: while let Some(block) = pcode.blocks.get(local_idx) {
            if !local_seen.insert(local_idx) {
                break 'trace;
            }
            if block.start_address != entry_stub && shared_tails.contains(&block.start_address) {
                fetch_tail = Some(block.start_address);
                break 'trace;
            }
            blocks_traced += 1;
            if blocks_traced > MAX_ENTRY_BLOCKS {
                break 'trace;
            }
            let mut cbranch_target = None;
            for op in &block.ops {
                ops_inspected += 1;
                if ops_inspected > MAX_ENTRY_OPS {
                    break 'trace;
                }
                match eval.step(op, block.start_address) {
                    StepResult::Continue => {}
                    StepResult::Fallthrough => {
                        if let Some(t) = op.inputs.first() {
                            cbranch_target = Some(t.offset);
                        }
                    }
                    StepResult::DirectBranch(target) => {
                        if target != entry_stub && shared_tails.contains(&target) {
                            fetch_tail = Some(target);
                            break 'trace;
                        }
                        if let Some(pos) =
                            pcode.blocks.iter().position(|b| b.start_address == target)
                        {
                            local_idx = pos;
                            continue 'local;
                        }
                        cur_addr = target;
                        jumped_external = true;
                        break;
                    }
                    StepResult::Stop => break 'trace,
                }
            }
            if jumped_external {
                continue 'trace;
            }
            let next = block.successors.iter().copied().find(|&succ| {
                pcode
                    .blocks
                    .get(succ as usize)
                    .is_some_and(|b| Some(b.start_address) != cbranch_target)
            });
            if let Some(succ) = next {
                local_idx = succ as usize;
            } else {
                break 'trace;
            }
        }
        if !jumped_external {
            break;
        }
    }

    let vsp_key = index.key(&analysis.registers.vsp);
    let vsp_final = vsp_key
        .and_then(|k| eval.regs.get(&k).copied())
        .or_else(|| eval.regs.get(&eval.rsp_key).copied())
        .unwrap_or(0) as i64;
    let mut entry_registers: Vec<VmEntryRegSlot> = eval
        .stack_origins
        .iter()
        .filter_map(|(&addr, tag)| {
            let stack_offset = addr.checked_sub(vsp_final)?;
            if !(0..=0x400).contains(&stack_offset) {
                return None;
            }
            Some(VmEntryRegSlot {
                register: tag.register.clone(),
                space_id: tag.space_id,
                offset: tag.offset,
                size: 8,
                stack_offset,
            })
        })
        .collect();
    entry_registers.sort_by(|a, b| {
        a.stack_offset
            .cmp(&b.stack_offset)
            .then_with(|| a.register.cmp(&b.register))
    });
    let vip_start = eval.regs.get(&vip_key).copied().unwrap_or(0);
    let key_start = key_slot
        .and_then(|slot| eval.regs.get(&slot).copied())
        .unwrap_or(0);
    let table_base = table_slot.and_then(|slot| eval.regs.get(&slot).copied());
    if vip_start == 0 || binary.get_bytes(vip_start, 1).is_none() {
        return Err(VmDevirtError::Unsupported(format!(
            "entry {entry_stub:#x} did not resolve a mapped VIP (got {vip_start:#x})"
        )));
    }
    let return_slot = (ENTRY_RSP as i64)
        .checked_sub(vsp_final)
        .filter(|offset| (0..=0x400).contains(offset));
    Ok(VmEntryState {
        entry_stub,
        vip_start,
        key_start,
        table_base,
        fetch_tail,
        blocks_traced,
        ops_inspected,
        entry_registers,
        return_slot,
    })
}

/// Decode a register-mapped VM bytecode stream linearly starting at `entry`
/// using the extracted `opcode_fetch` and per-handler operand transforms.
pub fn decode_register_vm_bytecode(
    binary: &LoadedBinary,
    analysis: &VmRegisterAnalysis,
    opcode_fetch: &VmOpcodeFetch,
    entry: &VmEntryState,
    max_steps: usize,
) -> DecodedVmStream {
    let by_addr: BTreeMap<u64, &VmRegisterHandlerSemantics> = analysis
        .unique_handlers
        .iter()
        .map(|h| (h.entry, h))
        .collect();
    let mut vip = entry.vip_start;
    let mut key = entry.key_start;
    let mut instructions = Vec::new();
    let mut stop_reason = "budget_exhausted".to_string();
    let mut limitations = vec![
        "decoding is linear along one concrete rolling-key stream and stops at dynamic Jump targets".to_string(),
        "entry evaluation assumes zero relocation delta at the image's preferred base".to_string(),
    ];

    for _ in 0..max_steps.max(1) {
        let op_addr = match vip.checked_add_signed(opcode_fetch.byte_offset) {
            Some(addr) => addr,
            None => {
                stop_reason = "vip_overflow".to_string();
                break;
            }
        };
        let Some(raw_byte) = binary
            .get_bytes(op_addr, 1)
            .and_then(|b| b.first().copied())
        else {
            stop_reason = format!("unmapped_opcode_read:{op_addr:#x}");
            break;
        };
        let key_before = key;
        let Some(opcode) = opcode_fetch.decode_opcode(raw_byte, key) else {
            stop_reason = "opcode_transform_depth_exceeded".to_string();
            break;
        };
        let Some(after_op_key) = opcode_fetch.next_key(raw_byte, key) else {
            stop_reason = "opcode_key_update_depth_exceeded".to_string();
            break;
        };
        vip = match vip.checked_add_signed(opcode_fetch.vip_step) {
            Some(next) => next,
            None => {
                stop_reason = "vip_overflow".to_string();
                break;
            }
        };
        key = after_op_key;

        let Some(&handler_addr) = analysis.layout.handler_entries.get(usize::from(opcode)) else {
            stop_reason = format!("opcode_out_of_table:{opcode:#x}");
            break;
        };
        let Some(handler) = by_addr.get(&handler_addr).copied() else {
            stop_reason = format!("missing_handler_record:{handler_addr:#x}");
            break;
        };
        let Some(op) = handler.op else {
            stop_reason = format!("unresolved_handler:{handler_addr:#x}");
            break;
        };

        let mut operand = None;
        let mut size = 1u8;
        if let Some(transform) = &handler.operand_transform {
            let oper_addr = match vip.checked_add_signed(transform.byte_offset) {
                Some(addr) => addr,
                None => {
                    stop_reason = "operand_vip_overflow".to_string();
                    break;
                }
            };
            let width = usize::from(transform.operand_width).min(8);
            let Some(bytes) = binary.view_bytes_exact(oper_addr, width) else {
                stop_reason = format!("unmapped_operand_read:{oper_addr:#x}");
                break;
            };
            let mut raw = [0u8; 8];
            raw[..width].copy_from_slice(bytes);
            let raw_operand = u64::from_le_bytes(raw);
            let Some(decoded) = transform.decode_value(raw_operand, key) else {
                stop_reason = format!("operand_transform_failed:{handler_addr:#x}");
                break;
            };
            let Some(next_key) = transform.next_key(raw_operand, key) else {
                stop_reason = format!("operand_key_update_failed:{handler_addr:#x}");
                break;
            };
            vip = match vip.checked_add_signed(transform.vip_delta) {
                Some(next) => next,
                None => {
                    stop_reason = "vip_overflow".to_string();
                    break;
                }
            };
            key = next_key;
            operand = Some(decoded);
            size = 1u8.saturating_add(transform.operand_width);
        } else if matches!(
            op,
            VmRegisterHandlerOp::PushImm { .. }
                | VmRegisterHandlerOp::LoadReg { .. }
                | VmRegisterHandlerOp::StoreReg { .. }
        ) {
            stop_reason = format!("missing_operand_transform:{handler_addr:#x}");
            limitations.push(format!(
                "handler {handler_addr:#x} ({op:?}) had no extracted operand transform"
            ));
            break;
        }

        instructions.push(DecodedVmInstruction {
            address: op_addr,
            opcode,
            handler: handler_addr,
            op,
            operand,
            key_before,
            key_after: key,
            size,
        });

        match op {
            VmRegisterHandlerOp::Exit => {
                stop_reason = "exit".to_string();
                break;
            }
            VmRegisterHandlerOp::Jump => {
                stop_reason = "dynamic_jump".to_string();
                break;
            }
            _ => {}
        }
    }

    DecodedVmStream {
        entry: entry.clone(),
        opcode_fetch: opcode_fetch.clone(),
        instructions,
        stop_reason,
        limitations,
    }
}
