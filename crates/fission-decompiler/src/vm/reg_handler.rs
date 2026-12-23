//! Register-mapped stack-VM handler tracing and semantic extraction.
//!
//! Real obfuscating stack VMs (for example VMProtect 2) keep VSP, VIP, VREG,
//! and optional rolling decryption key directly in machine registers instead
//! of behind a context-struct pointer, split each handler body across direct
//! `jmp` chains interleaved with dead junk writes and opaque conditional
//! diamonds, and jump to a shared fetch-decrypt-dispatch tail (or inline table
//! fetch) at the end.
//!
//! This module lifts each unique handler entry through Rust-Sleigh, detects
//! shared dispatch tails structurally from in-degree across the handler set,
//! tracks partial-register writes and the native stack (`push`/`pop`/`pushfq`),
//! and classifies only effects that match an explicit symbolic shape.
//! Nothing here hardcodes handler addresses, register names, or protector
//! families.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::{PcodeFunction, PcodeOp, PcodeOpcode, Varnode};
use fission_loader::loader::LoadedBinary;

use super::{VmDevirtError, VmHandlerLayout, is_executable_addr};

const MAX_TRACE_BLOCKS: usize = 32;
const MAX_TRACE_OPS: usize = 4096;
const MIN_TAIL_IN_DEGREE: usize = 3;
pub(super) const RAM_SPACE_ID: u64 = 3;
/// Largest expression tree one symbolic value may hold. Values are trees, so a
/// stub such as repeated `add rax, rax` doubles one on every instruction. A
/// value over the budget becomes unknown, which no handler shape matches.
const MAX_SYM_NODES: usize = 1024;
/// Longest symbolic dump quoted in an unmatched handler's reason.
const MAX_REASON_DUMP: usize = 512;

/// Register assignment for a register-mapped stack VM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmRegisterLayout {
    pub vsp: String,
    pub vip: String,
    pub vreg: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table_base: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub index: Option<String>,
}

impl Default for VmRegisterLayout {
    fn default() -> Self {
        Self {
            vsp: "RBP".to_string(),
            vip: "RSI".to_string(),
            vreg: "RDI".to_string(),
            key: Some("RBX".to_string()),
            table_base: Some("R12".to_string()),
            index: Some("RAX".to_string()),
        }
    }
}

/// Semantic operation extracted from one register-mapped stack-VM handler stub.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum VmRegisterHandlerOp {
    PushImm {
        operand_width: u8,
        push_width: u8,
        encrypted: bool,
    },
    LoadReg {
        width: u8,
        push_width: u8,
        encrypted_index: bool,
    },
    StoreReg {
        width: u8,
        pop_width: u8,
        encrypted_index: bool,
    },
    PushVsp {
        width: u8,
    },
    PopVsp {
        width: u8,
    },
    Add {
        width: u8,
        pushes_flags: bool,
    },
    Sub {
        width: u8,
        pushes_flags: bool,
    },
    Mul {
        width: u8,
        pushes_flags: bool,
    },
    Imul {
        width: u8,
        pushes_flags: bool,
    },
    Div {
        width: u8,
        pushes_flags: bool,
    },
    Idiv {
        width: u8,
        pushes_flags: bool,
    },
    And {
        width: u8,
        pushes_flags: bool,
    },
    Or {
        width: u8,
        pushes_flags: bool,
    },
    Xor {
        width: u8,
        pushes_flags: bool,
    },
    /// `(~a) & (~b)` or `~(a & b)` — both operands inverted or output inverted.
    Nand {
        width: u8,
        pushes_flags: bool,
    },
    /// `(~a) & b` — top-of-stack operand inverted then ANDed with second operand.
    AndNot {
        width: u8,
        pushes_flags: bool,
    },
    /// `(~a) | (~b)` or `~(a | b)`.
    Nor {
        width: u8,
        pushes_flags: bool,
    },
    Shl {
        width: u8,
        pushes_flags: bool,
    },
    Shr {
        width: u8,
        pushes_flags: bool,
    },
    Sar {
        width: u8,
        pushes_flags: bool,
    },
    Shld {
        width: u8,
        pushes_flags: bool,
    },
    Shrd {
        width: u8,
        pushes_flags: bool,
    },
    Read {
        width: u8,
    },
    Write {
        width: u8,
    },
    LoadFlags,
    Call,
    Jump,
    Exit,
}

/// Native guest register restored from the VM stack by an `Exit` handler.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmExitRegSlot {
    pub register: String,
    pub space_id: u64,
    pub offset: u64,
    pub size: u8,
    /// Byte offset from VSP at entry to the `Exit` handler.
    pub stack_offset: i64,
}

/// Classification result for one unique handler entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmRegisterHandlerSemantics {
    pub entry: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op: Option<VmRegisterHandlerOp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operand_transform: Option<super::bytecode::VmOperandTransform>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jump_semantics: Option<VmJumpSemantics>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exit_registers: Vec<VmExitRegSlot>,
    /// Byte offset from VSP, at entry to an `Exit` handler, of the slot its
    /// `ret` takes the target from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub return_offset: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub blocks_traced: usize,
    pub ops_inspected: usize,
    pub hit_dispatch_tail: bool,
}

/// Extracted VIP/key reset semantics for a `Jump` handler.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmJumpSemantics {
    /// Constant base added to the popped target (e.g. `0x1_0000_0000` when
    /// `Jump` pops a 32-bit offset and adds a base prefix).
    pub vip_base: u64,
    /// Width in bytes popped from the VM stack (`4` or `8`).
    pub target_width: u8,
    /// True when the handler resets the rolling decryption key to the new VIP.
    pub resets_key_to_vip: bool,
    /// What the handler adds to VSP. It removes a whole stack slot even when
    /// only `target_width` bytes of it are the target. `None` if not constant.
    pub vsp_delta: Option<i64>,
}

/// Summary of register-mapped handler analysis across one discovered table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmRegisterAnalysis {
    pub layout: VmHandlerLayout,
    pub registers: VmRegisterLayout,
    pub unique_handlers: Vec<VmRegisterHandlerSemantics>,
    pub classified_count: usize,
    pub unresolved_count: usize,
    pub shared_tails: Vec<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum Base {
    Vsp,
    Vip,
    Vreg,
    Key,
    TableBase,
    NativeStack,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum BinOp {
    Add,
    Sub,
    Xor,
    And,
    Or,
    Mul,
    Div,
    Rem,
    SDiv,
    SRem,
    Shl,
    Shr,
    Sar,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Sym {
    Const(u64),
    Base(Base),
    Flags,
    Off(Box<Sym>, i64),
    Not(Box<Sym>),
    Neg(Box<Sym>),
    ZExt(Box<Sym>, u32),
    SExt(Box<Sym>, u32),
    Slice(Box<Sym>, u32, u32),
    Bin(BinOp, Box<Sym>, Box<Sym>),
    Mem { addr: Box<Sym>, size: u32 },
    Unknown(u32),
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

/// Whether `sym` has at most `budget` nodes; stops walking once it does not.
fn fits_budget(sym: &Sym, budget: &mut usize) -> bool {
    let Some(rest) = budget.checked_sub(1) else {
        return false;
    };
    *budget = rest;
    match sym {
        Sym::Const(_) | Sym::Base(_) | Sym::Flags | Sym::Unknown(_) => true,
        Sym::Off(a, _)
        | Sym::Not(a)
        | Sym::Neg(a)
        | Sym::ZExt(a, _)
        | Sym::SExt(a, _)
        | Sym::Slice(a, _, _)
        | Sym::Mem { addr: a, .. } => fits_budget(a, budget),
        Sym::Bin(_, a, b) => fits_budget(a, budget) && fits_budget(b, budget),
    }
}

/// `{value:?}` cut at [`MAX_REASON_DUMP`] bytes without building it whole.
fn capped_debug(value: &impl std::fmt::Debug) -> String {
    use std::fmt::Write;

    struct Capped(String);
    impl Write for Capped {
        fn write_str(&mut self, text: &str) -> std::fmt::Result {
            for ch in text.chars() {
                if self.0.len() >= MAX_REASON_DUMP {
                    return Err(std::fmt::Error);
                }
                self.0.push(ch);
            }
            Ok(())
        }
    }
    let mut out = Capped(String::new());
    if write!(out, "{value:?}").is_err() {
        out.0.push_str("...");
    }
    out.0
}

fn off(sym: Sym, delta: i64) -> Sym {
    if delta == 0 {
        return sym;
    }
    match sym {
        Sym::Const(v) => Sym::Const(v.wrapping_add(delta as u64)),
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

fn slice_sym(sym: Sym, byte_off: u32, size: u32) -> Sym {
    if byte_off == 0 && size >= 8 {
        return sym;
    }
    match sym {
        Sym::Const(v) => {
            let shifted = if byte_off >= 8 {
                0
            } else {
                v >> (byte_off * 8)
            };
            Sym::Const(shifted & mask_for_size(size))
        }
        Sym::ZExt(inner, src_size) if byte_off == 0 && size == src_size => *inner,
        Sym::SExt(inner, src_size) if byte_off == 0 && size == src_size => *inner,
        Sym::Slice(inner, existing, existing_size)
            if byte_off.saturating_add(size) <= existing_size =>
        {
            slice_sym(*inner, existing + byte_off, size)
        }
        Sym::Flags => Sym::Flags,
        other => Sym::Slice(Box::new(other), byte_off, size),
    }
}

fn unwrap_ext(sym: &Sym) -> &Sym {
    match sym {
        Sym::ZExt(inner, _) | Sym::SExt(inner, _) | Sym::Slice(inner, 0, _) => unwrap_ext(inner),
        other => other,
    }
}

pub(super) fn offset_of_base(sym: &Sym, expected: Base) -> Option<i64> {
    match unwrap_ext(sym) {
        Sym::Base(base) if *base == expected => Some(0),
        Sym::Off(inner, delta) if matches!(unwrap_ext(inner), Sym::Base(base) if *base == expected) => {
            Some(*delta)
        }
        _ => None,
    }
}

pub(super) fn contains_base(sym: &Sym, target: Base) -> bool {
    match sym {
        Sym::Base(b) => *b == target,
        Sym::Off(a, _)
        | Sym::Not(a)
        | Sym::Neg(a)
        | Sym::ZExt(a, _)
        | Sym::SExt(a, _)
        | Sym::Slice(a, _, _) => contains_base(a, target),
        Sym::Bin(_, a, b) => contains_base(a, target) || contains_base(b, target),
        Sym::Mem { addr, .. } => contains_base(addr, target),
        Sym::Const(_) | Sym::Flags | Sym::Unknown(_) => false,
    }
}

fn contains_flags(sym: &Sym) -> bool {
    match sym {
        Sym::Flags => true,
        Sym::Off(a, _)
        | Sym::Not(a)
        | Sym::Neg(a)
        | Sym::ZExt(a, _)
        | Sym::SExt(a, _)
        | Sym::Slice(a, _, _) => contains_flags(a),
        Sym::Bin(_, a, b) => contains_flags(a) || contains_flags(b),
        Sym::Mem { addr, .. } => contains_flags(addr),
        Sym::Const(_) | Sym::Base(_) | Sym::Unknown(_) => false,
    }
}

pub(super) fn contains_vip_mem(sym: &Sym) -> Option<u32> {
    match sym {
        Sym::Mem { addr, size } if offset_of_base(addr, Base::Vip).is_some() => Some(*size),
        Sym::Off(a, _)
        | Sym::Not(a)
        | Sym::Neg(a)
        | Sym::ZExt(a, _)
        | Sym::SExt(a, _)
        | Sym::Slice(a, _, _) => contains_vip_mem(a),
        Sym::Bin(_, a, b) => contains_vip_mem(a).or_else(|| contains_vip_mem(b)),
        Sym::Mem { addr, .. } => contains_vip_mem(addr),
        _ => None,
    }
}

fn contains_vsp_mem(sym: &Sym) -> bool {
    match sym {
        Sym::Mem { addr, .. } if offset_of_base(addr, Base::Vsp).is_some() => true,
        Sym::Off(a, _)
        | Sym::Not(a)
        | Sym::Neg(a)
        | Sym::ZExt(a, _)
        | Sym::SExt(a, _)
        | Sym::Slice(a, _, _) => contains_vsp_mem(a),
        Sym::Bin(_, a, b) => contains_vsp_mem(a) || contains_vsp_mem(b),
        Sym::Mem { addr, .. } => contains_vsp_mem(addr),
        _ => false,
    }
}

fn is_only_flags_or_const(sym: &Sym) -> bool {
    match sym {
        Sym::Flags | Sym::Const(_) => true,
        Sym::Off(a, _)
        | Sym::Not(a)
        | Sym::Neg(a)
        | Sym::ZExt(a, _)
        | Sym::SExt(a, _)
        | Sym::Slice(a, _, _) => is_only_flags_or_const(a),
        Sym::Bin(_, a, b) => is_only_flags_or_const(a) && is_only_flags_or_const(b),
        _ => false,
    }
}

fn split_vreg_index(sym: &Sym) -> Option<&Sym> {
    let Sym::Bin(BinOp::Add, a, b) = unwrap_ext(sym) else {
        return None;
    };
    if offset_of_base(a, Base::Vreg) == Some(0) {
        return Some(b);
    }
    if offset_of_base(b, Base::Vreg) == Some(0) {
        return Some(a);
    }
    None
}

pub(super) fn is_table_fetch_addr(sym: &Sym) -> bool {
    match unwrap_ext(sym) {
        Sym::Bin(BinOp::Add, a, b) => {
            offset_of_base(a, Base::TableBase) == Some(0)
                || offset_of_base(b, Base::TableBase) == Some(0)
        }
        Sym::Off(inner, _) => offset_of_base(inner, Base::TableBase) == Some(0),
        _ => false,
    }
}

fn is_flag_register_name(name: &str) -> bool {
    matches!(
        name.to_ascii_uppercase().as_str(),
        "CF" | "PF"
            | "AF"
            | "ZF"
            | "SF"
            | "OF"
            | "DF"
            | "TF"
            | "IF"
            | "NT"
            | "RF"
            | "AC"
            | "ID"
            | "VIP"
            | "VIF"
            | "IOPL"
            | "VM"
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MemWrite {
    addr: Sym,
    size: u32,
    value: Sym,
}

#[derive(Debug, Clone)]
pub(super) struct RegInfo {
    pub(super) space: u64,
    pub(super) base_offset: u64,
    pub(super) parent_size: u32,
}

pub(super) struct RegMapIndex {
    reg_space: Option<u64>,
    parents: BTreeMap<(u64, u64), u32>,
    pub(super) parent_names: BTreeMap<(u64, u64), String>,
    pub(super) flag_keys: HashSet<(u64, u64)>,
    special: HashMap<String, (u64, u64)>,
}

impl RegMapIndex {
    pub(super) fn from_map(map: &HashMap<String, (u64, u64, u32)>) -> Self {
        let mut reg_space = None;
        let mut parents: BTreeMap<(u64, u64), u32> = BTreeMap::new();
        let mut parent_names: BTreeMap<(u64, u64), String> = BTreeMap::new();
        let mut flag_keys = HashSet::new();
        let mut special = HashMap::new();
        for (name, &(space, offset, size)) in map {
            let upper = name.to_ascii_uppercase();
            special.insert(upper.clone(), (space, offset));
            if is_flag_register_name(&upper) {
                flag_keys.insert((space, offset));
            }
            if size == 8 && (upper == "RAX" || upper == "RSP" || upper == "RBP") {
                reg_space = Some(space);
            }
        }
        if let Some(rs) = reg_space {
            for (name, &(space, offset, size)) in map {
                if space == rs && size == 8 {
                    parents.entry((space, offset)).or_insert(size);
                    if !flag_keys.contains(&(space, offset)) {
                        let upper = name.to_ascii_uppercase();
                        parent_names.entry((space, offset)).or_insert(upper);
                    }
                }
            }
        }
        Self {
            reg_space,
            parents,
            parent_names,
            flag_keys,
            special,
        }
    }

    pub(super) fn key(&self, name: &str) -> Option<(u64, u64)> {
        self.special.get(&name.to_ascii_uppercase()).copied()
    }

    pub(super) fn lookup_parent(
        &self,
        space: u64,
        offset: u64,
        size: u32,
    ) -> Option<(RegInfo, u32)> {
        if self.reg_space != Some(space) || size > 8 {
            return None;
        }
        if let Some((&(_, base_off), &parent_size)) =
            self.parents.range(..=(space, offset)).next_back().filter(
                |((s, base_off), parent_size)| {
                    *s == space
                        && offset >= *base_off
                        && offset + u64::from(size) <= *base_off + u64::from(**parent_size)
                },
            )
        {
            let rel = (offset - base_off) as u32;
            return Some((
                RegInfo {
                    space,
                    base_offset: base_off,
                    parent_size,
                },
                rel,
            ));
        }
        None
    }
}

pub(super) struct RegEvaluator<'a> {
    index: &'a RegMapIndex,
    /// Values of full parent registers (and temp/unique varnodes).
    pub(super) values: HashMap<(u64, u64), Sym>,
    /// Native stack contents indexed by signed byte offset from initial RSP.
    native_stack: BTreeMap<i64, (u32, Sym)>,
    /// All writes to VM stack (`[VSP + off]`).
    vsp_writes: Vec<(i64, u32, Sym)>,
    /// All writes to VM scratch register file (`[VREG + idx]`).
    vreg_writes: Vec<(Sym, u32, Sym)>,
    /// All guest memory writes (neither NativeStack nor VSP nor VREG).
    mem_writes: Vec<MemWrite>,
    vsp_key: (u64, u64),
    pub(super) vip_key: (u64, u64),
    key_slot: Option<(u64, u64)>,
    pub(super) key_write_width: Option<u8>,
    next_unknown: u32,
    returned: bool,
    hit_table_fetch: bool,
    hit_indirect_branch: bool,
    call_targets: Vec<Sym>,
    flags_written_from_vsp: BTreeSet<(u64, u64)>,
    /// Optional exact per-flag symbolic values used during transform extraction
    /// so single-bit rotates (`rol r, 1` / `ror r, 1`) keep their exact bit
    /// instead of collapsing to opaque `Sym::Flags`.
    exact_flag_values: Option<HashMap<(u64, u64), Sym>>,
}

impl<'a> RegEvaluator<'a> {
    pub(super) fn new(index: &'a RegMapIndex, layout: &VmRegisterLayout) -> Option<Self> {
        let vsp_key = index.key(&layout.vsp)?;
        let vip_key = index.key(&layout.vip)?;
        let vreg_key = index.key(&layout.vreg)?;
        let mut values = HashMap::new();
        if let Some(rsp) = index.key("RSP") {
            values.insert(rsp, Sym::Base(Base::NativeStack));
        }
        values.insert(vsp_key, Sym::Base(Base::Vsp));
        values.insert(vip_key, Sym::Base(Base::Vip));
        values.insert(vreg_key, Sym::Base(Base::Vreg));
        let mut key_slot = None;
        if let Some(key_name) = &layout.key
            && let Some(slot) = index.key(key_name)
        {
            values.insert(slot, Sym::Base(Base::Key));
            key_slot = Some(slot);
        }
        if let Some(table_name) = &layout.table_base
            && let Some(table_slot) = index.key(table_name)
        {
            values.insert(table_slot, Sym::Base(Base::TableBase));
        }
        for &flag_key in &index.flag_keys {
            values.insert(flag_key, Sym::Flags);
        }
        Some(Self {
            index,
            values,
            native_stack: BTreeMap::new(),
            vsp_writes: Vec::new(),
            vreg_writes: Vec::new(),
            mem_writes: Vec::new(),
            vsp_key,
            vip_key,
            key_slot,
            key_write_width: None,
            next_unknown: 1,
            returned: false,
            hit_table_fetch: false,
            hit_indirect_branch: false,
            call_targets: Vec::new(),
            flags_written_from_vsp: BTreeSet::new(),
            exact_flag_values: None,
        })
    }

    pub(super) fn enable_exact_flags(&mut self) {
        self.exact_flag_values = Some(HashMap::new());
    }

    fn unknown(&mut self) -> Sym {
        let id = self.next_unknown;
        self.next_unknown = self.next_unknown.saturating_add(1);
        Sym::Unknown(id)
    }

    pub(super) fn read(&mut self, vn: &Varnode) -> Sym {
        if vn.is_constant {
            let value = (vn.constant_val as u64) & mask_for_size(vn.size);
            return Sym::Const(value);
        }
        let raw_key = (vn.space_id, vn.offset);
        if self.index.flag_keys.contains(&raw_key) {
            if let Some(exact) = &self.exact_flag_values
                && let Some(val) = exact.get(&raw_key)
            {
                return val.clone();
            }
            return Sym::Flags;
        }
        if let Some((parent, rel)) = self.index.lookup_parent(vn.space_id, vn.offset, vn.size) {
            let pkey = (parent.space, parent.base_offset);
            if let Some(full) = self.values.get(&pkey).cloned() {
                if rel == 0 && vn.size == parent.parent_size {
                    return full;
                }
                return slice_sym(full, rel, vn.size);
            }
            let fresh = self.unknown();
            self.values.insert(pkey, fresh.clone());
            if rel == 0 && vn.size == parent.parent_size {
                return fresh;
            }
            return slice_sym(fresh, rel, vn.size);
        }
        if let Some(value) = self.values.get(&raw_key) {
            return value.clone();
        }
        let fresh = self.unknown();
        self.values.insert(raw_key, fresh.clone());
        fresh
    }

    /// `value`, or a fresh unknown when it is over [`MAX_SYM_NODES`].
    fn bounded(&mut self, value: Sym) -> Sym {
        if fits_budget(&value, &mut { MAX_SYM_NODES }) {
            value
        } else {
            self.unknown()
        }
    }

    fn write(&mut self, vn: &Varnode, value: Sym) {
        if vn.is_constant {
            return;
        }
        let value = self.bounded(value);
        let raw_key = (vn.space_id, vn.offset);
        if self.index.flag_keys.contains(&raw_key) {
            if is_mem_from_vsp(&value).is_some()
                || (contains_vsp_mem(&value) && !contains_flags(&value))
            {
                self.flags_written_from_vsp.insert(raw_key);
            }
            if let Some(exact) = &mut self.exact_flag_values {
                exact.insert(raw_key, value);
            }
            return;
        }
        if let Some((parent, rel)) = self.index.lookup_parent(vn.space_id, vn.offset, vn.size) {
            let pkey = (parent.space, parent.base_offset);
            if Some(pkey) == self.key_slot && rel == 0 {
                self.key_write_width = Some(vn.size as u8);
            }
            if rel == 0 && vn.size == parent.parent_size {
                self.values.insert(pkey, value);
                return;
            }
            if rel == 0 && vn.size == 4 && parent.parent_size == 8 {
                self.values.insert(pkey, Sym::ZExt(Box::new(value), 4));
                return;
            }
            // Partial low/high sub-register write (e.g. AL/AX/AH/DH).
            // For junk writes to high bytes (rel > 0) we leave the parent
            // base untouched unless it was previously empty, and for rel == 0
            // we keep the new value wrapped cleanly so low-byte chains like
            // `sub al, bl; xor al, imm` preserve their provenance.
            if rel == 0 {
                self.values.insert(pkey, value);
            }
            return;
        }
        self.values.insert(raw_key, value);
    }

    fn load(&mut self, addr: Sym, size: u32) -> Sym {
        if is_table_fetch_addr(&addr) {
            self.hit_table_fetch = true;
            return self.unknown();
        }
        if let Some(ns_off) = offset_of_base(&addr, Base::NativeStack)
            && let Some((_, stored)) = self.native_stack.get(&ns_off)
        {
            return stored.clone();
        }
        // Forward in-handler writes to VSP slots (including narrower reads into
        // a wider write such as `not qword [rbp]; ...; and dword [rbp+8], eax`).
        if let Some(vsp_off) = offset_of_base(&addr, Base::Vsp) {
            if let Some((w_off, wsize, stored)) =
                self.vsp_writes.iter().rev().find(|(off, wsize, _)| {
                    // Offsets come from the image's constants; a range that
                    // does not fit `i64` overlaps nothing.
                    vsp_off >= *off
                        && vsp_off
                            .checked_add(i64::from(size))
                            .zip(off.checked_add(i64::from(*wsize)))
                            .is_some_and(|(read_end, write_end)| read_end <= write_end)
                })
            {
                let rel = (vsp_off - *w_off) as u32;
                if rel == 0 && *wsize == size {
                    return stored.clone();
                }
                if let Sym::Not(inner) = stored
                    && matches!(inner.as_ref(), Sym::Mem { addr, size: ms } if offset_of_base(addr, Base::Vsp) == Some(*w_off) && *ms == *wsize)
                {
                    return Sym::Not(Box::new(Sym::Mem {
                        addr: Box::new(off(Sym::Base(Base::Vsp), vsp_off)),
                        size,
                    }));
                }
                return slice_sym(stored.clone(), rel, size);
            }
        }
        Sym::Mem {
            addr: Box::new(addr),
            size,
        }
    }

    fn store(&mut self, addr: Sym, size: u32, value: Sym) {
        if let Some(ns_off) = offset_of_base(&addr, Base::NativeStack) {
            let stored = if is_only_flags_or_const(&value) && contains_flags(&value) {
                Sym::Flags
            } else {
                value
            };
            // Narrow memory writes into a wider native-stack slot (for example
            // `push rbx; sub dword [rsp], eax; pop rbx`) preserve the untouched
            // upper bytes of the slot instead of zeroing them.
            if size < 8
                && !matches!(stored, Sym::Flags)
                && let Some((existing_size, existing_val)) = self.native_stack.get(&ns_off).cloned()
                && existing_size > size
                && !matches!(existing_val, Sym::Flags)
            {
                let mask = mask_for_size(size);
                let upper = Sym::Bin(
                    BinOp::And,
                    Box::new(existing_val),
                    Box::new(Sym::Const(!mask)),
                );
                let lower = Sym::ZExt(Box::new(stored), size);
                let merged = self.bounded(Sym::Bin(BinOp::Or, Box::new(upper), Box::new(lower)));
                self.native_stack.insert(ns_off, (existing_size, merged));
                return;
            }
            self.native_stack.insert(ns_off, (size, stored));
            return;
        }
        if let Some(vsp_off) = offset_of_base(&addr, Base::Vsp) {
            let stored = if is_only_flags_or_const(&value) && contains_flags(&value) {
                Sym::Flags
            } else {
                value
            };
            self.vsp_writes.push((vsp_off, size, stored));
            return;
        }
        if let Some(idx) = split_vreg_index(&addr) {
            self.vreg_writes.push((idx.clone(), size, value));
            return;
        }
        self.mem_writes.push(MemWrite { addr, size, value });
    }

    pub(super) fn step(&mut self, op: &PcodeOp, current_block_entry: u64) -> StepResult {
        match op.opcode {
            PcodeOpcode::Copy | PcodeOpcode::Cast => {
                let value = op
                    .inputs
                    .first()
                    .map(|vn| self.read(vn))
                    .unwrap_or_else(|| self.unknown());
                if let Some(out) = &op.output {
                    self.write(out, value);
                }
            }
            PcodeOpcode::IntZExt => {
                let value = op
                    .inputs
                    .first()
                    .map(|vn| {
                        let inner = self.read(vn);
                        match inner {
                            Sym::Const(v) => Sym::Const(v & mask_for_size(vn.size)),
                            other => Sym::ZExt(Box::new(other), vn.size),
                        }
                    })
                    .unwrap_or_else(|| self.unknown());
                if let Some(out) = &op.output {
                    self.write(out, value);
                }
            }
            PcodeOpcode::IntSExt => {
                let value = op
                    .inputs
                    .first()
                    .map(|vn| {
                        let inner = self.read(vn);
                        match inner {
                            Sym::Const(v) => {
                                let shift = 64u32.saturating_sub(vn.size * 8);
                                Sym::Const((((v << shift) as i64) >> shift) as u64)
                            }
                            other => Sym::SExt(Box::new(other), vn.size),
                        }
                    })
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
            | PcodeOpcode::IntMult
            | PcodeOpcode::IntDiv
            | PcodeOpcode::IntRem
            | PcodeOpcode::IntSDiv
            | PcodeOpcode::IntSRem
            | PcodeOpcode::IntLeft
            | PcodeOpcode::IntRight
            | PcodeOpcode::IntSRight
            | PcodeOpcode::IntEqual
            | PcodeOpcode::IntNotEqual
            | PcodeOpcode::IntSLess => {
                let value = if op.inputs.len() >= 2 {
                    let a = self.read(&op.inputs[0]);
                    let b = self.read(&op.inputs[1]);
                    match op.opcode {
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
                        PcodeOpcode::IntMult => match (&a, &b) {
                            (Sym::Const(1), other) | (other, Sym::Const(1)) => other.clone(),
                            (Sym::Const(0), _) | (_, Sym::Const(0)) => Sym::Const(0),
                            (Sym::Const(x), Sym::Const(y)) => Sym::Const(x.wrapping_mul(*y)),
                            _ => Sym::Bin(BinOp::Mul, Box::new(a), Box::new(b)),
                        },
                        PcodeOpcode::IntDiv => Sym::Bin(BinOp::Div, Box::new(a), Box::new(b)),
                        PcodeOpcode::IntRem => Sym::Bin(BinOp::Rem, Box::new(a), Box::new(b)),
                        PcodeOpcode::IntSDiv => Sym::Bin(BinOp::SDiv, Box::new(a), Box::new(b)),
                        PcodeOpcode::IntSRem => Sym::Bin(BinOp::SRem, Box::new(a), Box::new(b)),
                        PcodeOpcode::IntLeft => Sym::Bin(BinOp::Shl, Box::new(a), Box::new(b)),
                        PcodeOpcode::IntRight => Sym::Bin(BinOp::Shr, Box::new(a), Box::new(b)),
                        PcodeOpcode::IntSRight => Sym::Bin(BinOp::Sar, Box::new(a), Box::new(b)),
                        PcodeOpcode::IntSLess => {
                            // `x s< 0` is the exact sign bit of `x` (used by
                            // SLEIGH `rol r, 1` to compute `CF`).
                            if matches!(b, Sym::Const(0)) && op.inputs[0].size > 0 {
                                let shift = u64::from(op.inputs[0].size * 8 - 1);
                                Sym::Bin(
                                    BinOp::And,
                                    Box::new(Sym::Bin(
                                        BinOp::Shr,
                                        Box::new(a),
                                        Box::new(Sym::Const(shift)),
                                    )),
                                    Box::new(Sym::Const(1)),
                                )
                            } else {
                                self.unknown()
                            }
                        }
                        // Preserve VSP provenance through `popfq` bit tests
                        // (`(rflags & mask) != 0`).
                        PcodeOpcode::IntEqual | PcodeOpcode::IntNotEqual => {
                            if matches!(op.opcode, PcodeOpcode::IntNotEqual)
                                && matches!(b, Sym::Const(0))
                                && self.exact_flag_values.is_some()
                            {
                                // In SLEIGH `rol/ror`, `CF = (x & 1) != 0` or sign test.
                                a
                            } else if contains_vsp_mem(&a) && matches!(b, Sym::Const(0)) {
                                a
                            } else if contains_vsp_mem(&b) && matches!(a, Sym::Const(0)) {
                                b
                            } else {
                                self.unknown()
                            }
                        }
                        _ => unreachable!(),
                    }
                } else {
                    self.unknown()
                };
                if let Some(out) = &op.output {
                    self.write(out, value);
                }
            }
            PcodeOpcode::IntNegate => {
                let value = op
                    .inputs
                    .first()
                    .map(|vn| {
                        let a = self.read(vn);
                        match a {
                            Sym::Const(v) => Sym::Const((!v) & mask_for_size(vn.size)),
                            Sym::Not(inner) => *inner,
                            other => Sym::Not(Box::new(other)),
                        }
                    })
                    .unwrap_or_else(|| self.unknown());
                if let Some(out) = &op.output {
                    self.write(out, value);
                }
            }
            PcodeOpcode::Int2Comp => {
                let value = op
                    .inputs
                    .first()
                    .map(|vn| {
                        let a = self.read(vn);
                        match a {
                            Sym::Const(v) => Sym::Const(v.wrapping_neg() & mask_for_size(vn.size)),
                            Sym::Neg(inner) => *inner,
                            other => Sym::Neg(Box::new(other)),
                        }
                    })
                    .unwrap_or_else(|| self.unknown());
                if let Some(out) = &op.output {
                    self.write(out, value);
                }
            }
            PcodeOpcode::SubPiece => {
                let value = if op.inputs.len() >= 2 && op.inputs[1].is_constant {
                    let src = self.read(&op.inputs[0]);
                    let byte_off = op.inputs[1].constant_val as u32;
                    let size = op.output.as_ref().map_or(op.inputs[0].size, |vn| vn.size);
                    slice_sym(src, byte_off, size)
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
                if self.hit_table_fetch {
                    return StepResult::Stop;
                }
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
            PcodeOpcode::Branch => {
                if let Some(target_vn) = op.inputs.first() {
                    if target_vn.space_id == RAM_SPACE_ID
                        && !target_vn.is_constant
                        && target_vn.offset != current_block_entry
                    {
                        return StepResult::DirectBranch(target_vn.offset);
                    }
                }
                // Intra-instruction constant p-code branches stay inside the
                // current instruction semantics; keep stepping.
                return StepResult::Continue;
            }
            PcodeOpcode::CBranch => {
                // Opaque/junk diamonds split handlers with conditional jumps
                // whose arms clone the same effect. Follow fallthrough.
                return StepResult::Fallthrough;
            }
            PcodeOpcode::Call | PcodeOpcode::CallInd => {
                if let Some(target_vn) = op.inputs.first() {
                    let target = self.read(target_vn);
                    self.call_targets.push(target);
                }
            }
            PcodeOpcode::BranchInd => {
                self.hit_indirect_branch = true;
                return StepResult::Stop;
            }
            PcodeOpcode::Return => {
                self.returned = true;
                return StepResult::Stop;
            }
            _ => {
                if let Some(out) = &op.output {
                    let value = self.unknown();
                    self.write(out, value);
                }
            }
        }
        StepResult::Continue
    }
}

pub(super) enum StepResult {
    Continue,
    Fallthrough,
    DirectBranch(u64),
    Stop,
}

pub(super) fn lift_at(binary: &LoadedBinary, addr: u64) -> Result<PcodeFunction, String> {
    crate::decode_rust_sleigh_pcode(
        binary,
        &format!("vm_reg_{addr:x}"),
        addr,
        256,
        64,
        false,
        false,
    )
}

fn find_branch_target_in_block(block: &crate::PcodeBasicBlock) -> Option<u64> {
    for op in block.ops.iter().rev() {
        match op.opcode {
            PcodeOpcode::Branch => {
                let target_vn = op.inputs.first()?;
                if target_vn.space_id == RAM_SPACE_ID && !target_vn.is_constant {
                    return Some(target_vn.offset);
                }
                return None;
            }
            PcodeOpcode::BranchInd | PcodeOpcode::Return => return None,
            _ => {}
        }
    }
    None
}

/// Identify shared dispatch-tail entry points structurally by counting how
/// many distinct unique handler entries jump to each target block.
fn discover_shared_tails(binary: &LoadedBinary, unique_entries: &[u64]) -> BTreeSet<u64> {
    let entry_set: BTreeSet<u64> = unique_entries.iter().copied().collect();
    let mut in_degree: HashMap<u64, usize> = HashMap::new();
    for &entry in unique_entries {
        let mut cur = entry;
        let mut visited = HashSet::new();
        for _ in 0..16 {
            if !visited.insert(cur) || !is_executable_addr(binary, cur) {
                break;
            }
            let Ok(pcode) = lift_at(binary, cur) else {
                break;
            };
            let Some(block) = pcode
                .blocks
                .iter()
                .find(|b| b.start_address == cur)
                .or_else(|| pcode.blocks.first())
            else {
                break;
            };
            let Some(target) = find_branch_target_in_block(block) else {
                break;
            };
            if target == cur || !is_executable_addr(binary, target) {
                break;
            }
            if !entry_set.contains(&target) {
                *in_degree.entry(target).or_insert(0) += 1;
            }
            cur = target;
        }
    }
    in_degree
        .into_iter()
        .filter(|(_, count)| *count >= MIN_TAIL_IN_DEGREE)
        .map(|(addr, _)| addr)
        .collect()
}

fn is_mem_from_vsp(sym: &Sym) -> Option<(i64, u32)> {
    match unwrap_ext(sym) {
        Sym::Mem { addr, size } => Some((offset_of_base(addr, Base::Vsp)?, *size)),
        _ => None,
    }
}

fn is_not_of_vsp_mem(sym: &Sym) -> Option<(i64, u32)> {
    match unwrap_ext(sym) {
        Sym::Not(inner) => is_mem_from_vsp(inner),
        _ => None,
    }
}

fn strip_trailing_fetch_writes(writes: &[(i64, u32, Sym)]) -> (Vec<(i64, u32, Sym)>, bool) {
    let mut pushes_flags = false;
    let mut data_writes = Vec::new();
    for (off, size, value) in writes {
        if *size == 8 && matches!(value, Sym::Flags) {
            pushes_flags = true;
            continue;
        }
        data_writes.push((*off, *size, value.clone()));
    }
    // Keep only the last write per distinct offset (e.g. `not [rbp]` followed
    // by `mov [rbp+8], ...` or overwritten stack slots).
    let mut dedup: Vec<(i64, u32, Sym)> = Vec::new();
    for (off, size, value) in data_writes {
        if let Some(pos) = dedup.iter().position(|(o, _, _)| *o == off) {
            dedup[pos] = (off, size, value);
        } else {
            dedup.push((off, size, value));
        }
    }
    (dedup, pushes_flags)
}

fn unwrap_shift_count(sym: &Sym) -> Option<(i64, u32)> {
    let mut cur = unwrap_ext(sym);
    if let Sym::Bin(BinOp::And, a, b) = cur {
        if matches!(b.as_ref(), Sym::Const(7 | 15 | 31 | 63)) {
            cur = unwrap_ext(a);
        } else if matches!(a.as_ref(), Sym::Const(7 | 15 | 31 | 63)) {
            cur = unwrap_ext(b);
        }
    }
    if let Sym::Bin(BinOp::Sub, a, b) = cur
        && matches!(a.as_ref(), Sym::Const(8 | 16 | 32 | 64))
    {
        return unwrap_shift_count(b);
    }
    is_mem_from_vsp(cur)
}

fn classify_binary_expr(value: &Sym, pushes_flags: bool) -> Option<VmRegisterHandlerOp> {
    let inner = unwrap_ext(value);
    match inner {
        Sym::Bin(op, a, b) => {
            let va = is_mem_from_vsp(a);
            let vb = is_mem_from_vsp(b);
            let na = is_not_of_vsp_mem(a);
            let nb = is_not_of_vsp_mem(b);
            let cb = unwrap_shift_count(b);
            let width = va.or(vb).or(na).or(nb).map(|(_, s)| s as u8);
            match op {
                BinOp::Add if va.is_some() && vb.is_some() => Some(VmRegisterHandlerOp::Add {
                    width: width?,
                    pushes_flags,
                }),
                BinOp::Sub if va.is_some() && vb.is_some() => Some(VmRegisterHandlerOp::Sub {
                    width: width?,
                    pushes_flags,
                }),
                BinOp::And if na.is_some() && nb.is_some() => Some(VmRegisterHandlerOp::Nand {
                    width: width?,
                    pushes_flags,
                }),
                BinOp::And if na.is_some() && vb.is_some() => Some(VmRegisterHandlerOp::AndNot {
                    width: width?,
                    pushes_flags,
                }),
                BinOp::And if va.is_some() && nb.is_some() => Some(VmRegisterHandlerOp::AndNot {
                    width: width?,
                    pushes_flags,
                }),
                BinOp::And if va.is_some() && vb.is_some() => Some(VmRegisterHandlerOp::And {
                    width: width?,
                    pushes_flags,
                }),
                BinOp::Or if na.is_some() && nb.is_some() => Some(VmRegisterHandlerOp::Nor {
                    width: width?,
                    pushes_flags,
                }),
                BinOp::Or if va.is_some() && vb.is_some() => Some(VmRegisterHandlerOp::Or {
                    width: width?,
                    pushes_flags,
                }),
                BinOp::Xor if va.is_some() && vb.is_some() => Some(VmRegisterHandlerOp::Xor {
                    width: width?,
                    pushes_flags,
                }),
                BinOp::Shl if va.is_some() && cb.is_some() => Some(VmRegisterHandlerOp::Shl {
                    width: va?.1 as u8,
                    pushes_flags,
                }),
                BinOp::Shr if va.is_some() && cb.is_some() => Some(VmRegisterHandlerOp::Shr {
                    width: va?.1 as u8,
                    pushes_flags,
                }),
                BinOp::Sar if va.is_some() && cb.is_some() => Some(VmRegisterHandlerOp::Sar {
                    width: va?.1 as u8,
                    pushes_flags,
                }),
                BinOp::Or => {
                    // Double-shift shapes: `(dst << c) | (src >> (w - c))` (SHLD)
                    // or `(dst >> c) | (src << (w - c))` (SHRD).
                    let shl = match (unwrap_ext(a), unwrap_ext(b)) {
                        (Sym::Bin(BinOp::Shl, x, xc), Sym::Bin(BinOp::Shr, y, yc)) => {
                            Some((x, xc, y, yc))
                        }
                        (Sym::Bin(BinOp::Shr, y, yc), Sym::Bin(BinOp::Shl, x, xc)) => {
                            Some((x, xc, y, yc))
                        }
                        _ => None,
                    };
                    if let Some((shl_val, shl_cnt, shr_val, _shr_cnt)) = shl
                        && let Some((shl_off, shl_size)) = is_mem_from_vsp(shl_val)
                        && let Some((shr_off, _)) = is_mem_from_vsp(shr_val)
                    {
                        let width = shl_size as u8;
                        let shl_is_direct =
                            !matches!(unwrap_ext(shl_cnt), Sym::Bin(BinOp::Sub, _, _));
                        return Some(
                            if (shl_is_direct && shl_off <= shr_off)
                                || (!shl_is_direct && shl_off > shr_off)
                            {
                                VmRegisterHandlerOp::Shld {
                                    width,
                                    pushes_flags,
                                }
                            } else {
                                VmRegisterHandlerOp::Shrd {
                                    width,
                                    pushes_flags,
                                }
                            },
                        );
                    }
                    None
                }
                _ => None,
            }
        }
        Sym::Not(inner) => match unwrap_ext(inner) {
            Sym::Bin(BinOp::And, a, b)
                if is_mem_from_vsp(a).is_some() && is_mem_from_vsp(b).is_some() =>
            {
                let width = is_mem_from_vsp(a)?.1 as u8;
                Some(VmRegisterHandlerOp::Nand {
                    width,
                    pushes_flags,
                })
            }
            Sym::Bin(BinOp::Or, a, b)
                if is_mem_from_vsp(a).is_some() && is_mem_from_vsp(b).is_some() =>
            {
                let width = is_mem_from_vsp(a)?.1 as u8;
                Some(VmRegisterHandlerOp::Nor {
                    width,
                    pushes_flags,
                })
            }
            _ => None,
        },
        _ => None,
    }
}

fn classify_state(eval: &RegEvaluator<'_>) -> Result<VmRegisterHandlerOp, String> {
    let vsp = eval
        .values
        .get(&eval.vsp_key)
        .cloned()
        .unwrap_or(Sym::Base(Base::Vsp));
    let vip = eval
        .values
        .get(&eval.vip_key)
        .cloned()
        .unwrap_or(Sym::Base(Base::Vip));
    let vsp_delta = offset_of_base(&vsp, Base::Vsp);
    let (data_writes, pushes_flags) = strip_trailing_fetch_writes(&eval.vsp_writes);

    if eval.returned {
        return Ok(VmRegisterHandlerOp::Exit);
    }

    // Call: indirect call to an address popped from the VM stack. The lifter
    // pops exactly that slot, so a handler with another stack effect is not one.
    if vsp_delta == Some(8)
        && !eval.call_targets.is_empty()
        && eval
            .call_targets
            .iter()
            .any(|target| contains_vsp_mem(target))
        && data_writes.is_empty()
        && eval.vreg_writes.is_empty()
        && eval.mem_writes.is_empty()
    {
        return Ok(VmRegisterHandlerOp::Call);
    }

    // PopVsp: `vsp = *(width*)[vsp]`
    if let Some((0, width)) = is_mem_from_vsp(&vsp)
        && data_writes.is_empty()
        && eval.vreg_writes.is_empty()
        && eval.mem_writes.is_empty()
    {
        return Ok(VmRegisterHandlerOp::PopVsp { width: width as u8 });
    }

    // Jump: `vip` replaced by a value loaded from VM stack top.
    if contains_vsp_mem(&vip)
        && data_writes.is_empty()
        && eval.vreg_writes.is_empty()
        && eval.mem_writes.is_empty()
    {
        return Ok(VmRegisterHandlerOp::Jump);
    }

    // LoadFlags: `popfq` restores the full RFLAGS bitset (not just ZF/SF/PF
    // from a stray `test`/`cmp` instruction) from the VM stack top.
    if eval.flags_written_from_vsp.len() >= 6
        && vsp_delta == Some(8)
        && data_writes.is_empty()
        && eval.vreg_writes.is_empty()
        && eval.mem_writes.is_empty()
    {
        return Ok(VmRegisterHandlerOp::LoadFlags);
    }

    // Write: guest memory write where address and value come from `[vsp]`.
    if eval.mem_writes.len() == 1 && data_writes.is_empty() && eval.vreg_writes.is_empty() {
        let write = &eval.mem_writes[0];
        if let Some((0, _)) = is_mem_from_vsp(&write.addr)
            && let Some((val_off, _)) = is_mem_from_vsp(&write.value)
            && val_off > 0
        {
            return Ok(VmRegisterHandlerOp::Write {
                width: write.size as u8,
            });
        }
    }

    // StoreReg: single write into `[vreg + decoded_vip_byte]`.
    if eval.vreg_writes.len() == 1 && data_writes.is_empty() && eval.mem_writes.is_empty() {
        let (idx, size, value) = &eval.vreg_writes[0];
        if contains_vip_mem(idx).is_some()
            && is_mem_from_vsp(value).is_some()
            && let Some(delta) = vsp_delta
            && delta > 0
        {
            return Ok(VmRegisterHandlerOp::StoreReg {
                width: *size as u8,
                pop_width: delta as u8,
                encrypted_index: contains_base(idx, Base::Key),
            });
        }
    }

    if data_writes.len() == 1 && eval.vreg_writes.is_empty() && eval.mem_writes.is_empty() {
        let (w_off, w_size, w_val) = &data_writes[0];

        // Read: `*(width*)[vsp] = *(width*)(*(qword*)[vsp])`.
        if let Sym::Mem { addr, size } = unwrap_ext(w_val)
            && let Some((0, _)) = is_mem_from_vsp(addr)
        {
            return Ok(VmRegisterHandlerOp::Read { width: *size as u8 });
        }

        // PushVsp: push old `vsp` onto the VM stack.
        if offset_of_base(w_val, Base::Vsp) == Some(0) && *w_off < 0 {
            return Ok(VmRegisterHandlerOp::PushVsp {
                width: *w_size as u8,
            });
        }

        // LoadReg: push `*(width*)[vreg + decoded_vip_byte]` onto the VM stack.
        if let Sym::Mem { addr, size } = unwrap_ext(w_val)
            && let Some(idx) = split_vreg_index(addr)
            && contains_vip_mem(idx).is_some()
            && *w_off < 0
        {
            return Ok(VmRegisterHandlerOp::LoadReg {
                width: *size as u8,
                push_width: *w_size as u8,
                encrypted_index: contains_base(idx, Base::Key),
            });
        }

        // PushImm: push operand loaded from `[vip]` onto the VM stack.
        if !contains_vsp_mem(w_val)
            && let Some(op_width) = contains_vip_mem(w_val)
            && *w_off < 0
        {
            return Ok(VmRegisterHandlerOp::PushImm {
                operand_width: op_width as u8,
                push_width: *w_size as u8,
                encrypted: contains_base(w_val, Base::Key),
            });
        }

        // Binary arithmetic / bitwise / shift operations on two VM stack slots.
        if let Some(bin_op) = classify_binary_expr(w_val, pushes_flags) {
            return Ok(bin_op);
        }
    }

    // Double-width multiply/divide (`MUL`/`IMUL`/`DIV`/`IDIV`) write two
    // `width`-byte halves to the VM stack (low/high or quotient/remainder).
    if data_writes.len() == 2 && eval.vreg_writes.is_empty() && eval.mem_writes.is_empty() {
        let mut sorted = data_writes.clone();
        sorted.sort_by_key(|(off, _, _)| *off);
        let (_, hi_size, hi_val) = &sorted[0];
        let (_, lo_size, lo_val) = &sorted[1];
        if hi_size == lo_size {
            let width = *lo_size as u8;
            fn unwrap_any_slice(mut sym: &Sym) -> &Sym {
                loop {
                    match sym {
                        Sym::ZExt(inner, _) | Sym::SExt(inner, _) | Sym::Slice(inner, _, _) => {
                            sym = inner;
                        }
                        other => return other,
                    }
                }
            }
            let classify_mul_pair = |sym: &Sym| -> Option<bool> {
                let Sym::Bin(BinOp::Mul, a, b) = unwrap_any_slice(sym) else {
                    return None;
                };
                let is_sext =
                    matches!(a.as_ref(), Sym::SExt(_, _)) || matches!(b.as_ref(), Sym::SExt(_, _));
                let is_zext =
                    matches!(a.as_ref(), Sym::ZExt(_, _)) || matches!(b.as_ref(), Sym::ZExt(_, _));
                if contains_vsp_mem(a) && contains_vsp_mem(b) && (is_sext || is_zext) {
                    Some(is_sext)
                } else {
                    None
                }
            };
            if let Some(signed) = classify_mul_pair(hi_val)
                && (classify_mul_pair(lo_val) == Some(signed)
                    || matches!(unwrap_ext(lo_val), Sym::Bin(BinOp::Mul, a, b) if contains_vsp_mem(a) && contains_vsp_mem(b)))
            {
                return Ok(if signed {
                    VmRegisterHandlerOp::Imul {
                        width,
                        pushes_flags,
                    }
                } else {
                    VmRegisterHandlerOp::Mul {
                        width,
                        pushes_flags,
                    }
                });
            }
            let has_op = |sym: &Sym, expected: BinOp| match unwrap_ext(sym) {
                Sym::Bin(op, a, b) => *op == expected && contains_vsp_mem(a) && contains_vsp_mem(b),
                _ => false,
            };
            if (has_op(hi_val, BinOp::Rem) && has_op(lo_val, BinOp::Div))
                || (has_op(lo_val, BinOp::Rem) && has_op(hi_val, BinOp::Div))
            {
                return Ok(VmRegisterHandlerOp::Div {
                    width,
                    pushes_flags,
                });
            }
            if (has_op(hi_val, BinOp::SRem) && has_op(lo_val, BinOp::SDiv))
                || (has_op(lo_val, BinOp::SRem) && has_op(hi_val, BinOp::SDiv))
            {
                return Ok(VmRegisterHandlerOp::Idiv {
                    width,
                    pushes_flags,
                });
            }
        }
    }

    // In-place `not [vsp]; ...` followed by `and/or` where the `not` was the
    // only non-flags write seen before the next op, or two writes (result + flags).
    if data_writes.len() >= 2 && eval.vreg_writes.is_empty() && eval.mem_writes.is_empty() {
        for (_, _, w_val) in data_writes.iter().rev() {
            if let Some(bin_op) = classify_binary_expr(w_val, pushes_flags) {
                return Ok(bin_op);
            }
        }
    }

    Err(format!(
        "unmatched register-VM handler: vsp={} vip={} vsp_writes={} vreg_writes={} mem_writes={} flags={pushes_flags}",
        capped_debug(&vsp),
        capped_debug(&vip),
        capped_debug(&data_writes),
        capped_debug(&eval.vreg_writes),
        capped_debug(&eval.mem_writes)
    ))
}

fn analyze_one_handler(
    binary: &LoadedBinary,
    index: &RegMapIndex,
    registers: &VmRegisterLayout,
    entry: u64,
    shared_tails: &BTreeSet<u64>,
    max_blocks: usize,
) -> VmRegisterHandlerSemantics {
    let Some(mut eval) = RegEvaluator::new(index, registers) else {
        return VmRegisterHandlerSemantics {
            entry,
            op: None,
            operand_transform: None,
            jump_semantics: None,
            exit_registers: Vec::new(),
            return_offset: None,
            reason: Some(format!(
                "missing required registers ({}, {}, {}) in language register map",
                registers.vsp, registers.vip, registers.vreg
            )),
            blocks_traced: 0,
            ops_inspected: 0,
            hit_dispatch_tail: false,
        };
    };

    let mut cur_addr = entry;
    let mut visited = HashSet::new();
    let mut blocks_traced = 0usize;
    let mut ops_inspected = 0usize;
    let mut hit_dispatch_tail = false;

    'trace: while blocks_traced < max_blocks {
        if !visited.insert(cur_addr) {
            break;
        }
        if cur_addr != entry && shared_tails.contains(&cur_addr) {
            hit_dispatch_tail = true;
            break;
        }
        let pcode = match lift_at(binary, cur_addr) {
            Ok(pcode) => pcode,
            Err(reason) => {
                return VmRegisterHandlerSemantics {
                    entry,
                    op: None,
                    operand_transform: None,
                    jump_semantics: None,
                    exit_registers: Vec::new(),
                    return_offset: None,
                    reason: Some(format!("lift failed at {cur_addr:#x}: {reason}")),
                    blocks_traced,
                    ops_inspected,
                    hit_dispatch_tail,
                };
            }
        };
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
            if block.start_address != entry && shared_tails.contains(&block.start_address) {
                hit_dispatch_tail = true;
                break 'trace;
            }
            blocks_traced += 1;
            if blocks_traced > max_blocks {
                break 'trace;
            }
            let mut cbranch_target = None;
            for op in &block.ops {
                ops_inspected += 1;
                if ops_inspected > MAX_TRACE_OPS {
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
                        if target != entry && shared_tails.contains(&target) {
                            hit_dispatch_tail = true;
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
                    StepResult::Stop => {
                        if eval.hit_table_fetch || eval.hit_indirect_branch {
                            hit_dispatch_tail = true;
                        }
                        break 'trace;
                    }
                }
            }
            if jumped_external {
                continue 'trace;
            }
            // Pick fallthrough successor if one exists.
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

    match classify_state(&eval) {
        Ok(op) => {
            let operand_transform = extract_operand_transform(&eval, op);
            let jump_semantics = if op == VmRegisterHandlerOp::Jump {
                extract_jump_semantics(&eval)
            } else {
                None
            };
            let exit_registers = if op == VmRegisterHandlerOp::Exit {
                extract_exit_registers(&eval)
            } else {
                Vec::new()
            };
            let return_offset = (op == VmRegisterHandlerOp::Exit)
                .then(|| extract_return_offset(&eval))
                .flatten();
            VmRegisterHandlerSemantics {
                entry,
                op: Some(op),
                operand_transform,
                jump_semantics,
                exit_registers,
                return_offset,
                reason: None,
                blocks_traced,
                ops_inspected,
                hit_dispatch_tail,
            }
        }
        Err(reason) => VmRegisterHandlerSemantics {
            entry,
            op: None,
            operand_transform: None,
            jump_semantics: None,
            exit_registers: Vec::new(),
            return_offset: None,
            reason: Some(reason),
            blocks_traced,
            ops_inspected,
            hit_dispatch_tail,
        },
    }
}

fn extract_return_offset(eval: &RegEvaluator<'_>) -> Option<i64> {
    eval.index.parent_names.iter().find_map(|(key, name)| {
        if !matches!(name.as_str(), "RIP" | "EIP") {
            return None;
        }
        let (offset, size) = is_mem_from_vsp(eval.values.get(key)?)?;
        (offset >= 0 && matches!(size, 4 | 8)).then_some(offset)
    })
}

fn extract_exit_registers(eval: &RegEvaluator<'_>) -> Vec<VmExitRegSlot> {
    let mut slots = Vec::new();
    for (&(space_id, offset), name) in &eval.index.parent_names {
        // `ret` pops the return address into the instruction pointer; exclude it
        // from the restored general-purpose register list.
        if matches!(name.as_str(), "RIP" | "EIP") {
            continue;
        }
        let Some(val) = eval.values.get(&(space_id, offset)) else {
            continue;
        };
        if let Some((stack_offset, size)) = is_mem_from_vsp(val)
            && stack_offset >= 0
            && (1..=8).contains(&size)
        {
            slots.push(VmExitRegSlot {
                register: name.clone(),
                space_id,
                offset,
                size: size as u8,
                stack_offset,
            });
        }
    }
    slots.sort_by(|a, b| {
        a.stack_offset
            .cmp(&b.stack_offset)
            .then_with(|| a.register.cmp(&b.register))
    });
    slots
}

fn extract_jump_semantics(eval: &RegEvaluator<'_>) -> Option<VmJumpSemantics> {
    let vip = eval.values.get(&eval.vip_key)?;
    let (vip_base, target_sym) = match unwrap_ext(vip) {
        Sym::Off(inner, delta) => (*delta as u64, inner.as_ref()),
        Sym::Bin(BinOp::Add, a, b) => {
            if let Sym::Const(c) = a.as_ref() {
                (*c, b.as_ref())
            } else if let Sym::Const(c) = b.as_ref() {
                (*c, a.as_ref())
            } else {
                // Handle `((base + reloc_mem) + target)` or `(base + target) + reloc_mem`.
                let mut base = 0u64;
                let mut found_target = None;
                let mut stack = vec![a.as_ref(), b.as_ref()];
                while let Some(node) = stack.pop() {
                    match unwrap_ext(node) {
                        Sym::Const(c) => base = base.wrapping_add(*c),
                        Sym::Bin(BinOp::Add, x, y) => {
                            stack.push(x.as_ref());
                            stack.push(y.as_ref());
                        }
                        Sym::Off(x, d) => {
                            base = base.wrapping_add(*d as u64);
                            stack.push(x.as_ref());
                        }
                        Sym::Mem { addr, size } if offset_of_base(addr, Base::Vsp) == Some(0) => {
                            if *size == 4 || *size == 8 {
                                found_target = Some(node);
                            }
                        }
                        _ => {}
                    }
                }
                (base, found_target?)
            }
        }
        other => (0, other),
    };
    let (0, width) = is_mem_from_vsp(target_sym)? else {
        return None;
    };
    let vsp_delta = eval
        .values
        .get(&eval.vsp_key)
        .and_then(|vsp| offset_of_base(vsp, Base::Vsp));
    let resets_key_to_vip = eval.key_slot.is_some_and(|slot| {
        eval.values.get(&slot).is_some_and(|key_val| {
            key_val == vip
                || contains_vsp_mem(key_val)
                    && matches!(
                        unwrap_ext(key_val),
                        Sym::Bin(BinOp::Add, _, _) | Sym::Off(_, _) | Sym::Mem { .. }
                    )
        })
    });
    Some(VmJumpSemantics {
        vip_base,
        target_width: width as u8,
        resets_key_to_vip,
        vsp_delta,
    })
}

fn extract_operand_transform(
    eval: &RegEvaluator<'_>,
    op: VmRegisterHandlerOp,
) -> Option<super::bytecode::VmOperandTransform> {
    let (value_sym, operand_width) = match op {
        VmRegisterHandlerOp::PushImm { operand_width, .. } => {
            let (data_writes, _) = strip_trailing_fetch_writes(&eval.vsp_writes);
            let (_, _, val) = data_writes.first()?;
            (val.clone(), operand_width)
        }
        VmRegisterHandlerOp::LoadReg { .. } => {
            let (data_writes, _) = strip_trailing_fetch_writes(&eval.vsp_writes);
            let (_, _, val) = data_writes.first()?;
            let Sym::Mem { addr, .. } = unwrap_ext(val) else {
                return None;
            };
            (split_vreg_index(addr)?.clone(), 1u8)
        }
        VmRegisterHandlerOp::StoreReg { .. } => {
            let (idx, _, _) = eval.vreg_writes.first()?;
            (idx.clone(), 1u8)
        }
        _ => return None,
    };
    let (value_expr, vip_off, inferred_width) =
        super::bytecode::compile_sym_expr(&value_sym, None, operand_width).ok()?;
    let byte_offset = vip_off?;
    let vip = eval
        .values
        .get(&eval.vip_key)
        .cloned()
        .unwrap_or(Sym::Base(Base::Vip));
    let vip_delta = offset_of_base(&vip, Base::Vip)?;
    let (key_update_expr, key_write_width) = if let Some(slot) = eval.key_slot {
        let key_sym = eval
            .values
            .get(&slot)
            .cloned()
            .unwrap_or(Sym::Base(Base::Key));
        let (expr, _, _) =
            super::bytecode::compile_sym_expr(&key_sym, Some(byte_offset), inferred_width).ok()?;
        let w = eval.key_write_width.unwrap_or(8);
        (expr, w)
    } else {
        (super::bytecode::VmExpr::Key, 8)
    };
    Some(super::bytecode::VmOperandTransform {
        operand_width: inferred_width,
        byte_offset,
        vip_delta,
        value_expr,
        key_update_expr,
        key_write_width,
    })
}

/// Analyze all unique handler entries in `layout` under a register-mapped
/// stack-VM convention. Unlike [`super::analyze_vm_handlers`], this traces
/// direct-jump chains, tracks partial registers and native-stack forwarding
/// (`push`/`pop`/`pushfq`), stops at structurally discovered shared dispatch
/// tails or table fetches, and keeps unresolved handlers explicitly typed.
pub fn analyze_register_vm_handlers(
    binary: &LoadedBinary,
    layout: &VmHandlerLayout,
    registers: &VmRegisterLayout,
    max_blocks: usize,
) -> Result<VmRegisterAnalysis, VmDevirtError> {
    let Some(load_spec) = binary.load_spec() else {
        return Err(VmDevirtError::Unsupported(
            "handler analysis requires a load spec".to_string(),
        ));
    };
    let register_map = fission_sleigh::runtime::try_register_map_for_load_spec(load_spec)
        .map_err(|e| VmDevirtError::Unsupported(format!("register map: {e}")))?
        .ok_or_else(|| {
            VmDevirtError::Unsupported("language has no compiled register map".to_string())
        })?;
    let index = RegMapIndex::from_map(&register_map);
    let unique_entries: Vec<u64> = {
        let mut set = BTreeSet::new();
        for &entry in &layout.handler_entries {
            set.insert(entry);
        }
        set.into_iter().collect()
    };
    let shared_tails = discover_shared_tails(binary, &unique_entries);
    let max_blocks = max_blocks.clamp(1, MAX_TRACE_BLOCKS);

    let mut unique_handlers = Vec::with_capacity(unique_entries.len());
    let mut classified_count = 0usize;
    let mut unresolved_count = 0usize;
    for entry in unique_entries {
        let semantics =
            analyze_one_handler(binary, &index, registers, entry, &shared_tails, max_blocks);
        if semantics.op.is_some() {
            classified_count += 1;
        } else {
            unresolved_count += 1;
        }
        unique_handlers.push(semantics);
    }
    let limitations = vec![
        "register mapping (VSP/VIP/VREG/key/table_base) is caller-supplied; per-VM register permutations are not yet inferred automatically".to_string(),
        "conditional branches inside a handler follow the fallthrough arm only; non-diamond branches are not path-split".to_string(),
        "unresolved handler stubs are kept explicitly with their symbolic residue instead of guessing".to_string(),
    ];
    Ok(VmRegisterAnalysis {
        layout: layout.clone(),
        registers: registers.clone(),
        unique_handlers,
        classified_count,
        unresolved_count,
        shared_tails: shared_tails.into_iter().collect(),
        limitations,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn index() -> RegMapIndex {
        let map: HashMap<String, (u64, u64, u32)> = [
            ("RAX", 0),
            ("RBX", 24),
            ("RSP", 32),
            ("RBP", 40),
            ("RSI", 48),
            ("RDI", 56),
            ("R12", 96),
        ]
        .into_iter()
        .map(|(name, offset)| (name.to_string(), (4, offset, 8)))
        .collect();
        RegMapIndex::from_map(&map)
    }

    fn nodes(sym: &Sym) -> usize {
        1 + match sym {
            Sym::Const(_) | Sym::Base(_) | Sym::Flags | Sym::Unknown(_) => 0,
            Sym::Off(a, _)
            | Sym::Not(a)
            | Sym::Neg(a)
            | Sym::ZExt(a, _)
            | Sym::SExt(a, _)
            | Sym::Slice(a, _, _)
            | Sym::Mem { addr: a, .. } => nodes(a),
            Sym::Bin(_, a, b) => nodes(a) + nodes(b),
        }
    }

    #[test]
    fn a_doubling_chain_stays_within_the_value_budget() {
        let index = index();
        let mut eval = RegEvaluator::new(&index, &VmRegisterLayout::default()).expect("eval");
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
        for _ in 0..16 {
            eval.step(&add, 0);
        }
        let size = nodes(&eval.read(&rax));
        assert!(size <= 1024, "value grew to {size} nodes");
    }

    #[test]
    fn a_stack_access_at_the_edge_of_the_offset_range_does_not_overflow() {
        let index = index();
        let mut eval = RegEvaluator::new(&index, &VmRegisterLayout::default()).expect("eval");
        // `movabs rax, 0x7fff_ffff_ffff_fffd; add rax, rbp; mov [rax], ecx`
        let edge = off(Sym::Base(Base::Vsp), i64::MAX - 2);
        eval.store(edge.clone(), 4, Sym::Const(1));
        let loaded = eval.load(edge, 8);
        assert!(matches!(loaded, Sym::Mem { .. }), "{loaded:?}");
    }
}
