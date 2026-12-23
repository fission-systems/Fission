//! Register-base handler-table discovery for x86-64 VMs whose dispatcher loads
//! an entry with `[base + index*8]` and optionally transforms it before an
//! indirect branch.
//!
//! The base register is traced to a static definition (RIP-relative `lea`,
//! immediate `mov`, or a RIP-relative pointer load). The calc-jmp p-code after
//! the fetch is symbolically evaluated over a table-frame placeholder so table
//! encodings such as byte-swap, rotate, or subtract decode before entries are
//! checked for executable targets. No protector family, register, or table
//! address is hardcoded.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::{PcodeOp, PcodeOpcode, Varnode};
use fission_loader::loader::LoadedBinary;

use super::{VmDevirtConfig, VmDevirtError, VmHandlerLayout};

const MAX_TRANSFORM_BLOCKS: usize = 16;
const MAX_TRANSFORM_OPS: usize = 4096;
const MAX_TABLE_CANDIDATES: usize = 256;
// Discovery reads untrusted images. Section headers may overlap or repeat one
// file range, so the input size does not bound these scans on its own.
/// Executable bytes one scan pass reads, over all sections together.
const MAX_SCAN_BYTES: usize = 64 << 20;
const MAX_FETCH_SITES: usize = 65_536;
/// Definitions kept per base register; only the first `MAX_TABLE_CANDIDATES`
/// readable ones are ever tried.
const MAX_BASE_DEFINITIONS: usize = 4096;
/// `mov r64, [rip + disp32]` pointer reads one definition scan performs.
const MAX_POINTER_LOADS: usize = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum FetchKind {
    /// `mov r64, [base + index*8]`; the loaded entry is transformed before a
    /// later indirect branch.
    MoveFetch,
    /// `jmp qword ptr [base + index*8]`; entries are jumped to directly.
    JumpFetch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct FetchSite {
    address: u64,
    base_reg: u8,
    index_reg: u8,
    kind: FetchKind,
}

fn reg_name(reg: u8) -> Option<&'static str> {
    Some(match reg {
        0 => "RAX",
        1 => "RCX",
        2 => "RDX",
        3 => "RBX",
        4 => "RSP",
        5 => "RBP",
        6 => "RSI",
        7 => "RDI",
        8 => "R8",
        9 => "R9",
        10 => "R10",
        11 => "R11",
        12 => "R12",
        13 => "R13",
        14 => "R14",
        15 => "R15",
        _ => return None,
    })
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

fn executable_sections(binary: &LoadedBinary) -> Vec<(u64, &[u8])> {
    let data = binary.data.as_slice();
    let mut sections = Vec::new();
    for section in &binary.sections {
        if !section.is_executable || section.file_size == 0 {
            continue;
        }
        let Ok(start) = usize::try_from(section.file_offset) else {
            continue;
        };
        if start >= data.len() {
            continue;
        }
        let len = usize::try_from(section.file_size)
            .unwrap_or(usize::MAX)
            .min(data.len() - start);
        if len == 0 {
            continue;
        }
        sections.push((section.virtual_address, &data[start..start + len]));
    }
    sections.sort_by_key(|(address, _)| *address);
    let mut remaining = MAX_SCAN_BYTES;
    for (_, code) in &mut sections {
        *code = &code[..code.len().min(remaining)];
        remaining -= code.len();
    }
    sections
}

fn scan_fetch_sites(binary: &LoadedBinary) -> Vec<FetchSite> {
    let mut sites = Vec::new();
    for (base_va, code) in executable_sections(binary) {
        let mut i = 0usize;
        while i + 3 < code.len() && sites.len() < MAX_FETCH_SITES {
            let rex = code[i];
            // MOV r64, [base + index*8]: REX.W + 8B /r, mod=00 rm=SIB, scale=8.
            if (0x48..=0x4f).contains(&rex)
                && rex & 0x08 != 0
                && code[i + 1] == 0x8b
                && code[i + 2] >> 6 == 0
                && code[i + 2] & 7 == 4
            {
                let sib = code[i + 3];
                let scale = sib >> 6;
                let index_low = (sib >> 3) & 7;
                let base_low = sib & 7;
                let index_present = index_low != 4 || rex & 0x02 != 0;
                let base_present = base_low != 5 && (base_low != 4 || rex & 0x01 != 0);
                if scale == 3 && index_present && base_present {
                    let base_reg = base_low | ((rex & 1) << 3);
                    let index_reg = index_low | (((rex >> 1) & 1) << 3);
                    sites.push(FetchSite {
                        address: base_va.wrapping_add(i as u64),
                        base_reg,
                        index_reg,
                        kind: FetchKind::MoveFetch,
                    });
                    i += 4;
                    continue;
                }
            }
            // JMP qword ptr [base + index*8]: FF /4, mod=00 rm=SIB, scale=8.
            if code[i] == 0xff && i + 2 < code.len() {
                let modrm = code[i + 1];
                if modrm >> 6 == 0 && (modrm >> 3) & 7 == 4 && modrm & 7 == 4 {
                    let sib = code[i + 2];
                    let scale = sib >> 6;
                    let index_low = (sib >> 3) & 7;
                    let base_low = sib & 7;
                    let rex = if i > 0 && (0x40..=0x4f).contains(&code[i - 1]) {
                        code[i - 1]
                    } else {
                        0
                    };
                    let index_present = index_low != 4 || rex & 0x02 != 0;
                    let base_present = base_low != 5 && (base_low != 4 || rex & 0x01 != 0);
                    if scale == 3 && index_present && base_present {
                        let address = if rex != 0 {
                            base_va.wrapping_add((i - 1) as u64)
                        } else {
                            base_va.wrapping_add(i as u64)
                        };
                        let base_reg = base_low | ((rex & 1) << 3);
                        let index_reg = index_low | (((rex >> 1) & 1) << 3);
                        sites.push(FetchSite {
                            address,
                            base_reg,
                            index_reg,
                            kind: FetchKind::JumpFetch,
                        });
                        i += 3;
                        continue;
                    }
                }
            }
            i += 1;
        }
    }
    sites.sort();
    sites.dedup();
    sites
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct BaseDefinition {
    site: u64,
    target: u64,
}

fn scan_base_definitions(binary: &LoadedBinary) -> BTreeMap<u8, Vec<BaseDefinition>> {
    let mut out: BTreeMap<u8, Vec<BaseDefinition>> = BTreeMap::new();
    let mut pointer_loads = 0usize;
    let mut push = |reg: u8, site: u64, target: u64| {
        let definitions = out.entry(reg).or_default();
        if definitions.len() < MAX_BASE_DEFINITIONS {
            definitions.push(BaseDefinition { site, target });
        }
    };
    for (base_va, code) in executable_sections(binary) {
        let mut i = 0usize;
        while i + 1 < code.len() {
            let rex = code[i];
            if (0x48..=0x4f).contains(&rex) && rex & 0x08 != 0 {
                let rex_r = (rex >> 2) & 1;
                let rex_b = rex & 1;
                // lea r64, [rip + disp32]
                if code[i + 1] == 0x8d && i + 6 < code.len() {
                    let modrm = code[i + 2];
                    if modrm >> 6 == 0 && modrm & 7 == 5 {
                        let disp = i32::from_le_bytes([
                            code[i + 3],
                            code[i + 4],
                            code[i + 5],
                            code[i + 6],
                        ]);
                        let site = base_va.wrapping_add(i as u64);
                        let next = site.wrapping_add(7);
                        let target = next.wrapping_add(disp as i64 as u64);
                        let reg = ((modrm >> 3) & 7) | (rex_r << 3);
                        push(reg, site, target);
                        i += 7;
                        continue;
                    }
                }
                // mov r64, [rip + disp32] (global pointer load)
                if code[i + 1] == 0x8b && i + 6 < code.len() {
                    let modrm = code[i + 2];
                    if modrm >> 6 == 0 && modrm & 7 == 5 {
                        let disp = i32::from_le_bytes([
                            code[i + 3],
                            code[i + 4],
                            code[i + 5],
                            code[i + 6],
                        ]);
                        let site = base_va.wrapping_add(i as u64);
                        let next = site.wrapping_add(7);
                        let address = next.wrapping_add(disp as i64 as u64);
                        if pointer_loads < MAX_POINTER_LOADS {
                            pointer_loads += 1;
                            if let Some(pointer) = super::read_pointer_le(binary, address, 8) {
                                let reg = ((modrm >> 3) & 7) | (rex_r << 3);
                                push(reg, site, pointer);
                            }
                        }
                        i += 7;
                        continue;
                    }
                }
                // mov r64, imm64
                if (0xb8..=0xbf).contains(&code[i + 1]) && i + 10 <= code.len() {
                    let reg = (code[i + 1] - 0xb8) | (rex_b << 3);
                    let mut raw = [0u8; 8];
                    raw.copy_from_slice(&code[i + 2..i + 10]);
                    let value = u64::from_le_bytes(raw);
                    push(reg, base_va.wrapping_add(i as u64), value);
                    i += 10;
                    continue;
                }
            }
            i += 1;
        }
    }
    for definitions in out.values_mut() {
        definitions.retain(|definition| binary.view_bytes_exact(definition.target, 8).is_some());
        definitions.sort();
        definitions.dedup_by_key(|definition| definition.target);
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum BinKind {
    Add,
    Sub,
    Xor,
    And,
    Or,
    Mul,
    Left,
    Right,
    SRight,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Expr {
    Unknown(u64, u64),
    Const(u64),
    Entry,
    Bin(BinKind, u64, u64),
    Not(u64),
    Neg(u64),
}

#[derive(Default)]
struct ExprArena {
    nodes: Vec<Expr>,
    intern: HashMap<Expr, u64>,
}

impl ExprArena {
    fn add(&mut self, expr: Expr) -> u64 {
        if let Some(id) = self.intern.get(&expr) {
            return *id;
        }
        let id = self.nodes.len() as u64;
        self.nodes.push(expr.clone());
        self.intern.insert(expr, id);
        id
    }

    fn constant(&mut self, value: u64) -> u64 {
        self.add(Expr::Const(value))
    }

    fn unknown(&mut self, space: u64, offset: u64) -> u64 {
        self.add(Expr::Unknown(space, offset))
    }

    fn entry(&mut self) -> u64 {
        self.add(Expr::Entry)
    }

    fn bin(&mut self, kind: BinKind, lhs: u64, rhs: u64) -> u64 {
        self.add(Expr::Bin(kind, lhs, rhs))
    }

    fn contains_const(&self, id: u64, expected: u64) -> bool {
        self.contains(id, &|expr| matches!(expr, Expr::Const(v) if *v == expected))
    }

    fn contains_entry(&self, id: u64) -> bool {
        self.contains(id, &|expr| matches!(expr, Expr::Entry))
    }

    fn contains(&self, id: u64, predicate: &dyn Fn(&Expr) -> bool) -> bool {
        let mut seen = HashSet::new();
        let mut stack = vec![id];
        while let Some(node) = stack.pop() {
            if !seen.insert(node) {
                continue;
            }
            let Some(expr) = self.nodes.get(node as usize) else {
                continue;
            };
            if predicate(expr) {
                return true;
            }
            match expr {
                Expr::Bin(_, lhs, rhs) => {
                    stack.push(*lhs);
                    stack.push(*rhs);
                }
                Expr::Not(inner) | Expr::Neg(inner) => stack.push(*inner),
                _ => {}
            }
        }
        false
    }

    fn unknown_leaves(&self, id: u64) -> usize {
        let mut seen = HashSet::new();
        let mut stack = vec![id];
        let mut leaves = HashSet::new();
        while let Some(node) = stack.pop() {
            if !seen.insert(node) {
                continue;
            }
            let Some(expr) = self.nodes.get(node as usize) else {
                continue;
            };
            match expr {
                Expr::Unknown(space, offset) => {
                    leaves.insert((*space, *offset));
                }
                Expr::Bin(_, lhs, rhs) => {
                    stack.push(*lhs);
                    stack.push(*rhs);
                }
                Expr::Not(inner) | Expr::Neg(inner) => stack.push(*inner),
                _ => {}
            }
        }
        leaves.len()
    }

    /// Evaluate `id` with `entry` as the loaded table entry. Children are
    /// interned before their parents, so one pass in id order evaluates every
    /// shared node once; a recursive walk revisits them and takes exponential
    /// time on an `add rax, rax` chain.
    fn eval(&self, id: u64, entry: u64) -> Option<u64> {
        let root = usize::try_from(id).ok()?;
        let mut values: Vec<u64> = Vec::with_capacity(root.min(self.nodes.len()) + 1);
        for expr in self.nodes.get(..=root)? {
            let value = |child: u64| values.get(usize::try_from(child).ok()?).copied();
            let result = match expr {
                Expr::Unknown(_, _) => 0,
                Expr::Const(constant) => *constant,
                Expr::Entry => entry,
                Expr::Not(inner) => !value(*inner)?,
                Expr::Neg(inner) => value(*inner)?.wrapping_neg(),
                Expr::Bin(kind, lhs, rhs) => {
                    let a = value(*lhs)?;
                    let b = value(*rhs)?;
                    match kind {
                        BinKind::Add => a.wrapping_add(b),
                        BinKind::Sub => a.wrapping_sub(b),
                        BinKind::Xor => a ^ b,
                        BinKind::And => a & b,
                        BinKind::Or => a | b,
                        BinKind::Mul => a.wrapping_mul(b),
                        BinKind::Left => a.wrapping_shl((b & 63) as u32),
                        BinKind::Right => a.wrapping_shr((b & 63) as u32),
                        BinKind::SRight => ((a as i64).wrapping_shr((b & 63) as u32)) as u64,
                    }
                }
            };
            values.push(result);
        }
        values.pop()
    }
}

struct Transform {
    arena: ExprArena,
    root: u64,
}

impl Transform {
    fn apply(&self, entry: u64) -> Option<u64> {
        self.arena.eval(self.root, entry)
    }
}

enum StepOutcome {
    Continue,
    DirectBranch(u64),
    IndirectBranch(u64),
}

struct CalcJmpState {
    arena: ExprArena,
    values: HashMap<(u64, u64), u64>,
    table_address: u64,
}

impl CalcJmpState {
    fn new(base_key: (u64, u64), table_address: u64) -> Self {
        let mut arena = ExprArena::default();
        let base = arena.constant(table_address);
        let mut values = HashMap::new();
        values.insert(base_key, base);
        Self {
            arena,
            values,
            table_address,
        }
    }

    fn read(&mut self, vn: &Varnode) -> u64 {
        if vn.is_constant {
            let value = (vn.constant_val as u64) & mask_for_size(vn.size);
            return self.arena.constant(value);
        }
        let key = (vn.space_id, vn.offset);
        if let Some(value) = self.values.get(&key) {
            return *value;
        }
        let value = self.arena.unknown(key.0, key.1);
        self.values.insert(key, value);
        value
    }

    fn write(&mut self, vn: &Varnode, value: u64) {
        if !vn.is_constant {
            self.values.insert((vn.space_id, vn.offset), value);
        }
    }

    fn step(&mut self, op: &PcodeOp) -> Result<StepOutcome, String> {
        match op.opcode {
            PcodeOpcode::Copy
            | PcodeOpcode::Cast
            | PcodeOpcode::IntZExt
            | PcodeOpcode::IntSExt
            | PcodeOpcode::SubPiece => {
                let value = op
                    .inputs
                    .first()
                    .map(|vn| self.read(vn))
                    .unwrap_or_else(|| self.arena.unknown(0, 0));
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
            | PcodeOpcode::IntLeft
            | PcodeOpcode::IntRight
            | PcodeOpcode::IntSRight => {
                let value = if op.inputs.len() >= 2 {
                    let a = self.read(&op.inputs[0]);
                    let b = self.read(&op.inputs[1]);
                    let kind = match op.opcode {
                        PcodeOpcode::IntAdd => BinKind::Add,
                        PcodeOpcode::IntSub => BinKind::Sub,
                        PcodeOpcode::IntXor => BinKind::Xor,
                        PcodeOpcode::IntAnd => BinKind::And,
                        PcodeOpcode::IntOr => BinKind::Or,
                        PcodeOpcode::IntMult => BinKind::Mul,
                        PcodeOpcode::IntLeft => BinKind::Left,
                        PcodeOpcode::IntRight => BinKind::Right,
                        PcodeOpcode::IntSRight => BinKind::SRight,
                        _ => unreachable!(),
                    };
                    self.arena.bin(kind, a, b)
                } else {
                    self.arena.unknown(0, 0)
                };
                if let Some(out) = &op.output {
                    self.write(out, value);
                }
            }
            PcodeOpcode::Int2Comp => {
                let value = op
                    .inputs
                    .first()
                    .map(|vn| {
                        let inner = self.read(vn);
                        self.arena.add(Expr::Neg(inner))
                    })
                    .unwrap_or_else(|| self.arena.unknown(0, 0));
                if let Some(out) = &op.output {
                    self.write(out, value);
                }
            }
            PcodeOpcode::IntNegate => {
                let value = op
                    .inputs
                    .first()
                    .map(|vn| {
                        let inner = self.read(vn);
                        self.arena.add(Expr::Not(inner))
                    })
                    .unwrap_or_else(|| self.arena.unknown(0, 0));
                if let Some(out) = &op.output {
                    self.write(out, value);
                }
            }
            PcodeOpcode::Load => {
                let value = if op.inputs.len() >= 2 {
                    let address = self.read(&op.inputs[1]);
                    if self.arena.contains_const(address, self.table_address) {
                        self.arena.entry()
                    } else {
                        self.arena.unknown(0, 0)
                    }
                } else {
                    self.arena.unknown(0, 0)
                };
                if let Some(out) = &op.output {
                    self.write(out, value);
                }
            }
            PcodeOpcode::Branch => {
                let Some(input) = op.inputs.first() else {
                    return Err("calc-jmp direct branch has no target".to_string());
                };
                let target = if input.is_constant {
                    input.constant_val as u64
                } else {
                    input.offset
                };
                return Ok(StepOutcome::DirectBranch(target));
            }
            PcodeOpcode::BranchInd => {
                let target = op
                    .inputs
                    .first()
                    .map(|vn| self.read(vn))
                    .unwrap_or_else(|| self.arena.unknown(0, 0));
                if !self.arena.contains_entry(target) {
                    return Err(
                        "calc-jmp indirect branch does not target a table entry".to_string()
                    );
                }
                return Ok(StepOutcome::IndirectBranch(target));
            }
            PcodeOpcode::Return
            | PcodeOpcode::Call
            | PcodeOpcode::CallInd
            | PcodeOpcode::CallOther => {
                return Err("calc-jmp control flow ended before an indirect branch".to_string());
            }
            _ => {
                if let Some(out) = &op.output {
                    let value = self.arena.unknown(0, 0);
                    self.write(out, value);
                }
            }
        }
        Ok(StepOutcome::Continue)
    }
}

fn register_key(register_map: &HashMap<String, (u64, u64, u32)>, name: &str) -> Option<(u64, u64)> {
    register_map
        .iter()
        .find(|(known, _)| known.eq_ignore_ascii_case(name))
        .map(|(_, (space, offset, _))| (*space, *offset))
}

fn extract_transform(
    binary: &LoadedBinary,
    register_map: &HashMap<String, (u64, u64, u32)>,
    site: FetchSite,
    table_address: u64,
) -> Result<Transform, String> {
    let base_name = reg_name(site.base_reg).ok_or_else(|| "unknown base register".to_string())?;
    let base_key = register_key(register_map, base_name)
        .ok_or_else(|| format!("base register {base_name} missing from register map"))?;
    let mut state = CalcJmpState::new(base_key, table_address);
    let mut block_address = site.address;
    let mut visited = HashSet::new();
    for _ in 0..MAX_TRANSFORM_BLOCKS {
        if !visited.insert(block_address) {
            return Err("calc-jmp block chain loops".to_string());
        }
        let pcode = crate::decode_rust_sleigh_pcode(
            binary,
            &format!("vm_calc_jmp_{block_address:x}"),
            block_address,
            256,
            96,
            false,
            false,
        )
        .map_err(|reason| format!("calc-jmp lift failed at {block_address:#x}: {reason}"))?;
        if pcode.blocks.is_empty() {
            return Err("calc-jmp block has no p-code".to_string());
        }
        let mut ops_seen = 0usize;
        let mut next = None;
        'blocks: for block in &pcode.blocks {
            for op in &block.ops {
                ops_seen += 1;
                if ops_seen > MAX_TRANSFORM_OPS {
                    return Err("calc-jmp p-code exceeds the operation budget".to_string());
                }
                match state.step(op)? {
                    StepOutcome::Continue => {}
                    StepOutcome::DirectBranch(target) => {
                        next = Some(target);
                        break 'blocks;
                    }
                    StepOutcome::IndirectBranch(root) => {
                        let unknown_leaves = state.arena.unknown_leaves(root);
                        if unknown_leaves > 1 {
                            return Err(format!(
                                "calc-jmp transform depends on {unknown_leaves} uninitialized values"
                            ));
                        }
                        return Ok(Transform {
                            arena: state.arena,
                            root,
                        });
                    }
                }
            }
        }
        let Some(target) = next else {
            return Err("calc-jmp block ended without a branch".to_string());
        };
        block_address = target;
    }
    Err("calc-jmp block chain exceeds the block budget".to_string())
}

fn read_table_entries(
    binary: &LoadedBinary,
    table_address: u64,
    config: &VmDevirtConfig,
    transform: Option<&Transform>,
) -> Vec<u64> {
    let limit = config.max_handlers.min(256);
    let pointer_size = if binary.is_64bit { 8usize } else { 4usize };
    let mut entries = Vec::new();
    for index in 0..limit {
        let Some(address) = table_address.checked_add((index * pointer_size) as u64) else {
            break;
        };
        let Some(raw) = super::read_pointer_le(binary, address, pointer_size) else {
            break;
        };
        if raw == 0 {
            break;
        }
        let value = match transform {
            Some(transform) => match transform.apply(raw) {
                Some(value) => value,
                None => break,
            },
            None => raw,
        };
        if !super::is_executable_addr(binary, value) {
            break;
        }
        entries.push(value);
    }
    entries
}

/// Try to resolve a handler table from `[base + index*8]` fetch/jump sites in
/// VM-protected x86-64 images. Returns `Ok(None)` when no site resolves to a
/// validated executable handler table.
pub(super) fn discover_register_table_layout(
    binary: &LoadedBinary,
    config: &VmDevirtConfig,
) -> Result<Option<VmHandlerLayout>, VmDevirtError> {
    if !binary.is_64bit {
        return Ok(None);
    }
    let Some(load_spec) = binary.load_spec() else {
        return Ok(None);
    };
    let register_map = fission_sleigh::runtime::try_register_map_for_load_spec(load_spec)
        .map_err(|e| VmDevirtError::Unsupported(format!("register map: {e}")))?
        .ok_or_else(|| {
            VmDevirtError::Unsupported("language has no compiled register map".to_string())
        })?;
    let fetch_sites = scan_fetch_sites(binary);
    if fetch_sites.is_empty() {
        return Ok(None);
    }
    let base_definitions = scan_base_definitions(binary);
    let mut best: Option<(usize, VmHandlerLayout)> = None;
    let mut attempts = 0usize;
    for site in fetch_sites {
        if attempts >= MAX_TABLE_CANDIDATES {
            break;
        }
        let Some(definitions) = base_definitions.get(&site.base_reg) else {
            continue;
        };
        let mut seen_targets = HashSet::new();
        for definition in definitions {
            if attempts >= MAX_TABLE_CANDIDATES {
                break;
            }
            if !seen_targets.insert(definition.target) {
                continue;
            }
            if super::read_pointer_le(binary, definition.target, 8).is_none() {
                continue;
            }
            attempts += 1;
            let transform = match site.kind {
                FetchKind::JumpFetch => None,
                FetchKind::MoveFetch => {
                    match extract_transform(binary, &register_map, site, definition.target) {
                        Ok(transform) => Some(transform),
                        Err(_) => continue,
                    }
                }
            };
            let entries = read_table_entries(binary, definition.target, config, transform.as_ref());
            if entries.len() < 2 {
                continue;
            }
            let layout = VmHandlerLayout {
                dispatcher_site: site.address,
                handler_table: definition.target,
                handler_entries: entries,
                pointer_size: if binary.is_64bit { 8 } else { 4 },
            };
            let len = layout.handler_entries.len();
            if best.as_ref().is_none_or(|(best_len, _)| len > *best_len) {
                best = Some((len, layout));
            }
        }
    }
    Ok(best.map(|(_, layout)| layout))
}

#[cfg(test)]
mod tests {
    use super::*;
    use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder, SectionInfo};

    const BASE: u64 = 0x1_0000;

    /// `section_count` executable sections that all map the same `data`.
    fn image(data: Vec<u8>, section_count: u64) -> LoadedBinary {
        let size = data.len() as u64;
        LoadedBinaryBuilder::new("synthetic-table".to_string(), DataBuffer::Heap(data))
            .format("PE64")
            .is_64bit(true)
            .image_base(BASE)
            .entry_point(BASE)
            .arch_spec("x86:LE:64:default")
            .add_sections((0..section_count).map(|index| SectionInfo {
                name: format!(".vmp{index}"),
                virtual_address: BASE + index * size,
                virtual_size: size,
                file_offset: 0,
                file_size: size,
                is_executable: true,
                is_readable: true,
                is_writable: false,
            }))
            .build()
            .expect("synthetic image")
    }

    #[test]
    fn calc_jmp_transform_evaluation_visits_each_shared_node_once() {
        // `add rax, rax` sixty-two times: one node per step, 2^62 tree paths.
        let mut arena = ExprArena::default();
        let mut value = arena.entry();
        for _ in 0..62 {
            value = arena.bin(BinKind::Add, value, value);
        }
        assert_eq!(arena.eval(value, 1), Some(1 << 62));
    }

    #[test]
    fn executable_scan_is_bounded_across_overlapping_sections() {
        let binary = image(vec![0; 16 << 20], 5);
        let scanned: usize = executable_sections(&binary)
            .iter()
            .map(|(_, code)| code.len())
            .sum();
        assert!(scanned <= 64 << 20, "scanned {scanned} bytes");
    }

    #[test]
    fn base_register_definitions_are_capped() {
        // `movabs rax, <readable address>` five thousand times.
        let mut code = Vec::new();
        for index in 0..5_000u64 {
            code.extend_from_slice(&[0x48, 0xB8]);
            code.extend_from_slice(&(BASE + index).to_le_bytes());
        }
        let kept: usize = scan_base_definitions(&image(code, 1))
            .values()
            .map(Vec::len)
            .sum();
        assert!(kept <= 4096, "kept {kept} definitions");
    }

    #[test]
    fn table_fetch_sites_are_capped() {
        // `mov rax, [rcx + rax*8]` seventy thousand times.
        let code = [0x48, 0x8B, 0x04, 0xC1].repeat(70_000);
        let sites = scan_fetch_sites(&image(code, 1)).len();
        assert!(sites <= 65_536, "kept {sites} sites");
    }
}
