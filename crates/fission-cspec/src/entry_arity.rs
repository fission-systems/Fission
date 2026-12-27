//! Entry-block parameter-arity inference from raw p-code and a [`RegisterNamer`].

use crate::RegisterNamer;
use fission_pcode_ir::pcode::{PcodeFunction, PcodeOp, PcodeOpcode, Varnode};
use fission_pcode_ir::space::{UNIQUE_SPACE_ID, is_register_space_id};
use std::collections::{HashMap as StdHashMap, HashSet as StdHashSet, VecDeque};

type HashMap<K, V> = StdHashMap<K, V, rustc_hash::FxBuildHasher>;
type HashSet<K> = StdHashSet<K, rustc_hash::FxBuildHasher>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum StackOrigin {
    EntrySp,
    FramePtr,
    AlignedSp(u32, usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StackVal {
    Const(i64),
    Exact(StackOrigin, i64),
    Dynamic(StackOrigin),
    NonStack,
}

impl StackVal {
    fn rank(self) -> u8 {
        match self {
            Self::Const(_) | Self::Exact(_, _) => 0,
            Self::Dynamic(_) => 1,
            Self::NonStack => 2,
        }
    }

    fn join(self, other: Self) -> Self {
        if self == other {
            return self;
        }
        match (self, other) {
            (Self::Exact(o1, _) | Self::Dynamic(o1), Self::Exact(o2, _) | Self::Dynamic(o2))
                if o1 == o2 =>
            {
                Self::Dynamic(o1)
            }
            _ => Self::NonStack,
        }
    }

    fn origin(self) -> Option<StackOrigin> {
        match self {
            Self::Exact(orig, _) | Self::Dynamic(orig) => Some(orig),
            Self::Const(_) | Self::NonStack => None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum StackSpill {
    Exact {
        origin: StackOrigin,
        offset: i64,
        size: u32,
        param_index: usize,
    },
    Dynamic {
        origin: StackOrigin,
        param_index: usize,
    },
}

impl StackSpill {
    fn origin(self) -> StackOrigin {
        match self {
            Self::Exact { origin, .. } | Self::Dynamic { origin, .. } => origin,
        }
    }

    fn param_index(self) -> usize {
        match self {
            Self::Exact { param_index, .. } | Self::Dynamic { param_index, .. } => param_index,
        }
    }

    fn matches_load(self, load_addr: StackVal, load_size: u32) -> bool {
        match (self, load_addr) {
            (
                Self::Exact {
                    origin: s_orig,
                    offset: s_off,
                    size: s_size,
                    ..
                },
                StackVal::Exact(l_orig, l_off),
            ) => {
                if s_orig != l_orig {
                    return false;
                }
                let s_start = i128::from(s_off);
                let s_end = s_start + i128::from(s_size.max(1));
                let l_start = i128::from(l_off);
                let l_end = l_start + i128::from(load_size.max(1));
                s_start < l_end && l_start < s_end
            }
            (Self::Exact { origin: s_orig, .. }, StackVal::Dynamic(l_orig))
            | (
                Self::Dynamic { origin: s_orig, .. },
                StackVal::Exact(l_orig, _) | StackVal::Dynamic(l_orig),
            ) => s_orig == l_orig,
            _ => false,
        }
    }
}

fn sign_extend(val: u64, size: u32) -> Option<i64> {
    let bits = size.saturating_mul(8);
    if bits == 0 || bits > 64 {
        return None;
    }
    if bits == 64 {
        Some(val as i64)
    } else {
        let shift = 64 - bits;
        Some(((val << shift) as i64) >> shift)
    }
}

fn varnode_key(vn: &Varnode) -> Option<(u64, u64)> {
    (!vn.is_constant).then_some((vn.space_id, vn.offset))
}

fn initial_val_for_key(
    key: (u64, u64),
    sp_keys: &HashSet<(u64, u64)>,
    fp_keys: &HashSet<(u64, u64)>,
) -> StackVal {
    if sp_keys.contains(&key) {
        StackVal::Exact(StackOrigin::EntrySp, 0)
    } else if fp_keys.contains(&key) {
        StackVal::Exact(StackOrigin::FramePtr, 0)
    } else {
        StackVal::NonStack
    }
}

fn eval_varnode(
    env: &HashMap<(u64, u64), StackVal>,
    vn: &Varnode,
    sp_keys: &HashSet<(u64, u64)>,
    fp_keys: &HashSet<(u64, u64)>,
) -> StackVal {
    if vn.is_constant {
        return sign_extend(vn.constant_val as u64, vn.size)
            .map_or(StackVal::NonStack, StackVal::Const);
    }
    let Some(key) = varnode_key(vn) else {
        return StackVal::NonStack;
    };
    env.get(&key)
        .copied()
        .unwrap_or_else(|| initial_val_for_key(key, sp_keys, fp_keys))
}

fn step_stack_env(
    env: &mut HashMap<(u64, u64), StackVal>,
    block_index: u32,
    op_idx: usize,
    op: &PcodeOp,
    sp_keys: &HashSet<(u64, u64)>,
    fp_keys: &HashSet<(u64, u64)>,
) {
    if matches!(op.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd) {
        // Calls clobber scratch/temp state; keep stack & frame pointers intact.
        env.retain(|k, _| sp_keys.contains(k) || fp_keys.contains(k));
    }

    let Some(output) = op.output.as_ref() else {
        return;
    };
    let Some(out_key) = varnode_key(output) else {
        return;
    };

    let next_val = match op.opcode {
        PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt | PcodeOpcode::IntSExt => {
            op.inputs.first().map_or(StackVal::NonStack, |vn| {
                eval_varnode(env, vn, sp_keys, fp_keys)
            })
        }
        PcodeOpcode::IntAdd => match (op.inputs.first(), op.inputs.get(1)) {
            (Some(lhs), Some(rhs)) => {
                match (
                    eval_varnode(env, lhs, sp_keys, fp_keys),
                    eval_varnode(env, rhs, sp_keys, fp_keys),
                ) {
                    (StackVal::Exact(o, off), StackVal::Const(c))
                    | (StackVal::Const(c), StackVal::Exact(o, off)) => off
                        .checked_add(c)
                        .map_or(StackVal::Dynamic(o), |sum| StackVal::Exact(o, sum)),
                    (StackVal::Exact(o, _) | StackVal::Dynamic(o), _)
                    | (_, StackVal::Exact(o, _) | StackVal::Dynamic(o)) => StackVal::Dynamic(o),
                    (StackVal::Const(a), StackVal::Const(b)) => {
                        a.checked_add(b).map_or(StackVal::NonStack, StackVal::Const)
                    }
                    _ => StackVal::NonStack,
                }
            }
            _ => StackVal::NonStack,
        },
        PcodeOpcode::IntSub => match (op.inputs.first(), op.inputs.get(1)) {
            (Some(lhs), Some(rhs)) => {
                match (
                    eval_varnode(env, lhs, sp_keys, fp_keys),
                    eval_varnode(env, rhs, sp_keys, fp_keys),
                ) {
                    (StackVal::Exact(o, off), StackVal::Const(c)) => off
                        .checked_sub(c)
                        .map_or(StackVal::Dynamic(o), |diff| StackVal::Exact(o, diff)),
                    (StackVal::Exact(o, _) | StackVal::Dynamic(o), _) => StackVal::Dynamic(o),
                    (StackVal::Const(a), StackVal::Const(b)) => {
                        a.checked_sub(b).map_or(StackVal::NonStack, StackVal::Const)
                    }
                    _ => StackVal::NonStack,
                }
            }
            _ => StackVal::NonStack,
        },
        // A product of constants is a constant. ARM's `vpush`/`vpop` move
        // `sp` by `count * 4`, computed into a temporary first; left unfolded,
        // the temporary was unknown, `sp` lost its offset, and a later reload
        // of the pushed registers matched every spill below the entry stack
        // pointer -- `vpop {d8}` read as a use of the `r3` that the `push`
        // before it saved for alignment.
        PcodeOpcode::IntMult => match (op.inputs.first(), op.inputs.get(1)) {
            (Some(lhs), Some(rhs)) => match (
                eval_varnode(env, lhs, sp_keys, fp_keys),
                eval_varnode(env, rhs, sp_keys, fp_keys),
            ) {
                (StackVal::Const(a), StackVal::Const(b)) => {
                    a.checked_mul(b).map_or(StackVal::NonStack, StackVal::Const)
                }
                _ => StackVal::NonStack,
            },
            _ => StackVal::NonStack,
        },
        PcodeOpcode::IntAnd => match (op.inputs.first(), op.inputs.get(1)) {
            (Some(lhs), Some(rhs)) => {
                match (
                    eval_varnode(env, lhs, sp_keys, fp_keys),
                    eval_varnode(env, rhs, sp_keys, fp_keys),
                ) {
                    (StackVal::Exact(_, _) | StackVal::Dynamic(_), StackVal::Const(c))
                    | (StackVal::Const(c), StackVal::Exact(_, _) | StackVal::Dynamic(_))
                        if c < 0 =>
                    {
                        StackVal::Exact(StackOrigin::AlignedSp(block_index, op_idx), 0)
                    }
                    (StackVal::Const(a), StackVal::Const(b)) => StackVal::Const(a & b),
                    _ => StackVal::NonStack,
                }
            }
            _ => StackVal::NonStack,
        },
        _ => StackVal::NonStack,
    };

    env.insert(out_key, next_val);
}

fn input_is_overwritten_without_read(op: &PcodeOp, input: &Varnode) -> bool {
    let Some(output) = op.output.as_ref() else {
        return false;
    };
    let same_storage = |lhs: &Varnode, rhs: &Varnode| {
        !lhs.is_constant
            && !rhs.is_constant
            && lhs.space_id == rhs.space_id
            && lhs.offset == rhs.offset
            && lhs.size == rhs.size
    };
    if !same_storage(output, input) {
        return false;
    }
    match op.opcode {
        PcodeOpcode::IntXor | PcodeOpcode::IntSub => {
            op.inputs.len() >= 2 && same_storage(&op.inputs[0], &op.inputs[1])
        }
        PcodeOpcode::IntAnd | PcodeOpcode::IntMult => op
            .inputs
            .iter()
            .any(|other| other.is_constant && other.constant_val == 0),
        _ => false,
    }
}

/// The bytes of an ABI integer-parameter slot touched by a p-code register
/// varnode. `None` means the varnode is not a mappable range inside one slot.
fn integer_param_byte_mask(namer: &RegisterNamer, vn: &Varnode) -> Option<(usize, u64)> {
    let param_index = namer.integer_param_slot_for_varnode(vn)?;
    let (offset, size) = if is_register_space_id(vn.space_id) {
        (vn.offset, vn.size)
    } else if vn.space_id == UNIQUE_SPACE_ID {
        let name = namer.hw_name_cow(vn)?;
        namer.model.as_ref()?.lookup_name(name.as_ref())?
    } else {
        return None;
    };
    let slot_start = *namer.int_param_offsets.get(param_index)?;
    let byte_offset = offset.checked_sub(slot_start)?;
    let slot_size = namer.param_slot_size();
    if size == 0
        || size > 8
        || byte_offset
            .checked_add(u64::from(size))
            .is_none_or(|end| end > u64::from(slot_size))
    {
        return None;
    }
    let width_bits = u32::from(size) * 8;
    let width_mask = if width_bits == u64::BITS {
        u64::MAX
    } else {
        (1_u64 << width_bits) - 1
    };
    Some((param_index, width_mask << (byte_offset * 8)))
}

/// Parameter-slot byte span covered by one varnode: the slot mask used for
/// liveness, plus where that slot's bytes sit inside the varnode's storage
/// (for spilling a wider register pair to the stack).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ParamByteSpan {
    param_index: usize,
    mask: u64,
    varnode_byte_offset: u64,
    size: u32,
}

/// Parameter-slot byte spans covered by a register varnode. A normal slot
/// view resolves to one span via [`integer_param_byte_mask`]; a wider register
/// alias (for example a 64-bit pair register `R3R2` covering two 32-bit
/// parameter slots) covers every parameter slot its offset range overlaps.
fn integer_param_byte_spans(namer: &RegisterNamer, vn: &Varnode) -> Vec<ParamByteSpan> {
    if let Some((param_index, mask)) = integer_param_byte_mask(namer, vn) {
        return vec![ParamByteSpan {
            param_index,
            mask,
            varnode_byte_offset: 0,
            size: vn.size,
        }];
    }
    if !is_register_space_id(vn.space_id) || vn.size <= namer.param_slot_size() {
        return Vec::new();
    }
    let Some(vn_name) = namer.hw_name_cow(vn) else {
        return Vec::new();
    };
    let Some(model) = namer.model.as_ref() else {
        return Vec::new();
    };
    let slot_size_bytes = namer.param_slot_size();
    let slot_size = u64::from(slot_size_bytes);
    let access_start = vn.offset;
    let Some(access_end) = access_start.checked_add(u64::from(vn.size)) else {
        return Vec::new();
    };
    let vn_name_lower = vn_name.to_ascii_lowercase();
    let mut out = Vec::new();
    for (param_index, &slot_start) in namer.int_param_offsets.iter().enumerate() {
        let Some(slot_end) = slot_start.checked_add(slot_size) else {
            continue;
        };
        // Only a register that covers whole parameter slots and names those
        // slots (a pair register `R3R2` over `R2` and `R3`) is an alias of
        // them. A vector/float register that merely shares the same offset
        // range (`Q0` over `X0`/`X1`) is a different register file.
        if access_start > slot_start || access_end < slot_end {
            continue;
        }
        let Some(slot_name) = model.name_for(slot_start, slot_size_bytes) else {
            continue;
        };
        if !vn_name_lower.contains(&slot_name.to_ascii_lowercase()) {
            continue;
        }
        let width_bits = slot_size * 8;
        let mask = if width_bits >= u64::from(u64::BITS) {
            u64::MAX
        } else {
            (1_u64 << width_bits) - 1
        };
        out.push(ParamByteSpan {
            param_index,
            mask,
            // Register storage offsets follow the target's endian layout, so
            // subtracting the varnode's base gives the same relative byte
            // offset a Store writes in memory on either endianness.
            varnode_byte_offset: slot_start - access_start,
            size: slot_size_bytes,
        });
    }
    out
}

#[cfg(test)]
fn integer_param_byte_masks(namer: &RegisterNamer, vn: &Varnode) -> Vec<(usize, u64)> {
    integer_param_byte_spans(namer, vn)
        .into_iter()
        .map(|span| (span.param_index, span.mask))
        .collect()
}

fn full_param_byte_mask(namer: &RegisterNamer) -> u64 {
    let width_bits = namer.param_slot_size() * 8;
    if width_bits == u64::BITS {
        u64::MAX
    } else {
        (1_u64 << width_bits) - 1
    }
}

fn is_dead_epilogue_restore(
    block: &fission_pcode_ir::pcode::PcodeBasicBlock,
    op_idx: usize,
    out: &Varnode,
    param_index: usize,
    block_successors: &HashMap<u32, Vec<u32>>,
    namer: &RegisterNamer,
) -> bool {
    if namer.integer_param_slot_for_varnode(out) != Some(param_index) {
        return false;
    }
    if namer.is_primary_return_register(out) {
        return false;
    }
    if block_successors
        .get(&block.index)
        .is_none_or(|succs| !succs.is_empty())
    {
        return false;
    }

    // In a leaf/exit block (e.g., `pop {r3, pc}`), restoring the register right
    // before return is a callee-save/alignment restore rather than a parameter
    // read as long as no subsequent op calls a subroutine or consumes the register.
    for later in &block.ops[op_idx + 1..] {
        if matches!(later.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd) {
            return false;
        }
        for inp in &later.inputs {
            if !inp.is_constant
                && !input_is_overwritten_without_read(later, inp)
                && namer.integer_param_slot_for_varnode(inp) == Some(param_index)
            {
                return false;
            }
        }
        if let Some(later_out) = &later.output
            && !later_out.is_constant
            && namer.integer_param_slot_for_varnode(later_out) == Some(param_index)
        {
            return true;
        }
    }
    true
}

/// Where an argument register still holding its entry value leaves the body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ArgumentTransfer {
    /// A `CALL`, or a branch out of the decoded body (a tail jump), to this
    /// address.
    Direct(u64),
    /// An indirect call, or an indirect branch with no resolved jump table:
    /// the receiver is a pointer the body cannot name.
    Indirect,
    /// A receiver that exists but that the body cannot count: a userop the
    /// caller says reads the argument registers implicitly (a supervisor
    /// call -- the kernel consumes some of them, how many depends on the
    /// call), or code past the end of the decoded body that control runs on
    /// into.
    Opaque,
}

/// Argument slots that reach one [`ArgumentTransfer`] untouched since entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardedArgumentSlots {
    /// Transfer kind and destination for these argument slots.
    pub transfer: ArgumentTransfer,
    /// Ascending integer-argument slot indices.
    pub slots: Vec<usize>,
}

/// What a body shows about its integer register parameters.
///
/// `read_arity` counts the argument registers the body itself reads (the
/// count [`infer_entry_register_param_arity`] returns). It is a lower bound:
/// a register the body hands on untouched -- to a call, a tail jump or the
/// kernel -- is read by whatever receives it, and `forwarded` lists where
/// each such register goes. Whether a forwarded slot is a parameter is a
/// question about the receiver, so it is left to a caller that can ask it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EntryRegisterParamUse {
    /// Number of integer ABI argument registers read by the body, when known.
    pub read_arity: Option<usize>,
    /// One entry per transfer, in transfer order (`Direct` by address, then
    /// `Indirect`, then `Opaque`); only transfers that receive at least one
    /// slot are listed.
    pub forwarded: Vec<ForwardedArgumentSlots>,
    /// The body loads from the caller's outgoing argument area: it takes
    /// arguments on the stack too, which no register count covers.
    pub reads_stack_arguments: bool,
}

/// Infer the number of register arguments read by `pcode` from ABI slots in `namer`.
///
/// Returns `None` when the function has no entry block or `namer.int_param_offsets` is empty.
pub fn infer_entry_register_param_arity(
    pcode: &PcodeFunction,
    namer: &RegisterNamer,
) -> Option<usize> {
    infer_entry_register_param_use(pcode, namer, &|_| false, None).read_arity
}

/// The decoded body's code addresses: where its instructions and blocks
/// start, and the span they cover.
struct BodyExtent {
    starts: HashSet<u64>,
    span: Option<(u64, u64)>,
}

impl BodyExtent {
    fn of(pcode: &PcodeFunction) -> Self {
        let starts: HashSet<u64> = pcode
            .blocks
            .iter()
            .flat_map(|block| {
                std::iter::once(block.start_address).chain(block.ops.iter().map(|op| op.address))
            })
            .collect();
        let span = starts
            .iter()
            .copied()
            .min()
            .zip(starts.iter().copied().max());
        Self { starts, span }
    }

    /// Whether a branch op leaves the decoded body, and to where. A p-code
    /// relative branch (a constant-space target) stays inside its
    /// instruction. A target inside the body's span stays in the body even
    /// where no p-code op starts: a `nop` lifts to none, and `je` to the
    /// `nop` before a function's last `ret` is an ordinary forward branch.
    fn branch_leaves(&self, op: &PcodeOp) -> Option<u64> {
        let target = op.inputs.first()?;
        if target.is_constant || self.starts.contains(&target.offset) {
            return None;
        }
        let inside = self
            .span
            .is_some_and(|(low, high)| (low..=high).contains(&target.offset));
        (!inside).then_some(target.offset)
    }
}

/// [`infer_entry_register_param_arity`], plus the argument registers that
/// leave the body still holding their entry values (see
/// [`EntryRegisterParamUse`]). `reads_argument_registers_implicitly` says
/// which `CALLOTHER`s hand the registers to a consumer the p-code does not
/// show -- a supervisor call reads its arguments from them.
/// `incoming_stack_argument_base` is where the convention's stack arguments
/// start, relative to the stack pointer at entry (the cspec's stack
/// `<pentry>` offset); `None` leaves stack arguments unexamined.
/// On x86-32, `__cdecl` defines no integer register parameter slots, so GCC
/// `regparm(1..3)` / `-O1` static functions and `fastcall`/`thiscall` functions
/// read `EAX`, `ECX`, or `EDX` live-in on entry.
///
/// Returns the ordered REGISTER-space offsets of those live-in candidate
/// registers (GCC `regparm` order `[EAX, EDX, ECX]` when `EAX` is live-in, or
/// `fastcall`/`thiscall` order `[ECX, EDX]` otherwise), or empty when none is
/// read before being written on entry or when the ABI already defines register
/// parameter slots.
pub fn infer_x86_32_register_param_offsets(
    pcode: &PcodeFunction,
    base_namer: &RegisterNamer,
) -> Vec<u64> {
    if base_namer.abi != crate::CallingConvention::X86_32
        || !base_namer.int_param_offsets.is_empty()
    {
        return Vec::new();
    }
    let find_off = |target: &str| -> Option<u64> {
        base_namer
            .sla_map
            .as_ref()?
            .iter()
            .find(|((_, sz), name)| *sz == 4 && name.eq_ignore_ascii_case(target))
            .map(|((off, _), _)| *off)
    };
    let (Some(eax), Some(ecx), Some(edx)) = (find_off("eax"), find_off("ecx"), find_off("edx"))
    else {
        return Vec::new();
    };
    let mut probe = base_namer.clone();
    probe.int_param_offsets = vec![eax, ecx, edx];
    let (_, confirmed) = infer_entry_register_param_use_with_slots(pcode, &probe, &|_| false, None);
    if confirmed.is_empty() {
        return Vec::new();
    }
    let order: &[(usize, u64)] = if confirmed.contains(&0) {
        &[(0, eax), (2, edx), (1, ecx)]
    } else {
        &[(1, ecx), (2, edx)]
    };
    order
        .iter()
        .filter(|(slot, _)| confirmed.contains(slot))
        .map(|&(_, off)| off)
        .collect()
}

pub fn infer_entry_register_param_use(
    pcode: &PcodeFunction,
    namer: &RegisterNamer,
    reads_argument_registers_implicitly: &dyn Fn(&PcodeOp) -> bool,
    incoming_stack_argument_base: Option<i64>,
) -> EntryRegisterParamUse {
    infer_entry_register_param_use_with_slots(
        pcode,
        namer,
        reads_argument_registers_implicitly,
        incoming_stack_argument_base,
    )
    .0
}

fn infer_entry_register_param_use_with_slots(
    pcode: &PcodeFunction,
    namer: &RegisterNamer,
    reads_argument_registers_implicitly: &dyn Fn(&PcodeOp) -> bool,
    incoming_stack_argument_base: Option<i64>,
) -> (EntryRegisterParamUse, HashSet<usize>) {
    let Some(entry) = pcode.blocks.first() else {
        return (EntryRegisterParamUse::default(), HashSet::default());
    };
    let num_params = namer.int_param_offsets.len();
    if num_params == 0 {
        return (EntryRegisterParamUse::default(), HashSet::default());
    }
    let extent = BodyExtent::of(pcode);
    let mut forwarded: std::collections::BTreeMap<
        ArgumentTransfer,
        std::collections::BTreeSet<usize>,
    > = std::collections::BTreeMap::new();

    let block_map: HashMap<u32, &fission_pcode_ir::pcode::PcodeBasicBlock> =
        pcode.blocks.iter().map(|b| (b.index, b)).collect();

    let has_no_succs = pcode.blocks.iter().all(|b| b.successors.is_empty());
    let mut block_successors: HashMap<u32, Vec<u32>> = HashMap::default();
    if has_no_succs && pcode.blocks.len() > 1 {
        let address_to_index = fission_pcode_ir::block_cfg::build_address_to_index_map(pcode);
        let layout_fallthrough = fission_pcode_ir::block_cfg::build_layout_fallthrough_map(pcode);
        let succ_indices = fission_pcode_ir::block_cfg::build_successor_index_map(
            pcode,
            &address_to_index,
            &layout_fallthrough,
        );
        for (idx, block) in pcode.blocks.iter().enumerate() {
            let succs_for_block = succ_indices[idx]
                .iter()
                .map(|&s_idx| pcode.blocks[s_idx].index)
                .collect::<Vec<u32>>();
            block_successors.insert(block.index, succs_for_block);
        }
    } else {
        for block in &pcode.blocks {
            block_successors.insert(block.index, block.successors.clone());
        }
    }

    // Collect SP and FP storage keys across all varnodes touched in the function,
    // plus architectural non-SP/FP registers for Call/CallInd stack-escape checks.
    let mut sp_keys: HashSet<(u64, u64)> = HashSet::default();
    let mut fp_keys: HashSet<(u64, u64)> = HashSet::default();
    let mut arch_reg_keys: HashSet<(u64, u64)> = HashSet::default();
    // The integer argument registers among them: a stack address reaches a
    // callee through one of these, or through memory (the `Store` arm).
    let mut arg_reg_keys: HashSet<(u64, u64)> = HashSet::default();
    for block in &pcode.blocks {
        for op in &block.ops {
            for vn in op.inputs.iter().chain(op.output.iter()) {
                let Some(key) = varnode_key(vn) else {
                    continue;
                };
                if namer.integer_param_slot_for_varnode(vn).is_some() {
                    arg_reg_keys.insert(key);
                }
                if namer.is_stack_pointer_varnode(vn) {
                    sp_keys.insert(key);
                } else if namer.is_frame_pointer_varnode(vn) {
                    fp_keys.insert(key);
                } else if is_register_space_id(vn.space_id)
                    || namer.is_architectural_register_varnode(vn)
                {
                    arch_reg_keys.insert(key);
                }
            }
        }
    }

    // 1. Propagate stack-pointer / frame-pointer affine facts across reachable blocks.
    let mut entry_env: HashMap<(u64, u64), StackVal> = HashMap::default();
    for &k in &sp_keys {
        entry_env.insert(k, StackVal::Exact(StackOrigin::EntrySp, 0));
    }
    for &k in &fp_keys {
        entry_env.insert(k, StackVal::Exact(StackOrigin::FramePtr, 0));
    }

    let mut block_in_envs: HashMap<u32, HashMap<(u64, u64), StackVal>> = HashMap::default();
    block_in_envs.insert(entry.index, entry_env);
    let mut stack_queue = VecDeque::new();
    stack_queue.push_back(entry.index);
    let mut stack_visits: HashMap<u32, usize> = HashMap::default();
    let max_visits_per_block = pcode.blocks.len().saturating_mul(8).max(32);

    while let Some(b_idx) = stack_queue.pop_front() {
        let visits = stack_visits.entry(b_idx).or_insert(0);
        if *visits >= max_visits_per_block {
            continue;
        }
        *visits += 1;

        let Some(block) = block_map.get(&b_idx) else {
            continue;
        };
        let mut env = block_in_envs.get(&b_idx).cloned().unwrap_or_default();
        for (op_idx, op) in block.ops.iter().enumerate() {
            step_stack_env(&mut env, b_idx, op_idx, op, &sp_keys, &fp_keys);
        }

        let Some(succs) = block_successors.get(&b_idx) else {
            continue;
        };
        for &succ_idx in succs {
            if let Some(existing) = block_in_envs.get_mut(&succ_idx) {
                let mut changed = false;
                let keys: Vec<(u64, u64)> = existing
                    .keys()
                    .copied()
                    .chain(env.keys().copied())
                    .collect();
                for k in keys {
                    let old = existing
                        .get(&k)
                        .copied()
                        .unwrap_or_else(|| initial_val_for_key(k, &sp_keys, &fp_keys));
                    let new = env
                        .get(&k)
                        .copied()
                        .unwrap_or_else(|| initial_val_for_key(k, &sp_keys, &fp_keys));
                    let joined = old.join(new);
                    if joined != old && joined.rank() >= old.rank() {
                        existing.insert(k, joined);
                        changed = true;
                    }
                }
                if changed {
                    stack_queue.push_back(succ_idx);
                }
            } else {
                block_in_envs.insert(succ_idx, env.clone());
                stack_queue.push_back(succ_idx);
            }
        }
    }

    // Locals live below the entry stack pointer; at or above the convention's
    // stack-argument base lie the caller's outgoing arguments.
    let mut reads_stack_arguments = false;
    if let Some(base) = incoming_stack_argument_base {
        'blocks: for (block_idx, in_env) in &block_in_envs {
            let Some(block) = block_map.get(block_idx) else {
                continue;
            };
            let mut env = in_env.clone();
            for (op_idx, op) in block.ops.iter().enumerate() {
                if op.opcode == PcodeOpcode::Load
                    && let Some(ptr) = op.inputs.get(1)
                    && let StackVal::Exact(StackOrigin::EntrySp, offset) =
                        eval_varnode(&env, ptr, &sp_keys, &fp_keys)
                    && offset >= base
                {
                    reads_stack_arguments = true;
                    break 'blocks;
                }
                step_stack_env(&mut env, *block_idx, op_idx, op, &sp_keys, &fp_keys);
            }
        }
    }

    // 2. Track live entry parameter registers from entry, distinguishing non-stack stores
    //    (e.g. setter `*p = param_2`, confirmed immediately) from stack spills (recorded for
    //    read-back / escape verification).
    let mut confirmed_params: HashSet<usize> = HashSet::default();
    let mut stack_spills: Vec<StackSpill> = Vec::new();
    let mut visited_active_bytes: HashMap<u32, HashMap<usize, u64>> = HashMap::default();
    let mut queue = VecDeque::new();

    let full_bytes = full_param_byte_mask(namer);
    let initial_active: HashMap<usize, u64> =
        (0..num_params).map(|index| (index, full_bytes)).collect();
    visited_active_bytes.insert(entry.index, initial_active.clone());
    queue.push_back((entry.index, initial_active));

    while let Some((block_idx, active_bytes)) = queue.pop_front() {
        let Some(block) = block_map.get(&block_idx) else {
            continue;
        };

        let mut env = block_in_envs.get(&block_idx).cloned().unwrap_or_default();
        let mut current_bytes = active_bytes;
        for (op_idx, op) in block.ops.iter().enumerate() {
            let store_value_idx = matches!(op.opcode, PcodeOpcode::Store)
                .then(|| op.inputs.len().checked_sub(1))
                .flatten();

            for (i, input) in op.inputs.iter().enumerate() {
                if input.is_constant || input_is_overwritten_without_read(op, input) {
                    continue;
                }
                let read_spans = integer_param_byte_spans(namer, input);
                if read_spans.is_empty() {
                    continue;
                }
                for span in read_spans {
                    let param_index = span.param_index;
                    if current_bytes
                        .get(&param_index)
                        .is_none_or(|live_bytes| live_bytes & span.mask == 0)
                    {
                        continue;
                    }
                    if store_value_idx == Some(i) {
                        let store_addr = op.inputs.get(1).map_or(StackVal::NonStack, |ptr| {
                            eval_varnode(&env, ptr, &sp_keys, &fp_keys)
                        });
                        match store_addr {
                            StackVal::Exact(origin, offset) => {
                                match i64::try_from(span.varnode_byte_offset)
                                    .ok()
                                    .and_then(|relative| offset.checked_add(relative))
                                {
                                    Some(spill_offset) => stack_spills.push(StackSpill::Exact {
                                        origin,
                                        offset: spill_offset,
                                        size: span.size,
                                        param_index,
                                    }),
                                    None => {
                                        confirmed_params.insert(param_index);
                                    }
                                }
                            }
                            StackVal::Dynamic(origin) => {
                                stack_spills.push(StackSpill::Dynamic {
                                    origin,
                                    param_index,
                                });
                            }
                            StackVal::NonStack | StackVal::Const(_) => {
                                confirmed_params.insert(param_index);
                            }
                        }
                    } else {
                        confirmed_params.insert(param_index);
                    }
                }
            }

            // Slots still holding their entry value where control leaves the
            // body reach whatever runs next. Recorded before a call clears
            // them: the call is exactly where they are handed on.
            let transfer = match op.opcode {
                PcodeOpcode::Call => op
                    .inputs
                    .first()
                    .map(|target| ArgumentTransfer::Direct(target.offset)),
                PcodeOpcode::Branch | PcodeOpcode::CBranch => {
                    extent.branch_leaves(op).map(ArgumentTransfer::Direct)
                }
                PcodeOpcode::CallInd => Some(ArgumentTransfer::Indirect),
                // A resolved jump table has successors; one without them
                // goes somewhere the body cannot name.
                PcodeOpcode::BranchInd => block_successors
                    .get(&block_idx)
                    .is_none_or(Vec::is_empty)
                    .then_some(ArgumentTransfer::Indirect),
                PcodeOpcode::CallOther => {
                    reads_argument_registers_implicitly(op).then_some(ArgumentTransfer::Opaque)
                }
                _ => None,
            };
            if let Some(transfer) = transfer
                && current_bytes
                    .values()
                    .any(|live_bytes| *live_bytes == full_bytes)
            {
                forwarded
                    .entry(transfer)
                    .or_default()
                    .extend(current_bytes.iter().filter_map(|(&index, &live_bytes)| {
                        (live_bytes == full_bytes).then_some(index)
                    }));
            }

            if matches!(op.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd) {
                current_bytes.clear();
            }

            if let Some(output) = &op.output
                && !output.is_constant
            {
                for span in integer_param_byte_spans(namer, output) {
                    if let Some(live_bytes) = current_bytes.get_mut(&span.param_index) {
                        *live_bytes &= !span.mask;
                        if *live_bytes == 0 {
                            current_bytes.remove(&span.param_index);
                        }
                    }
                }
            }

            step_stack_env(&mut env, block_idx, op_idx, op, &sp_keys, &fp_keys);
        }

        // A block with no successor that does not end in a control transfer
        // runs off the end of what was decoded -- past a window that ended
        // before the code did. Whatever runs next receives the live slots.
        if current_bytes
            .values()
            .any(|live_bytes| *live_bytes == full_bytes)
            && block_successors.get(&block_idx).is_none_or(Vec::is_empty)
            && block
                .ops
                .last()
                .is_some_and(|op| !op.opcode.is_control_flow())
        {
            forwarded
                .entry(ArgumentTransfer::Opaque)
                .or_default()
                .extend(current_bytes.iter().filter_map(|(&index, &live_bytes)| {
                    (live_bytes == full_bytes).then_some(index)
                }));
        }

        if let Some(succs) = block_successors.get(&block_idx) {
            for &succ_idx in succs {
                let succ_visited = visited_active_bytes.entry(succ_idx).or_default();
                let mut changed = false;
                for (&param, &live_bytes) in &current_bytes {
                    let visited_bytes = succ_visited.entry(param).or_default();
                    let joined_bytes = *visited_bytes | live_bytes;
                    if joined_bytes != *visited_bytes {
                        *visited_bytes = joined_bytes;
                        changed = true;
                    }
                }
                if changed {
                    queue.push_back((succ_idx, succ_visited.clone()));
                }
            }
        }
    }

    // 3. Confirm any stack-spilled parameter whose stack slot is read back (excluding
    //    dead epilogue restores like `pop {r3, pc}`) or whose stack address escapes.
    if !stack_spills.is_empty() {
        for (block_idx, in_env) in &block_in_envs {
            let Some(block) = block_map.get(block_idx) else {
                continue;
            };
            let mut env = in_env.clone();
            for (op_idx, op) in block.ops.iter().enumerate() {
                match op.opcode {
                    PcodeOpcode::Load => {
                        if let Some(ptr) = op.inputs.get(1) {
                            let load_addr = eval_varnode(&env, ptr, &sp_keys, &fp_keys);
                            let load_size =
                                op.output.as_ref().map_or(namer.pointer_size, |o| o.size);
                            for &spill in &stack_spills {
                                let idx = spill.param_index();
                                if confirmed_params.contains(&idx)
                                    || !spill.matches_load(load_addr, load_size)
                                {
                                    continue;
                                }
                                let dead_restore = op.output.as_ref().is_some_and(|out| {
                                    is_dead_epilogue_restore(
                                        block,
                                        op_idx,
                                        out,
                                        idx,
                                        &block_successors,
                                        namer,
                                    )
                                });
                                if !dead_restore {
                                    confirmed_params.insert(idx);
                                }
                            }
                        }
                    }
                    PcodeOpcode::Store => {
                        if let Some(val_vn) = op.inputs.last() {
                            let val_stack = eval_varnode(&env, val_vn, &sp_keys, &fp_keys);
                            if let Some(orig) = val_stack.origin() {
                                for &spill in &stack_spills {
                                    if spill.origin() == orig {
                                        confirmed_params.insert(spill.param_index());
                                    }
                                }
                            }
                        }
                    }
                    PcodeOpcode::Call | PcodeOpcode::CallInd => {
                        // Only a stack address the callee is handed escapes:
                        // one in an argument register. Any other register
                        // holding one is the caller's business -- ARM's
                        // `push` keeps its cursor in the SLEIGH helper
                        // `mult_addr`, which still points into the pushed
                        // block at the next `bl`, and counting it confirmed
                        // the `r3` that `push {r3, lr}` saves only for
                        // alignment.
                        for (k, v) in &env {
                            if !arch_reg_keys.contains(k) || !arg_reg_keys.contains(k) {
                                continue;
                            }
                            if let Some(orig) = v.origin() {
                                for &spill in &stack_spills {
                                    if spill.origin() == orig {
                                        confirmed_params.insert(spill.param_index());
                                    }
                                }
                            }
                        }
                    }
                    _ => {}
                }
                step_stack_env(&mut env, *block_idx, op_idx, op, &sp_keys, &fp_keys);
            }
        }
    }

    let usage = EntryRegisterParamUse {
        read_arity: confirmed_params
            .iter()
            .copied()
            .max()
            .map(|index| index + 1),
        forwarded: forwarded
            .into_iter()
            .map(|(transfer, slots)| ForwardedArgumentSlots {
                transfer,
                slots: slots.into_iter().collect(),
            })
            .collect(),
        reads_stack_arguments,
    };
    (usage, confirmed_params)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CallingConvention, NirRenderOptions, test_maps::sync_preview_cspec};
    use fission_pcode_ir::pcode::{PcodeBasicBlock, PcodeOp};
    use fission_pcode_ir::space::{REGISTER_SPACE_ID, UNIQUE_SPACE_ID};

    fn namer_for(abi: CallingConvention, format: &str, is_64bit: bool) -> RegisterNamer {
        let mut options = NirRenderOptions {
            calling_convention: abi,
            format: format.to_string(),
            is_64bit,
            pointer_size: if is_64bit { 8 } else { 4 },
            ..Default::default()
        };
        sync_preview_cspec(&mut options);
        RegisterNamer::from_options(&options)
    }

    fn reg(offset: u64, size: u32) -> Varnode {
        Varnode {
            space_id: REGISTER_SPACE_ID,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        }
    }

    fn uniq(offset: u64, size: u32) -> Varnode {
        Varnode {
            space_id: UNIQUE_SPACE_ID,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        }
    }

    fn cst(val: i64, size: u32) -> Varnode {
        Varnode::constant(val, size)
    }

    fn op(
        seq_num: u32,
        opcode: PcodeOpcode,
        output: Option<Varnode>,
        inputs: Vec<Varnode>,
    ) -> PcodeOp {
        PcodeOp {
            seq_num,
            opcode,
            address: 0x1000 + u64::from(seq_num) * 4,
            output,
            inputs,
            asm_mnemonic: None,
        }
    }

    fn ram(offset: u64) -> Varnode {
        Varnode {
            space_id: 3,
            offset,
            size: 8,
            is_constant: false,
            constant_val: 0,
        }
    }

    #[test]
    fn argument_registers_handed_on_untouched_are_reported_with_their_receiver() {
        // `mov eax, edi; jne 0x3000; mov esi, 0; call 0x2000; ret` (SysV).
        // The conditional tail jump receives every argument register; the
        // call receives all but `rsi`, which was overwritten first. Only
        // `rdi` is read, so the read count stays 1.
        let namer = namer_for(CallingConvention::SystemVAmd64, "ELF64", true);
        let (edi, esi, eax) = (reg(0x38, 4), reg(0x30, 4), reg(0x00, 4));
        let func = PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![],
                ops: vec![
                    op(0, PcodeOpcode::Copy, Some(eax.clone()), vec![edi]),
                    op(1, PcodeOpcode::CBranch, None, vec![ram(0x3000), cst(1, 1)]),
                    op(2, PcodeOpcode::Copy, Some(esi), vec![cst(0, 4)]),
                    op(3, PcodeOpcode::Call, None, vec![ram(0x2000)]),
                    op(4, PcodeOpcode::Return, None, vec![eax]),
                ],
            }],
        };
        let found = infer_entry_register_param_use(&func, &namer, &|_| false, None);
        assert_eq!(found.read_arity, Some(1));
        assert_eq!(
            found.forwarded,
            vec![
                ForwardedArgumentSlots {
                    transfer: ArgumentTransfer::Direct(0x2000),
                    slots: vec![0, 2, 3, 4, 5],
                },
                ForwardedArgumentSlots {
                    transfer: ArgumentTransfer::Direct(0x3000),
                    slots: vec![0, 1, 2, 3, 4, 5],
                },
            ]
        );
    }

    #[test]
    fn running_off_the_end_of_the_decoded_body_hands_the_live_slots_on() {
        // `mov eax, edi` and then nothing: the decode window ended before
        // the code did, and the next instruction receives every live slot.
        // A block ending in `ret` hands nothing on.
        let namer = namer_for(CallingConvention::SystemVAmd64, "ELF64", true);
        let (edi, eax) = (reg(0x38, 4), reg(0x00, 4));
        let body = |last: PcodeOp| PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![],
                ops: vec![
                    op(0, PcodeOpcode::Copy, Some(eax.clone()), vec![edi.clone()]),
                    last,
                ],
            }],
        };
        let runs_off = body(op(
            1,
            PcodeOpcode::IntAdd,
            Some(eax.clone()),
            vec![eax.clone(), cst(1, 4)],
        ));
        let found = infer_entry_register_param_use(&runs_off, &namer, &|_| false, None);
        assert_eq!(
            found.forwarded,
            vec![ForwardedArgumentSlots {
                transfer: ArgumentTransfer::Opaque,
                slots: vec![0, 1, 2, 3, 4, 5],
            }]
        );
        let returns = body(op(1, PcodeOpcode::Return, None, vec![eax.clone()]));
        let found = infer_entry_register_param_use(&returns, &namer, &|_| false, None);
        assert!(found.forwarded.is_empty(), "{found:?}");
    }

    #[test]
    fn a_load_from_the_callers_argument_area_is_a_stack_argument_read() {
        // `mov rax, [rsp + off]; ret` at entry (SysV x86-64, stack arguments
        // from entry `rsp + 8`). `[rsp]` is the return address and below
        // `rsp` are this function's own locals.
        let namer = namer_for(CallingConvention::SystemVAmd64, "ELF64", true);
        let (rsp, rax, addr) = (reg(0x20, 8), reg(0x00, 8), uniq(0x100, 8));
        let reads_at = |offset: i64, base: Option<i64>| {
            let func = PcodeFunction {
                blocks: vec![PcodeBasicBlock {
                    index: 0,
                    start_address: 0x1000,
                    successors: vec![],
                    ops: vec![
                        op(
                            0,
                            PcodeOpcode::IntAdd,
                            Some(addr.clone()),
                            vec![rsp.clone(), cst(offset, 8)],
                        ),
                        op(
                            1,
                            PcodeOpcode::Load,
                            Some(rax.clone()),
                            vec![cst(3, 8), addr.clone()],
                        ),
                        op(2, PcodeOpcode::Return, None, vec![rax.clone()]),
                    ],
                }],
            };
            infer_entry_register_param_use(&func, &namer, &|_| false, base).reads_stack_arguments
        };
        assert!(reads_at(8, Some(8)), "first stack argument");
        assert!(reads_at(0x18, Some(8)), "third stack argument");
        assert!(!reads_at(0, Some(8)), "return address");
        assert!(!reads_at(-8, Some(8)), "own local");
        assert!(!reads_at(8, None), "convention unknown");
    }

    #[test]
    fn a_branch_inside_the_body_hands_nothing_on() {
        let namer = namer_for(CallingConvention::SystemVAmd64, "ELF64", true);
        let func = PcodeFunction {
            blocks: vec![
                PcodeBasicBlock {
                    index: 0,
                    start_address: 0x1000,
                    successors: vec![1],
                    ops: vec![op(0, PcodeOpcode::Branch, None, vec![ram(0x1004)])],
                },
                PcodeBasicBlock {
                    index: 1,
                    start_address: 0x1004,
                    successors: vec![],
                    ops: vec![op(1, PcodeOpcode::Return, None, vec![])],
                },
            ],
        };
        let found = infer_entry_register_param_use(&func, &namer, &|_| false, None);
        assert_eq!(found, EntryRegisterParamUse::default());

        // `je .Lend; ...; .Lend: nop; ret`: the `nop` lifts to no p-code op,
        // so no op starts at the branch target, yet it is this body's code.
        let to_nop = PcodeFunction {
            blocks: vec![
                PcodeBasicBlock {
                    index: 0,
                    start_address: 0x1000,
                    successors: vec![1],
                    ops: vec![op(
                        0,
                        PcodeOpcode::CBranch,
                        None,
                        vec![ram(0x100c), cst(1, 1)],
                    )],
                },
                PcodeBasicBlock {
                    index: 1,
                    start_address: 0x1004,
                    successors: vec![],
                    ops: vec![
                        op(1, PcodeOpcode::Copy, Some(reg(0x00, 8)), vec![cst(0, 8)]),
                        op(4, PcodeOpcode::Return, None, vec![]),
                    ],
                },
            ],
        };
        let found = infer_entry_register_param_use(&to_nop, &namer, &|_| false, None);
        assert!(found.forwarded.is_empty(), "{found:?}");
    }

    #[test]
    fn receivers_the_body_cannot_name_are_reported_by_kind() {
        // An indirect call and an indirect jump with no resolved table hand
        // the live argument registers to a pointer; a userop the caller says
        // reads the registers (a supervisor call) hands them to the kernel.
        // A userop it says does not, and a jump table with successors,
        // receive nothing.
        let namer = namer_for(CallingConvention::SystemVAmd64, "ELF64", true);
        let rax = reg(0x00, 8);
        let single = |opcode: PcodeOpcode, inputs: Vec<Varnode>, successors: Vec<u32>| {
            let mut blocks = vec![PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: successors.clone(),
                ops: vec![op(0, opcode, None, inputs)],
            }];
            for index in successors {
                blocks.push(PcodeBasicBlock {
                    index,
                    start_address: 0x1000 + u64::from(index) * 0x10,
                    successors: vec![],
                    ops: vec![op(index, PcodeOpcode::Return, None, vec![])],
                });
            }
            PcodeFunction { blocks }
        };
        let unnamed = |found: EntryRegisterParamUse| {
            found
                .forwarded
                .into_iter()
                .filter(|site| !matches!(site.transfer, ArgumentTransfer::Direct(_)))
                .map(|site| (site.transfer, site.slots))
                .collect::<Vec<_>>()
        };
        let all = |transfer| vec![(transfer, vec![0, 1, 2, 3, 4, 5])];
        let syscall = |op: &PcodeOp| op.inputs.first().is_some_and(|i| i.constant_val == 5);
        for (label, func, expected) in [
            (
                "call through a pointer",
                single(PcodeOpcode::CallInd, vec![rax.clone()], vec![]),
                all(ArgumentTransfer::Indirect),
            ),
            (
                "unresolved indirect jump",
                single(PcodeOpcode::BranchInd, vec![rax.clone()], vec![]),
                all(ArgumentTransfer::Indirect),
            ),
            (
                "resolved jump table",
                single(PcodeOpcode::BranchInd, vec![rax.clone()], vec![1, 2]),
                vec![],
            ),
            (
                "supervisor call",
                single(PcodeOpcode::CallOther, vec![cst(5, 4)], vec![]),
                all(ArgumentTransfer::Opaque),
            ),
            (
                "other userop",
                single(PcodeOpcode::CallOther, vec![cst(6, 4)], vec![]),
                vec![],
            ),
        ] {
            assert_eq!(
                unnamed(infer_entry_register_param_use(
                    &func, &namer, &syscall, None
                )),
                expected,
                "{label}"
            );
        }
    }

    #[test]
    fn partial_write_keeps_unmodified_entry_register_bytes_live() {
        let namer = namer_for(CallingConvention::SystemVAmd64, "ELF64", true);
        let (edi, esi, eax, dl, edx) = (
            reg(0x38, 4),
            reg(0x30, 4),
            reg(0x00, 4),
            reg(0x10, 1),
            reg(0x10, 4),
        );
        let func = PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![],
                ops: vec![
                    op(0, PcodeOpcode::Copy, Some(eax.clone()), vec![edi]),
                    op(
                        1,
                        PcodeOpcode::IntAdd,
                        Some(eax.clone()),
                        vec![eax.clone(), esi],
                    ),
                    // `xor dl, dl` clears one byte of the incoming RDX slot.
                    op(
                        2,
                        PcodeOpcode::IntXor,
                        Some(dl.clone()),
                        vec![dl.clone(), dl],
                    ),
                    // The remaining bytes still come from the third argument.
                    op(
                        3,
                        PcodeOpcode::IntAdd,
                        Some(eax.clone()),
                        vec![eax.clone(), edx],
                    ),
                    op(4, PcodeOpcode::Return, None, vec![eax]),
                ],
            }],
        };

        assert_eq!(infer_entry_register_param_arity(&func, &namer), Some(3));
    }

    #[test]
    fn overwritten_low_byte_alone_does_not_keep_an_entry_parameter_live() {
        let namer = namer_for(CallingConvention::SystemVAmd64, "ELF64", true);
        let (edi, esi, eax, dl) = (reg(0x38, 4), reg(0x30, 4), reg(0x00, 4), reg(0x10, 1));
        let func = PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![],
                ops: vec![
                    op(0, PcodeOpcode::Copy, Some(eax.clone()), vec![edi]),
                    op(
                        1,
                        PcodeOpcode::IntAdd,
                        Some(eax.clone()),
                        vec![eax.clone(), esi],
                    ),
                    op(
                        2,
                        PcodeOpcode::IntXor,
                        Some(dl.clone()),
                        vec![dl.clone(), dl.clone()],
                    ),
                    op(
                        3,
                        PcodeOpcode::IntAdd,
                        Some(eax.clone()),
                        vec![eax.clone(), dl],
                    ),
                    op(4, PcodeOpcode::Return, None, vec![eax]),
                ],
            }],
        };

        assert_eq!(infer_entry_register_param_arity(&func, &namer), Some(2));
    }

    #[test]
    fn setter_store_through_pointer_param_preserves_both_params() {
        let namer = namer_for(CallingConvention::SystemVAmd64, "ELF64", true);
        let rdi = reg(0x38, 8);
        let esi = reg(0x30, 4);
        let func = PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![],
                ops: vec![
                    op(0, PcodeOpcode::Store, None, vec![cst(0, 4), rdi, esi]),
                    op(1, PcodeOpcode::Return, None, vec![cst(0, 8)]),
                ],
            }],
        };
        assert_eq!(infer_entry_register_param_arity(&func, &namer), Some(2));
    }

    #[test]
    fn stack_spilled_parameters_read_back_in_o0_prologue_are_preserved() {
        let namer = namer_for(CallingConvention::SystemVAmd64, "ELF64", true);
        let rbp = reg(0x28, 8);
        let rdi = reg(0x38, 8);
        let esi = reg(0x30, 4);
        let eax = reg(0x00, 4);
        let t1 = uniq(0x100, 8);
        let t2 = uniq(0x108, 8);
        let t3 = uniq(0x110, 4);
        let func = PcodeFunction {
            blocks: vec![
                PcodeBasicBlock {
                    index: 0,
                    start_address: 0x1000,
                    successors: vec![1],
                    ops: vec![
                        op(
                            0,
                            PcodeOpcode::IntAdd,
                            Some(t1.clone()),
                            vec![rbp.clone(), cst(-8, 8)],
                        ),
                        op(
                            1,
                            PcodeOpcode::Store,
                            None,
                            vec![cst(0, 4), t1.clone(), rdi],
                        ),
                        op(
                            2,
                            PcodeOpcode::IntAdd,
                            Some(t2.clone()),
                            vec![rbp.clone(), cst(-12, 8)],
                        ),
                        op(3, PcodeOpcode::Store, None, vec![cst(0, 4), t2, esi]),
                    ],
                },
                PcodeBasicBlock {
                    index: 1,
                    start_address: 0x1020,
                    successors: vec![],
                    ops: vec![
                        op(
                            4,
                            PcodeOpcode::IntAdd,
                            Some(t1.clone()),
                            vec![rbp, cst(-12, 8)],
                        ),
                        op(5, PcodeOpcode::Load, Some(t3.clone()), vec![cst(0, 4), t1]),
                        op(6, PcodeOpcode::Copy, Some(eax.clone()), vec![t3]),
                        op(7, PcodeOpcode::Return, None, vec![eax]),
                    ],
                },
            ],
        };
        assert_eq!(infer_entry_register_param_arity(&func, &namer), Some(2));
    }

    #[test]
    fn arm32_push_through_the_mult_addr_cursor_does_not_make_r3_a_parameter() {
        // `push {r3, lr}` as the Thumb SLEIGH lifts it: the pushed block is
        // written through the register-space helper `mult_addr`, which still
        // holds a stack address at the `bl` that follows.
        let namer = namer_for(CallingConvention::Arm32, "ELF", false);
        let sp = reg(0x54, 4);
        let r0 = reg(0x20, 4);
        let r3 = reg(0x2c, 4);
        let lr = reg(0x58, 4);
        let mult_addr = reg(0x80, 4);
        let func = PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![],
                ops: vec![
                    op(
                        0,
                        PcodeOpcode::Copy,
                        Some(mult_addr.clone()),
                        vec![sp.clone()],
                    ),
                    op(
                        1,
                        PcodeOpcode::IntSub,
                        Some(mult_addr.clone()),
                        vec![mult_addr.clone(), cst(4, 4)],
                    ),
                    op(
                        2,
                        PcodeOpcode::Store,
                        None,
                        vec![cst(0, 4), mult_addr.clone(), lr],
                    ),
                    op(
                        3,
                        PcodeOpcode::IntSub,
                        Some(mult_addr.clone()),
                        vec![mult_addr.clone(), cst(4, 4)],
                    ),
                    op(
                        4,
                        PcodeOpcode::Store,
                        None,
                        vec![cst(0, 4), mult_addr.clone(), r3],
                    ),
                    op(5, PcodeOpcode::Copy, Some(sp.clone()), vec![mult_addr]),
                    op(6, PcodeOpcode::Call, None, vec![cst(0x2000, 4)]),
                    op(7, PcodeOpcode::Return, None, vec![r0]),
                ],
            }],
        };
        assert_eq!(infer_entry_register_param_arity(&func, &namer), None);
    }

    #[test]
    fn arm32_vpush_after_an_alignment_push_does_not_make_r3_a_parameter() {
        // `push {r3, lr}; vpush {d8}; bl f; vpop {d8}; pop {r3, pc}` as the
        // Thumb SLEIGH lifts it: `vpush`/`vpop` move `sp` by `2 * 4`,
        // computed into a temporary. The `d8` reload is not a read of `r3`.
        let namer = namer_for(CallingConvention::Arm32, "ELF", false);
        let sp = reg(0x54, 4);
        let r3 = reg(0x2c, 4);
        let lr = reg(0x58, 4);
        let pc = reg(0x5c, 4);
        let d8 = reg(0x340, 8);
        let ma = reg(0x80, 4);
        let (n1, n2) = (uniq(0x100, 4), uniq(0x104, 4));
        let mut ops = vec![
            // push {r3, lr}
            (PcodeOpcode::Copy, Some(ma.clone()), vec![sp.clone()]),
            (
                PcodeOpcode::IntSub,
                Some(ma.clone()),
                vec![ma.clone(), cst(4, 4)],
            ),
            (PcodeOpcode::Store, None, vec![cst(3, 8), ma.clone(), lr]),
            (
                PcodeOpcode::IntSub,
                Some(ma.clone()),
                vec![ma.clone(), cst(4, 4)],
            ),
            (
                PcodeOpcode::Store,
                None,
                vec![cst(3, 8), ma.clone(), r3.clone()],
            ),
            (PcodeOpcode::Copy, Some(sp.clone()), vec![ma.clone()]),
            // vpush {d8}
            (
                PcodeOpcode::IntMult,
                Some(n1.clone()),
                vec![cst(2, 4), cst(4, 4)],
            ),
            (PcodeOpcode::IntSub, Some(sp.clone()), vec![sp.clone(), n1]),
            (PcodeOpcode::Copy, Some(ma.clone()), vec![sp.clone()]),
            (
                PcodeOpcode::Store,
                None,
                vec![cst(3, 8), ma.clone(), d8.clone()],
            ),
            (PcodeOpcode::Call, None, vec![cst(0x2000, 4)]),
            // vpop {d8}
            (PcodeOpcode::Copy, Some(ma.clone()), vec![sp.clone()]),
            (
                PcodeOpcode::IntMult,
                Some(n2.clone()),
                vec![cst(2, 4), cst(4, 4)],
            ),
            (PcodeOpcode::IntAdd, Some(sp.clone()), vec![sp.clone(), n2]),
            (PcodeOpcode::Load, Some(d8), vec![cst(3, 8), ma.clone()]),
            // pop {r3, pc}
            (PcodeOpcode::Copy, Some(ma.clone()), vec![sp.clone()]),
            (PcodeOpcode::Load, Some(r3), vec![cst(3, 8), ma.clone()]),
            (
                PcodeOpcode::IntAdd,
                Some(ma.clone()),
                vec![ma.clone(), cst(4, 4)],
            ),
            (
                PcodeOpcode::Load,
                Some(pc.clone()),
                vec![cst(3, 8), ma.clone()],
            ),
            (
                PcodeOpcode::IntAdd,
                Some(ma.clone()),
                vec![ma.clone(), cst(4, 4)],
            ),
            (PcodeOpcode::Copy, Some(sp), vec![ma]),
            (PcodeOpcode::Return, None, vec![pc]),
        ];
        let func = PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![],
                ops: ops
                    .drain(..)
                    .enumerate()
                    .map(|(i, (opcode, out, inputs))| op(i as u32, opcode, out, inputs))
                    .collect(),
            }],
        };
        assert_eq!(infer_entry_register_param_arity(&func, &namer), None);
    }

    #[test]
    fn a_stack_address_passed_in_an_argument_register_confirms_the_spill() {
        // `sub sp, #8; str r1, [sp]; mov r0, sp; bl f`: the callee is handed
        // the slot `r1` was saved to, so `r1` is a parameter. The same
        // address in `r12`, which carries no argument, hands it nothing.
        let namer = namer_for(CallingConvention::Arm32, "ELF", false);
        let sp = reg(0x54, 4);
        let r1 = reg(0x24, 4);
        let build = |carrier: Varnode| PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![],
                ops: vec![
                    op(
                        0,
                        PcodeOpcode::IntSub,
                        Some(sp.clone()),
                        vec![sp.clone(), cst(8, 4)],
                    ),
                    op(
                        1,
                        PcodeOpcode::Store,
                        None,
                        vec![cst(0, 4), sp.clone(), r1.clone()],
                    ),
                    op(2, PcodeOpcode::Copy, Some(carrier), vec![sp.clone()]),
                    op(3, PcodeOpcode::Call, None, vec![cst(0x2000, 4)]),
                    op(4, PcodeOpcode::Return, None, vec![]),
                ],
            }],
        };
        assert_eq!(
            infer_entry_register_param_arity(&build(reg(0x20, 4)), &namer),
            Some(2),
            "handed to the callee in r0"
        );
        assert_eq!(
            infer_entry_register_param_arity(&build(reg(0x50, 4)), &namer),
            None,
            "held in r12"
        );
    }

    #[test]
    fn arm32_dead_alignment_spill_with_later_zeroing_or_reuse_does_not_inflate_arity() {
        let namer = namer_for(CallingConvention::Arm32, "ELF", false);
        let sp = reg(0x54, 4);
        let r0 = reg(0x20, 4);
        let r3 = reg(0x2c, 4);
        let lr = reg(0x58, 4);
        let t_lr = uniq(0x100, 4);

        // `push {r3, lr}; movs r0, #1; bl helper; eor r3, r3; add r0, r0, r3; pop {r3, pc}`
        let func = PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![],
                ops: vec![
                    op(
                        0,
                        PcodeOpcode::IntSub,
                        Some(sp.clone()),
                        vec![sp.clone(), cst(8, 4)],
                    ),
                    op(
                        1,
                        PcodeOpcode::Store,
                        None,
                        vec![cst(0, 4), sp.clone(), r3.clone()],
                    ),
                    op(
                        2,
                        PcodeOpcode::IntAdd,
                        Some(t_lr.clone()),
                        vec![sp.clone(), cst(4, 4)],
                    ),
                    op(3, PcodeOpcode::Store, None, vec![cst(0, 4), t_lr, lr]),
                    op(4, PcodeOpcode::Call, None, vec![cst(0x2000, 4)]),
                    op(
                        5,
                        PcodeOpcode::IntXor,
                        Some(r3.clone()),
                        vec![r3.clone(), r3.clone()],
                    ),
                    op(
                        6,
                        PcodeOpcode::IntAdd,
                        Some(r0.clone()),
                        vec![r0.clone(), r3.clone()],
                    ),
                    op(7, PcodeOpcode::Load, Some(r3), vec![cst(0, 4), sp.clone()]),
                    op(
                        8,
                        PcodeOpcode::IntAdd,
                        Some(sp.clone()),
                        vec![sp, cst(8, 4)],
                    ),
                    op(9, PcodeOpcode::Return, None, vec![r0]),
                ],
            }],
        };
        assert_eq!(infer_entry_register_param_arity(&func, &namer), None);
    }

    #[test]
    fn zero_in_left_operand_of_int_and_or_mult_does_not_count_param() {
        let namer = namer_for(CallingConvention::WindowsX64, "PE", true);
        let r9d = reg(0x88, 4);
        let r8d = reg(0x80, 4);
        let func = PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![],
                ops: vec![
                    op(
                        0,
                        PcodeOpcode::IntAnd,
                        Some(r9d.clone()),
                        vec![cst(0, 4), r9d],
                    ),
                    op(
                        1,
                        PcodeOpcode::IntMult,
                        Some(r8d.clone()),
                        vec![cst(0, 4), r8d],
                    ),
                    op(2, PcodeOpcode::Return, None, vec![cst(0, 8)]),
                ],
            }],
        };
        assert_eq!(infer_entry_register_param_arity(&func, &namer), None);
    }

    #[test]
    fn unique_space_x86_param_varnodes_and_ch_dh_are_recognized() {
        let namer = namer_for(CallingConvention::WindowsX64, "PE", true);
        // Legacy UNIQUE_SPACE_ID alias for RDX (`X86_REG_BASE + 2 * 8`) -> param 2 (index 1).
        let unique_rdx = uniq(fission_pcode_ir::arch::x86::X86_REG_BASE + 2 * 8, 8);
        let rax = reg(0x00, 8);
        let func = PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![],
                ops: vec![
                    op(0, PcodeOpcode::Copy, Some(rax.clone()), vec![unique_rdx]),
                    op(1, PcodeOpcode::Return, None, vec![rax]),
                ],
            }],
        };
        assert_eq!(infer_entry_register_param_arity(&func, &namer), Some(2));
    }

    #[test]
    fn hexagon_pair_write_clears_both_covered_parameter_slots() {
        use crate::apply::ensure_cspec;
        use fission_pcode_ir::space::RUST_SLEIGH_REGISTER_SPACE_ID;

        let mut options = NirRenderOptions {
            calling_convention: CallingConvention::Generic,
            language_id: Some("Hexagon:LE:32:default".to_string()),
            compiler_spec_id: Some("default".to_string()),
            format: "ELF".to_string(),
            is_64bit: false,
            is_big_endian: false,
            pointer_size: 4,
            ..Default::default()
        };
        ensure_cspec(&mut options, &Default::default());
        let namer = RegisterNamer::from_options(&options);
        let pair = |offset, size| Varnode {
            space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        };
        let r3r2 = pair(0x08, 8);
        let r2 = pair(0x08, 4);
        assert_eq!(integer_param_byte_mask(&namer, &r2), Some((2, 0xffff_ffff)));
        assert_eq!(
            integer_param_byte_masks(&namer, &r3r2),
            vec![(2, 0xffff_ffff), (3, 0xffff_ffff)]
        );

        // `R3R2 = 0; return R2;` reads R2 after the pair write; it must not
        // confirm R2 as an untouched entry parameter just because the write
        // was wider than one slot.
        let func = PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![],
                ops: vec![
                    op(0, PcodeOpcode::Copy, Some(r3r2), vec![cst(0, 8)]),
                    op(1, PcodeOpcode::Return, None, vec![r2]),
                ],
            }],
        };
        assert_eq!(infer_entry_register_param_arity(&func, &namer), None);
    }

    /// `R1R0` makes R0 and R1 one alias family; each is its own parameter.
    #[test]
    fn hexagon_halves_of_one_register_pair_are_two_parameters() {
        use crate::apply::ensure_cspec;
        use fission_pcode_ir::space::RUST_SLEIGH_REGISTER_SPACE_ID;

        let mut options = NirRenderOptions {
            calling_convention: CallingConvention::Generic,
            language_id: Some("Hexagon:LE:32:default".to_string()),
            compiler_spec_id: Some("default".to_string()),
            format: "ELF".to_string(),
            is_64bit: false,
            is_big_endian: false,
            pointer_size: 4,
            ..Default::default()
        };
        ensure_cspec(&mut options, &Default::default());
        let namer = RegisterNamer::from_options(&options);
        let register = |offset, size| Varnode {
            space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        };
        // R0, R1, R1.h, R1R0.
        for (offset, size, slot) in [(0, 4, 0), (4, 4, 1), (6, 2, 1), (0, 8, 0)] {
            let vn = register(offset, size);
            assert_eq!(namer.integer_param_slot_for_varnode(&vn), Some(slot));
            assert_eq!(
                namer.register_name_with_param_owned(offset, size),
                Some((format!("param_{}", slot + 1), Some(slot)))
            );
        }
        let func = PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![],
                ops: vec![
                    op(
                        0,
                        PcodeOpcode::IntSub,
                        Some(register(0, 4)),
                        vec![register(0, 4), register(4, 4)],
                    ),
                    op(1, PcodeOpcode::Return, None, vec![register(0, 4)]),
                ],
            }],
        };
        assert_eq!(infer_entry_register_param_arity(&func, &namer), Some(2));
    }

    #[test]
    fn hexagon_pair_store_then_lower_lane_load_confirms_only_that_slot() {
        use crate::apply::ensure_cspec;
        use fission_pcode_ir::space::RUST_SLEIGH_REGISTER_SPACE_ID;

        let mut options = NirRenderOptions {
            calling_convention: CallingConvention::Generic,
            language_id: Some("Hexagon:LE:32:default".to_string()),
            compiler_spec_id: Some("default".to_string()),
            format: "ELF".to_string(),
            is_64bit: false,
            is_big_endian: false,
            pointer_size: 4,
            ..Default::default()
        };
        ensure_cspec(&mut options, &Default::default());
        let namer = RegisterNamer::from_options(&options);
        let sp_offset = namer.stack_pointer_offset.expect("Hexagon SP");
        let sp = Varnode {
            space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
            offset: sp_offset,
            size: 4,
            is_constant: false,
            constant_val: 0,
        };
        let pair = Varnode {
            space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
            offset: 0x08,
            size: 8,
            is_constant: false,
            constant_val: 0,
        };
        let load_addr = uniq(0x900, 4);
        let loaded = uniq(0x910, 4);
        let func = PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![],
                ops: vec![
                    // Spill R3R2 (params 2 and 3) to [SP], then reload only the
                    // low 32-bit lane at [SP]; only param index 2 is confirmed.
                    op(
                        0,
                        PcodeOpcode::Store,
                        None,
                        vec![cst(3, 4), sp.clone(), pair],
                    ),
                    op(
                        1,
                        PcodeOpcode::IntAdd,
                        Some(load_addr.clone()),
                        vec![sp, cst(0, 4)],
                    ),
                    op(
                        2,
                        PcodeOpcode::Load,
                        Some(loaded),
                        vec![cst(3, 4), load_addr],
                    ),
                    op(3, PcodeOpcode::Return, None, vec![cst(0, 4)]),
                ],
            }],
        };
        assert_eq!(infer_entry_register_param_arity(&func, &namer), Some(3));
    }

    #[test]
    fn x86_32_infers_regparm_and_fastcall_register_param_offsets() {
        let namer = namer_for(CallingConvention::X86_32, "ELF", false);
        let eax = reg(0x0, 4);
        let ecx = reg(0x4, 4);
        let edx = reg(0x8, 4);
        let make_fn = |ops: Vec<PcodeOp>| PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                ops,
                successors: Vec::new(),
            }],
        };

        // regparm(2): reads EAX and EDX -> [EAX, EDX].
        let rp2 = make_fn(vec![
            op(
                0,
                PcodeOpcode::IntAdd,
                Some(eax.clone()),
                vec![eax.clone(), edx.clone()],
            ),
            op(1, PcodeOpcode::Return, None, vec![eax.clone()]),
        ]);
        assert_eq!(
            infer_x86_32_register_param_offsets(&rp2, &namer),
            vec![0x0, 0x8]
        );

        // fastcall: reads ECX and EDX -> [ECX, EDX].
        let fc2 = make_fn(vec![
            op(
                0,
                PcodeOpcode::IntAdd,
                Some(eax.clone()),
                vec![ecx.clone(), edx.clone()],
            ),
            op(1, PcodeOpcode::Return, None, vec![eax.clone()]),
        ]);
        assert_eq!(
            infer_x86_32_register_param_offsets(&fc2, &namer),
            vec![0x4, 0x8]
        );

        // regparm(3): reads EAX, ECX, EDX -> [EAX, EDX, ECX].
        let rp3 = make_fn(vec![
            op(
                0,
                PcodeOpcode::IntAdd,
                Some(eax.clone()),
                vec![eax.clone(), ecx.clone()],
            ),
            op(
                1,
                PcodeOpcode::IntAdd,
                Some(eax.clone()),
                vec![eax.clone(), edx.clone()],
            ),
            op(2, PcodeOpcode::Return, None, vec![eax.clone()]),
        ]);
        assert_eq!(
            infer_x86_32_register_param_offsets(&rp3, &namer),
            vec![0x0, 0x8, 0x4]
        );

        // cdecl: zeroes EAX via xor and returns it -> empty.
        let cdecl = make_fn(vec![
            op(
                0,
                PcodeOpcode::IntXor,
                Some(eax.clone()),
                vec![eax.clone(), eax.clone()],
            ),
            op(1, PcodeOpcode::Return, None, vec![eax.clone()]),
        ]);
        assert!(infer_x86_32_register_param_offsets(&cdecl, &namer).is_empty());
    }
}
