//! Ghidra-compatible FID (Function ID) full *and* specific hash computation.
//!
//! Ports `MessageDigestFidHasher.hash()`
//! (`Ghidra/Features/FunctionID/.../hash/MessageDigestFidHasher.java`): an
//! FNV-1a 64-bit digest, computed twice in one pass (full and specific),
//! over each code unit's masked bytes (see [`super::instruction_pattern_mask`])
//! plus a per-operand mixing step, including simple memory operands
//! (`[reg]`, `[reg+disp]`) and SIB addressing.
//!
//! RIP-relative operands (memory loads *and* `LEA`) need no special
//! handling: Fission's runtime resolves them to a literal target address at
//! decode time (`BoundOperand::Immediate`). For the *full* hash,
//! `MessageDigestFidHasher.java` mixes `Address` and `Scalar` objects
//! identically (`fullUpdate += 0xfeeddead` either way). For the *specific*
//! hash they diverge -- but not the way the object type alone would
//! suggest: empirically (a headless Ghidra script printing
//! `OperandType.isAddress`/`getOperandType` for several real instructions --
//! see `fid_full_hash_matches_ghidra_exactly_for_rip_relative_memory_load`/
//! `_lea` and the specific-hash tests below), a dereferenced RIP-relative
//! memory *load* is `isAddress=true` (placeholder), while `LEA`'s computed
//! value is `isAddress=false` (real value used) even though both are
//! "addresses" in a colloquial sense -- LEA computes a value, it doesn't
//! dereference one. The signal that actually matches Ghidra's classification
//! is `RuntimeFixedHandle::space == "ram"`: true for memory dereferences
//! *and*, surprisingly, direct `CALL`/`JMP` targets (both resolve through
//! the code/ram address space), false for `LEA` and plain immediates (both
//! land in `"const"` space). See `mix_operand`'s doc comment for the full
//! reasoning and `tests.rs` for the Ghidra cross-checks.
//!
//! Not relocation-aware yet (`MessageDigestFidHasher.java`'s
//! `hasRelocation` check, which forces the placeholder regardless of the
//! above when an operand's bytes carry a relocation) -- see
//! `compute_fid_hashes`'s doc comment for the concrete, bounded impact of
//! that gap.
//!
//! A wrong operand mix would make the hash wrong in a way nothing could
//! ever detect (unlike an incomplete extent, which just produces `None`),
//! so unhandled memory-address shapes (address computed through an op
//! `trace_simple_memory_address` doesn't recognize) fail the whole
//! function's hash rather than silently mixing a placeholder for something
//! that isn't actually a scalar or omitting an operand Ghidra wouldn't.

use super::*;
use crate::compiler::CompiledDisplayPiece;

/// Ghidra's `getOpObjects(ii)` returns multiple sub-objects for one display
/// operand (e.g. a memory reference is `[Register(base), Scalar(disp)]`, or
/// for SIB addressing `[Register(base), Register(index), Scalar(scale),
/// Scalar(disp)]` -- cross-checked against real Ghidra 12.0.4, which prints
/// a `Scalar(scale)` object even when `scale == 1` and omits the
/// displacement `Scalar` entirely when `disp == 0`, see
/// `fid_full_hash_matches_ghidra_exactly_for_sib_addressing` below); this is
/// the address-shape Fission recovers for the "ram"-space handles that
/// `RuntimeConstructState` doesn't otherwise carry a `BoundOperand` for, by
/// tracing backward through this instruction's own p-code from the handle's
/// `(offset_space, offset_offset, offset_size)` triple to whichever earlier
/// op computed it.
enum MemoryAddressShape {
    /// `[reg]` -- SLEIGH register-space offset of the base register.
    Register(u64),
    /// `[reg+disp]` / `[reg-disp]` -- base register offset, signed displacement.
    RegisterPlusConstant(u64, i64),
    /// `[base+index*scale]` / `[base+index*scale+disp]` -- SIB addressing.
    /// The scale and displacement values are tracked (not just presence) for
    /// the specific hash, which mixes small (`-256 < v < 256`) compound-operand
    /// scalars by their real value -- see `mix_memory_operand`.
    BaseIndexScale {
        base: u64,
        index: u64,
        displacement: Option<i64>,
        scale: i64,
    },
}

/// If `varnode` is itself a register (not produced by any op -- e.g. a raw
/// input to this instruction's p-code), returns its register-space offset.
/// The address a lone `LOAD`/`STORE` in this instruction dereferences.
///
/// The handle route to a memory operand is not always populated: a store
/// destination such as `mov dword ptr [RBX],EAX` arrives with an entirely
/// empty `RuntimeFixedHandle` -- no space, no offset space, no sizes -- and an
/// operand subtable carrying no handles of its own, so there is no varnode for
/// [`trace_simple_memory_address`] to start from. The p-code still says
/// exactly what the address is, and `LOAD`/`STORE` name it directly as their
/// address input.
///
/// Restricted to instructions with exactly one such op on purpose: with two,
/// nothing here proves which display operand owns which, and a wrong operand
/// mix is the failure mode this module refuses to risk.
fn sole_dereferenced_address(
    ops: &[fission_pcode_ir::PcodeOp],
) -> Option<&fission_pcode_ir::Varnode> {
    let mut found = None;
    for op in ops {
        if !matches!(
            op.opcode,
            fission_pcode_ir::PcodeOpcode::Load | fission_pcode_ir::PcodeOpcode::Store
        ) {
            continue;
        }
        // Both carry `(space_id_const, address, ...)`.
        let address = op.inputs.get(1)?;
        if found.replace(address).is_some() {
            return None;
        }
    }
    found
}

fn as_register_offset(v: &fission_pcode_ir::Varnode, register_space_index: u64) -> Option<u64> {
    (!v.is_constant && u64::from(v.space_id) == register_space_index).then_some(v.offset)
}

/// If `varnode` was computed by an `IntAdd(register, constant)` op earlier
/// in `ops` (either input order), returns the register's offset and the
/// constant. Used both directly (`[reg+disp]`) and as a sub-match inside SIB
/// base+disp folding.
fn producer_reg_plus_const(
    ops: &[fission_pcode_ir::PcodeOp],
    v: &fission_pcode_ir::Varnode,
    register_space_index: u64,
) -> Option<(u64, i64)> {
    let producer = ops
        .iter()
        .find(|op| op.output.as_ref().is_some_and(|out| out == v))?;
    if producer.opcode != fission_pcode_ir::PcodeOpcode::IntAdd {
        return None;
    }
    let [a, b] = producer.inputs.as_slice() else {
        return None;
    };
    if let Some(offset) = as_register_offset(a, register_space_index) {
        if b.is_constant {
            return Some((offset, b.constant_val as i64));
        }
    }
    if let Some(offset) = as_register_offset(b, register_space_index) {
        if a.is_constant {
            return Some((offset, a.constant_val as i64));
        }
    }
    None
}

/// If `varnode` was computed by an `IntMult(register, constant)` op earlier
/// in `ops` (either input order) -- SLEIGH's encoding of `index*scale` --
/// returns the index register's offset and the scale.
fn producer_scaled_index(
    ops: &[fission_pcode_ir::PcodeOp],
    v: &fission_pcode_ir::Varnode,
    register_space_index: u64,
) -> Option<(u64, i64)> {
    let producer = ops
        .iter()
        .find(|op| op.output.as_ref().is_some_and(|out| out == v))?;
    if producer.opcode != fission_pcode_ir::PcodeOpcode::IntMult {
        return None;
    }
    let [a, b] = producer.inputs.as_slice() else {
        return None;
    };
    if let Some(offset) = as_register_offset(a, register_space_index) {
        if b.is_constant {
            return Some((offset, b.constant_val as i64));
        }
    }
    if let Some(offset) = as_register_offset(b, register_space_index) {
        if a.is_constant {
            return Some((offset, a.constant_val as i64));
        }
    }
    None
}

/// Trace a memory operand's address computation backward through `ops`
/// (this instruction's own p-code) to recover a [`MemoryAddressShape`].
/// `target` identifies the address-holding varnode via the owning handle's
/// `RuntimeFixedHandle::{offset_space, offset_offset, offset_size}`.
///
/// Handles a bare register, register+constant `IntAdd` (simple displacement),
/// and SIB addressing (`base + index*scale` optionally folded with a
/// displacement, observed as either `IntAdd(base,disp) -> IntMult(index,scale)
/// -> IntAdd(combine)` when `disp != 0`, or directly `IntMult(index,scale) ->
/// IntAdd(base,combine)` when `disp == 0` -- both cross-checked against
/// Fission's own p-code output for real SIB instructions). Only reached for
/// handles the runtime didn't already resolve to a `BoundOperand` directly
/// (RIP-relative addressing, for instance, never reaches this function --
/// see the module doc comment). Returns `None` for anything else rather
/// than guess.
fn trace_simple_memory_address(
    ops: &[fission_pcode_ir::PcodeOp],
    register_space_index: u64,
    target_space_id: u64,
    target_offset: u64,
    target_size: u32,
) -> Option<MemoryAddressShape> {
    let matches_target = |v: &fission_pcode_ir::Varnode| -> bool {
        v.space_id == target_space_id && v.offset == target_offset && v.size == target_size
    };

    let producer = ops
        .iter()
        .find(|op| op.output.as_ref().is_some_and(matches_target))?;

    match producer.opcode {
        fission_pcode_ir::PcodeOpcode::IntAdd => {
            let [a, b] = producer.inputs.as_slice() else {
                return None;
            };
            // Simple `[reg+disp]`: reg + const directly.
            if let Some(offset) = as_register_offset(a, register_space_index) {
                if b.is_constant {
                    return Some(MemoryAddressShape::RegisterPlusConstant(
                        offset,
                        b.constant_val as i64,
                    ));
                }
            }
            if let Some(offset) = as_register_offset(b, register_space_index) {
                if a.is_constant {
                    return Some(MemoryAddressShape::RegisterPlusConstant(
                        offset,
                        a.constant_val as i64,
                    ));
                }
            }
            // SIB: one side is `index*scale` (an IntMult producer); the
            // other is either a bare base register (no displacement) or
            // itself an `IntAdd(base,disp)` producer (folded displacement).
            for (base_side, index_side) in [(a, b), (b, a)] {
                let Some((index_offset, scale)) =
                    producer_scaled_index(ops, index_side, register_space_index)
                else {
                    continue;
                };
                if let Some(base_offset) = as_register_offset(base_side, register_space_index) {
                    return Some(MemoryAddressShape::BaseIndexScale {
                        base: base_offset,
                        index: index_offset,
                        displacement: None,
                        scale,
                    });
                }
                if let Some((base_offset, disp)) =
                    producer_reg_plus_const(ops, base_side, register_space_index)
                {
                    return Some(MemoryAddressShape::BaseIndexScale {
                        base: base_offset,
                        index: index_offset,
                        displacement: Some(disp),
                        scale,
                    });
                }
            }
            None
        }
        fission_pcode_ir::PcodeOpcode::Copy => {
            let input = producer.inputs.first()?;
            let offset = as_register_offset(input, register_space_index)?;
            // AArch64 post-index writeback (`ldp x29,x30,[sp],#0x10`): the
            // *address* used for this access is a bare register copy (a
            // snapshot taken before the writeback below applies -- the base
            // register itself is mutated separately, for the *next*
            // instruction to see), but Ghidra's `getOpObjects` still
            // includes the writeback displacement as part of this display
            // operand's object list. Look for a self-referential
            // `IntAdd(reg, const) -> reg` elsewhere in this instruction's
            // p-code (the writeback op -- it never feeds this Copy at all).
            if let Some(disp) = find_self_writeback_displacement(ops, register_space_index, offset)
            {
                return Some(MemoryAddressShape::RegisterPlusConstant(offset, disp));
            }
            Some(MemoryAddressShape::Register(offset))
        }
        _ => None,
    }
}

/// Finds a `reg = reg + const` (or `const + reg`) op elsewhere in `ops`
/// whose output writes back into the exact same register-space varnode as
/// `base_offset` -- AArch64 post-index addressing's writeback, which
/// doesn't feed the access's own address computation (see
/// `trace_simple_memory_address`'s `Copy` arm) but still needs to be mixed
/// into the specific hash as this operand's displacement.
fn find_self_writeback_displacement(
    ops: &[fission_pcode_ir::PcodeOp],
    register_space_index: u64,
    base_offset: u64,
) -> Option<i64> {
    ops.iter().find_map(|op| {
        if op.opcode != fission_pcode_ir::PcodeOpcode::IntAdd {
            return None;
        }
        let out = op.output.as_ref()?;
        if !(!out.is_constant && out.space_id == register_space_index && out.offset == base_offset)
        {
            return None;
        }
        let [a, b] = op.inputs.as_slice() else {
            return None;
        };
        if as_register_offset(a, register_space_index) == Some(base_offset) && b.is_constant {
            return Some(b.constant_val as i64);
        }
        if as_register_offset(b, register_space_index) == Some(base_offset) && a.is_constant {
            return Some(a.constant_val as i64);
        }
        None
    })
}

/// One display operand's contribution to both digests, plus whether it
/// counted toward `specificAdditionalSize` (mirrors `MessageDigestFidHasher.
/// java`'s `specificCount` -- incremented once per `Scalar` sub-object whose
/// *real* value was mixed in, not once per operand).
struct OperandContribution {
    full: i32,
    specific: i32,
    specific_count: u32,
}

const SCALAR_PLACEHOLDER: i32 = 0xfeed_dead_u32 as i32;

fn reg_mix(offset: u64) -> Option<i32> {
    let offset = i32::try_from(offset).ok()?;
    Some(offset.wrapping_add(7_654_321).wrapping_mul(98_777))
}

/// Mixes one `Scalar` sub-object of a *compound* operand (a memory
/// reference's displacement or SIB scale -- never the whole display
/// operand). Ghidra's `else` branch (not `OperandType.isScalar`): the real
/// value is used only when `-256 < val < 256` (scale is always 1/2/4/8, so
/// always counts; displacement often doesn't). No relocation-awareness yet
/// (see module doc comment) -- deliberately not attempted rather than
/// guessed.
fn mix_compound_scalar(val: i64) -> (i32, bool) {
    let counted = (-256..256).contains(&val);
    let used = if counted {
        val
    } else {
        SCALAR_PLACEHOLDER as i64
    };
    let term = (used as i32).wrapping_add(1_234_567).wrapping_mul(67_999);
    (term, counted)
}

/// Mixing for a memory operand's object list (`[Register(base)]`,
/// `[Register(base), Scalar(disp)]`, or SIB's
/// `[Register(base), Register(index), Scalar(scale), Scalar(disp)?]`) --
/// every object accumulates into *one* `fullUpdate`/`specificUpdate` pair
/// before a single digest update each, mirroring `MessageDigestFidHasher.
/// java`'s per-operand loop (the outer `for (Object obj : opObjects)`
/// accumulates before `fullDigest.update(fullUpdate)`, not once per object).
/// A `Scalar` object always contributes the same flat `0xfeeddead`
/// placeholder to the *full* hash regardless of its actual value
/// (`fullUpdate += 0xfeeddead` in the Java source, unconditionally) -- so
/// SIB's scale-always-present + disp-if-nonzero shape can contribute the
/// placeholder once or twice there. The *specific* hash instead mixes each
/// `Scalar` sub-object's real value via [`mix_compound_scalar`] when small
/// enough.
fn mix_memory_operand(
    operand_index: usize,
    shape: &MemoryAddressShape,
) -> Option<OperandContribution> {
    let index_term = i32::try_from(operand_index)
        .ok()?
        .wrapping_add(1)
        .wrapping_mul(7777);
    let mut full = index_term;
    let mut specific = index_term;
    let mut specific_count = 0u32;
    match shape {
        MemoryAddressShape::Register(offset) => {
            let reg = reg_mix(*offset)?;
            full = full.wrapping_add(reg);
            specific = specific.wrapping_add(reg);
        }
        MemoryAddressShape::RegisterPlusConstant(offset, disp) => {
            let reg = reg_mix(*offset)?;
            full = full.wrapping_add(reg);
            specific = specific.wrapping_add(reg);
            full = full.wrapping_add(SCALAR_PLACEHOLDER);
            let (term, counted) = mix_compound_scalar(*disp);
            specific = specific.wrapping_add(term);
            specific_count += u32::from(counted);
        }
        MemoryAddressShape::BaseIndexScale {
            base,
            index,
            displacement,
            scale,
        } => {
            let base_reg = reg_mix(*base)?;
            let index_reg = reg_mix(*index)?;
            full = full.wrapping_add(base_reg).wrapping_add(index_reg);
            specific = specific.wrapping_add(base_reg).wrapping_add(index_reg);
            // The scale factor is always present as its own Scalar object
            // for SIB addressing, even when scale == 1.
            full = full.wrapping_add(SCALAR_PLACEHOLDER);
            let (scale_term, scale_counted) = mix_compound_scalar(*scale);
            specific = specific.wrapping_add(scale_term);
            specific_count += u32::from(scale_counted);
            if let Some(disp) = displacement {
                full = full.wrapping_add(SCALAR_PLACEHOLDER);
                let (disp_term, disp_counted) = mix_compound_scalar(*disp);
                specific = specific.wrapping_add(disp_term);
                specific_count += u32::from(disp_counted);
            }
        }
    }
    Some(OperandContribution {
        full,
        specific,
        specific_count,
    })
}

/// Ghidra's `FidHasher.SHORT_HASH_CODE_UNIT_LIMIT` (`FidService.java`):
/// functions with fewer code units than this are too generic to fingerprint
/// reliably and are never hashed.
pub const FID_SHORT_CODE_UNIT_LIMIT: usize = 4;

/// Port of `generic.hash.FNV1a64MessageDigest` -- byte-for-byte identical
/// update/reset semantics (offset basis, prime, and reset-after-digest).
pub(crate) struct Fnv1a64 {
    value: u64,
}

impl Fnv1a64 {
    const OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 1_099_511_628_211;

    pub(crate) fn new() -> Self {
        Self {
            value: Self::OFFSET_BASIS,
        }
    }

    fn update_byte(&mut self, byte: u8) {
        self.value ^= u64::from(byte);
        self.value = self.value.wrapping_mul(Self::PRIME);
    }

    pub(crate) fn update_bytes(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.update_byte(b);
        }
    }

    /// Mirrors `AbstractMessageDigest.update(int)`: big-endian byte order.
    pub(crate) fn update_i32(&mut self, value: i32) {
        self.update_bytes(&value.to_be_bytes());
    }

    pub(crate) fn digest_long(&mut self) -> u64 {
        let result = self.value;
        self.value = Self::OFFSET_BASIS;
        result
    }
}

/// Port of `X86InstructionSkipper`'s byte patterns: instructions that
/// compilers insert for alignment/padding and that would otherwise make two
/// semantically-identical functions hash differently. Excluded from the hash
/// entirely (not even as masked bytes) and not counted toward the code unit
/// total.
///
/// `X86InstructionSkipper` is the *only* `InstructionSkipper` implementation
/// anywhere in Ghidra (`Ghidra/Processors/x86/.../fid/hash/`) -- non-x86
/// architectures get zero skippers in real Ghidra. These byte patterns are
/// short (1-2 bytes) and could in principle collide with an unrelated
/// non-x86 instruction's encoding (most architectures use fixed 4-byte
/// instructions, which can never match a 1-2 byte pattern via the length-
/// sensitive slice equality below, but variable-length ones like ARM Thumb
/// or 68k could) -- so this must only run for x86, gated on
/// `CompiledFrontend::arch` (the SLEIGH `.ldefs` `processor` attribute,
/// e.g. `"x86"` vs `"AARCH64"`), not applied unconditionally.
const X86_SKIP_PATTERNS: &[&[u8]] = &[
    &[0x90],
    &[0x8b, 0xc0],
    &[0x8b, 0xc9],
    &[0x8b, 0xd2],
    &[0x8b, 0xdb],
    &[0x8b, 0xe4],
    &[0x8b, 0xed],
    &[0x8b, 0xf6],
    &[0x8b, 0xff],
];

pub(crate) fn x86_skip_instruction(arch: &str, bytes: &[u8]) -> bool {
    arch.eq_ignore_ascii_case("x86") && X86_SKIP_PATTERNS.iter().any(|pattern| *pattern == bytes)
}

/// Per-operand mixing for a display operand that resolved to a
/// `BoundOperand` directly (register or immediate -- memory operands go
/// through [`mix_memory_operand`] instead, since they never get a
/// `BoundOperand` at this level).
///
/// A register operand mixes in its SLEIGH register-space offset identically
/// for both digests (`obj instanceof Register` in the Java source).
///
/// An immediate is always the *whole* display operand at this level (SLEIGH
/// never surfaces a memory reference's displacement/scale as a top-level
/// `BoundOperand::Immediate` handle -- those go through
/// `trace_simple_memory_address` instead), matching Ghidra's
/// `OperandType.isScalar(operandType) == true` branch: the real value is
/// used unconditionally (no magnitude cap, unlike the compound-operand
/// branch) *unless* Ghidra would also flag `isAddress` -- which,
/// empirically (`fid_full_hash_matches_ghidra_exactly_for_specific_hash_*`/
/// `_aarch64_*` in `tests.rs`), is true for a dereferenced memory load
/// (`RuntimeFixedHandle::space == "ram"`, e.g. `mov eax,[rip+0x100]`) and
/// for a direct `CALL`/`JMP`/branch target (a *different* signal --
/// x86's `CALL rel32` also happens to resolve through `"ram"` space, but
/// AArch64's `bl` resolves through `"const"` space instead, so callers
/// derive this from `DecodedInstruction::flow_kind`/`direct_target`
/// instead of `RuntimeFixedHandle::space`), but **false** for `LEA` (its
/// computed value lands in `"const"` space, since it's a value, not a
/// dereference) and plain immediates (`mov eax,0x2a`, also `"const"`) --
/// both of which use their real value in the specific hash.
/// Ghidra's `obj instanceof Address` arm: the target of a direct branch or
/// call. The address value itself is never hashed -- both digests receive the
/// scalar placeholder, so the same `call` to two different functions hashes
/// identically, which is the whole point of a signature.
///
/// This exists separately from [`mix_operand`]'s `Immediate` arm because the
/// operand reaches us with no resolved `BoundOperand` at all on most branch
/// forms: `jz`/`jnz` on x86 and `beq`/`bvc` on ARM leave the target in
/// register or unique space rather than as an immediate, and only the
/// immediate form was recognised. Everything else fell through to the
/// memory-address tracer, which cannot describe a branch target -- so the
/// function's whole hash was refused. Measured on the sample-set: 83 register-
/// space and 74 unique-space branch operands on one ARM binary, 15 and 5 on
/// one x86-64 binary.
fn mix_address_operand(operand_index: usize) -> Option<OperandContribution> {
    let index_term = i32::try_from(operand_index)
        .ok()?
        .wrapping_add(1)
        .wrapping_mul(7777);
    let term = SCALAR_PLACEHOLDER
        .wrapping_add(1_234_567)
        .wrapping_mul(67_999);
    Some(OperandContribution {
        full: index_term.wrapping_add(SCALAR_PLACEHOLDER),
        specific: index_term.wrapping_add(term),
        specific_count: 0,
    })
}

fn mix_operand(
    operand_index: usize,
    operand: &BoundOperand,
    handle_is_address: bool,
    resolve_register_offset: &dyn Fn(&str) -> Option<i64>,
) -> Option<OperandContribution> {
    let index_term = i32::try_from(operand_index)
        .ok()?
        .wrapping_add(1)
        .wrapping_mul(7777);
    match operand {
        BoundOperand::Immediate { value, .. } => {
            let full = index_term.wrapping_add(SCALAR_PLACEHOLDER);
            let (used, counted) = if handle_is_address {
                (SCALAR_PLACEHOLDER as i64, false)
            } else {
                (*value as i64, true)
            };
            let term = (used as i32).wrapping_add(1_234_567).wrapping_mul(67_999);
            Some(OperandContribution {
                full,
                specific: index_term.wrapping_add(term),
                specific_count: u32::from(counted),
            })
        }
        BoundOperand::NamedVarnode { name, .. } => {
            let offset = resolve_register_offset(name)?;
            let mixed = reg_mix(u64::try_from(offset).ok()?)?;
            Some(OperandContribution {
                full: index_term.wrapping_add(mixed),
                specific: index_term.wrapping_add(mixed),
                specific_count: 0,
            })
        }
        // Memory/relative operands: no reliable base-register/displacement
        // decomposition available from RuntimeConstructState today (see
        // module doc comment). Bail rather than mix a wrong value in.
        BoundOperand::Memory { .. }
        | BoundOperand::Relative { .. }
        | BoundOperand::Register { .. } => None,
    }
}

/// The four values `MessageDigestFidHasher.hash()` returns as a
/// `FidHashQuad`: full hash + its code unit count, specific hash + its
/// additional (real-value-used) scalar count.
pub(crate) struct FidHashes {
    pub full_count: u16,
    pub full_hash: u64,
    pub specific_count: u8,
    pub specific_hash: u64,
}

/// Compute Ghidra FID's full *and* specific hashes for a function, given its
/// instruction extent (e.g. `DecodedPcodeFunction.instructions`, which the
/// normal decompile path already computes and currently discards -- see
/// `RuntimeSleighFrontend::lift_raw_pcode_function_with_context_and_memory_context`).
/// Both digests are computed in one pass since they share the same masked
/// bytes and operand traversal, only diverging in per-operand mixing values
/// (see `mix_operand`/`mix_memory_operand`/`mix_compound_scalar`).
///
/// `resolve_register_offset` resolves a `BoundOperand::NamedVarnode`'s
/// Ghidra-style register name (e.g. `"EAX"`) to its SLEIGH register-space
/// offset -- deliberately a caller-supplied callback rather than a direct
/// dependency, since the register model (`fission_pcode_ir::midend::cspec::
/// RegisterModel`) lives in a crate that depends on `fission-sleigh`, not
/// the other way around.
///
/// Not yet relocation-aware (see module doc comment): a genuine immediate or
/// small memory displacement/scale whose bytes happen to carry a relocation
/// will use its real (link-time-specific) value here where Ghidra would use
/// a placeholder, understating how often the specific-hash bonus should
/// apply. This can only cause a real match to be scored more conservatively
/// (missing the +10 bonus it should have gotten) -- `identify_by_hashes`'
/// `force_specific` filter is the one case this could cause an *incorrect
/// rejection* rather than just a lower score, until relocation-awareness is
/// added.
///
/// Returns `None` if the extent has fewer than [`FID_SHORT_CODE_UNIT_LIMIT`]
/// code units after skipping (mirrors Ghidra returning `null` for "function
/// too small").
/// One object of Ghidra's `getOpObjects(ii)` list.
///
/// `MessageDigestFidHasher` branches on exactly these three Java types
/// (`Scalar`, `Register`, `Address`) and ignores everything else, so an
/// object Ghidra cannot classify simply contributes nothing rather than
/// invalidating the operand.
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
enum OpObject {
    Register(u64),
    Scalar(i64),
    Address,
}

/// Ghidra's `OperandSymbol.printList` / `Constructor.printList`: walk the
/// operand's parse subtree in print order, emitting one `FixedHandle` per
/// leaf. A subtable operand recurses into the constructor that matched it
/// (over *all* of its print pieces -- the first-whitespace rule applies only
/// to the top-level mnemonic constructor); every other operand is a leaf and
/// contributes its own handle. Literal text becomes `Character` objects in
/// the reference, which `getOpObjects` then filters out, so this skips them.
fn print_list_handles<'a>(handle: &'a RuntimeHandle, out: &mut Vec<&'a RuntimeFixedHandle>) {
    let Some(sub) = handle.subtable_state.as_deref() else {
        out.push(&handle.fixed);
        return;
    };
    for piece in sub.display_template.pieces.iter() {
        let CompiledDisplayPiece::OperandRef(index) = piece else {
            continue;
        };
        if let Some(inner) = sub.handles.iter().find(|h| h.operand_index == *index) {
            print_list_handles(inner, out);
        }
    }
}

/// Ghidra's `SleighInstructionPrototype.addHandleObject`, which turns one
/// `FixedHandle` into the `Register`/`Scalar`/`Address` object the hasher
/// sees -- and returns nothing for a handle it does not recognise, which is
/// how `FS:[RAX]`'s unique-space offset and `lea`'s unique-space address
/// temporary end up contributing nothing at all rather than failing.
fn classify_handle(compiled: &CompiledFrontend, handle: &RuntimeFixedHandle) -> Option<OpObject> {
    let space = handle.space.as_ref()?;
    if space.index == compiled.sla_register_space_index {
        return Some(OpObject::Register(handle.offset_offset));
    }
    if &*space.name == "const" {
        // `new Scalar(size * 8, offset_offset, signed)` then
        // `getSignedValue()`, which sign-extends from that bit length.
        let bytes = if handle.size != 0 {
            handle.size
        } else if handle.offset_size != 0 {
            handle.offset_size
        } else {
            // Ghidra falls back to the default space's pointer size.
            compiled
                .sla_default_cur_space_pointer_size()
                .ok()
                .or_else(|| (space.addr_size != 0).then_some(space.addr_size))?
        };
        let bits = u32::from(u8::try_from(bytes).unwrap_or(8)).saturating_mul(8);
        let value = if bits == 0 || bits >= 64 {
            handle.offset_offset as i64
        } else {
            let shift = 64 - bits;
            ((handle.offset_offset << shift) as i64) >> shift
        };
        return Some(OpObject::Scalar(value));
    }
    if space.index == compiled.sla_unique_space_index {
        // `getHandleAddr` returns null for the unique space, and there is no
        // other arm, so the reference drops it.
        return None;
    }
    // Everything left is one of Ghidra's TYPE_RAM spaces.
    match handle.offset_space.as_ref() {
        None => Some(OpObject::Address),
        Some(offset_space) if offset_space.index == compiled.sla_register_space_index => {
            Some(OpObject::Register(handle.offset_offset))
        }
        // A RAM value whose address lives in a unique temporary: the
        // reference's `addHandleObject` falls off the end and returns false.
        Some(_) => None,
    }
}

/// `MessageDigestFidHasher`'s per-operand accumulation over
/// `getOpObjects(ii)`: every object folds into one `fullUpdate`/
/// `specificUpdate` pair with `+`, so the order of the objects does not
/// matter, and a single digest update follows.
fn mix_object_list(operand_index: usize, objects: &[OpObject]) -> Option<OperandContribution> {
    let index_term = i32::try_from(operand_index)
        .ok()?
        .wrapping_add(1)
        .wrapping_mul(7777);
    let mut full = index_term;
    let mut specific = index_term;
    let mut specific_count = 0u32;
    // Ghidra asks `OperandType.isScalar(operandType)` -- whether the scalar
    // *is* the whole operand, rather than one term of a memory expression --
    // and only then uses the real value unconditionally. An object list
    // holding a lone scalar is that case.
    let whole_operand_is_scalar = matches!(objects, [OpObject::Scalar(_)]);
    for object in objects {
        match object {
            OpObject::Register(offset) => {
                let mixed = reg_mix(*offset)?;
                full = full.wrapping_add(mixed);
                specific = specific.wrapping_add(mixed);
            }
            OpObject::Scalar(value) => {
                full = full.wrapping_add(SCALAR_PLACEHOLDER);
                if whole_operand_is_scalar {
                    let term = (*value as i32).wrapping_add(1_234_567).wrapping_mul(67_999);
                    specific = specific.wrapping_add(term);
                    specific_count += 1;
                } else {
                    let (term, counted) = mix_compound_scalar(*value);
                    specific = specific.wrapping_add(term);
                    specific_count += u32::from(counted);
                }
            }
            OpObject::Address => {
                full = full.wrapping_add(SCALAR_PLACEHOLDER);
                let term = SCALAR_PLACEHOLDER
                    .wrapping_add(1_234_567)
                    .wrapping_mul(67_999);
                specific = specific.wrapping_add(term);
            }
        }
    }
    Some(OperandContribution {
        full,
        specific,
        specific_count,
    })
}

/// The constructor state whose print pieces name the instruction's operands.
///
/// Ghidra's `SleighInstructionPrototype.cacheMnemonicState` walks
/// `Constructor.getFlowthruIndex()` down to the constructor that actually
/// prints the mnemonic, and reads the operand order off *that* one.
fn mnemonic_state(state: &RuntimeConstructState) -> &RuntimeConstructState {
    let mut current = state;
    while let Some(next) = current
        .display_template
        .flowthru_operand_index
        .and_then(|index| current.handles.get(index))
        .and_then(|handle| handle.subtable_state.as_deref())
    {
        current = next;
    }
    current
}

/// The operand indices Ghidra would report, in print order.
///
/// `Constructor.getOpsPrintOrder` counts only the print pieces *after the
/// first whitespace*: everything before it is the mnemonic. x86 prints
/// several operands inside the mnemonic -- the condition code of `CMOV^cc`
/// and `SET^cc`, the repeat prefix of `CMPSB^rep` -- and Ghidra does not
/// count those as operands at all. Hashing them shifted every later
/// operand's index by one, and the condition code's own handle (a
/// unique-space temporary holding the evaluated flag) matched no operand
/// shape, so the whole function declined to hash.
///
/// A constructor with no whitespace at all has no operands, which is
/// Ghidra's `return new int[0]`.
fn operand_print_order(state: &RuntimeConstructState) -> Vec<usize> {
    let Some(split) = state.display_template.first_whitespace else {
        return Vec::new();
    };
    let Some(pieces) = state.display_template.pieces.get(split + 1..) else {
        return Vec::new();
    };
    pieces
        .iter()
        .filter_map(|piece| match piece {
            CompiledDisplayPiece::OperandRef(handle_index) => Some(*handle_index),
            CompiledDisplayPiece::Literal(_) => None,
        })
        .collect()
}

/// Why a hash quad could not be produced. Temporary instrumentation behind
/// `FISSION_FID_DIAG`; every arm corresponds to a `return None` below.
fn fid_diag(reason: &str) {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    if *ON.get_or_init(|| std::env::var_os("FISSION_FID_DIAG").is_some()) {
        eprintln!("[FID-HASH-DECLINE] {reason}");
    }
}

pub(crate) fn compute_fid_hashes(
    compiled: &CompiledFrontend,
    extent: &[crate::runtime::DecodedInstruction],
    resolve_register_offset: &dyn Fn(&str) -> Option<i64>,
) -> Option<FidHashes> {
    let mut full_digest = Fnv1a64::new();
    let mut specific_digest = Fnv1a64::new();
    let mut code_unit_index: i32 = -1;
    let mut call_count: i32 = 0;
    let mut specific_count: i32 = 0;

    // Diagnostic traces retain the ordinary decoder replay for every operand.
    let replay_decode = crate::runtime::diagnostics::terminal_reselect_trace_enabled()
        || crate::runtime::diagnostics::terminal_verify_trace_enabled()
        || crate::runtime::diagnostics::sleigh_build_debug_enabled();

    // Ghidra caps at Short.MAX_VALUE - 1 code units.
    const SHORT_MAX_VALUE: usize = i16::MAX as usize;
    for instr in extent.iter().take(SHORT_MAX_VALUE - 1) {
        code_unit_index += 1;

        if x86_skip_instruction(&compiled.arch, &instr.bytes) {
            code_unit_index -= 1;
            continue;
        }

        if instr.flow_kind == crate::runtime::DecodedFlowKind::Call {
            call_count += 1;
        }

        let binding = match super::fid_bindings::get_or_decode(
            compiled,
            &instr.bytes,
            instr.address,
            !replay_decode,
        ) {
            Ok(state) => state,
            Err(_) => {
                fid_diag("decode_instruction_raw_state");
                return None;
            }
        };

        let state = &*binding;

        // Ghidra's getNumOperands()/getOpObjects(ii) enumerate *display*
        // operands, e.g. "mov eax,[rbp+8]" has exactly 2 -- not
        // state.handles' own count, which includes internal/hidden operands
        // (a zero-extend wrapper, an address subtable's own inner unique-space
        // handle, ...) that never appear in the display string. The display
        // template's OperandRef sequence is the authoritative order, taken
        // from the same place Ghidra takes it: `cacheMnemonicState` descends
        // the flowthru chain, then `Constructor.getOpsPrintOrder` enumerates
        // the print pieces *after the first whitespace* only.
        let mut lifted_ops: Option<Vec<PcodeOp>> = None;
        let mnemonic_state = mnemonic_state(&state);
        let display_order = operand_print_order(mnemonic_state);

        for (operand_index, &handle_index) in display_order.iter().enumerate() {
            let Some(handle) = mnemonic_state
                .handles
                .iter()
                .find(|h| h.operand_index == handle_index)
            else {
                fid_diag("no handle for display operand");
                return None;
            };
            let handle_space_is_ram = handle
                .fixed
                .space
                .as_ref()
                .is_some_and(|s| &*s.name == "ram");
            // A memory-dereference address always lands in "ram" space (see
            // below) -- true across architectures, since it's the space the
            // *value* is read from/written to, not an addressing-mode
            // detail. A branch/call target is architecture-dependent,
            // though: x86's CALL rel32 happens to *also* resolve through
            // "ram" space, but AArch64's `bl` resolves its immediate target
            // through "const" space instead (confirmed via
            // decode_instruction_raw_state) -- so flow targets need their
            // own, architecture-agnostic signal. `direct_target` isn't
            // reliably populated for a bare `decode_instruction` call (only
            // through the full lift path), so this uses the coarser but
            // still accurate-in-practice rule: a Call/Jump/ConditionalJump
            // instruction's Immediate operand(s) *are* the target -- true
            // for every ISA's unconditional/conditional branch and call
            // encoding this hasher has seen. A wrong classification here
            // only affects the specific hash's real-value-vs-placeholder
            // choice for an edge case neither x86 nor AArch64 exhibit, not
            // the full hash (which never branches on this at all) or any
            // other architecture's coverage already validated.
            let is_branch = matches!(
                instr.flow_kind,
                crate::runtime::DecodedFlowKind::Call
                    | crate::runtime::DecodedFlowKind::Jump
                    | crate::runtime::DecodedFlowKind::ConditionalJump
            );
            let is_flow_target =
                is_branch && matches!(&handle.debug_value, Some(BoundOperand::Immediate { .. }));
            let handle_is_address = handle_space_is_ram || is_flow_target;
            let contribution = if let Some(operand) = &handle.debug_value {
                mix_operand(
                    operand_index,
                    operand,
                    handle_is_address,
                    resolve_register_offset,
                )?
            } else if is_branch && instr.direct_target.is_some() {
                // A *direct* branch or call: the one unresolved operand is the
                // target, which Ghidra reports as an `Address`. Restricted to
                // the direct form on purpose -- an indirect `call rax` carries
                // a real register operand, and that resolves through
                // `debug_value` above rather than arriving here.
                mix_address_operand(operand_index)?
            } else {
                // No resolved BoundOperand: a memory reference whose address
                // this runtime computes rather than resolves directly.
                // x86 always computes the address into a unique-space temp
                // (`fixed.space` itself says "ram", the *value*'s space --
                // see the module doc comment); AArch64 pre/post-index
                // addressing (`stp`/`ldp`) instead leaves it directly in a
                // register-space or unique-space varnode depending on
                // whether writeback happens before or after the access, with
                // `fixed.space` mirroring whichever one it is. Rather than
                // hardcode one target space, try register space first (the
                // pre-index/no-writeback shape), then unique space (x86's
                // shape, and AArch64 post-index's pre-writeback snapshot).
                let replay_ops;
                let ops = if replay_decode {
                    replay_ops =
                        decode_and_lift_with_details(compiled, &instr.bytes, instr.address)
                            .ok()?
                            .0;
                    &replay_ops
                } else {
                    if lifted_ops.is_none() {
                        // The raw state was bound above from these exact inputs.
                        // On completion failure retain normal candidate/error
                        // selection, including any later successful candidate.
                        let ops = lift_existing_bound_instruction_with_details(
                            compiled,
                            &instr.bytes,
                            instr.address,
                            &state,
                        )
                        .map(|(_, ops, _, _)| ops)
                        .or_else(|_| {
                            decode_and_lift_with_details(compiled, &instr.bytes, instr.address)
                                .map(|(ops, _, _)| ops)
                        })
                        .ok()?;
                        lifted_ops = Some(ops);
                    }
                    lifted_ops.as_ref()?
                };
                // `offset_size == 0` shows up for AArch64's register-space-
                // direct handles (unlike x86's, which populate it); fall
                // back to the handle's own overall size in that case.
                let target_size = if handle.fixed.offset_size != 0 {
                    handle.fixed.offset_size
                } else {
                    handle.fixed.size
                };
                let shape = trace_simple_memory_address(
                    ops,
                    compiled.sla_register_space_index,
                    compiled.sla_register_space_index,
                    handle.fixed.offset_offset,
                    target_size,
                )
                .or_else(|| {
                    trace_simple_memory_address(
                        ops,
                        compiled.sla_register_space_index,
                        compiled.sla_unique_space_index,
                        handle.fixed.offset_offset,
                        target_size,
                    )
                });
                // The operand's own handle is empty, but its subtable carries
                // exactly one that names a register. That is Ghidra's
                // `getOpObjects` flattening: the display operand is a
                // subtable whose single object is the register, and it
                // reports the `Register`, not the subtable. Restricted to the
                // single-handle case, because with more than one this would
                // have to reproduce the reference's whole accumulation order
                // rather than read one value off.
                if handle.fixed.space.is_none() {
                    if let Some(sub) = handle.subtable_state.as_ref() {
                        if let [inner] = sub.handles.as_slice() {
                            if inner
                                .fixed
                                .space
                                .as_ref()
                                .is_some_and(|sp| sp.index == compiled.sla_register_space_index)
                                && inner.debug_value.is_none()
                            {
                                let index_term = i32::try_from(operand_index)
                                    .ok()?
                                    .wrapping_add(1)
                                    .wrapping_mul(7777);
                                let mixed = reg_mix(inner.fixed.offset_offset)?;
                                full_digest.update_i32(index_term.wrapping_add(mixed));
                                specific_digest.update_i32(index_term.wrapping_add(mixed));
                                continue;
                            }
                        }
                    }
                }

                // Still nothing: the handle never named a varnode to trace
                // from, so ask the p-code which address this instruction
                // actually dereferences.
                let shape = shape.or_else(|| {
                    let address = sole_dereferenced_address(ops)?;
                    if let Some(offset) =
                        as_register_offset(address, compiled.sla_register_space_index)
                    {
                        return Some(MemoryAddressShape::Register(offset));
                    }
                    trace_simple_memory_address(
                        ops,
                        compiled.sla_register_space_index,
                        u64::from(address.space_id),
                        address.offset,
                        address.size,
                    )
                });

                // Only *after* the tracer declines: a register-space handle
                // may still be a memory address, since AArch64 pre-index
                // addressing leaves the computed address directly in a
                // register-space varnode. Taking the register reading first
                // broke the `stp`/`ldp` golden vector, which is exactly the
                // shape the tracer exists to describe. What is left here is a
                // handle that names a register and nothing more --
                // `cmovz RDX,RBX`'s destination -- which is Ghidra's
                // `obj instanceof Register` arm, hashing `reg.getOffset()`.
                let shape = shape.map(Ok).unwrap_or_else(|| {
                    let is_register_space = handle
                        .fixed
                        .space
                        .as_ref()
                        .is_some_and(|sp| sp.index == compiled.sla_register_space_index);
                    if is_register_space {
                        Err(Some(handle.fixed.offset_offset))
                    } else {
                        Err(None)
                    }
                });
                let shape = match shape {
                    Ok(shape) => Some(shape),
                    Err(Some(register_offset)) => {
                        let index_term = i32::try_from(operand_index)
                            .ok()?
                            .wrapping_add(1)
                            .wrapping_mul(7777);
                        let mixed = reg_mix(register_offset)?;
                        full_digest.update_i32(index_term.wrapping_add(mixed));
                        specific_digest.update_i32(index_term.wrapping_add(mixed));
                        continue;
                    }
                    Err(None) => None,
                };
                let shape = match shape {
                    Some(shape) => Some(shape),
                    // The tracer describes a memory address by reading the
                    // p-code back. Ghidra never does that: it walks the
                    // operand's own parse subtree. Where the tracer has
                    // nothing to say, do what the reference does.
                    None => {
                        let mut leaves = Vec::new();
                        print_list_handles(handle, &mut leaves);
                        let objects: Vec<OpObject> = leaves
                            .into_iter()
                            .filter_map(|leaf| classify_handle(compiled, leaf))
                            .collect();
                        if !objects.is_empty() {
                            let contribution = mix_object_list(operand_index, &objects)?;
                            full_digest.update_i32(contribution.full);
                            specific_digest.update_i32(contribution.specific);
                            specific_count += i32::try_from(contribution.specific_count).ok()?;
                            continue;
                        }
                        None
                    }
                };
                let Some(shape) = shape else {
                    // An operand shape neither the tracer nor the parse-tree
                    // walk understands -- fail the whole function's hash
                    // rather than silently mix a wrong or missing
                    // contribution in (see module doc comment).
                    fid_diag(&format!(
                        "unknown operand shape: {} | op{} space={} off_space={} off_off={:#x} off_size={} size={} sub={}",
                        instr.instruction_text(),
                        operand_index,
                        handle
                            .fixed
                            .space
                            .as_ref()
                            .map_or("<none>", |sp| &*sp.name),
                        handle
                            .fixed
                            .offset_space
                            .as_ref()
                            .map_or("<none>", |sp| &*sp.name),
                        handle.fixed.offset_offset,
                        handle.fixed.offset_size,
                        handle.fixed.size,
                        handle.subtable_state.as_ref().map_or_else(
                            || "none".to_string(),
                            |st| format!(
                                "{} handles [{}]",
                                st.handles.len(),
                                st.handles
                                    .iter()
                                    .map(|h| format!(
                                        "{}@{:#x}/dbg={}",
                                        h.fixed
                                            .space
                                            .as_ref()
                                            .map_or("<none>", |sp| &*sp.name),
                                        h.fixed.offset_offset,
                                        h.debug_value.is_some()
                                    ))
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            ),
                        )
                    ));
                    return None;
                };
                mix_memory_operand(operand_index, &shape)?
            };
            full_digest.update_i32(contribution.full);
            specific_digest.update_i32(contribution.specific);
            specific_count += i32::try_from(contribution.specific_count).ok()?;
        }

        let mask = instruction_pattern_mask(&state, instr.bytes.len());
        let masked_bytes: Vec<u8> = instr
            .bytes
            .iter()
            .zip(mask.iter())
            .map(|(&b, &m)| b & m)
            .collect();
        full_digest.update_bytes(&masked_bytes);
        specific_digest.update_bytes(&masked_bytes);
    }

    code_unit_index += 1; // now a count, not an index
    if code_unit_index < i32::try_from(FID_SHORT_CODE_UNIT_LIMIT).ok()? {
        fid_diag("too few code units");
        return None;
    }
    let full_count = code_unit_index - call_count;
    let full_count = u16::try_from(full_count).ok()?;
    // Ghidra: `Math.min(specificCount, Byte.MAX_VALUE)`.
    let specific_count = u8::try_from(specific_count.clamp(0, i32::from(i8::MAX))).ok()?;
    Some(FidHashes {
        full_count,
        full_hash: full_digest.digest_long(),
        specific_count,
        specific_hash: specific_digest.digest_long(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// x86 prints the condition code of `CMOV^cc` and `SET^cc` and the
    /// repeat prefix of `CMPSB^rep` *inside the mnemonic*, and Ghidra's
    /// `Constructor.getOpsPrintOrder` counts only the print pieces after the
    /// first whitespace -- so `CMOVNZ RAX,RDX` has two operands, not three.
    ///
    /// Counting all three shifted every later operand's index and classified
    /// the condition code's own unique-space temporary as an operand, which
    /// no shape matched, so the whole function declined to hash. On a
    /// statically linked glibc that cost 64% of the binary's functions.
    #[test]
    fn an_operand_printed_inside_the_mnemonic_is_not_an_operand() {
        let compiled = crate::compiler::compile_x86_64_frontend().expect("compile frontend");
        // Each of these prints an operand within its mnemonic.
        for (bytes, expected) in [
            (&[0x48, 0x0F, 0x45, 0xC2][..], 2), // cmovnz rax, rdx
            (&[0x0F, 0x95, 0xC0][..], 1),       // setnz al
        ] {
            let state = super::super::decode_instruction_raw_state(&compiled, bytes, 0x1000)
                .expect("decode instruction");
            let order = operand_print_order(mnemonic_state(&state));
            assert_eq!(
                order.len(),
                expected,
                "operand count for {:02x?}, print order {order:?}",
                bytes
            );
        }
    }

    /// The shapes that used to fail the whole function's hash: a
    /// segment-relative load, a scale-only `lea` with no base register, and
    /// a read-modify-write whose two dereferences the address tracer
    /// refuses to attribute. Ghidra hashes all three -- its
    /// `addHandleObject` simply contributes nothing for a handle it cannot
    /// classify, and never gives up on the function.
    #[test]
    fn shapes_the_address_tracer_declines_still_hash() {
        let compiled = crate::compiler::compile_x86_64_frontend().expect("compile frontend");
        let instruction_bytes: [&[u8]; 6] = [
            &[0x55],                                        // push rbp
            &[0x64, 0x48, 0x8B, 0x04, 0x25, 0x28, 0, 0, 0], // mov rax, qword ptr FS:[0x28]
            &[0x48, 0x8D, 0x34, 0xC5, 0x08, 0, 0, 0],       // lea rsi, [rax*8 + 8]
            &[0x83, 0x23, 0xEF],                            // and dword ptr [rbx], -0x11
            &[0x5D],                                        // pop rbp
            &[0xC3],                                        // ret
        ];
        let mut address = 0x1000u64;
        let mut extent = Vec::new();
        for bytes in instruction_bytes {
            let decoded = super::super::decode_instruction(&compiled, bytes, address)
                .expect("decode instruction");
            address += decoded.length as u64;
            extent.push(decoded);
        }
        let resolve = |name: &str| -> Option<i64> {
            match name.to_ascii_uppercase().as_str() {
                "RAX" | "EAX" => Some(0x0),
                "RBX" | "EBX" => Some(0x18),
                "RSP" => Some(0x20),
                "RBP" => Some(0x28),
                "RSI" => Some(0x30),
                _ => None,
            }
        };
        assert!(
            compute_fid_hashes(&compiled, &extent, &resolve).is_some(),
            "every one of these operand shapes has an answer in Ghidra"
        );
    }

    /// `MessageDigestFidHasher.java`'s `obj instanceof Address` arm, spelled
    /// out from the Java rather than from this module, so the test fails if
    /// the mixing here drifts from the reference:
    ///
    /// ```java
    /// specificUpdate = specificUpdate + (0xfeeddead + 1234567) * 67999;
    /// fullUpdate += 0xfeeddead;
    /// ```
    ///
    /// where both start at `(ii + 1) * 7777`.
    #[test]
    fn address_operand_matches_ghidras_arithmetic() {
        for operand_index in 0..4usize {
            let base = ((operand_index as i32) + 1).wrapping_mul(7777);
            let expected_full = base.wrapping_add(0xfeed_dead_u32 as i32);
            let expected_specific = base.wrapping_add(
                (0xfeed_dead_u32 as i32)
                    .wrapping_add(1_234_567)
                    .wrapping_mul(67_999),
            );
            let got = mix_address_operand(operand_index).expect("address contribution");
            assert_eq!(got.full, expected_full, "full, operand {operand_index}");
            assert_eq!(
                got.specific, expected_specific,
                "specific, operand {operand_index}"
            );
            // An address contributes no *counted* scalar: Ghidra increments
            // `specificCount` only in the `Scalar` arm.
            assert_eq!(got.specific_count, 0);
        }
    }

    /// A branch target and a same-position immediate that is known to be an
    /// address hash identically -- the point being that the two paths into
    /// the reference's `Address` behaviour must not diverge.
    #[test]
    fn address_operand_agrees_with_the_immediate_address_path() {
        let resolve = |_: &str| -> Option<i64> { None };
        for operand_index in 0..3usize {
            let immediate = BoundOperand::Immediate {
                value: 0x4011_c0,
                encoded_size: 4,
                signed: false,
            };
            let via_immediate = mix_operand(operand_index, &immediate, true, &resolve)
                .expect("immediate-as-address contribution");
            let via_address = mix_address_operand(operand_index).expect("address contribution");
            assert_eq!(via_immediate.full, via_address.full);
            assert_eq!(via_immediate.specific, via_address.specific);
            assert_eq!(via_immediate.specific_count, via_address.specific_count);
        }
    }

    #[test]
    fn const_handle_with_zero_sizes_falls_back_to_default_space_pointer_size() {
        let mut compiled = crate::compiler::compile_x86_64_frontend().expect("compile x86-64");
        let const_space = compiled
            .sla_spaces
            .get(&0)
            .cloned()
            .expect("sla const space");
        assert_eq!(const_space.addr_size, 0);

        let unsized_const = |offset: u64| RuntimeFixedHandle {
            space: Some(const_space.clone().into()),
            size: 0,
            offset_space: None,
            offset_offset: offset,
            offset_size: 0,
            temp_space: None,
            temp_offset: 0,
            fixable: true,
        };

        // 0x80 and 0x100 must not be sign-extended/truncated from 8 bits on 64-bit x86-64.
        assert_eq!(
            classify_handle(&compiled, &unsized_const(0x80)),
            Some(OpObject::Scalar(0x80))
        );
        assert_eq!(
            classify_handle(&compiled, &unsized_const(0x100)),
            Some(OpObject::Scalar(0x100))
        );

        // Simulate a 32-bit default space (addr_size = 4): 0xFFFF_FE00 sign-extends from 32 bits
        // to -512 (neither 8-bit 0 nor 64-bit +4294966784).
        let default_idx = compiled
            .sla_default_cur_space_index()
            .expect("default space index");
        compiled
            .sla_spaces
            .get_mut(&default_idx)
            .expect("default space ref")
            .addr_size = 4;
        assert_eq!(
            classify_handle(&compiled, &unsized_const(0xffff_fe00)),
            Some(OpObject::Scalar(-512))
        );
    }
}
