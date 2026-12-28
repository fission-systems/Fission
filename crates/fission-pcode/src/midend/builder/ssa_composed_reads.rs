//! A read of register storage that several writes make up.
//!
//! Scalar SSA splits register and temporary storage at every access boundary,
//! so a read of a register written in pieces (a vector written per lane, a
//! byte written over a loaded word) has one reaching definition per byte
//! range. The rest of the builder looks up one definition for a varnode, which
//! silently drops the other pieces, or takes a later write of one piece for
//! the value of another. This module rebuilds such a read from all of them:
//!
//! - a piece written by an operation is read from a copy of that operation's
//!   value, assigned where the operation is;
//! - a piece merged at a join is carried by a variable that every predecessor
//!   assigns (Sreedhar et al., method I, which needs no interference check);
//! - a piece the caller supplied is read from the parameter at entry.
//!
//! A read that cannot be rebuilt prints as an unrecovered value rather than as
//! one of the writes, but only where the missing bytes are observed
//! (`ssa_observed_bytes`); elsewhere the single-definition rules keep it.
//!
//! A rebuilt value is only as good as what it is copied from: the writes it
//! names are lowered again, so every read they make must be one the
//! single-definition rules get right, or be composed too. A read that needs
//! one that is neither is left to those rules.
//!
//! No expression here takes the bytes of a floating-point number: the casts
//! and divisions that slice an integer convert it. A part that is one cannot
//! be spelled, and a read made from what a float register held on entry, or
//! from what a call left in one, is left to the single-definition rules, which
//! are what name those values and the parameters they are.
//!
//! The plan is made once from scalar SSA, before any block is lowered, so that
//! every definition knows whether a later read needs its value.

use super::entry_float_reads::{is_float_operation, is_self_cancelling};
use super::ssa_checked::ScalarSsaChecked;
use super::ssa_observed_bytes::whole_read_mask;
use super::*;
use fission_midend_core::ir::SSA_ENTRY_PREDECESSOR;
use fission_midend_core::labels::{CONCATENATION, UNRECOVERED_VALUE};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Default)]
pub(super) struct ComposedReads {
    uses: BTreeMap<SsaUseSite, ComposedUse>,
    /// Operation whose value some composed read takes a piece of.
    snapshots: BTreeMap<SsaOpSite, String>,
    /// Wide extension whose source some composed read takes a piece of.
    extension_sources: BTreeMap<SsaOpSite, String>,
    phi_variables: BTreeMap<SsaValueId, String>,
    /// Block to the `(joined, incoming)` copies made where it starts.
    phi_copies: BTreeMap<u32, Vec<(String, String)>>,
    /// Predecessor to the `(incoming, value)` copies made where it ends.
    edge_copies: BTreeMap<u32, Vec<(String, Segment)>>,
    entry_variables: BTreeMap<SsaValueId, String>,
    entry_copies: Vec<(String, Segment)>,
    /// Every variable the plan assigns.
    variables: BTreeSet<String>,
    /// The register ranges floating-point operations compute with, and whether
    /// the function has any float register at all.
    float_operands: BTreeSet<(u64, u64)>,
    has_float_registers: bool,
}

/// What a value is made from, as far as taking its bytes is concerned.
#[derive(Debug, Clone, Copy, Default)]
struct FloatOrigin {
    /// Part of it is what a float register held on entry, or what a call left
    /// in one.
    carried: bool,
    /// Its bytes are those of a floating-point number.
    number: bool,
}

#[derive(Debug, Clone)]
enum ComposedUse {
    Segments(Vec<Segment>),
    Unrecovered,
}

/// `width` bytes of the value read, `position` bytes above its least
/// significant byte.
#[derive(Debug, Clone)]
struct Segment {
    position: u32,
    width: u32,
    source: Source,
}

#[derive(Debug, Clone)]
enum Source {
    Constant(u64),
    /// Bytes of a variable of `size` bytes, starting `shift` bytes above its
    /// least significant byte.
    Variable {
        name: String,
        size: u32,
        shift: u32,
    },
}

/// What to do with a read that several writes make up.
enum ReadPlan {
    /// Rebuild it, spelling these pieces as zero: nothing sets them, or
    /// nothing observes them.
    Compose(BTreeSet<SsaValueId>),
    Unrecovered,
}

/// A read a composed value depends on, which must be composed as well.
struct Dependency {
    root: Varnode,
    pieces: Vec<SsaAccessPiece>,
    zeroed: BTreeSet<SsaValueId>,
}

/// Why a piece cannot be read back from here.
#[derive(Debug, Clone, Copy)]
enum Refused {
    /// Another owner names this value: a call's result, a guarded write, or a
    /// loop inside one instruction.
    Elsewhere,
    /// Nothing here can spell the value.
    Unexpressible,
}

fn unsigned(bits: u32) -> NirType {
    NirType::Int {
        bits,
        signed: false,
    }
}

/// The type a composed value of `size` bytes is computed in.
fn composed_type(size: u32) -> NirType {
    match size {
        3 | 5 | 6 | 7 => unsigned(64),
        // Such as the ten bytes of an x87 register.
        9..=15 => unsigned(128),
        _ => type_from_size(size, false),
    }
}

fn byte_count(count: u32) -> PreHirExpr {
    PreHirExpr::Const(i64::from(count) * 8, unsigned(64))
}

fn low_mask(width: u32) -> u64 {
    if width >= 8 {
        u64::MAX
    } else {
        (1u64 << (width * 8)) - 1
    }
}

fn unrecovered_value(ty: NirType) -> PreHirExpr {
    PreHirExpr::Call {
        origin: None,
        target: UNRECOVERED_VALUE.to_string(),
        args: Vec::new(),
        ty,
    }
}

fn assign(name: &str, rhs: PreHirExpr) -> PreHirStmt {
    PreHirStmt::Assign {
        origin: Default::default(),
        lhs: PreHirLValue::Var(name.to_string()),
        rhs,
    }
}

/// The bytes of one segment, as a value of its own width.
fn segment_value(segment: &Segment) -> PreHirExpr {
    match &segment.source {
        Source::Constant(value) => {
            PreHirExpr::Const(*value as i64, composed_type(segment.width.min(8)))
        }
        Source::Variable { name, size, shift } => {
            let mut value = PreHirExpr::Var(name.clone());
            if *shift > 0 {
                value = PreHirExpr::Binary {
                    op: PreHirBinaryOp::Shr,
                    lhs: Box::new(value),
                    rhs: Box::new(byte_count(*shift)),
                    ty: composed_type(*size),
                };
            }
            if segment.width >= *size {
                return value;
            }
            if matches!(segment.width, 1 | 2 | 4 | 8 | 16) {
                return PreHirExpr::Cast {
                    ty: composed_type(segment.width),
                    expr: Box::new(value),
                };
            }
            PreHirExpr::Binary {
                op: PreHirBinaryOp::And,
                lhs: Box::new(PreHirExpr::Cast {
                    ty: unsigned(64),
                    expr: Box::new(value),
                }),
                rhs: Box::new(PreHirExpr::Const(
                    low_mask(segment.width) as i64,
                    unsigned(64),
                )),
                ty: unsigned(64),
            }
        }
    }
}

/// The segments, lowest first, as one value of `size` bytes.
fn composed_expression(segments: &[Segment], size: u32) -> PreHirExpr {
    if size > 16 {
        // No integer type holds it: name the concatenation, high part first.
        return PreHirExpr::Call {
            origin: None,
            target: CONCATENATION.to_string(),
            args: segments.iter().rev().map(segment_value).collect(),
            ty: type_from_size(size, false),
        };
    }
    let ty = composed_type(size);
    let mut combined: Option<PreHirExpr> = None;
    for segment in segments {
        if matches!(segment.source, Source::Constant(0)) {
            continue;
        }
        let mut value = segment_value(segment);
        if segment.width != size {
            // Widen through the segment's unsigned type: a variable retyped
            // as signed must not extend into the bytes above it.
            if matches!(segment.width, 1 | 2 | 4 | 8) {
                value = PreHirExpr::Cast {
                    ty: composed_type(segment.width),
                    expr: Box::new(value),
                };
            }
            value = PreHirExpr::Cast {
                ty: ty.clone(),
                expr: Box::new(value),
            };
        }
        if segment.position > 0 {
            value = PreHirExpr::Binary {
                op: PreHirBinaryOp::Shl,
                lhs: Box::new(value),
                rhs: Box::new(byte_count(segment.position)),
                ty: ty.clone(),
            };
        }
        combined = Some(match combined {
            None => value,
            Some(lower) => PreHirExpr::Binary {
                op: PreHirBinaryOp::Or,
                lhs: Box::new(lower),
                rhs: Box::new(value),
                ty: ty.clone(),
            },
        });
    }
    combined.unwrap_or(PreHirExpr::Const(0, ty))
}

/// Join neighbouring segments that are neighbouring bytes of one source.
fn merge_segments(mut segments: Vec<Segment>) -> Vec<Segment> {
    segments.sort_by_key(|segment| segment.position);
    let mut merged: Vec<Segment> = Vec::with_capacity(segments.len());
    for segment in segments {
        if let Some(last) = merged.last_mut()
            && last.position + last.width == segment.position
        {
            match (&mut last.source, &segment.source) {
                (
                    Source::Variable { name, shift, .. },
                    Source::Variable {
                        name: next_name,
                        shift: next_shift,
                        ..
                    },
                ) if name == next_name && *shift + last.width == *next_shift => {
                    last.width += segment.width;
                    continue;
                }
                (Source::Constant(low), Source::Constant(high))
                    if last.width + segment.width <= 8 =>
                {
                    *low |= *high << (last.width * 8);
                    last.width += segment.width;
                    continue;
                }
                _ => {}
            }
        }
        merged.push(segment);
    }
    merged
}

impl<'a> PreviewBuilder<'a> {
    /// Plan every operand that is read whole but written in pieces.
    pub(super) fn plan_composed_reads(&mut self, _checked: ScalarSsaChecked) {
        let pcode = self.pcode;
        // The distinct register ranges anything writes.
        let written: BTreeSet<(u64, u64, u32)> = pcode
            .blocks
            .iter()
            .flat_map(|block| &block.ops)
            .filter_map(|op| op.output.as_ref())
            .filter(|output| is_register_space_id(output.space_id))
            .map(|output| (output.space_id, output.offset, output.size))
            .collect();
        let sites: Vec<(SsaUseSite, Varnode, Vec<SsaAccessPiece>)> = self
            .scalar_ssa
            .operation_inputs
            .iter()
            .filter_map(|(&site, pieces)| {
                let vn = pcode
                    .blocks
                    .get(site.block as usize)?
                    .ops
                    .get(site.op as usize)?
                    .inputs
                    .get(site.input as usize)?;
                if vn.is_constant
                    || !(is_register_space_id(vn.space_id) || is_unique_space_id(vn.space_id))
                {
                    return None;
                }
                let pieces = self.through_identity_copies(pieces);
                (self.has_several_writers(&pieces)
                    || self.is_overwritten_around(site, vn, &pieces, &written))
                .then(|| (site, vn.clone(), pieces))
            })
            .collect();
        self.note_float_registers();
        for (site, root, pieces) in sites {
            if self.composed_reads.uses.contains_key(&site) {
                continue;
            }
            let observed = self.observed_read_bytes(site, &root);
            if observed == 0 {
                continue;
            }
            match self.plan_read(site, &root, &pieces, observed) {
                None => {}
                Some(ReadPlan::Unrecovered) => {
                    self.composed_reads
                        .uses
                        .insert(site, ComposedUse::Unrecovered);
                }
                Some(ReadPlan::Compose(zeroed)) => {
                    let Some(dependencies) = self.composed_dependencies(&pieces, &zeroed) else {
                        continue;
                    };
                    let reads = std::iter::once((
                        site,
                        Dependency {
                            root,
                            pieces,
                            zeroed,
                        },
                    ))
                    .chain(dependencies);
                    for (site, read) in reads {
                        if self.composed_reads.uses.contains_key(&site) {
                            continue;
                        }
                        let segments =
                            self.composed_segments(&read.root, &read.pieces, &read.zeroed);
                        self.composed_reads
                            .uses
                            .insert(site, ComposedUse::Segments(segments));
                    }
                }
            }
        }
    }

    /// The pieces no write of this function and no parameter can supply at
    /// `consumer`, with the reason.
    fn unreadable_pieces(
        &mut self,
        root: &Varnode,
        pieces: &[SsaAccessPiece],
        zeroed: &BTreeSet<SsaValueId>,
        consumer: (u32, u32),
    ) -> Vec<(SsaAccessPiece, Refused)> {
        pieces
            .iter()
            .filter(|piece| !zeroed.contains(&piece.value))
            .filter_map(|&piece| {
                if self.float_origin(piece.value, consumer).number {
                    return Some((piece, Refused::Unexpressible));
                }
                let mut seen = BTreeSet::new();
                self.check_composed_value(root, piece.value, consumer, &mut seen)
                    .err()
                    .map(|reason| (piece, reason))
            })
            .collect()
    }

    /// The pieces of a read that are spelled as zero whatever else is done:
    /// the bytes above a narrow write, and what the caller left in bytes
    /// nothing uses, which would otherwise be read from a parameter the
    /// function does not take.
    fn zeroed_pieces(
        &mut self,
        site: SsaUseSite,
        root: &Varnode,
        pieces: &[SsaAccessPiece],
        consumer: (u32, u32),
    ) -> BTreeSet<SsaValueId> {
        let mut zeroed = self.zeroed_above_a_narrow_write(root, pieces, consumer);
        let callers: Vec<SsaAccessPiece> = pieces
            .iter()
            .copied()
            .filter(|piece| {
                !zeroed.contains(&piece.value)
                    && self
                        .scalar_ssa
                        .value(piece.value)
                        .is_some_and(|value| value.definition == SsaValueDefinition::Input)
            })
            .collect();
        if !callers.is_empty() {
            let used = self.observed_read_bytes_before_return(site, root);
            zeroed.extend(
                callers
                    .iter()
                    .filter(|piece| self.piece_mask(piece) & used == 0)
                    .map(|piece| piece.value),
            );
        }
        zeroed
    }

    /// Record which registers hold floating-point numbers in this function.
    fn note_float_registers(&mut self) {
        let pcode = self.pcode;
        let ops = || pcode.blocks.iter().flat_map(|block| &block.ops);
        let register = |vn: &Varnode| !vn.is_constant && is_register_space_id(vn.space_id);
        let mut operands = BTreeSet::new();
        for op in ops() {
            let computes_float = op.output.as_ref().is_some_and(|output| {
                matches!(
                    pcode_output_type_from_size(op.opcode, output.size),
                    NirType::Float { .. }
                )
            });
            let written = op.output.as_ref().filter(|_| computes_float);
            let read = is_float_operation(op.opcode).then_some(&op.inputs);
            operands.extend(
                written
                    .into_iter()
                    .chain(read.into_iter().flatten())
                    .filter(|vn| register(vn))
                    .map(|vn| (vn.offset, vn.offset + u64::from(vn.size))),
            );
        }
        let abi = self.float_bank_abi();
        self.composed_reads.has_float_registers = !operands.is_empty()
            || ops()
                .flat_map(|op| op.output.iter().chain(&op.inputs))
                .filter(|vn| register(vn))
                .any(|vn| {
                    self.sla_hw_name(vn.offset, vn.size)
                        .is_some_and(|name| abi.is_float_register(&name))
                });
        self.composed_reads.float_operands = operands;
    }

    /// Whether `storage` is a register, or part of one, that holds
    /// floating-point numbers.
    fn is_float_storage(&self, storage: &SsaStorageKey) -> bool {
        if !is_register_space_id(storage.space_id) {
            return false;
        }
        let end = storage.offset + u64::from(storage.size);
        self.composed_reads
            .float_operands
            .iter()
            .any(|&(start, stop)| storage.offset < stop && start < end)
            || self
                .sla_hw_name(storage.offset, storage.size)
                .is_some_and(|name| self.float_bank_abi().is_float_register(&name))
    }

    /// What `value`, read at `consumer`, is made from, through every operation
    /// that computes it. A load and a user operation end the walk: the bytes
    /// they return are not taken from their operands.
    fn float_origin(&self, value: SsaValueId, consumer: (u32, u32)) -> FloatOrigin {
        let mut origin = FloatOrigin::default();
        if !self.composed_reads.has_float_registers {
            return origin;
        }
        // The last field says whether a float below was turned into something
        // else, by a comparison or a conversion to an integer.
        let mut work = vec![(value, consumer, false)];
        let mut seen = BTreeSet::new();
        while let Some((id, consumer, converted)) = work.pop() {
            if !seen.insert((id, converted)) {
                continue;
            }
            let Some(value) = self.scalar_ssa.value(id) else {
                continue;
            };
            let storage = value.storage;
            if self.is_float_storage(&storage) {
                let defined_at = match value.definition {
                    SsaValueDefinition::Input => None,
                    SsaValueDefinition::Operation(at) => Some((at.block, at.op + 1)),
                    SsaValueDefinition::Phi { block } => Some((block, 0)),
                };
                if defined_at.is_none_or(|at| self.call_intervenes(at, consumer, &storage)) {
                    origin.carried = true;
                    origin.number |= !converted;
                    continue;
                }
            }
            match value.definition {
                SsaValueDefinition::Input => {}
                SsaValueDefinition::Operation(at) => {
                    let Some(op) = self.operation_at(at) else {
                        continue;
                    };
                    // `x == x` is not made from what `x` held.
                    if matches!(op.opcode, PcodeOpcode::Load | PcodeOpcode::CallOther)
                        || is_self_cancelling(op)
                        || self.constant_piece(at, &storage).is_some()
                    {
                        continue;
                    }
                    let float_result = matches!(
                        pcode_output_type_from_size(op.opcode, storage.size),
                        NirType::Float { .. }
                    );
                    origin.number |= float_result && !converted;
                    let converted = converted || (is_float_operation(op.opcode) && !float_result);
                    for input in 0..op.inputs.len() {
                        let Some(pieces) = self.scalar_ssa.operation_inputs.get(&SsaUseSite {
                            block: at.block,
                            op: at.op,
                            input: input as u32,
                        }) else {
                            continue;
                        };
                        work.extend(
                            self.through_identity_copies(pieces)
                                .iter()
                                .map(|piece| (piece.value, (at.block, at.op), converted)),
                        );
                    }
                }
                SsaValueDefinition::Phi { block } => {
                    let Some(phi) = self
                        .scalar_ssa
                        .phis
                        .get(&block)
                        .and_then(|phis| phis.iter().find(|phi| phi.output == id))
                    else {
                        continue;
                    };
                    for operand in &phi.operands {
                        let predecessor = operand.predecessor;
                        if predecessor == SSA_ENTRY_PREDECESSOR {
                            if self.is_float_storage(&storage) {
                                origin.carried = true;
                                origin.number |= !converted;
                            }
                            continue;
                        }
                        let end = self
                            .pcode
                            .blocks
                            .get(predecessor as usize)
                            .map_or(0, |block| block.ops.len() as u32);
                        work.push((operand.value, (predecessor, end), converted));
                    }
                }
            }
        }
        origin
    }

    /// The bytes of the read a piece holds, as a mask.
    fn piece_mask(&self, piece: &SsaAccessPiece) -> u64 {
        let width = self
            .scalar_ssa
            .value(piece.value)
            .map_or(0, |value| value.storage.size);
        whole_read_mask(width)
            .checked_shl(piece.byte_offset)
            .unwrap_or(0)
    }

    /// How to read `root` whole, or `None` to leave it to the rules that
    /// follow one definition.
    fn plan_read(
        &mut self,
        site: SsaUseSite,
        root: &Varnode,
        pieces: &[SsaAccessPiece],
        observed: u64,
    ) -> Option<ReadPlan> {
        let consumer = (site.block, site.op);
        let mut zeroed = self.zeroed_pieces(site, root, pieces, consumer);
        // Rebuilding would take the bytes of a float register's value, and
        // giving the read up would lose it and the parameter it is.
        if pieces.iter().any(|piece| {
            !zeroed.contains(&piece.value)
                && self.piece_mask(piece) & observed != 0
                && self.float_origin(piece.value, consumer).carried
        }) {
            return None;
        }
        let unreadable = self.unreadable_pieces(root, pieces, &zeroed, consumer);
        if unreadable.is_empty() {
            return Some(ReadPlan::Compose(zeroed));
        }
        let live: Vec<SsaAccessPiece> = pieces
            .iter()
            .copied()
            .filter(|piece| self.piece_mask(piece) & observed != 0)
            .collect();
        let Some(&(_, reason)) = unreadable
            .iter()
            .find(|(piece, _)| self.piece_mask(piece) & observed != 0)
        else {
            // What is missing is never looked at. Rebuild only if what is
            // looked at still takes several writes.
            return self.has_several_writers(&live).then(|| {
                zeroed.extend(unreadable.iter().map(|(piece, _)| piece.value));
                ReadPlan::Compose(zeroed)
            });
        };
        let several = self.has_several_writers(pieces);
        match reason {
            // One write makes the value up: the rules that follow one
            // definition would take the later write to the rest of it.
            Refused::Unexpressible if !several => Some(ReadPlan::Unrecovered),
            // Another owner names the value, or at most one write put
            // anything into these bytes, so those rules lose none.
            _ if !several || self.written_values_in(&live) < 2 => None,
            // A call's result or a guarded write no wider than a register
            // word keeps its owner too.
            Refused::Elsewhere if root.size <= 8 => None,
            _ => Some(ReadPlan::Unrecovered),
        }
    }

    /// The further reads to compose for the values `pieces` take to be right.
    /// The writes they are copied from are lowered again, as is everything
    /// those are computed from, so each read on the way must be one the
    /// single-definition rules get right or one that can be composed. `None`
    /// when some read is neither.
    fn composed_dependencies(
        &mut self,
        pieces: &[SsaAccessPiece],
        zeroed: &BTreeSet<SsaValueId>,
    ) -> Option<Vec<(SsaUseSite, Dependency)>> {
        let mut values: Vec<SsaValueId> = pieces
            .iter()
            .filter(|piece| !zeroed.contains(&piece.value))
            .map(|piece| piece.value)
            .collect();
        let mut seen_values = BTreeSet::new();
        let mut operations = Vec::new();
        let mut seen_operations = BTreeSet::new();
        let mut needed: BTreeMap<SsaUseSite, Dependency> = BTreeMap::new();
        loop {
            if let Some(value) = values.pop() {
                if !seen_values.insert(value) {
                    continue;
                }
                let value = self.scalar_ssa.value(value)?;
                match value.definition {
                    SsaValueDefinition::Input => {}
                    SsaValueDefinition::Operation(at) => {
                        if self.constant_piece(at, &value.storage).is_none() {
                            operations.push(at);
                        }
                    }
                    SsaValueDefinition::Phi { block } => values.extend(
                        self.scalar_ssa
                            .phis
                            .get(&block)?
                            .iter()
                            .find(|phi| phi.output == value.id)?
                            .operands
                            .iter()
                            .filter(|operand| operand.predecessor != SSA_ENTRY_PREDECESSOR)
                            .map(|operand| operand.value),
                    ),
                }
                continue;
            }
            let Some(at) = operations.pop() else {
                break;
            };
            if !seen_operations.insert(at) {
                continue;
            }
            let op = self.operation_at(at)?;
            // A call's result has its own owner, and a cleared register is
            // zero whatever it held.
            if matches!(op.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd)
                || op
                    .output
                    .as_ref()
                    .is_some_and(|output| Self::is_register_clear_def(op, output))
            {
                continue;
            }
            for (input, vn) in op.inputs.iter().enumerate() {
                if vn.is_constant
                    || !(is_register_space_id(vn.space_id) || is_unique_space_id(vn.space_id))
                {
                    continue;
                }
                let site = SsaUseSite {
                    block: at.block,
                    op: at.op,
                    input: u32::try_from(input).ok()?,
                };
                let Some(pieces) = self.scalar_ssa.operation_inputs.get(&site) else {
                    continue;
                };
                let pieces = self.through_identity_copies(pieces);
                match self.composed_reads.uses.get(&site) {
                    // Composed already, with its own dependencies.
                    Some(ComposedUse::Segments(_)) => continue,
                    Some(ComposedUse::Unrecovered) => return None,
                    None => {}
                }
                if self.is_read_by_one_definition(vn, &pieces) {
                    values.extend(pieces.iter().map(|piece| piece.value));
                    continue;
                }
                if needed.contains_key(&site) {
                    continue;
                }
                let observed = match self.observed_read_bytes(site, vn) {
                    0 => whole_read_mask(vn.size),
                    observed => observed,
                };
                let consumer = (at.block, at.op);
                let mut zeroed = self.zeroed_pieces(site, vn, &pieces, consumer);
                for (piece, _) in self.unreadable_pieces(vn, &pieces, &zeroed, consumer) {
                    if self.piece_mask(&piece) & observed != 0 {
                        return None;
                    }
                    zeroed.insert(piece.value);
                }
                values.extend(
                    pieces
                        .iter()
                        .filter(|piece| !zeroed.contains(&piece.value))
                        .map(|piece| piece.value),
                );
                needed.insert(
                    site,
                    Dependency {
                        root: vn.clone(),
                        pieces,
                        zeroed,
                    },
                );
            }
        }
        Some(needed.into_iter().collect())
    }

    /// The pieces of a read with each `x = x` taken out of the way. The
    /// single-definition rules skip such a copy, so a value rebuilt where it
    /// reads `x` would never be printed.
    fn through_identity_copies(&self, pieces: &[SsaAccessPiece]) -> Vec<SsaAccessPiece> {
        let mut resolved = Vec::with_capacity(pieces.len());
        let mut work: Vec<SsaAccessPiece> = pieces.iter().rev().copied().collect();
        while let Some(piece) = work.pop() {
            let behind = self.scalar_ssa.value(piece.value).and_then(|value| {
                let SsaValueDefinition::Operation(at) = value.definition else {
                    return None;
                };
                let op = self.operation_at(at)?;
                if !Self::is_identity_copy_def(op) {
                    return None;
                }
                let start =
                    u32::try_from(value.storage.offset - op.output.as_ref()?.offset).ok()?;
                let behind: Vec<SsaAccessPiece> = self
                    .scalar_ssa
                    .operation_inputs
                    .get(&SsaUseSite {
                        block: at.block,
                        op: at.op,
                        input: 0,
                    })?
                    .iter()
                    .filter(|held| {
                        held.byte_offset >= start && held.byte_offset < start + value.storage.size
                    })
                    .map(|held| SsaAccessPiece {
                        byte_offset: piece.byte_offset + (held.byte_offset - start),
                        value: held.value,
                    })
                    .collect();
                (!behind.is_empty()).then_some(behind)
            });
            match behind {
                Some(behind) => work.extend(behind.into_iter().rev()),
                None => resolved.push(piece),
            }
        }
        resolved
    }

    /// Whether the rules that follow one definition print this read right:
    /// one write makes it up, and on every path it is a write of exactly
    /// these bytes, or of a register word they are the low end of.
    fn is_read_by_one_definition(&self, read: &Varnode, pieces: &[SsaAccessPiece]) -> bool {
        if self.has_several_writers(pieces) {
            return false;
        }
        let mut seen = BTreeSet::new();
        let mut work: Vec<(SsaValueId, Varnode, bool)> = pieces
            .iter()
            .map(|piece| (piece.value, read.clone(), false))
            .collect();
        while let Some((value, read, joined)) = work.pop() {
            if !seen.insert((value, joined)) {
                continue;
            }
            let Some(value) = self.scalar_ssa.value(value) else {
                return false;
            };
            match value.definition {
                SsaValueDefinition::Input => {}
                SsaValueDefinition::Operation(at) => {
                    let Some(op) = self.operation_at(at) else {
                        return false;
                    };
                    if matches!(op.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd) {
                        continue;
                    }
                    let Some(output) = op.output.as_ref() else {
                        return false;
                    };
                    if VarnodeKey::from(output) == VarnodeKey::from(&read) {
                        continue;
                    }
                    let low_end = |part: &Varnode, whole: &Varnode| {
                        part.space_id == whole.space_id
                            && part.size <= whole.size
                            && if self.options.is_big_endian {
                                part.offset + u64::from(part.size)
                                    == whole.offset + u64::from(whole.size)
                            } else {
                                part.offset == whole.offset
                            }
                    };
                    // The low part of an extension of these bytes is them.
                    if matches!(op.opcode, PcodeOpcode::IntZExt | PcodeOpcode::IntSExt)
                        && let Some(input) = op.inputs.first()
                        && VarnodeKey::from(input) == VarnodeKey::from(&read)
                        && low_end(&read, output)
                    {
                        let Some(pieces) = self.scalar_ssa.operation_inputs.get(&SsaUseSite {
                            block: at.block,
                            op: at.op,
                            input: 0,
                        }) else {
                            return false;
                        };
                        let pieces = self.through_identity_copies(pieces);
                        if self.has_several_writers(&pieces) {
                            return false;
                        }
                        work.extend(
                            pieces
                                .iter()
                                .map(|piece| (piece.value, read.clone(), joined)),
                        );
                        continue;
                    }
                    // A narrowing cast reads the low end of a register word,
                    // but no join carries it for those rules.
                    if joined || output.size > 8 || !low_end(&read, output) {
                        return false;
                    }
                }
                SsaValueDefinition::Phi { block } => {
                    let Some(phi) = self
                        .scalar_ssa
                        .phis
                        .get(&block)
                        .and_then(|phis| phis.iter().find(|phi| phi.output == value.id))
                    else {
                        return false;
                    };
                    work.extend(
                        phi.operands
                            .iter()
                            .filter(|operand| operand.predecessor != SSA_ENTRY_PREDECESSOR)
                            .map(|operand| (operand.value, read.clone(), true)),
                    );
                }
            }
        }
        true
    }

    /// Whether the pieces of a read come from more than one write. A join of
    /// whole values is still one value: scalar SSA splits its phis at every
    /// access boundary, but each path brings all the pieces from one write.
    fn has_several_writers(&self, pieces: &[SsaAccessPiece]) -> bool {
        if pieces.len() < 2 {
            return false;
        }
        let mut work = vec![pieces.iter().map(|piece| piece.value).collect::<Vec<_>>()];
        let mut seen = BTreeSet::new();
        while let Some(values) = work.pop() {
            if !seen.insert(values.clone()) {
                continue;
            }
            let definition =
                |value: &SsaValueId| self.scalar_ssa.value(*value).map(|value| value.definition);
            let first = values.first().and_then(definition);
            if values.iter().any(|value| definition(value) != first) {
                return true;
            }
            let Some(SsaValueDefinition::Phi { block }) = first else {
                continue;
            };
            let Some(phis) = self.scalar_ssa.phis.get(&block) else {
                return true;
            };
            let operands: Option<Vec<_>> = values
                .iter()
                .map(|value| {
                    phis.iter()
                        .find(|phi| phi.output == *value)
                        .map(|phi| &phi.operands)
                })
                .collect();
            let Some(operands) = operands else {
                return true;
            };
            for incoming in operands.first().into_iter().flat_map(|first| first.iter()) {
                let values: Option<Vec<SsaValueId>> = operands
                    .iter()
                    .map(|operands| {
                        operands
                            .iter()
                            .find(|operand| operand.predecessor == incoming.predecessor)
                            .map(|operand| operand.value)
                    })
                    .collect();
                match values {
                    Some(values) => work.push(values),
                    None => return true,
                }
            }
        }
        false
    }

    /// Whether the read takes part of what one operation wrote, and another
    /// write to the rest of it can lie between the two: the in-place update of
    /// a vector, lane by lane, reads each lane after the lanes below it were
    /// written.
    fn is_overwritten_around(
        &self,
        site: SsaUseSite,
        read: &Varnode,
        pieces: &[SsaAccessPiece],
        register_writes: &BTreeSet<(u64, u64, u32)>,
    ) -> bool {
        if !is_register_space_id(read.space_id) {
            return false;
        }
        let Some(SsaValueDefinition::Operation(written_at)) = pieces
            .first()
            .and_then(|piece| self.scalar_ssa.value(piece.value))
            .map(|value| value.definition)
        else {
            return false;
        };
        let Some(written) = self
            .operation_at(written_at)
            .and_then(|op| op.output.as_ref())
        else {
            return false;
        };
        // A write to any byte read would be that byte's definition, so only
        // a write to the rest of the output can be in the way.
        let in_the_way = |space_id: u64, offset: u64, size: u32| {
            let overlaps = |other: &Varnode| {
                offset < other.offset + u64::from(other.size)
                    && other.offset < offset + u64::from(size)
            };
            space_id == written.space_id && overlaps(written) && !overlaps(read)
        };
        register_writes
            .iter()
            .any(|&(space_id, offset, size)| in_the_way(space_id, offset, size))
            && self.any_op_between(
                (written_at.block, written_at.op + 1),
                (site.block, site.op),
                |op| {
                    op.output.as_ref().is_some_and(|output| {
                        in_the_way(output.space_id, output.offset, output.size)
                    })
                },
            )
    }

    /// The pieces that are zero because a narrower write below them
    /// zero-extends. SLEIGH spells the extension out as an operation; p-code
    /// that leaves it implicit gets the builder's one rule for it.
    fn zeroed_above_a_narrow_write(
        &self,
        root: &Varnode,
        pieces: &[SsaAccessPiece],
        consumer: (u32, u32),
    ) -> BTreeSet<SsaValueId> {
        let root_key = VarnodeKey::from(root);
        let narrow_write = pieces.iter().find_map(|piece| {
            let SsaValueDefinition::Operation(site) =
                self.scalar_ssa.value(piece.value)?.definition
            else {
                return None;
            };
            let output = self.operation_at(site)?.output.as_ref()?;
            self.register_key_zero_extends(&VarnodeKey::from(output), &root_key)
                .then_some((site, output))
        });
        let Some((written_at, written)) = narrow_write else {
            return BTreeSet::new();
        };
        pieces
            .iter()
            .filter_map(|piece| self.scalar_ssa.value(piece.value))
            .filter(|value| value.storage.offset >= written.offset + u64::from(written.size))
            // Zero unless something wrote these bytes after the narrow write.
            .filter(|value| match value.definition {
                SsaValueDefinition::Input => true,
                SsaValueDefinition::Operation(site) => {
                    self.operation_at(site).is_some_and(|definition| {
                        !self.any_op_between(
                            (written_at.block, written_at.op + 1),
                            consumer,
                            |op| std::ptr::eq(op, definition),
                        )
                    })
                }
                SsaValueDefinition::Phi { .. } => false,
            })
            .map(|value| value.id)
            .collect()
    }

    /// Where a piece of a wide extension starts in the extension's source.
    /// No integer holds an extension wider than 16 bytes (the zero extension
    /// of a vector to its full register), but the low bytes it writes are the
    /// source's, so such a piece is read from a copy of the source.
    fn offset_in_extension_source(&self, site: SsaOpSite, storage: &SsaStorageKey) -> Option<u32> {
        let op = self.operation_at(site)?;
        let output = op.output.as_ref()?;
        let input = op.inputs.first()?;
        if !matches!(op.opcode, PcodeOpcode::IntZExt | PcodeOpcode::IntSExt)
            || output.size <= 16
            || storage.size == output.size
            || input.size > 16
            || input.is_constant
        {
            return None;
        }
        let position = self.bytes_above_low_end(storage, output.offset, output.size);
        (position + storage.size <= input.size).then_some(position)
    }

    /// How many distinct non-zero values some write put into these pieces.
    fn written_values_in(&self, pieces: &[SsaAccessPiece]) -> usize {
        let mut written = Vec::new();
        for piece in pieces {
            let Some(value) = self.scalar_ssa.value(piece.value) else {
                continue;
            };
            let zero = matches!(value.definition, SsaValueDefinition::Operation(site)
                if self.constant_piece(site, &value.storage) == Some(0));
            if !zero
                && value.definition != SsaValueDefinition::Input
                && !written.contains(&value.definition)
            {
                written.push(value.definition);
            }
        }
        written.len()
    }

    /// How many bytes `storage` starts above the least significant byte of
    /// the `size` bytes at `offset` that contain it.
    fn bytes_above_low_end(&self, storage: &SsaStorageKey, offset: u64, size: u32) -> u32 {
        let above = if self.options.is_big_endian {
            (offset + u64::from(size)) - (storage.offset + u64::from(storage.size))
        } else {
            storage.offset - offset
        };
        above as u32
    }

    fn operation_at(&self, site: SsaOpSite) -> Option<&'a PcodeOp> {
        let pcode = self.pcode;
        pcode
            .blocks
            .get(site.block as usize)?
            .ops
            .get(site.op as usize)
    }

    /// The value of a piece the writing operation fixes: a cleared register, a
    /// copied constant, or a byte above a zero-extended value.
    fn constant_piece(&self, site: SsaOpSite, storage: &SsaStorageKey) -> Option<u64> {
        let op = self.operation_at(site)?;
        let output = op.output.as_ref()?;
        if storage.offset < output.offset
            || storage.offset + u64::from(storage.size) > output.offset + u64::from(output.size)
        {
            return None;
        }
        let shift = self.bytes_above_low_end(storage, output.offset, output.size);
        if Self::is_register_clear_def(op, output) {
            return Some(0);
        }
        if op.opcode == PcodeOpcode::Copy
            && output.size <= 8
            && storage.size <= 8
            && let Some(input) = op.inputs.first()
            && input.is_constant
        {
            return Some(((input.constant_val as u64) >> (shift * 8)) & low_mask(storage.size));
        }
        let lowering_site = LoweringSite {
            block_idx: site.block as usize,
            op_idx: site.op as usize,
        };
        self.significant_bytes_of_definition(op, lowering_site, 4)
            .is_some_and(|bytes| bytes <= u64::from(shift))
            .then_some(0)
    }

    /// Whether the operation at `site` has run every time the point
    /// `consumer` is reached. A write that a branch inside its own
    /// instruction can skip has only when the read is skipped with it.
    fn runs_whenever(&self, site: SsaOpSite, consumer: (u32, u32)) -> bool {
        let Some(block) = self.pcode.blocks.get(site.block as usize) else {
            return false;
        };
        self.same_block_forward_cmov_spans(block)
            .iter()
            .filter(|&&(branch, target)| branch < site.op as usize && (site.op as usize) < target)
            .all(|&(branch, target)| {
                consumer.0 == site.block
                    && branch < consumer.1 as usize
                    && (consumer.1 as usize) < target
            })
    }

    /// Whether `value` can be read back just before `consumer`.
    fn check_composed_value(
        &mut self,
        root: &Varnode,
        value: SsaValueId,
        consumer: (u32, u32),
        seen: &mut BTreeSet<SsaValueId>,
    ) -> Result<(), Refused> {
        let value = self
            .scalar_ssa
            .value(value)
            .ok_or(Refused::Unexpressible)?
            .clone();
        let storage = value.storage;
        if storage.space_id != root.space_id
            || storage.offset < root.offset
            || storage.offset + u64::from(storage.size) > root.offset + u64::from(root.size)
        {
            return Err(Refused::Unexpressible);
        }
        let defined_at = match value.definition {
            SsaValueDefinition::Input => {
                // Only a parameter has a name for what the caller left there,
                // and only an entry that no branch returns to reads it once.
                if !is_register_space_id(root.space_id)
                    || root.size > 8
                    || !self
                        .analysis
                        .heritage_predecessors
                        .first()
                        .is_some_and(Vec::is_empty)
                    || self.register_param(root).is_none()
                {
                    return Err(Refused::Unexpressible);
                }
                (0, 0)
            }
            SsaValueDefinition::Operation(site) => {
                let op = self.operation_at(site).ok_or(Refused::Unexpressible)?;
                let output = op.output.as_ref().ok_or(Refused::Unexpressible)?;
                if storage.offset < output.offset
                    || storage.offset + u64::from(storage.size)
                        > output.offset + u64::from(output.size)
                {
                    return Err(Refused::Unexpressible);
                }
                if matches!(op.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd) {
                    return Err(Refused::Elsewhere);
                }
                let pcode = self.pcode;
                let block = &pcode.blocks[site.block as usize];
                if !self.runs_whenever(site, consumer)
                    || self
                        .instruction_loop(site.block as usize, op.address)
                        .is_some_and(|found| {
                            (found.head..=found.back).contains(&(site.op as usize))
                        })
                {
                    return Err(Refused::Elsewhere);
                }
                if self.constant_piece(site, &storage).is_none()
                    && self.offset_in_extension_source(site, &storage).is_none()
                    && (matches!(
                        pcode_output_type_from_size(op.opcode, output.size),
                        NirType::Float { .. }
                    ) || (output.size > 16 && storage.size != output.size))
                {
                    return Err(Refused::Unexpressible);
                }
                (site.block, site.op + 1)
            }
            SsaValueDefinition::Phi { block } => {
                if seen.insert(value.id) {
                    let operands = self
                        .scalar_ssa
                        .phis
                        .get(&block)
                        .and_then(|phis| phis.iter().find(|phi| phi.output == value.id))
                        .ok_or(Refused::Unexpressible)?
                        .operands
                        .clone();
                    for operand in operands {
                        let predecessor = operand.predecessor;
                        if predecessor == SSA_ENTRY_PREDECESSOR {
                            return Err(Refused::Unexpressible);
                        }
                        let end = self
                            .pcode
                            .blocks
                            .get(predecessor as usize)
                            .ok_or(Refused::Unexpressible)?
                            .ops
                            .len() as u32;
                        self.check_composed_value(root, operand.value, (predecessor, end), seen)?;
                    }
                }
                (block, 0)
            }
        };
        if self.call_intervenes(defined_at, consumer, &storage) {
            return Err(Refused::Elsewhere);
        }
        Ok(())
    }

    /// Whether a call that clobbers `storage` lies between two points.
    fn call_intervenes(&self, from: (u32, u32), to: (u32, u32), storage: &SsaStorageKey) -> bool {
        if !is_register_space_id(storage.space_id) {
            return false;
        }
        let register = Varnode {
            space_id: storage.space_id,
            offset: storage.offset,
            size: storage.size,
            is_constant: false,
            constant_val: 0,
        };
        self.any_op_between(from, to, |op| {
            // A user operation with a result replaces only that result; one
            // without, such as a supervisor call, writes registers no operand
            // names.
            !(op.opcode == PcodeOpcode::CallOther && op.output.is_some())
                && self.call_clobbers_register_varnode(&register, op)
        })
    }

    /// Whether an operation `found` accepts lies on a path from the point
    /// `from` to the point `to`, each a block and the op it is just before.
    fn any_op_between(
        &self,
        from: (u32, u32),
        to: (u32, u32),
        found: impl Fn(&PcodeOp) -> bool,
    ) -> bool {
        let in_block = |block: usize, start: usize, end: usize| {
            let ops = &self.pcode.blocks[block].ops;
            ops[start.min(ops.len())..end.min(ops.len())]
                .iter()
                .any(&found)
        };
        let (from_block, from_op) = (from.0 as usize, from.1 as usize);
        let (to_block, to_op) = (to.0 as usize, to.1 as usize);
        if from_block == to_block && from_op <= to_op {
            return in_block(from_block, from_op, to_op);
        }
        if in_block(from_block, from_op, usize::MAX) || in_block(to_block, 0, to_op) {
            return true;
        }
        // The blocks between: reachable from `from_block`, reaching
        // `to_block`, and not passing the start again.
        let reach = |edges: &[Vec<usize>], start: usize| {
            let mut reached = vec![false; edges.len()];
            let mut work = vec![start];
            while let Some(block) = work.pop() {
                for &next in &edges[block] {
                    if next != from_block && !std::mem::replace(&mut reached[next], true) {
                        work.push(next);
                    }
                }
            }
            reached
        };
        let after = reach(&self.analysis.heritage_successors, from_block);
        let before = reach(&self.analysis.heritage_predecessors, to_block);
        (0..self.pcode.blocks.len())
            .any(|block| after[block] && before[block] && in_block(block, 0, usize::MAX))
    }

    fn composed_variable(&mut self, size: u32) -> String {
        let ty = composed_type(size);
        let name = self.next_unused_temp_binding_name(&ty);
        self.temps.insert(
            name.clone(),
            PreHirBinding {
                name: name.clone(),
                ty,
                surface_type_name: None,
                origin: Some(NirBindingOrigin::Temp),
                initializer: None,
            },
        );
        self.composed_reads.variables.insert(name.clone());
        name
    }

    /// The segments of a read every piece of which passed the check or is
    /// `zeroed`.
    fn composed_segments(
        &mut self,
        root: &Varnode,
        pieces: &[SsaAccessPiece],
        zeroed: &BTreeSet<SsaValueId>,
    ) -> Vec<Segment> {
        let mut segments = Vec::with_capacity(pieces.len());
        for piece in pieces {
            let Some(storage) = self
                .scalar_ssa
                .value(piece.value)
                .map(|value| value.storage)
            else {
                continue;
            };
            segments.push(Segment {
                position: self.bytes_above_low_end(&storage, root.offset, root.size),
                width: storage.size,
                source: if zeroed.contains(&piece.value) {
                    Source::Constant(0)
                } else {
                    self.composed_source(root, piece.value)
                },
            });
        }
        merge_segments(segments)
    }

    /// Where the bytes of one SSA value are read from, adding the copies that
    /// put them there.
    fn composed_source(&mut self, root: &Varnode, value: SsaValueId) -> Source {
        let Some(value) = self.scalar_ssa.value(value).cloned() else {
            return Source::Constant(0);
        };
        let storage = value.storage;
        let variable = |name: String| Source::Variable {
            name,
            size: storage.size,
            shift: 0,
        };
        match value.definition {
            SsaValueDefinition::Input => {
                if let Some(name) = self.composed_reads.entry_variables.get(&value.id) {
                    return variable(name.clone());
                }
                let Some(param) = self.register_param(root) else {
                    return Source::Constant(0);
                };
                let name = self.composed_variable(storage.size);
                let held = Segment {
                    position: 0,
                    width: storage.size,
                    source: Source::Variable {
                        name: param,
                        size: root.size,
                        shift: self.bytes_above_low_end(&storage, root.offset, root.size),
                    },
                };
                self.composed_reads.entry_copies.push((name.clone(), held));
                self.composed_reads
                    .entry_variables
                    .insert(value.id, name.clone());
                variable(name)
            }
            SsaValueDefinition::Operation(site) => {
                if let Some(constant) = self.constant_piece(site, &storage) {
                    return Source::Constant(constant);
                }
                if let Some(shift) = self.offset_in_extension_source(site, &storage)
                    && let Some(size) = self
                        .operation_at(site)
                        .and_then(|op| op.inputs.first())
                        .map(|input| input.size)
                {
                    let name = match self.composed_reads.extension_sources.get(&site) {
                        Some(name) => name.clone(),
                        None => {
                            let name = self.composed_variable(size);
                            self.composed_reads
                                .extension_sources
                                .insert(site, name.clone());
                            name
                        }
                    };
                    return Source::Variable { name, size, shift };
                }
                let Some(output) = self.operation_at(site).and_then(|op| op.output.as_ref()) else {
                    return Source::Constant(0);
                };
                let mut shift = self.bytes_above_low_end(&storage, output.offset, output.size);
                let (mut site, mut output) = (site, output);
                while let Some((written_at, written, position)) = self.copied_temporary(site) {
                    (site, output, shift) = (written_at, written, shift + position);
                }
                let name = match self.composed_reads.snapshots.get(&site) {
                    Some(name) => name.clone(),
                    None => {
                        let name = self.composed_variable(output.size);
                        self.composed_reads.snapshots.insert(site, name.clone());
                        name
                    }
                };
                Source::Variable {
                    name,
                    size: output.size,
                    shift,
                }
            }
            SsaValueDefinition::Phi { block } => {
                if let Some(name) = self.composed_reads.phi_variables.get(&value.id) {
                    return variable(name.clone());
                }
                let joined = self.composed_variable(storage.size);
                let incoming = self.composed_variable(storage.size);
                // Recorded before the operands, which may lead back here.
                self.composed_reads
                    .phi_variables
                    .insert(value.id, joined.clone());
                self.composed_reads
                    .phi_copies
                    .entry(block)
                    .or_default()
                    .push((joined.clone(), incoming.clone()));
                let operands = self
                    .scalar_ssa
                    .phis
                    .get(&block)
                    .and_then(|phis| phis.iter().find(|phi| phi.output == value.id))
                    .map(|phi| phi.operands.clone())
                    .unwrap_or_default();
                for operand in operands {
                    let held = Segment {
                        position: 0,
                        width: storage.size,
                        source: self.composed_source(root, operand.value),
                    };
                    self.composed_reads
                        .edge_copies
                        .entry(operand.predecessor)
                        .or_default()
                        .push((incoming.clone(), held));
                }
                variable(joined)
            }
        }
    }

    /// The copy that wrote the temporary the op at `site` copies, and where
    /// the copied bytes lie in it, when the later copy can be skipped: both
    /// are of one instruction, with no branch between, so the earlier one runs
    /// exactly when the later does and holds the same bytes. SLEIGH moves a
    /// vector through temporaries lane by lane, and reading each lane from the
    /// copy the lanes came from makes them one value again.
    fn copied_temporary(&self, site: SsaOpSite) -> Option<(SsaOpSite, &'a Varnode, u32)> {
        let op = self.operation_at(site)?;
        let input = op.inputs.first()?;
        if op.opcode != PcodeOpcode::Copy
            || !is_unique_space_id(input.space_id)
            || op.output.as_ref()?.size != input.size
        {
            return None;
        }
        let [piece] = self
            .scalar_ssa
            .operation_inputs
            .get(&SsaUseSite {
                block: site.block,
                op: site.op,
                input: 0,
            })?
            .as_slice()
        else {
            return None;
        };
        let value = self.scalar_ssa.value(piece.value)?;
        let SsaValueDefinition::Operation(written_at) = value.definition else {
            return None;
        };
        if piece.byte_offset != 0
            || value.storage.size != input.size
            || written_at.block != site.block
            || written_at.op >= site.op
        {
            return None;
        }
        let writer = self.operation_at(written_at)?;
        let written = writer.output.as_ref()?;
        // Only another copy is skipped to. Anything else, a load above all,
        // keeps the lowering it has where its result is first read.
        if writer.opcode != PcodeOpcode::Copy {
            return None;
        }
        let between = self
            .pcode
            .blocks
            .get(site.block as usize)?
            .ops
            .get(written_at.op as usize..site.op as usize)?;
        if writer.address != op.address
            || between.iter().any(|op| {
                matches!(
                    op.opcode,
                    PcodeOpcode::CBranch | PcodeOpcode::Branch | PcodeOpcode::BranchInd
                )
            })
            || written.size > 16
            || input.offset < written.offset
            || input.offset + u64::from(input.size) > written.offset + u64::from(written.size)
        {
            return None;
        }
        let storage = value.storage;
        let position = self.bytes_above_low_end(&storage, written.offset, written.size);
        Some((written_at, written, position))
    }

    /// The operand at the current lowering site that `vn` names.
    fn current_use_of(&self, key: &VarnodeKey) -> Option<SsaUseSite> {
        let site = self.current_lowering_site?;
        let op = self
            .pcode
            .blocks
            .get(site.block_idx)?
            .ops
            .get(site.op_idx)?;
        let input = op
            .inputs
            .iter()
            .position(|input| VarnodeKey::from(input) == *key)?;
        Some(SsaUseSite {
            block: u32::try_from(site.block_idx).ok()?,
            op: u32::try_from(site.op_idx).ok()?,
            input: u32::try_from(input).ok()?,
        })
    }

    /// Whether the plan owns the read of `vn` at op `op_idx` of `block_idx`,
    /// so no rule that follows one definition may answer it.
    pub(super) fn is_planned_composed_read(
        &self,
        block_idx: usize,
        op_idx: usize,
        vn: &Varnode,
    ) -> bool {
        let Some(op) = self
            .pcode
            .blocks
            .get(block_idx)
            .and_then(|block| block.ops.get(op_idx))
        else {
            return false;
        };
        op.inputs.iter().enumerate().any(|(input, candidate)| {
            VarnodeKey::from(candidate) == VarnodeKey::from(vn)
                && self.composed_reads.uses.contains_key(&SsaUseSite {
                    block: block_idx as u32,
                    op: op_idx as u32,
                    input: input as u32,
                })
        })
    }

    /// The value of a read the plan owns.
    pub(super) fn composed_read(
        &mut self,
        vn: &Varnode,
        key: &VarnodeKey,
        visiting: &mut HashSet<VarnodeKey>,
    ) -> Result<Option<PreHirExpr>, MlilPreviewError> {
        if self.composed_reads.uses.is_empty() {
            return Ok(None);
        }
        let Some(use_site) = self.current_use_of(key) else {
            return Ok(None);
        };
        if !self.composed_reads.uses.contains_key(&use_site) {
            return Ok(None);
        }
        // Lanes written in the reading block with nothing between keep the
        // shorter spelling.
        if let Some(expr) = self.try_lower_scalar_ssa_piece_reassembly(vn, key, visiting)? {
            return Ok(Some(expr));
        }
        Ok(self
            .composed_reads
            .uses
            .get(&use_site)
            .map(|plan| match plan {
                ComposedUse::Segments(segments) => composed_expression(segments, vn.size),
                ComposedUse::Unrecovered => unrecovered_value(composed_type(vn.size)),
            }))
    }

    /// Copies made where `block` starts: the caller's values, then the joins.
    pub(super) fn composed_entry_stmts(&self, block: usize) -> Vec<PreHirStmt> {
        let plan = &self.composed_reads;
        let mut stmts = Vec::new();
        if block == 0 {
            stmts.extend(
                plan.entry_copies
                    .iter()
                    .map(|(name, value)| assign(name, segment_value(value))),
            );
        }
        stmts.extend(
            plan.phi_copies
                .get(&(block as u32))
                .into_iter()
                .flatten()
                .map(|(joined, incoming)| assign(joined, PreHirExpr::Var(incoming.clone()))),
        );
        stmts
    }

    /// Copies made where `block` ends, for the joins it leads to.
    pub(super) fn composed_exit_stmts(&self, block: usize) -> Vec<PreHirStmt> {
        self.composed_reads
            .edge_copies
            .get(&(block as u32))
            .into_iter()
            .flatten()
            .map(|(name, value)| assign(name, segment_value(value)))
            .collect()
    }

    /// The copies taken ahead of the operation at `site`, while its operands
    /// still hold: of the value it writes, and of the source it extends.
    pub(super) fn composed_snapshot_stmts(
        &mut self,
        site: LoweringSite,
        visiting: &mut HashSet<VarnodeKey>,
    ) -> Vec<PreHirStmt> {
        let at = SsaOpSite {
            block: site.block_idx as u32,
            op: site.op_idx as u32,
        };
        // A user operation is copied from the variable it binds, after it.
        let value_name = self
            .composed_reads
            .snapshots
            .get(&at)
            .filter(|_| {
                self.operation_at(at)
                    .is_some_and(|op| op.opcode != PcodeOpcode::CallOther)
            })
            .cloned();
        let source_name = self.composed_reads.extension_sources.get(&at).cloned();
        let mut stmts = Vec::new();
        if value_name.is_none() && source_name.is_none() {
            return stmts;
        }
        let Some(op) = self.operation_at(at) else {
            return stmts;
        };
        let held = |value: Result<PreHirExpr, MlilPreviewError>, size: u32| match value {
            Ok(value) if !matches!(expr_type(&value), NirType::Float { .. }) => value,
            _ => unrecovered_value(composed_type(size)),
        };
        if let Some(name) = value_name
            && let Some(output) = op.output.as_ref()
        {
            visiting.clear();
            let value = self.lower_def_op_at(site, op, visiting);
            stmts.push(assign(&name, held(value, output.size)));
        }
        if let Some(name) = source_name
            && let Some(input) = op.inputs.first()
        {
            visiting.clear();
            let value = self.with_lowering_site(site, |this| this.lower_varnode(input, visiting));
            stmts.push(assign(&name, held(value, input.size)));
        }
        stmts
    }

    /// The copy of a user operation's result, taken after the statement that
    /// binds it, `bound`: lowering the operation again would run it twice.
    pub(super) fn composed_userop_copy(
        &mut self,
        site: LoweringSite,
        bound: Option<&PreHirStmt>,
        visiting: &mut HashSet<VarnodeKey>,
    ) -> Option<PreHirStmt> {
        let at = SsaOpSite {
            block: site.block_idx as u32,
            op: site.op_idx as u32,
        };
        let name = self.composed_reads.snapshots.get(&at)?.clone();
        let op = self.operation_at(at)?;
        if op.opcode != PcodeOpcode::CallOther {
            return None;
        }
        let size = op.output.as_ref()?.size;
        let value = match bound {
            Some(PreHirStmt::Assign {
                lhs: PreHirLValue::Var(result),
                ..
            }) => Ok(PreHirExpr::Var(result.clone())),
            // No statement binds it, so the copy is where it runs.
            None => {
                visiting.clear();
                self.lower_def_op_at(site, op, visiting)
            }
            Some(_) => Ok(unrecovered_value(composed_type(size))),
        };
        Some(assign(
            &name,
            value.unwrap_or_else(|_| unrecovered_value(composed_type(size))),
        ))
    }

    /// The temporaries assigned from an unrecovered value, directly or
    /// through one another, and from nothing that must run anyway.
    fn temporaries_of_unrecovered_values(&self, body: &[PreHirStmt]) -> BTreeSet<String> {
        let mut assigns: Vec<(String, BTreeSet<String>, bool)> = Vec::new();
        let mut effects = BTreeSet::new();
        for_each_stmt(body, &mut |stmt| {
            let PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                rhs,
                ..
            } = stmt
            else {
                return;
            };
            if !self.temps.contains_key(name) {
                return;
            }
            let mut reads = BTreeSet::new();
            expr_reads(rhs, &mut reads);
            let (marked, other_call) = marker_and_other_calls(rhs);
            if other_call {
                effects.insert(name.clone());
            }
            assigns.push((name.clone(), reads, marked));
        });
        let mut carried = BTreeSet::new();
        loop {
            let before = carried.len();
            for (name, reads, marked) in &assigns {
                if !effects.contains(name)
                    && (*marked || reads.iter().any(|read| carried.contains(read)))
                {
                    carried.insert(name.clone());
                }
            }
            if carried.len() == before {
                break carried;
            }
        }
    }

    /// The plan alone, for tests of which reads it takes over: how many it
    /// composes and how many it gives up on.
    #[cfg(test)]
    pub(in crate::midend) fn composed_read_counts(
        &mut self,
    ) -> Result<(usize, usize), MlilPreviewError> {
        let checked = self.run_incremental_heritage()?;
        self.prime_call_result_bindings();
        self.prepare_checked_ssa_emission(checked);
        self.plan_composed_reads(checked);
        let uses = &self.composed_reads.uses;
        let given_up = uses
            .values()
            .filter(|plan| matches!(plan, ComposedUse::Unrecovered))
            .count();
        Ok((uses.len() - given_up, given_up))
    }

    /// Drop the copies no surviving read needs, and mark any variable that is
    /// read with no copy left to assign it.
    pub(super) fn finish_composed_reads(&mut self, body: &mut Vec<PreHirStmt>) {
        let mut owned = self.composed_reads.variables.clone();
        if owned.is_empty() && self.composed_reads.uses.is_empty() {
            return;
        }
        // A temporary that carries an unrecovered value onward is dropped with
        // it when nothing reads it: the marker is a call, which would
        // otherwise keep the assignment alive.
        owned.extend(self.temporaries_of_unrecovered_values(body));
        // Live: read by a statement the plan does not own, or by the copy
        // into a live variable.
        let mut live = BTreeSet::new();
        let mut copies: Vec<(String, BTreeSet<String>)> = Vec::new();
        for_each_stmt(body, &mut |stmt| {
            // A loop's own init and update stay where they are.
            if let PreHirStmt::For { init, update, .. } = stmt {
                for part in init.iter().chain(update) {
                    if let PreHirStmt::Assign {
                        lhs: PreHirLValue::Var(name),
                        ..
                    } = part.as_ref()
                    {
                        live.insert(name.clone());
                    }
                }
            }
            let mut reads = BTreeSet::new();
            stmt_reads(stmt, &mut reads);
            reads.retain(|name| owned.contains(name));
            match stmt {
                PreHirStmt::Assign {
                    lhs: PreHirLValue::Var(name),
                    ..
                } if owned.contains(name) => copies.push((name.clone(), reads)),
                _ => live.extend(reads),
            }
        });
        loop {
            let before = live.len();
            for (name, reads) in &copies {
                if live.contains(name) {
                    live.extend(reads.iter().cloned());
                }
            }
            if live.len() == before {
                break;
            }
        }
        remove_assignments(body, &|name| owned.contains(name) && !live.contains(name));
        let assigned: BTreeSet<&String> = copies.iter().map(|(name, _)| name).collect();
        let missing: Vec<PreHirStmt> = live
            .iter()
            .filter(|name| !assigned.contains(name))
            .map(|name| {
                let ty = self
                    .temps
                    .get(name)
                    .map(|binding| binding.ty.clone())
                    .unwrap_or(NirType::Unknown);
                assign(name, unrecovered_value(ty))
            })
            .collect();
        body.splice(0..0, missing);
        for name in owned.difference(&live) {
            self.temps.remove(name);
        }
    }
}

/// Whether `expr` holds an unrecovered value, and whether it holds any call
/// that does something.
fn marker_and_other_calls(expr: &PreHirExpr) -> (bool, bool) {
    let mut marked = false;
    let mut other = false;
    let mut work = vec![expr];
    while let Some(expr) = work.pop() {
        match expr {
            PreHirExpr::Call { target, args, .. } => {
                if target == UNRECOVERED_VALUE {
                    marked = true;
                } else if !fission_midend_prehir::util::is_pure_intrinsic_call(target) {
                    other = true;
                }
                work.extend(args);
            }
            PreHirExpr::Var(_)
            | PreHirExpr::AddressOfGlobal(_)
            | PreHirExpr::AddressOfLocal(_)
            | PreHirExpr::Const(..) => {}
            PreHirExpr::Cast { expr, .. }
            | PreHirExpr::Unary { expr, .. }
            | PreHirExpr::Load { ptr: expr, .. }
            | PreHirExpr::AggregateCopy { src: expr, .. }
            | PreHirExpr::PtrOffset { base: expr, .. }
            | PreHirExpr::FieldAccess { base: expr, .. } => work.push(expr),
            PreHirExpr::Binary { lhs, rhs, .. } => work.extend([lhs.as_ref(), rhs.as_ref()]),
            PreHirExpr::Index { base, index, .. } => {
                work.extend([base.as_ref(), index.as_ref()]);
            }
            PreHirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ..
            } => work.extend([cond.as_ref(), then_expr.as_ref(), else_expr.as_ref()]),
        }
    }
    (marked, other)
}

fn for_each_stmt(stmts: &[PreHirStmt], visit: &mut impl FnMut(&PreHirStmt)) {
    for stmt in stmts {
        visit(stmt);
        match stmt {
            PreHirStmt::Block(body)
            | PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. } => for_each_stmt(body, visit),
            PreHirStmt::For {
                init, update, body, ..
            } => {
                for part in init.iter().chain(update) {
                    for_each_stmt(std::slice::from_ref(part.as_ref()), visit);
                }
                for_each_stmt(body, visit);
            }
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                for_each_stmt(then_body, visit);
                for_each_stmt(else_body, visit);
            }
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    for_each_stmt(&case.body, visit);
                }
                for_each_stmt(default, visit);
            }
            PreHirStmt::Assign { .. }
            | PreHirStmt::Expr(..)
            | PreHirStmt::VaStart { .. }
            | PreHirStmt::Label(_)
            | PreHirStmt::Goto(_)
            | PreHirStmt::Return(..)
            | PreHirStmt::Break
            | PreHirStmt::Continue => {}
        }
    }
}

/// The variables a statement's own expressions read; nested bodies are not
/// entered.
fn stmt_reads(stmt: &PreHirStmt, reads: &mut BTreeSet<String>) {
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            match lhs {
                PreHirLValue::Var(_) => {}
                PreHirLValue::Deref { ptr, .. } => expr_reads(ptr, reads),
                PreHirLValue::Index { base, index, .. } => {
                    expr_reads(base, reads);
                    expr_reads(index, reads);
                }
                PreHirLValue::FieldAccess { base, .. } => expr_reads(base, reads),
            }
            expr_reads(rhs, reads);
        }
        PreHirStmt::Expr(expr, _) | PreHirStmt::Return(Some(expr), _) => expr_reads(expr, reads),
        PreHirStmt::VaStart { va_list, .. } => expr_reads(va_list, reads),
        PreHirStmt::While { cond, .. }
        | PreHirStmt::DoWhile { cond, .. }
        | PreHirStmt::If { cond, .. } => expr_reads(cond, reads),
        PreHirStmt::For { cond, .. } => {
            if let Some(cond) = cond {
                expr_reads(cond, reads);
            }
        }
        PreHirStmt::Switch { expr, .. } => expr_reads(expr, reads),
        PreHirStmt::Block(_)
        | PreHirStmt::Label(_)
        | PreHirStmt::Goto(_)
        | PreHirStmt::Return(None, _)
        | PreHirStmt::Break
        | PreHirStmt::Continue => {}
    }
}

fn expr_reads(expr: &PreHirExpr, reads: &mut BTreeSet<String>) {
    match expr {
        PreHirExpr::Var(name) | PreHirExpr::AddressOfLocal(name) => {
            reads.insert(name.clone());
        }
        PreHirExpr::AddressOfGlobal(_) | PreHirExpr::Const(..) => {}
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::Load { ptr: expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. }
        | PreHirExpr::FieldAccess { base: expr, .. } => expr_reads(expr, reads),
        PreHirExpr::Binary { lhs, rhs, .. } => {
            expr_reads(lhs, reads);
            expr_reads(rhs, reads);
        }
        PreHirExpr::Index { base, index, .. } => {
            expr_reads(base, reads);
            expr_reads(index, reads);
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            expr_reads(cond, reads);
            expr_reads(then_expr, reads);
            expr_reads(else_expr, reads);
        }
        PreHirExpr::Call { args, .. } => {
            for arg in args {
                expr_reads(arg, reads);
            }
        }
    }
}

/// Remove, at any depth, the plain assignments to the variables `dead` names.
fn remove_assignments(stmts: &mut Vec<PreHirStmt>, dead: &impl Fn(&str) -> bool) {
    use std::rc::Rc;
    let nested = |body: &mut Rc<Vec<PreHirStmt>>| remove_assignments(Rc::make_mut(body), dead);
    stmts.retain(|stmt| {
        !matches!(stmt, PreHirStmt::Assign { lhs: PreHirLValue::Var(name), .. } if dead(name))
    });
    for stmt in stmts {
        match stmt {
            PreHirStmt::Block(body)
            | PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. }
            | PreHirStmt::For { body, .. } => nested(body),
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                nested(then_body);
                nested(else_body);
            }
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    nested(&mut case.body);
                }
                nested(default);
            }
            PreHirStmt::Assign { .. }
            | PreHirStmt::Expr(..)
            | PreHirStmt::VaStart { .. }
            | PreHirStmt::Label(_)
            | PreHirStmt::Goto(_)
            | PreHirStmt::Return(..)
            | PreHirStmt::Break
            | PreHirStmt::Continue => {}
        }
    }
}
