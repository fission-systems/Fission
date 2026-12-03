// Modified for Fission from kuna's decompiler/crates/kuna-sleigh/src/slghpattern.rs (Apache-2.0, kuna c6cf22c45f5eb608808e71d6f1e85ff59d243cfe); see the crate README.md.
//! Instruction and context match patterns, ported from Ghidra's slghpattern.cc.
//!
//! [`Pattern`] and [`DisjointPattern`] represent unions and instruction/context
//! combinations over [`PatternBlock`] mask/value pairs. Matching reads bytes
//! through [`PatternExpressionContext`]; encoding uses the shared [`sla`] IDs.
//!
//! [`Pattern::do_or`] preserves an upstream mutation quirk. For an `OrPattern`
//! receiver, a negative shift changes its original elements while the result
//! keeps unshifted copies. A positive shift changes every result element,
//! including copies of the receiver. Delegation can select either operand as
//! the receiver, so both arguments are mutable.

use crate::base::error::SlaResult;
use crate::base::marshal::{Decoder, Encoder};
use crate::base::types::Wrap;

use crate::sleigh::slghpatexpress::PatternExpressionContext;

/// SLA IDs used by patterns and pattern expressions.
pub use crate::sleigh::slaformat::ids as sla;

// ---------------------------------------------------------------------------
// PatternBlock
// ---------------------------------------------------------------------------

/// C++ `PatternBlock`: a mask/value pair viewed as two bitstreams.
#[derive(Debug, Clone)]
pub struct PatternBlock {
    /// Offset to non-zero byte of mask
    offset: i32,
    /// Last byte(+1) containing nonzero mask
    nonzerosize: i32,
    /// Mask
    maskvec: Vec<u32>,
    /// Value
    valvec: Vec<u32>,
}

impl PatternBlock {
    /// C++ `PatternBlock(int4 off,uintm msk,uintm val)`: define mask and
    /// value pattern, confined to one uintm.
    pub fn new(off: i32, msk: u32, val: u32) -> PatternBlock {
        let mut res = PatternBlock {
            offset: off,
            // Assume all non-zero bytes before normalization (sizeof(uintm))
            nonzerosize: 4,
            maskvec: vec![msk],
            valvec: vec![val],
        };
        res.normalize();
        res
    }

    /// C++ `PatternBlock(bool tf)`: an always-true or always-false block.
    pub fn new_always(tf: bool) -> PatternBlock {
        PatternBlock {
            offset: 0,
            nonzerosize: if tf { 0 } else { -1 },
            maskvec: Vec::new(),
            valvec: Vec::new(),
        }
    }

    /// C++ `PatternBlock(const PatternBlock *a,const PatternBlock *b)`:
    /// construct by ANDing two blocks together.
    pub fn new_and(a: &PatternBlock, b: &PatternBlock) -> PatternBlock {
        a.intersect(b)
    }

    /// C++ `PatternBlock(vector<PatternBlock *> &list)`: AND several blocks
    /// together to construct a new block (ownership replaces the C++
    /// delete-as-you-fold protocol).
    pub fn new_and_list(list: &[PatternBlock]) -> PatternBlock {
        if list.is_empty() {
            // If not ANDing anything, make constructed block always true
            return PatternBlock::new_always(true);
        }
        let mut res = list[0].clone();
        for next in &list[1..] {
            res = res.intersect(next);
        }
        res
    }

    /// C++ `PatternBlock::normalize`.
    fn normalize(&mut self) {
        if self.nonzerosize <= 0 {
            // Check if alwaystrue or alwaysfalse, in which case we don't
            // need mask and value
            self.offset = 0;
            self.maskvec.clear();
            self.valvec.clear();
            return;
        }

        // Cut zeros from beginning of mask
        let mut lead = 0usize;
        while lead < self.maskvec.len() && self.maskvec[lead] == 0 {
            lead += 1;
            self.offset += 4; // sizeof(uintm)
        }
        self.maskvec.drain(..lead);
        self.valvec.drain(..lead);

        if !self.maskvec.is_empty() {
            // Cut off unaligned zeros from beginning of mask
            let suboff = (self.maskvec[0].leading_zeros() / 8) as i32;
            if suboff != 0 {
                self.offset += suboff; // Slide up maskvec by suboff bytes
                let n = self.maskvec.len();
                for i in 0..n - 1 {
                    // suboff in [1,3] here (maskvec[0] != 0): shifts in [8,24]
                    let mut t = self.maskvec[i].wshl((suboff * 8) as u32);
                    t |= self.maskvec[i + 1].wshr(((4 - suboff) * 8) as u32);
                    self.maskvec[i] = t;
                }
                self.maskvec[n - 1] = self.maskvec[n - 1].wshl((suboff * 8) as u32);
                for i in 0..n - 1 {
                    // Slide up valvec by suboff bytes
                    let mut t = self.valvec[i].wshl((suboff * 8) as u32);
                    t |= self.valvec[i + 1].wshr(((4 - suboff) * 8) as u32);
                    self.valvec[i] = t;
                }
                self.valvec[n - 1] = self.valvec[n - 1].wshl((suboff * 8) as u32);
            }

            let end = self
                .maskvec
                .iter()
                .rposition(|&word| word != 0)
                .map_or(0, |i| i + 1);
            self.maskvec.truncate(end);
            self.valvec.truncate(end);
        }

        if self.maskvec.is_empty() {
            self.offset = 0;
            self.nonzerosize = 0; // Always true
            return;
        }
        // size_t -> int4: pattern masks are a handful of words
        self.nonzerosize = (self.maskvec.len() as i32) * 4;
        self.nonzerosize -= (self.maskvec.last().unwrap().trailing_zeros() / 8) as i32;
    }

    /// C++ `PatternBlock::commonSubPattern`: the resulting pattern has a
    /// 1-bit in the mask only if the two pieces have a 1-bit and the values
    /// agree.
    pub fn common_sub_pattern(&self, b: &PatternBlock) -> PatternBlock {
        let mut res = PatternBlock::new_always(true);
        let maxlength = self.get_length().max(b.get_length());

        res.offset = 0;
        let mut offset: i32 = 0; // local cursor (C++ shadows the member)
        while offset < maxlength {
            let mask1 = self.get_mask(offset * 8, 32);
            let val1 = self.get_value(offset * 8, 32);
            let mask2 = b.get_mask(offset * 8, 32);
            let val2 = b.get_value(offset * 8, 32);
            let resmask = mask1 & mask2 & !(val1 ^ val2);
            let resval = val1 & val2 & resmask;
            res.maskvec.push(resmask);
            res.valvec.push(resval);
            offset += 4;
        }
        res.nonzerosize = maxlength;
        res.normalize();
        res
    }

    /// C++ `PatternBlock::intersect`: construct the intersecting pattern.
    pub fn intersect(&self, b: &PatternBlock) -> PatternBlock {
        if self.always_false() || b.always_false() {
            return PatternBlock::new_always(false);
        }
        let mut res = PatternBlock::new_always(true);
        let maxlength = self.get_length().max(b.get_length());

        res.offset = 0;
        let mut offset: i32 = 0; // local cursor (C++ shadows the member)
        while offset < maxlength {
            let mask1 = self.get_mask(offset * 8, 32);
            let val1 = self.get_value(offset * 8, 32);
            let mask2 = b.get_mask(offset * 8, 32);
            let val2 = b.get_value(offset * 8, 32);
            let commonmask = mask1 & mask2; // Bits in mask shared by both patterns
            if (commonmask & val1) != (commonmask & val2) {
                res.nonzerosize = -1; // Impossible pattern
                res.normalize();
                return res;
            }
            let resmask = mask1 | mask2;
            let resval = (mask1 & val1) | (mask2 & val2);
            res.maskvec.push(resmask);
            res.valvec.push(resval);
            offset += 4;
        }
        res.nonzerosize = maxlength;
        res.normalize();
        res
    }

    /// C++ `PatternBlock::specializes`: every bit masked in `op2` is also
    /// masked in `self`, with matching values.
    pub fn specializes(&self, op2: &PatternBlock) -> bool {
        let length = 8 * op2.get_length();
        let mut sbit: i32 = 0;
        while sbit < length {
            let tmplength = (length - sbit).min(32);
            let mask1 = self.get_mask(sbit, tmplength);
            let value1 = self.get_value(sbit, tmplength);
            let mask2 = op2.get_mask(sbit, tmplength);
            let value2 = op2.get_value(sbit, tmplength);
            if (mask1 & mask2) != mask2 {
                return false;
            }
            if (value1 & mask2) != (value2 & mask2) {
                return false;
            }
            sbit += tmplength;
        }
        true
    }

    /// C++ `PatternBlock::identical`: do the mask and value match exactly.
    pub fn identical(&self, op2: &PatternBlock) -> bool {
        let length = (8 * op2.get_length()).max(8 * self.get_length());
        let mut sbit: i32 = 0;
        while sbit < length {
            let tmplength = (length - sbit).min(32);
            let mask1 = self.get_mask(sbit, tmplength);
            let value1 = self.get_value(sbit, tmplength);
            let mask2 = op2.get_mask(sbit, tmplength);
            let value2 = op2.get_value(sbit, tmplength);
            if mask1 != mask2 {
                return false;
            }
            if (mask1 & value1) != (mask2 & value2) {
                return false;
            }
            sbit += tmplength;
        }
        true
    }

    /// C++ `PatternBlock::shift`.
    pub fn shift(&mut self, sa: i32) {
        self.offset += sa;
        self.normalize();
    }

    /// C++ `PatternBlock::getLength`.
    pub fn get_length(&self) -> i32 {
        self.offset + self.nonzerosize
    }

    /// C++ `PatternBlock::getMask`.
    pub fn get_mask(&self, startbit: i32, size: i32) -> u32 {
        self.get_bits(&self.maskvec, startbit, size)
    }

    /// C++ `PatternBlock::getValue`.
    pub fn get_value(&self, startbit: i32, size: i32) -> u32 {
        self.get_bits(&self.valvec, startbit, size)
    }

    /// Extract a field with the C++ unsigned word indexing and masked shifts.
    fn get_bits(&self, words: &[u32], startbit: i32, size: i32) -> u32 {
        let startbit = startbit - 8 * self.offset;
        let ustart = startbit as i64 as u64;
        let wordnum1 = (ustart / 32) as i32;
        let shift = (ustart % 32) as i32;
        let wordnum2 = ((startbit + size - 1) as i64 as u64 / 32) as i32;

        let mut res = words
            .get(wordnum1 as usize)
            .copied()
            .unwrap_or(0)
            .wshl(shift as u32);
        if wordnum1 != wordnum2 {
            let next = words.get(wordnum2 as usize).copied().unwrap_or(0);
            res |= next.wshr((32 - shift) as u32);
        }
        res.wshr((32 - size) as u32)
    }

    /// C++ `PatternBlock::alwaysTrue`.
    pub fn always_true(&self) -> bool {
        self.nonzerosize == 0
    }

    /// C++ `PatternBlock::alwaysFalse`.
    pub fn always_false(&self) -> bool {
        self.nonzerosize == -1
    }

    /// C++ `PatternBlock::isInstructionMatch`.
    pub fn is_instruction_match(
        &self,
        walker: &(impl PatternExpressionContext + ?Sized),
    ) -> SlaResult<bool> {
        if self.nonzerosize <= 0 {
            return Ok(self.nonzerosize == 0);
        }
        let mut off = self.offset;
        for i in 0..self.maskvec.len() {
            let data = walker.get_instruction_bytes(off, 4)?;
            if (self.maskvec[i] & data) != self.valvec[i] {
                return Ok(false);
            }
            off += 4;
        }
        Ok(true)
    }

    /// C++ `PatternBlock::isContextMatch`.
    pub fn is_context_match(
        &self,
        walker: &(impl PatternExpressionContext + ?Sized),
    ) -> SlaResult<bool> {
        if self.nonzerosize <= 0 {
            return Ok(self.nonzerosize == 0);
        }
        let mut off = self.offset;
        for i in 0..self.maskvec.len() {
            let data = walker.get_context_bytes(off, 4)?;
            if (self.maskvec[i] & data) != self.valvec[i] {
                return Ok(false);
            }
            off += 4;
        }
        Ok(true)
    }

    /// C++ `PatternBlock::encode`.
    pub fn encode(&self, encoder: &mut dyn Encoder) {
        encoder.open_element(&sla::ELEM_PAT_BLOCK);
        encoder.write_signed_integer(&sla::ATTRIB_OFF, i64::from(self.offset));
        encoder.write_signed_integer(&sla::ATTRIB_NONZERO, i64::from(self.nonzerosize));
        for i in 0..self.maskvec.len() {
            encoder.open_element(&sla::ELEM_MASK_WORD);
            encoder.write_unsigned_integer(&sla::ATTRIB_MASK, u64::from(self.maskvec[i]));
            encoder.write_unsigned_integer(&sla::ATTRIB_VAL, u64::from(self.valvec[i]));
            encoder.close_element(&sla::ELEM_MASK_WORD);
        }
        encoder.close_element(&sla::ELEM_PAT_BLOCK);
    }

    /// C++ `PatternBlock::decode` (decode factory; the C++ default-construct
    /// + `decode()` protocol collapses into this).
    pub fn decode(decoder: &mut dyn Decoder) -> SlaResult<PatternBlock> {
        let el = decoder.open_element_id(&sla::ELEM_PAT_BLOCK)?;
        let offset = decoder.read_signed_integer_id(&sla::ATTRIB_OFF)? as i32; // C++ implicit intb -> int4
        let nonzerosize = decoder.read_signed_integer_id(&sla::ATTRIB_NONZERO)? as i32; // C++ implicit intb -> int4
        let mut maskvec = Vec::new();
        let mut valvec = Vec::new();
        while decoder.peek_element()? != 0 {
            let subel = decoder.open_element_id(&sla::ELEM_MASK_WORD)?;
            let mask = decoder.read_unsigned_integer_id(&sla::ATTRIB_MASK)? as u32; // C++ implicit uintb -> uintm
            let val = decoder.read_unsigned_integer_id(&sla::ATTRIB_VAL)? as u32; // C++ implicit uintb -> uintm
            maskvec.push(mask);
            valvec.push(val);
            decoder.close_element(subel)?;
        }
        let mut res = PatternBlock {
            offset,
            nonzerosize,
            maskvec,
            valvec,
        };
        res.normalize();
        decoder.close_element(el)?;
        Ok(res)
    }
}

// ---------------------------------------------------------------------------
// Concrete pattern types
// ---------------------------------------------------------------------------

/// C++ `InstructionPattern`: matches the instruction bitstream.
#[derive(Debug, Clone)]
pub struct InstructionPattern {
    maskvalue: PatternBlock,
}

impl InstructionPattern {
    /// C++ `InstructionPattern(PatternBlock *mv)`.
    pub fn new(mv: PatternBlock) -> InstructionPattern {
        InstructionPattern { maskvalue: mv }
    }

    /// C++ `InstructionPattern(bool tf)`.
    pub fn new_always(tf: bool) -> InstructionPattern {
        InstructionPattern {
            maskvalue: PatternBlock::new_always(tf),
        }
    }

    /// C++ `InstructionPattern::getBlock`.
    pub fn get_block(&self) -> &PatternBlock {
        &self.maskvalue
    }

    /// C++ `InstructionPattern::simplifyClone` (typed: always another
    /// InstructionPattern).
    pub fn simplify_clone_typed(&self) -> InstructionPattern {
        InstructionPattern {
            maskvalue: self.maskvalue.clone(),
        }
    }

    /// C++ `InstructionPattern::shiftInstruction`.
    pub fn shift_instruction(&mut self, sa: i32) {
        self.maskvalue.shift(sa);
    }

    /// C++ `InstructionPattern::isMatch`.
    pub fn is_match(&self, walker: &(impl PatternExpressionContext + ?Sized)) -> SlaResult<bool> {
        self.maskvalue.is_instruction_match(walker)
    }

    /// C++ `InstructionPattern::alwaysTrue`.
    pub fn always_true(&self) -> bool {
        self.maskvalue.always_true()
    }

    /// C++ `InstructionPattern::alwaysFalse`.
    pub fn always_false(&self) -> bool {
        self.maskvalue.always_false()
    }

    /// C++ `InstructionPattern::alwaysInstructionTrue`.
    pub fn always_instruction_true(&self) -> bool {
        self.maskvalue.always_true()
    }

    /// C++ `InstructionPattern::encode`.
    pub fn encode(&self, encoder: &mut dyn Encoder) {
        encoder.open_element(&sla::ELEM_INSTRUCT_PAT);
        self.maskvalue.encode(encoder);
        encoder.close_element(&sla::ELEM_INSTRUCT_PAT);
    }

    /// C++ `InstructionPattern::decode`.
    pub fn decode(decoder: &mut dyn Decoder) -> SlaResult<InstructionPattern> {
        let el = decoder.open_element_id(&sla::ELEM_INSTRUCT_PAT)?;
        let maskvalue = PatternBlock::decode(decoder)?;
        decoder.close_element(el)?;
        Ok(InstructionPattern { maskvalue })
    }
}

/// C++ `ContextPattern`: matches the context bitstream.
#[derive(Debug, Clone)]
pub struct ContextPattern {
    maskvalue: PatternBlock,
}

impl ContextPattern {
    /// C++ `ContextPattern(PatternBlock *mv)`.
    pub fn new(mv: PatternBlock) -> ContextPattern {
        ContextPattern { maskvalue: mv }
    }

    /// C++ `ContextPattern::getBlock`.
    pub fn get_block(&self) -> &PatternBlock {
        &self.maskvalue
    }

    /// C++ `ContextPattern::simplifyClone` (typed).
    pub fn simplify_clone_typed(&self) -> ContextPattern {
        ContextPattern {
            maskvalue: self.maskvalue.clone(),
        }
    }

    /// C++ `ContextPattern::shiftInstruction`: do nothing.
    pub fn shift_instruction(&mut self, _sa: i32) {}

    /// C++ `ContextPattern::isMatch`.
    pub fn is_match(&self, walker: &(impl PatternExpressionContext + ?Sized)) -> SlaResult<bool> {
        self.maskvalue.is_context_match(walker)
    }

    /// C++ `ContextPattern::alwaysTrue`.
    pub fn always_true(&self) -> bool {
        self.maskvalue.always_true()
    }

    /// C++ `ContextPattern::alwaysFalse`.
    pub fn always_false(&self) -> bool {
        self.maskvalue.always_false()
    }

    /// C++ `ContextPattern::alwaysInstructionTrue`: always true.
    pub fn always_instruction_true(&self) -> bool {
        true
    }

    /// C++ `ContextPattern::encode`.
    pub fn encode(&self, encoder: &mut dyn Encoder) {
        encoder.open_element(&sla::ELEM_CONTEXT_PAT);
        self.maskvalue.encode(encoder);
        encoder.close_element(&sla::ELEM_CONTEXT_PAT);
    }

    /// C++ `ContextPattern::decode`.
    pub fn decode(decoder: &mut dyn Decoder) -> SlaResult<ContextPattern> {
        let el = decoder.open_element_id(&sla::ELEM_CONTEXT_PAT)?;
        let maskvalue = PatternBlock::decode(decoder)?;
        decoder.close_element(el)?;
        Ok(ContextPattern { maskvalue })
    }
}

/// C++ `CombinePattern`: a pattern with a context piece and an instruction
/// piece.
#[derive(Debug, Clone)]
pub struct CombinePattern {
    /// Context piece
    context: ContextPattern,
    /// Instruction piece
    instr: InstructionPattern,
}

impl CombinePattern {
    /// C++ `CombinePattern(ContextPattern *con,InstructionPattern *in)`.
    pub fn new(con: ContextPattern, instr: InstructionPattern) -> CombinePattern {
        CombinePattern {
            context: con,
            instr,
        }
    }

    /// The context piece (C++ accesses the member directly).
    pub fn context(&self) -> &ContextPattern {
        &self.context
    }

    /// The instruction piece (C++ accesses the member directly).
    pub fn instr(&self) -> &InstructionPattern {
        &self.instr
    }

    /// C++ `CombinePattern::shiftInstruction`.
    pub fn shift_instruction(&mut self, sa: i32) {
        self.instr.shift_instruction(sa);
    }

    /// C++ `CombinePattern::isMatch`.
    pub fn is_match(&self, walker: &(impl PatternExpressionContext + ?Sized)) -> SlaResult<bool> {
        if !self.instr.is_match(walker)? {
            return Ok(false);
        }
        if !self.context.is_match(walker)? {
            return Ok(false);
        }
        Ok(true)
    }

    /// C++ `CombinePattern::alwaysTrue`.
    pub fn always_true(&self) -> bool {
        self.context.always_true() && self.instr.always_true()
    }

    /// C++ `CombinePattern::alwaysFalse`.
    pub fn always_false(&self) -> bool {
        self.context.always_false() || self.instr.always_false()
    }

    /// C++ `CombinePattern::alwaysInstructionTrue`.
    pub fn always_instruction_true(&self) -> bool {
        self.instr.always_instruction_true()
    }

    /// C++ `CombinePattern::simplifyClone`: we should only have to think at
    /// "our" level.
    pub fn simplify_clone(&self) -> Pattern {
        if self.context.always_true() {
            return Pattern::Disjoint(DisjointPattern::Instruction(
                self.instr.simplify_clone_typed(),
            ));
        }
        if self.instr.always_true() {
            return Pattern::Disjoint(DisjointPattern::Context(
                self.context.simplify_clone_typed(),
            ));
        }
        if self.context.always_false() || self.instr.always_false() {
            return Pattern::Disjoint(DisjointPattern::Instruction(
                InstructionPattern::new_always(false),
            ));
        }
        Pattern::Disjoint(DisjointPattern::Combine(CombinePattern {
            context: self.context.simplify_clone_typed(),
            instr: self.instr.simplify_clone_typed(),
        }))
    }

    /// C++ `CombinePattern::encode`.
    pub fn encode(&self, encoder: &mut dyn Encoder) {
        encoder.open_element(&sla::ELEM_COMBINE_PAT);
        self.context.encode(encoder);
        self.instr.encode(encoder);
        encoder.close_element(&sla::ELEM_COMBINE_PAT);
    }

    /// C++ `CombinePattern::decode`.
    pub fn decode(decoder: &mut dyn Decoder) -> SlaResult<CombinePattern> {
        let el = decoder.open_element_id(&sla::ELEM_COMBINE_PAT)?;
        let context = ContextPattern::decode(decoder)?;
        let instr = InstructionPattern::decode(decoder)?;
        decoder.close_element(el)?;
        Ok(CombinePattern { context, instr })
    }
}

// ---------------------------------------------------------------------------
// DisjointPattern — a pattern with no ORs in it
// ---------------------------------------------------------------------------

/// The C++ abstract `DisjointPattern` over its three concrete subclasses.
#[derive(Debug, Clone)]
pub enum DisjointPattern {
    Instruction(InstructionPattern),
    Context(ContextPattern),
    Combine(CombinePattern),
}

/// C++ static `resolveIntersectBlock(PatternBlock*,PatternBlock*,PatternBlock*)`.
fn resolve_intersect_block(
    bl1: Option<&PatternBlock>,
    bl2: Option<&PatternBlock>,
    thisblock: Option<&PatternBlock>,
) -> bool {
    let inter_owned;
    let inter: Option<&PatternBlock> = match (bl1, bl2) {
        (None, _) => bl2,
        (_, None) => bl1,
        (Some(a), Some(b)) => {
            inter_owned = a.intersect(b);
            Some(&inter_owned)
        }
    };
    match inter {
        None => thisblock.is_none(), // C++: res = false only if thisblock != 0
        Some(ib) => match thisblock {
            None => false,
            Some(tb) => tb.identical(ib),
        },
    }
}

impl DisjointPattern {
    /// C++ virtual `getBlock(bool context)`: the mask/value block for the
    /// requested stream, or None (C++ null) when this pattern has no piece
    /// for it.
    pub fn get_block(&self, context: bool) -> Option<&PatternBlock> {
        match self {
            DisjointPattern::Instruction(p) => {
                if context {
                    None
                } else {
                    Some(&p.maskvalue)
                }
            }
            DisjointPattern::Context(p) => {
                if context {
                    Some(&p.maskvalue)
                } else {
                    None
                }
            }
            DisjointPattern::Combine(p) => {
                if context {
                    Some(&p.context.maskvalue)
                } else {
                    Some(&p.instr.maskvalue)
                }
            }
        }
    }

    /// C++ `DisjointPattern::getMask`.
    pub fn get_mask(&self, startbit: i32, size: i32, context: bool) -> u32 {
        match self.get_block(context) {
            Some(block) => block.get_mask(startbit, size),
            None => 0,
        }
    }

    /// C++ `DisjointPattern::getValue`.
    pub fn get_value(&self, startbit: i32, size: i32, context: bool) -> u32 {
        match self.get_block(context) {
            Some(block) => block.get_value(startbit, size),
            None => 0,
        }
    }

    /// C++ `DisjointPattern::getLength`.
    pub fn get_length(&self, context: bool) -> i32 {
        match self.get_block(context) {
            Some(block) => block.get_length(),
            None => 0,
        }
    }

    /// Compare instruction and context specialization (`DisjointPattern::specializes`).
    pub fn specializes(&self, op2: &DisjointPattern) -> bool {
        [false, true].into_iter().all(|context| {
            match (self.get_block(context), op2.get_block(context)) {
                (_, None) => true,
                (None, Some(b)) => b.always_true(),
                (Some(a), Some(b)) => b.always_true() || a.specializes(b),
            }
        })
    }

    /// C++ `DisjointPattern::identical`: instruction and context constraints match.
    pub fn identical(&self, op2: &DisjointPattern) -> bool {
        [false, true].into_iter().all(|context| {
            match (self.get_block(context), op2.get_block(context)) {
                (None, None) => true,
                (Some(a), None) | (None, Some(a)) => a.always_true(),
                (Some(a), Some(b)) => a.identical(b),
            }
        })
    }

    /// C++ `DisjointPattern::resolvesIntersect`: equal to the intersection of `op1` and `op2`.
    pub fn resolves_intersect(&self, op1: &DisjointPattern, op2: &DisjointPattern) -> bool {
        [false, true].into_iter().all(|context| {
            resolve_intersect_block(
                op1.get_block(context),
                op2.get_block(context),
                self.get_block(context),
            )
        })
    }

    /// C++ `DisjointPattern::decodeDisjoint`: DisjointPattern factory.
    /// Faithful to upstream, anything that is neither `instruct_pat` nor
    /// `context_pat` is decoded as a `combine_pat`.
    pub fn decode_disjoint(decoder: &mut dyn Decoder) -> SlaResult<DisjointPattern> {
        let el = decoder.peek_element()?;
        if el == sla::ELEM_INSTRUCT_PAT {
            Ok(DisjointPattern::Instruction(InstructionPattern::decode(
                decoder,
            )?))
        } else if el == sla::ELEM_CONTEXT_PAT {
            Ok(DisjointPattern::Context(ContextPattern::decode(decoder)?))
        } else {
            Ok(DisjointPattern::Combine(CombinePattern::decode(decoder)?))
        }
    }

    /// C++ virtual `isMatch` dispatch.
    pub fn is_match(&self, walker: &(impl PatternExpressionContext + ?Sized)) -> SlaResult<bool> {
        match self {
            DisjointPattern::Instruction(p) => p.is_match(walker),
            DisjointPattern::Context(p) => p.is_match(walker),
            DisjointPattern::Combine(p) => p.is_match(walker),
        }
    }

    /// C++ virtual `shiftInstruction` dispatch.
    pub fn shift_instruction(&mut self, sa: i32) {
        match self {
            DisjointPattern::Instruction(p) => p.shift_instruction(sa),
            DisjointPattern::Context(p) => p.shift_instruction(sa),
            DisjointPattern::Combine(p) => p.shift_instruction(sa),
        }
    }

    /// C++ virtual `alwaysTrue` dispatch.
    pub fn always_true(&self) -> bool {
        match self {
            DisjointPattern::Instruction(p) => p.always_true(),
            DisjointPattern::Context(p) => p.always_true(),
            DisjointPattern::Combine(p) => p.always_true(),
        }
    }

    /// C++ virtual `alwaysFalse` dispatch.
    pub fn always_false(&self) -> bool {
        match self {
            DisjointPattern::Instruction(p) => p.always_false(),
            DisjointPattern::Context(p) => p.always_false(),
            DisjointPattern::Combine(p) => p.always_false(),
        }
    }

    /// C++ virtual `alwaysInstructionTrue` dispatch.
    pub fn always_instruction_true(&self) -> bool {
        match self {
            DisjointPattern::Instruction(p) => p.always_instruction_true(),
            DisjointPattern::Context(p) => p.always_instruction_true(),
            DisjointPattern::Combine(p) => p.always_instruction_true(),
        }
    }

    /// C++ virtual `simplifyClone` dispatch (a CombinePattern may collapse
    /// to one of its pieces, hence the `Pattern` return).
    pub fn simplify_clone(&self) -> Pattern {
        match self {
            DisjointPattern::Instruction(p) => {
                Pattern::Disjoint(DisjointPattern::Instruction(p.simplify_clone_typed()))
            }
            DisjointPattern::Context(p) => {
                Pattern::Disjoint(DisjointPattern::Context(p.simplify_clone_typed()))
            }
            DisjointPattern::Combine(p) => p.simplify_clone(),
        }
    }

    /// C++ virtual `encode` dispatch.
    pub fn encode(&self, encoder: &mut dyn Encoder) {
        match self {
            DisjointPattern::Instruction(p) => p.encode(encoder),
            DisjointPattern::Context(p) => p.encode(encoder),
            DisjointPattern::Combine(p) => p.encode(encoder),
        }
    }
}

// ---------------------------------------------------------------------------
// OrPattern
// ---------------------------------------------------------------------------

/// C++ `OrPattern`.
#[derive(Debug, Clone)]
pub struct OrPattern {
    orlist: Vec<DisjointPattern>,
}

impl OrPattern {
    /// C++ `OrPattern(DisjointPattern *a,DisjointPattern *b)`.
    pub fn new(a: DisjointPattern, b: DisjointPattern) -> OrPattern {
        OrPattern { orlist: vec![a, b] }
    }

    /// C++ `OrPattern(const vector<DisjointPattern *> &list)`.
    pub fn from_list(list: Vec<DisjointPattern>) -> OrPattern {
        OrPattern { orlist: list }
    }

    /// C++ `OrPattern::shiftInstruction`.
    pub fn shift_instruction(&mut self, sa: i32) {
        for pat in self.orlist.iter_mut() {
            pat.shift_instruction(sa);
        }
    }

    /// C++ `OrPattern::isMatch`.
    pub fn is_match(&self, walker: &(impl PatternExpressionContext + ?Sized)) -> SlaResult<bool> {
        for pat in &self.orlist {
            if pat.is_match(walker)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// C++ `OrPattern::numDisjoint`.
    pub fn num_disjoint(&self) -> i32 {
        self.orlist.len() as i32 // size_t -> int4: or-lists are tiny
    }

    /// C++ `OrPattern::getDisjoint` (C++ indexes unchecked; an out-of-range
    /// index panics here, matching the UB boundary).
    pub fn get_disjoint(&self, i: i32) -> Option<&DisjointPattern> {
        Some(&self.orlist[i as usize]) // i >= 0 expected (C++ UB otherwise)
    }

    /// True when an alternative is always true; collectively exhaustive
    /// alternatives are not detected (`OrPattern::alwaysTrue`).
    pub fn always_true(&self) -> bool {
        self.orlist.iter().any(DisjointPattern::always_true)
    }

    /// C++ `OrPattern::alwaysFalse`.
    pub fn always_false(&self) -> bool {
        self.orlist.iter().all(DisjointPattern::always_false)
    }

    /// Require every alternative to leave instruction bits unconstrained
    /// (`OrPattern::alwaysInstructionTrue`).
    pub fn always_instruction_true(&self) -> bool {
        self.orlist
            .iter()
            .all(DisjointPattern::always_instruction_true)
    }

    /// C++ `OrPattern::simplifyClone`: look for alwaysTrue, eliminate
    /// alwaysFalse.
    pub fn simplify_clone(&self) -> Pattern {
        if self.always_true() {
            return Pattern::Disjoint(DisjointPattern::Instruction(
                InstructionPattern::new_always(true),
            ));
        }

        let mut newlist: Vec<DisjointPattern> = Vec::new();
        for pat in &self.orlist {
            // Look for alwaysFalse
            if !pat.always_false() {
                newlist.push(expect_disjoint(
                    pat.simplify_clone(),
                    "OrPattern::simplifyClone",
                ));
            }
        }

        if newlist.is_empty() {
            Pattern::Disjoint(DisjointPattern::Instruction(
                InstructionPattern::new_always(false),
            ))
        } else if newlist.len() == 1 {
            Pattern::Disjoint(newlist.pop().unwrap())
        } else {
            Pattern::Or(OrPattern { orlist: newlist })
        }
    }

    /// C++ `OrPattern::encode`.
    pub fn encode(&self, encoder: &mut dyn Encoder) {
        encoder.open_element(&sla::ELEM_OR_PAT);
        for pat in &self.orlist {
            pat.encode(encoder);
        }
        encoder.close_element(&sla::ELEM_OR_PAT);
    }

    /// C++ `OrPattern::decode`.
    pub fn decode(decoder: &mut dyn Decoder) -> SlaResult<OrPattern> {
        let el = decoder.open_element_id(&sla::ELEM_OR_PAT)?;
        let mut orlist = Vec::new();
        while decoder.peek_element()? != 0 {
            orlist.push(DisjointPattern::decode_disjoint(decoder)?);
        }
        decoder.close_element(el)?;
        Ok(OrPattern { orlist })
    }
}

// ---------------------------------------------------------------------------
// Pattern — the hierarchy root, and the doAnd/doOr/commonSubPattern algebra
// ---------------------------------------------------------------------------

/// The C++ abstract `Pattern` over the whole hierarchy.
#[derive(Debug, Clone)]
pub enum Pattern {
    Disjoint(DisjointPattern),
    Or(OrPattern),
}

/// Borrowed view used to transcribe the C++ `dynamic_cast` ladders of the
/// algebra without cloning (`this`/`b` are `const Pattern*` in C++).
#[derive(Clone, Copy)]
enum PatView<'a> {
    Instruction(&'a InstructionPattern),
    Context(&'a ContextPattern),
    Combine(&'a CombinePattern),
    Or(&'a OrPattern),
}

impl<'a> PatView<'a> {
    fn of_pattern(p: &'a Pattern) -> PatView<'a> {
        match p {
            Pattern::Disjoint(d) => PatView::of_disjoint(d),
            Pattern::Or(o) => PatView::Or(o),
        }
    }

    fn of_disjoint(d: &'a DisjointPattern) -> PatView<'a> {
        match d {
            DisjointPattern::Instruction(p) => PatView::Instruction(p),
            DisjointPattern::Context(p) => PatView::Context(p),
            DisjointPattern::Combine(p) => PatView::Combine(p),
        }
    }

    /// C++ virtual `numDisjoint` (0 for any DisjointPattern).
    fn num_disjoint(self) -> i32 {
        match self {
            PatView::Or(o) => o.num_disjoint(),
            _ => 0,
        }
    }

    /// C++ virtual `simplifyClone` through the view.
    fn simplify_clone(self) -> Pattern {
        match self {
            PatView::Instruction(p) => {
                Pattern::Disjoint(DisjointPattern::Instruction(p.simplify_clone_typed()))
            }
            PatView::Context(p) => {
                Pattern::Disjoint(DisjointPattern::Context(p.simplify_clone_typed()))
            }
            PatView::Combine(p) => p.simplify_clone(),
            PatView::Or(p) => p.simplify_clone(),
        }
    }
}

/// The C++ `(DisjointPattern *)` C-style downcast of an algebra result: a
/// type confusion is UB upstream, a panic here (ADR 0004).
fn expect_disjoint(p: Pattern, what: &str) -> DisjointPattern {
    match p {
        Pattern::Disjoint(d) => d,
        Pattern::Or(_) => panic!("{what}: result is not a DisjointPattern (C++ UB cast)"),
    }
}

/// The C++ `(ContextPattern *)` downcast of an algebra result.
fn expect_context(p: Pattern, what: &str) -> ContextPattern {
    match p {
        Pattern::Disjoint(DisjointPattern::Context(c)) => c,
        _ => panic!("{what}: result is not a ContextPattern (C++ UB cast)"),
    }
}

/// The C++ `(InstructionPattern *)` downcast of an algebra result.
fn expect_instruction(p: Pattern, what: &str) -> InstructionPattern {
    match p {
        Pattern::Disjoint(DisjointPattern::Instruction(i)) => i,
        _ => panic!("{what}: result is not an InstructionPattern (C++ UB cast)"),
    }
}

/// The virtual `doAnd` dispatch: each arm transcribes the corresponding C++
/// override, with the `dynamic_cast` ladder in the exact C++ order.
fn do_and_view(a: PatView<'_>, b: PatView<'_>, sa: i32) -> Pattern {
    match a {
        PatView::Instruction(a_ip) => {
            // InstructionPattern::doAnd
            if b.num_disjoint() > 0 {
                return do_and_view(b, a, -sa);
            }
            if matches!(b, PatView::Combine(_)) {
                return do_and_view(b, a, -sa);
            }
            if let PatView::Context(b3) = b {
                let mut newpat = a_ip.simplify_clone_typed();
                if sa < 0 {
                    newpat.shift_instruction(-sa);
                }
                return Pattern::Disjoint(DisjointPattern::Combine(CombinePattern::new(
                    b3.simplify_clone_typed(),
                    newpat,
                )));
            }
            // C++ falls through to `(const InstructionPattern *)b`
            let b4 = match b {
                PatView::Instruction(x) => x,
                _ => panic!(
                    "InstructionPattern::doAnd: operand is not an InstructionPattern (C++ UB cast)"
                ),
            };
            let respattern = if sa == 0 {
                a_ip.maskvalue.intersect(&b4.maskvalue)
            } else if sa < 0 {
                let mut a_block = a_ip.maskvalue.clone();
                a_block.shift(-sa);
                a_block.intersect(&b4.maskvalue)
            } else {
                let mut c = b4.maskvalue.clone();
                c.shift(sa);
                a_ip.maskvalue.intersect(&c)
            };
            Pattern::Disjoint(DisjointPattern::Instruction(InstructionPattern::new(
                respattern,
            )))
        }
        PatView::Context(a_cp) => {
            // ContextPattern::doAnd
            if let PatView::Context(b2) = b {
                let resblock = a_cp.maskvalue.intersect(&b2.maskvalue);
                Pattern::Disjoint(DisjointPattern::Context(ContextPattern::new(resblock)))
            } else {
                do_and_view(b, a, -sa)
            }
        }
        PatView::Combine(a_cb) => {
            // CombinePattern::doAnd
            if b.num_disjoint() != 0 {
                return do_and_view(b, a, -sa);
            }
            if let PatView::Combine(b2) = b {
                let c = expect_context(
                    do_and_view(
                        PatView::Context(&a_cb.context),
                        PatView::Context(&b2.context),
                        0,
                    ),
                    "CombinePattern::doAnd",
                );
                let i = expect_instruction(
                    do_and_view(
                        PatView::Instruction(&a_cb.instr),
                        PatView::Instruction(&b2.instr),
                        sa,
                    ),
                    "CombinePattern::doAnd",
                );
                Pattern::Disjoint(DisjointPattern::Combine(CombinePattern::new(c, i)))
            } else if let PatView::Instruction(b3) = b {
                let i = expect_instruction(
                    do_and_view(
                        PatView::Instruction(&a_cb.instr),
                        PatView::Instruction(b3),
                        sa,
                    ),
                    "CombinePattern::doAnd",
                );
                Pattern::Disjoint(DisjointPattern::Combine(CombinePattern::new(
                    a_cb.context.simplify_clone_typed(),
                    i,
                )))
            } else {
                // Must be a ContextPattern
                let c = expect_context(
                    do_and_view(PatView::Context(&a_cb.context), b, 0),
                    "CombinePattern::doAnd",
                );
                let mut newpat = a_cb.instr.simplify_clone_typed();
                if sa < 0 {
                    newpat.shift_instruction(-sa);
                }
                Pattern::Disjoint(DisjointPattern::Combine(CombinePattern::new(c, newpat)))
            }
        }
        PatView::Or(a_or) => {
            // OrPattern::doAnd
            let mut newlist: Vec<DisjointPattern> = Vec::new();
            if let PatView::Or(b2) = b {
                for pat in &a_or.orlist {
                    for pat2 in &b2.orlist {
                        let tmp = expect_disjoint(
                            do_and_view(PatView::of_disjoint(pat), PatView::of_disjoint(pat2), sa),
                            "OrPattern::doAnd",
                        );
                        newlist.push(tmp);
                    }
                }
            } else {
                for pat in &a_or.orlist {
                    let tmp = expect_disjoint(
                        do_and_view(PatView::of_disjoint(pat), b, sa),
                        "OrPattern::doAnd",
                    );
                    newlist.push(tmp);
                }
            }
            Pattern::Or(OrPattern::from_list(newlist))
        }
    }
}

/// The virtual `commonSubPattern` dispatch, transcribed like [`do_and_view`].
fn common_sub_view(a: PatView<'_>, b: PatView<'_>, sa: i32) -> Pattern {
    match a {
        PatView::Instruction(a_ip) => {
            // InstructionPattern::commonSubPattern
            if b.num_disjoint() > 0 {
                return common_sub_view(b, a, -sa);
            }
            if matches!(b, PatView::Combine(_)) {
                return common_sub_view(b, a, -sa);
            }
            if matches!(b, PatView::Context(_)) {
                return Pattern::Disjoint(DisjointPattern::Instruction(
                    InstructionPattern::new_always(true),
                ));
            }
            let b4 = match b {
                PatView::Instruction(x) => x,
                _ => panic!("InstructionPattern::commonSubPattern: operand is not an InstructionPattern (C++ UB cast)"),
            };
            let respattern = if sa == 0 {
                a_ip.maskvalue.common_sub_pattern(&b4.maskvalue)
            } else if sa < 0 {
                let mut a_block = a_ip.maskvalue.clone();
                a_block.shift(-sa);
                a_block.common_sub_pattern(&b4.maskvalue)
            } else {
                let mut c = b4.maskvalue.clone();
                c.shift(sa);
                a_ip.maskvalue.common_sub_pattern(&c)
            };
            Pattern::Disjoint(DisjointPattern::Instruction(InstructionPattern::new(
                respattern,
            )))
        }
        PatView::Context(a_cp) => {
            // ContextPattern::commonSubPattern
            if let PatView::Context(b2) = b {
                let resblock = a_cp.maskvalue.common_sub_pattern(&b2.maskvalue);
                Pattern::Disjoint(DisjointPattern::Context(ContextPattern::new(resblock)))
            } else {
                common_sub_view(b, a, -sa)
            }
        }
        PatView::Combine(a_cb) => {
            // CombinePattern::commonSubPattern
            if b.num_disjoint() != 0 {
                return common_sub_view(b, a, -sa);
            }
            if let PatView::Combine(b2) = b {
                let c = expect_context(
                    common_sub_view(
                        PatView::Context(&a_cb.context),
                        PatView::Context(&b2.context),
                        0,
                    ),
                    "CombinePattern::commonSubPattern",
                );
                let i = expect_instruction(
                    common_sub_view(
                        PatView::Instruction(&a_cb.instr),
                        PatView::Instruction(&b2.instr),
                        sa,
                    ),
                    "CombinePattern::commonSubPattern",
                );
                Pattern::Disjoint(DisjointPattern::Combine(CombinePattern::new(c, i)))
            } else if matches!(b, PatView::Instruction(_)) {
                // returned raw (no cast) in C++
                common_sub_view(PatView::Instruction(&a_cb.instr), b, sa)
            } else {
                // Must be a ContextPattern; returned raw (no cast) in C++
                common_sub_view(PatView::Context(&a_cb.context), b, 0)
            }
        }
        PatView::Or(a_or) => {
            // OrPattern::commonSubPattern (an empty orlist is C++ UB:
            // *orlist.begin() on an empty vector; indexing panics here)
            let mut res = common_sub_view(PatView::of_disjoint(&a_or.orlist[0]), b, sa);
            let mut sa = sa;
            if sa > 0 {
                sa = 0;
            }
            for pat in &a_or.orlist[1..] {
                let next =
                    common_sub_view(PatView::of_disjoint(pat), PatView::of_pattern(&res), sa);
                res = next;
            }
            res
        }
    }
}

impl Pattern {
    /// C++ virtual `simplifyClone`.
    pub fn simplify_clone(&self) -> Pattern {
        PatView::of_pattern(self).simplify_clone()
    }

    /// C++ virtual `shiftInstruction`.
    pub fn shift_instruction(&mut self, sa: i32) {
        match self {
            Pattern::Disjoint(d) => d.shift_instruction(sa),
            Pattern::Or(o) => o.shift_instruction(sa),
        }
    }

    /// C++ virtual `doAnd`.
    pub fn do_and(&self, b: &Pattern, sa: i32) -> Pattern {
        do_and_view(PatView::of_pattern(self), PatView::of_pattern(b), sa)
    }

    /// C++ virtual `commonSubPattern`.
    pub fn common_sub_pattern(&self, b: &Pattern, sa: i32) -> Pattern {
        common_sub_view(PatView::of_pattern(self), PatView::of_pattern(b), sa)
    }

    /// C++ virtual `doOr`.
    ///
    /// Takes `&mut self` AND `&mut b` to transcribe the upstream
    /// `OrPattern::doOr` quirk exactly (see module docs): when the receiver
    /// resolving the call is an OrPattern and the (possibly negated) shift
    /// is negative, the receiver's OWN orlist elements are shifted while the
    /// result keeps the unshifted clones.  Delegation (`b->doOr(this,-sa)`)
    /// can make either operand that receiver.
    pub fn do_or(&mut self, b: &mut Pattern, sa: i32) -> Pattern {
        match self {
            Pattern::Disjoint(DisjointPattern::Instruction(_)) => {
                // InstructionPattern::doOr
                if b.num_disjoint() > 0 {
                    return b.do_or(self, -sa);
                }
                if matches!(b, Pattern::Disjoint(DisjointPattern::Combine(_))) {
                    return b.do_or(self, -sa);
                }
                let mut res1 = expect_disjoint(self.simplify_clone(), "InstructionPattern::doOr");
                let mut res2 = expect_disjoint(b.simplify_clone(), "InstructionPattern::doOr");
                if sa < 0 {
                    res1.shift_instruction(-sa);
                } else {
                    res2.shift_instruction(sa);
                }
                Pattern::Or(OrPattern::new(res1, res2))
            }
            Pattern::Disjoint(DisjointPattern::Context(_)) => {
                // ContextPattern::doOr
                if !matches!(b, Pattern::Disjoint(DisjointPattern::Context(_))) {
                    return b.do_or(self, -sa);
                }
                // NOTE: no shifting here, exactly as upstream
                let res1 = expect_disjoint(self.simplify_clone(), "ContextPattern::doOr");
                let res2 = expect_disjoint(b.simplify_clone(), "ContextPattern::doOr");
                Pattern::Or(OrPattern::new(res1, res2))
            }
            Pattern::Disjoint(DisjointPattern::Combine(_)) => {
                // CombinePattern::doOr
                if b.num_disjoint() != 0 {
                    return b.do_or(self, -sa);
                }
                let mut res1 = expect_disjoint(self.simplify_clone(), "CombinePattern::doOr");
                let mut res2 = expect_disjoint(b.simplify_clone(), "CombinePattern::doOr");
                if sa < 0 {
                    res1.shift_instruction(-sa);
                } else {
                    res2.shift_instruction(sa);
                }
                Pattern::Or(OrPattern::new(res1, res2))
            }
            Pattern::Or(_) => {
                // OrPattern::doOr — transcribed exactly, including the
                // upstream quirk: the method is declared const but, when
                // sa < 0, shifts the ORIGINAL orlist elements (through the
                // element pointers) while the result keeps the unshifted
                // clones; when sa > 0 it shifts EVERY element of the result
                // (the receiver's clones included).
                let b_is_or = matches!(b, Pattern::Or(_)); // b2 = dynamic_cast<OrPattern>(b)
                let or = match self {
                    Pattern::Or(o) => o,
                    _ => unreachable!(),
                };
                let mut newlist: Vec<DisjointPattern> = Vec::new();
                for pat in &or.orlist {
                    newlist.push(expect_disjoint(pat.simplify_clone(), "OrPattern::doOr"));
                }
                if sa < 0 {
                    for pat in or.orlist.iter_mut() {
                        pat.shift_instruction(-sa);
                    }
                }
                if !b_is_or {
                    newlist.push(expect_disjoint(b.simplify_clone(), "OrPattern::doOr"));
                } else if let Pattern::Or(b2) = b {
                    for pat in &b2.orlist {
                        newlist.push(expect_disjoint(pat.simplify_clone(), "OrPattern::doOr"));
                    }
                }
                if sa > 0 {
                    for pat in newlist.iter_mut() {
                        pat.shift_instruction(sa);
                    }
                }
                Pattern::Or(OrPattern::from_list(newlist))
            }
        }
    }

    /// C++ virtual `isMatch`: does this pattern match context.
    pub fn is_match(&self, walker: &(impl PatternExpressionContext + ?Sized)) -> SlaResult<bool> {
        match self {
            Pattern::Disjoint(d) => d.is_match(walker),
            Pattern::Or(o) => o.is_match(walker),
        }
    }

    /// C++ virtual `numDisjoint` (0 for any DisjointPattern).
    pub fn num_disjoint(&self) -> i32 {
        match self {
            Pattern::Disjoint(_) => 0,
            Pattern::Or(o) => o.num_disjoint(),
        }
    }

    /// C++ virtual `getDisjoint` (null — `None` — for any DisjointPattern).
    pub fn get_disjoint(&self, i: i32) -> Option<&DisjointPattern> {
        match self {
            Pattern::Disjoint(_) => None,
            Pattern::Or(o) => o.get_disjoint(i),
        }
    }

    /// C++ virtual `alwaysTrue`.
    pub fn always_true(&self) -> bool {
        match self {
            Pattern::Disjoint(d) => d.always_true(),
            Pattern::Or(o) => o.always_true(),
        }
    }

    /// C++ virtual `alwaysFalse`.
    pub fn always_false(&self) -> bool {
        match self {
            Pattern::Disjoint(d) => d.always_false(),
            Pattern::Or(o) => o.always_false(),
        }
    }

    /// C++ virtual `alwaysInstructionTrue`.
    pub fn always_instruction_true(&self) -> bool {
        match self {
            Pattern::Disjoint(d) => d.always_instruction_true(),
            Pattern::Or(o) => o.always_instruction_true(),
        }
    }

    /// C++ virtual `encode`.
    pub fn encode(&self, encoder: &mut dyn Encoder) {
        match self {
            Pattern::Disjoint(d) => d.encode(encoder),
            Pattern::Or(o) => o.encode(encoder),
        }
    }
}
