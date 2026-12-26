//! DecisionNode, DecisionProperties and the constructor operand sink.

use super::*;
use crate::sleigh::slghpattern::PatternBlock;

// ---------------------------------------------------------------------------
// DecisionNode
// ---------------------------------------------------------------------------

/// C++ `DecisionNode`: a node in a subtable's decode decision tree.  The
/// `parent` back-pointer is dropped (only the compiler-side `split()` reads
/// it); constructors are stored by id within the owning subtable.
#[derive(Debug, Clone, Default)]
pub struct DecisionNode {
    /// (pattern, constructor id) pairs of a terminal node.
    list: Vec<(DisjointPattern, u32)>,
    /// Child nodes of a non-terminal node (`2^bitsize` of them).
    children: Vec<DecisionNode>,
    /// Total number of patterns we distinguish.
    num: i32,
    /// True if this is decision based on context.
    contextdecision: bool,
    /// Bits in the stream on which to base the decision.
    startbit: i32,
    /// Field size; 0 marks a terminal node.
    bitsize: i32,
}

impl DecisionNode {
    /// C++ `DecisionNode::resolve`: dispatch to a constructor id, or the
    /// C++ `BadDataError` when no terminal pattern matches.
    pub fn resolve(&self, walker: &(impl SymbolWalker + ?Sized)) -> SlaResult<u32> {
        self.resolve_matched(walker).map(|(_, id)| *id)
    }

    /// Resolve the exact pattern leaf and its constructor id. A constructor can
    /// have several specialized leaves, so the id alone cannot recover the
    /// matched pattern used by instruction masking.
    pub fn resolve_matched(
        &self,
        walker: &(impl SymbolWalker + ?Sized),
    ) -> SlaResult<&(DisjointPattern, u32)> {
        if self.bitsize == 0 {
            for pair in &self.list {
                if pair.0.is_match(walker)? {
                    return Ok(pair);
                }
            }
            let mut s = String::new();
            s.push(walker.get_addr().get_shortcut());
            walker.get_addr().print_raw(&mut s)?;
            s.push_str(": Unable to resolve constructor");
            return Err(SlaError::bad_data(s));
        }
        let val = if self.contextdecision {
            walker.get_context_bits(self.startbit, self.bitsize)?
        } else {
            walker.get_instruction_bits(self.startbit, self.bitsize)?
        };
        self.children[val as usize].resolve_matched(walker)
    }

    /// The terminal pattern list (test/inspection surface).
    pub fn get_list(&self) -> &[(DisjointPattern, u32)] {
        &self.list
    }

    /// The child nodes (test/inspection surface).
    pub fn get_children(&self) -> &[DecisionNode] {
        &self.children
    }

    /// The decision field (test/inspection surface): `(startbit, bitsize,
    /// contextdecision)`.
    pub fn get_field(&self) -> (i32, i32, bool) {
        (self.startbit, self.bitsize, self.contextdecision)
    }

    // ---- build side (ws4a) ----

    /// C++ `DecisionNode::addConstructorPair`.
    pub(super) fn add_constructor_pair(&mut self, pat: &DisjointPattern, ct: u32) {
        let Pattern::Disjoint(pattern) = pat.simplify_clone() else {
            panic!(
                "addConstructorPair: simplifyClone of a DisjointPattern is not disjoint (C++ UB)"
            );
        };
        self.list.push((pattern, ct));
        self.num += 1;
    }

    /// C++ `DecisionNode::getMaximumLength(bool context)`.
    fn get_maximum_length(&self, context: bool) -> i32 {
        let mut max = 0;
        for (pat, _) in &self.list {
            let val = pat.get_length(context);
            if val > max {
                max = val;
            }
        }
        max
    }

    /// C++ `DecisionNode::getScore(int4 low,int4 size,bool context)`, over
    /// `fixed`: the patterns that specify the whole field (the set whose size
    /// is `DecisionNode::getNumFixed`).
    fn get_score(
        blocks: &[Option<&PatternBlock>],
        fixed: &[u64],
        low: i32,
        size: i32,
        counters: &mut [i32],
    ) -> f64 {
        let num_bins = 1usize << size;

        let mut total = 0i32;
        let count = &mut counters[..num_bins];
        count.fill(0);

        for (word, &bits) in fixed.iter().enumerate() {
            let mut bits = bits;
            while bits != 0 {
                let pat = word * 64 + bits.trailing_zeros() as usize;
                bits &= bits - 1;
                let val = blocks[pat].map_or(0, |b| b.get_value(low, size));
                total += 1;
                count[val as usize] += 1;
            }
        }
        if total <= 0 {
            return -1.0;
        }
        let mut sc = 0.0f64;
        let listlen = blocks.len() as i32;
        for &c in count.iter() {
            if c <= 0 {
                continue;
            }
            if c >= listlen {
                return -1.0;
            }
            let p = (c as f64) / (total as f64);
            sc -= p * fdlibm_log::log(p);
        }
        sc / fdlibm_log::log(2.0)
    }

    /// C++ `DecisionNode::chooseOptimalField`.
    fn choose_optimal_field(&mut self) {
        const MAX_FIELD_BITS: i32 = 8;
        let mut counters = [0; 1 << MAX_FIELD_BITS];
        let mut score = 0.0f64;
        let mut maxfixed = 1i32;
        let mut chosen = None;

        // Each stream's blocks and, per bit, the set of patterns that specify
        // it: a field's set is the intersection over its bits.
        let words = self.list.len().div_ceil(64);
        let streams = [true, false].map(|context| {
            let blocks: Vec<_> = self
                .list
                .iter()
                .map(|(pat, _)| pat.get_block(context))
                .collect();
            let length = 8 * self.get_maximum_length(context).max(0) as usize;
            let mut specified = vec![0u64; length * words];
            for (pat, block) in blocks.iter().enumerate() {
                let Some(block) = block else { continue };
                for bit in 0..length {
                    let mask = block.get_mask(bit as i32, 1);
                    specified[bit * words + pat / 64] |= u64::from(mask) << (pat % 64);
                }
            }
            (context, blocks, specified)
        });
        let num_fixed = |set: &[u64]| set.iter().map(|w| w.count_ones() as i32).sum::<i32>();

        // single-bit fields, context then instruction
        for (context, blocks, specified) in &streams {
            for (sbit, fixed) in specified.chunks_exact(words).enumerate() {
                let sbit = sbit as i32;
                let numfixed = num_fixed(fixed);
                if numfixed < maxfixed {
                    continue;
                }
                let sc = Self::get_score(blocks, fixed, sbit, 1, &mut counters);
                if numfixed > maxfixed && sc > 0.0 {
                    score = sc;
                    maxfixed = numfixed;
                    chosen = Some((sbit, 1, *context));
                    continue;
                }
                if sc > score {
                    score = sc;
                    chosen = Some((sbit, 1, *context));
                }
            }
        }

        // multi-bit fields (2..=8), context then instruction
        for (context, blocks, specified) in &streams {
            let length = specified.len() / words;
            // The set of the field of the current size starting at each bit.
            let mut fields = specified.clone();
            for size in 2..=MAX_FIELD_BITS as usize {
                for sbit in 0..(length + 1).saturating_sub(size) {
                    let fixed = &mut fields[sbit * words..(sbit + 1) * words];
                    let last = &specified[(sbit + size - 1) * words..][..words];
                    for (word, bit) in fixed.iter_mut().zip(last) {
                        *word &= bit;
                    }
                    if num_fixed(fixed) >= maxfixed {
                        let (sbit, size) = (sbit as i32, size as i32);
                        let sc = Self::get_score(blocks, fixed, sbit, size, &mut counters);
                        if sc > score {
                            score = sc;
                            chosen = Some((sbit, size, *context));
                        }
                    }
                }
            }
        }
        drop(streams);
        if let Some(field) = chosen {
            (self.startbit, self.bitsize, self.contextdecision) = field;
        }
        if score <= 0.0 {
            self.bitsize = 0; // treat the node as terminal
        }
    }

    /// Compatible branch values in ascending order (`DecisionNode::consistentValues`).
    fn consistent_values(&self, pat: &DisjointPattern) -> impl Iterator<Item = u32> {
        let mut m: u32 = if self.bitsize == 32 {
            0
        } else {
            1u32 << self.bitsize
        };
        m = m.wrapping_sub(1);
        let common_mask = m & pat.get_mask(self.startbit, self.bitsize, self.contextdecision);
        let common_value =
            common_mask & pat.get_value(self.startbit, self.bitsize, self.contextdecision);
        let dont_care_mask = m ^ common_mask;

        (0..=dont_care_mask)
            .filter(move |&i| (i & dont_care_mask) == i)
            .map(move |i| common_value | i)
    }

    /// C++ `DecisionNode::split(DecisionProperties &props)`.
    pub(super) fn split(&mut self, props: &mut DecisionProperties) {
        if self.list.len() <= 1 {
            self.bitsize = 0; // Only one pattern, terminal node by default
            return;
        }
        self.choose_optimal_field();
        if self.bitsize == 0 {
            self.order_patterns(props);
            return;
        }
        let num_children = 1usize << self.bitsize;
        let mut children: Vec<DecisionNode> = Vec::with_capacity(num_children);
        for _ in 0..num_children {
            children.push(DecisionNode::default());
        }
        let list = std::mem::take(&mut self.list);
        for (pat, ct) in &list {
            for v in self.consistent_values(pat) {
                children[v as usize].add_constructor_pair(pat, *ct);
            }
        }
        self.children = children;
        for child in self.children.iter_mut() {
            child.split(props);
        }
    }

    /// Order terminal patterns by specialization, retaining their original indices
    /// until conflicts are checked (`DecisionNode::orderPatterns`).
    fn order_patterns(&mut self, props: &mut DecisionProperties) {
        let mut conflicts = Vec::new();

        for i in 0..self.list.len() {
            for j in 0..i {
                if self.list[i].0.identical(&self.list[j].0) {
                    props.identical_pattern(self.list[i].1, self.list[j].1);
                }
            }
        }

        let mut order: Vec<usize> = Vec::with_capacity(self.list.len());
        for i in 0..self.list.len() {
            let (pattern, constructor) = &self.list[i];
            let mut j = 0;
            while j < order.len() {
                let (other, other_constructor) = &self.list[order[j]];
                if pattern.specializes(other) {
                    break;
                }
                if !other.specializes(pattern) && constructor != other_constructor {
                    conflicts.push((i, order[j]));
                }
                j += 1;
            }
            order.insert(j, i);
        }

        for (i, j) in conflicts {
            let (left, left_constructor) = &self.list[i];
            let (right, right_constructor) = &self.list[j];
            let mut resolved = false;
            for &index in &order {
                let (pattern, constructor) = &self.list[index];
                if (pattern.identical(left) && constructor == left_constructor)
                    || (pattern.identical(right) && constructor == right_constructor)
                {
                    break;
                }
                if pattern.resolves_intersect(left, right) {
                    resolved = true;
                    break;
                }
            }
            if !resolved {
                props.conflicting_pattern(*left_constructor, *right_constructor);
            }
        }
        let mut original: Vec<_> = self.list.drain(..).map(Some).collect();
        self.list.extend(order.into_iter().map(|index| {
            original[index]
                .take()
                .expect("each pattern is ordered once")
        }));
    }

    /// C++ `DecisionNode::encode`.
    pub fn encode(&self, encoder: &mut dyn Encoder) {
        encoder.open_element(&sla::ELEM_DECISION);
        encoder.write_signed_integer(&sla::ATTRIB_NUMBER, i64::from(self.num));
        encoder.write_bool(&sla::ATTRIB_CONTEXT, self.contextdecision);
        encoder.write_signed_integer(&sla::ATTRIB_STARTBIT, i64::from(self.startbit));
        encoder.write_signed_integer(&sla::ATTRIB_SIZE, i64::from(self.bitsize));
        for (pat, ct) in &self.list {
            encoder.open_element(&sla::ELEM_PAIR);
            // C++ writeSignedInteger(ATTRIB_ID, ct->getId()): uintm -> intb
            encoder.write_signed_integer(&sla::ATTRIB_ID, i64::from(*ct));
            pat.encode(encoder);
            encoder.close_element(&sla::ELEM_PAIR);
        }
        for child in &self.children {
            child.encode(encoder);
        }
        encoder.close_element(&sla::ELEM_DECISION);
    }

    /// C++ `DecisionNode::decode(decoder, parent, sub)`: `parent` is
    /// dropped (see struct docs) and `sub` reduces to the owning subtable's
    /// live constructor count, used to validate pair ids.
    pub fn decode(decoder: &mut dyn Decoder, numct: i32) -> SlaResult<DecisionNode> {
        let el = decoder.open_element_id(&sla::ELEM_DECISION)?;
        let mut node = DecisionNode {
            num: decoder.read_signed_integer_id(&sla::ATTRIB_NUMBER)? as i32, // C++ implicit intb -> int4
            contextdecision: decoder.read_bool_id(&sla::ATTRIB_CONTEXT)?,
            startbit: decoder.read_signed_integer_id(&sla::ATTRIB_STARTBIT)? as i32, // C++ implicit intb -> int4
            bitsize: decoder.read_signed_integer_id(&sla::ATTRIB_SIZE)? as i32, // C++ implicit intb -> int4
            ..Default::default()
        };
        let mut subel = decoder.peek_element()?;
        while subel != 0 {
            if subel == sla::ELEM_PAIR {
                decoder.open_element()?;
                // C++ `uintm id = decoder.readSignedInteger(ATTRIB_ID)`:
                // intb -> uintm truncation
                let id = decoder.read_signed_integer_id(&sla::ATTRIB_ID)? as u32;
                // C++ `id >= sub->getNumConstructors()`: uintm vs int4 —
                // the int4 converts to uintm (usual arithmetic conversions)
                if id >= numct as u32 {
                    return Err(SlaError::decoder("Invalid constructor id"));
                }
                let pat = DisjointPattern::decode_disjoint(decoder)?;
                node.list.push((pat, id));
                decoder.close_element(subel)?;
            } else if subel == sla::ELEM_DECISION {
                let subnode = DecisionNode::decode(decoder, numct)?;
                node.children.push(subnode);
            }
            subel = decoder.peek_element()?;
        }
        decoder.close_element(el)?;
        Ok(node)
    }
}

/// Identical and conflicting constructor pairs found during pattern ordering.
/// Each pair contains constructor indices within a subtable; the compiler
/// reports the collected errors.
#[derive(Debug, Clone, Default)]
pub struct DecisionProperties {
    identerrors: Vec<(u32, u32)>,
    conflicterrors: Vec<(u32, u32)>,
}

impl DecisionProperties {
    /// A fresh property collector.
    pub fn new() -> DecisionProperties {
        DecisionProperties::default()
    }

    /// C++ `DecisionProperties::identicalPattern` (records the pair once).
    fn identical_pattern(&mut self, a: u32, b: u32) {
        if !self.identerrors.contains(&(a, b)) && !self.identerrors.contains(&(b, a)) {
            self.identerrors.push((a, b));
        }
    }

    /// C++ `DecisionProperties::conflictingPattern`.
    fn conflicting_pattern(&mut self, a: u32, b: u32) {
        if !self.conflicterrors.contains(&(a, b)) && !self.conflicterrors.contains(&(b, a)) {
            self.conflicterrors.push((a, b));
        }
    }

    /// C++ `DecisionProperties::getIdentErrors`.
    pub fn get_ident_errors(&self) -> &[(u32, u32)] {
        &self.identerrors
    }

    /// C++ `DecisionProperties::getConflictErrors`.
    pub fn get_conflict_errors(&self) -> &[(u32, u32)] {
        &self.conflicterrors
    }
}

/// Borrow a disjoint pattern, rejecting an invalid C++ downcast.
pub(super) fn expect_disjoint(p: &Pattern) -> SlaResult<&DisjointPattern> {
    match p {
        Pattern::Disjoint(d) => Ok(d),
        Pattern::Or(_) => Err(SlaError::sleigh(
            "decision tree: expected a DisjointPattern (C++ UB cast)",
        )),
    }
}

/// Bridges `OperandEquation::resolveOperandLeft`'s operand mutations to the
/// [`SymbolTable`] (the C++ `state.operands[index]` member writes).
pub(super) struct ConstructorOperandSink<'a> {
    pub(super) table: &'a mut SymbolTable,
    pub(super) operand_ids: &'a [u32],
}

impl OperandResolveSink for ConstructorOperandSink<'_> {
    fn is_offset_irrelevant(&self, index: i32) -> bool {
        let opid = self.operand_ids[index as usize];
        // C++ dereferences unchecked; treat a bad symbol as not-irrelevant
        // (the build would already have errored earlier).
        self.table
            .operand_symbol(opid)
            .map(|op| op.is_offset_irrelevant())
            .unwrap_or(false)
    }

    fn set_offset(&mut self, index: i32, offsetbase: i32, reloffset: u32) {
        let opid = self.operand_ids[index as usize];
        if let Ok(op) = self.table.operand_symbol_mut(opid) {
            op.set_offset(offsetbase, reloffset);
        }
    }
}
