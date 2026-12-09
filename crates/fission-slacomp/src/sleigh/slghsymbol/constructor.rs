//! SubtableSymbol, context operations and the Constructor type.

use super::*;

/// Constructor table and its runtime decision tree. Compilation also stores
/// an aggregate pattern, recursion guard and error state; decoding leaves
/// those build fields at their defaults.
#[derive(Debug, Clone, Default)]
pub struct SubtableSymbol {
    pub(super) construct: Vec<Constructor>,
    pub(super) decisiontree: Option<DecisionNode>,
    /// (kuna build side) C++ `TokenPattern *pattern`.
    pub(super) pattern: Option<TokenPattern>,
    /// (kuna build side) C++ `bool beingbuilt` (recursion guard).
    pub(super) beingbuilt: bool,
    /// (kuna build side) C++ `bool errors`.
    pub(super) errors: bool,
}

impl SubtableSymbol {
    /// C++ `SubtableSymbol::addConstructor` (sets the constructor id).
    pub fn add_constructor(&mut self, mut ct: Constructor) {
        // size_t -> uintm id assignment as in C++ `ct->setId(construct.size())`
        ct.set_id(self.construct.len() as u32);
        self.construct.push(ct);
    }

    /// C++ `SubtableSymbol::isBeingBuilt`.
    pub fn is_being_built(&self) -> bool {
        self.beingbuilt
    }

    /// C++ `SubtableSymbol::isError`.
    pub fn is_error(&self) -> bool {
        self.errors
    }

    /// C++ `SubtableSymbol::getPattern` (the built [`TokenPattern`]).
    pub fn get_pattern(&self) -> Option<&TokenPattern> {
        self.pattern.as_ref()
    }

    /// Inject the subtable's built [`TokenPattern`] (golden tests / out-of-band
    /// build) so `build_decision_tree` sees a "fully formed" table.
    pub fn set_built_pattern_for_test(&mut self, tp: TokenPattern) {
        self.pattern = Some(tp);
    }

    /// C++ `SubtableSymbol::getNumConstructors` (`size_t` returned as
    /// `int4`).
    pub fn get_num_constructors(&self) -> i32 {
        self.construct.len() as i32 // size_t -> int4 as in C++
    }

    /// C++ `SubtableSymbol::getConstructor(uintm id)` — unchecked vector
    /// indexing in C++ (UB out of range); an error here.
    #[inline]
    pub fn get_constructor(&self, id: u32) -> SlaResult<&Constructor> {
        self.construct
            .get(id as usize)
            .ok_or_else(|| SlaError::sleigh("constructor id out of range (C++ indexes unchecked)"))
    }

    /// Mutable `getConstructor` (build side).
    pub(super) fn construct_mut(&mut self, id: u32) -> SlaResult<&mut Constructor> {
        self.construct
            .get_mut(id as usize)
            .ok_or_else(|| SlaError::sleigh("constructor id out of range (C++ indexes unchecked)"))
    }

    /// Mutable access to a constructor by its index in this subtable.
    pub fn get_constructor_mut(&mut self, id: u32) -> Option<&mut Constructor> {
        self.construct.get_mut(id as usize)
    }

    /// The decoded decision tree (None for an undecoded shell).
    pub fn get_decision_tree(&self) -> Option<&DecisionNode> {
        self.decisiontree.as_ref()
    }

    /// C++ `SubtableSymbol::resolve`: `decisiontree->resolve(walker)`
    /// (a null tree dereference is UB in C++; an error here).
    pub fn resolve(&self, walker: &(impl SymbolWalker + ?Sized)) -> SlaResult<u32> {
        self.resolve_matched(walker).map(|(_, id)| *id)
    }

    /// Like [`SubtableSymbol::resolve`], but returns the matched
    /// `(DisjointPattern, ct)` leaf via [`DecisionNode::resolve_matched`].
    /// Used by `Sleigh::instruction_mask` to recover the constructor's
    /// fixed-bit mask.
    pub fn resolve_matched(
        &self,
        walker: &(impl SymbolWalker + ?Sized),
    ) -> SlaResult<&(DisjointPattern, u32)> {
        let tree = self
            .decisiontree
            .as_ref()
            .ok_or_else(|| SlaError::sleigh("subtable has no decision tree (not decoded)"))?;
        tree.resolve_matched(walker)
    }
}

// ---------------------------------------------------------------------------
// Context commands (ContextChange / ContextOp / ContextCommit)
// ---------------------------------------------------------------------------

/// C++ `ContextOp`: sets a field of the local context to a computed value.
#[derive(Debug, Clone, Default)]
pub struct ContextOp {
    /// Expression determining the value (C++ `PatternExpression *patexp`,
    /// null until decoded).
    patexp: Option<PatternExpression>,
    /// Index of word containing context variable to set.
    num: i32,
    /// Mask off size of variable (C++ `uintm`).
    mask: u32,
    /// Number of bits to shift value into place.
    shift: i32,
}

impl ContextOp {
    /// C++ `ContextOp(int4 startbit,int4 endbit,PatternExpression *pe)`.
    pub fn new(startbit: i32, endbit: i32, pe: PatternExpression) -> SlaResult<ContextOp> {
        let (num, shift, mask) = calc_maskword(startbit, endbit)?;
        Ok(ContextOp {
            patexp: Some(pe),
            num,
            mask,
            shift,
        })
    }

    /// Remap operand indices in this context operation's owned expression.
    pub fn remap_operand_index(&mut self, handmap: &[i32]) {
        if let Some(pe) = self.patexp.as_mut() {
            pe.remap_operand_index(handmap);
        }
    }

    /// Remap the embedded operand values' owning-subtable ids.
    pub fn remap_table_id(&mut self, remap: &dyn Fn(u32) -> u32) {
        if let Some(pe) = self.patexp.as_mut() {
            pe.remap_table_id(remap);
        }
    }

    /// C++ `ContextOp::validate`: error if the expression uses an operand
    /// that is not constructor-relative (such operands are evaluated BEFORE
    /// their offset is recovered).
    pub fn validate(&self, table: &SymbolTable) -> SlaResult<()> {
        let patexp = self
            .patexp
            .as_ref()
            .ok_or_else(|| SlaError::sleigh("context op has no expression (not decoded)"))?;
        let mut values: Vec<&PatternValue> = Vec::new();
        patexp.list_values(&mut values); // Get all the expression tokens
        for value in values {
            let PatternValue::OperandValue(val) = value else {
                continue;
            };
            // Certain operands cannot be used in context expressions
            // because these are evaluated BEFORE the operand offset
            // has been recovered. If the offset is not relative to
            // the base constructor, then we throw an error
            if !table.operand_value_is_constructor_relative(val)? {
                return Err(SlaError::sleigh(format!(
                    "{}: cannot be used in context expression",
                    name_text(table.operand_value_name(val)?)
                )));
            }
        }
        Ok(())
    }

    /// C++ `ContextOp::apply`.
    pub fn apply(&self, walker: &mut (impl SymbolWalkerChange + ?Sized)) -> SlaResult<()> {
        let patexp = self
            .patexp
            .as_ref()
            .ok_or_else(|| SlaError::sleigh("context op has no expression (not decoded)"))?;
        // C++ `uintm val = patexp->getValue(walker)`: intb -> uintm
        // truncation
        let mut val = patexp.get_value(walker)? as u32;
        // uintm <<= int4: shift is in [0,31] from calc_maskword; a decoded
        // shift is unchecked (C++ UB >= 32, x86-masked here)
        val = val.wshl(self.shift as u32); // count masked mod 32 anyway
        walker.set_context_word(self.num, val, self.mask);
        Ok(())
    }

    /// C++ `ContextOp::encode`.
    pub fn encode(&self, encoder: &mut dyn Encoder) -> SlaResult<()> {
        encoder.open_element(&sla::ELEM_CONTEXT_OP);
        encoder.write_signed_integer(&sla::ATTRIB_I, i64::from(self.num));
        encoder.write_signed_integer(&sla::ATTRIB_SHIFT, i64::from(self.shift));
        encoder.write_unsigned_integer(&sla::ATTRIB_MASK, u64::from(self.mask));
        self.patexp
            .as_ref()
            .ok_or_else(|| SlaError::sleigh("context op has no expression (not decoded)"))?
            .encode(encoder);
        encoder.close_element(&sla::ELEM_CONTEXT_OP);
        Ok(())
    }

    /// C++ `ContextOp::decode`.
    pub fn decode(
        decoder: &mut dyn Decoder,
        trans: &dyn OperandValueResolver,
    ) -> SlaResult<ContextOp> {
        let el = decoder.open_element_id(&sla::ELEM_CONTEXT_OP)?;
        let num = decoder.read_signed_integer_id(&sla::ATTRIB_I)? as i32; // C++ implicit intb -> int4
        let shift = decoder.read_signed_integer_id(&sla::ATTRIB_SHIFT)? as i32; // C++ implicit intb -> int4
        let mask = decoder.read_unsigned_integer_id(&sla::ATTRIB_MASK)? as u32; // C++ implicit uintb -> uintm
        let patexp = PatternExpression::decode_expression(decoder, trans)?;
        decoder.close_element(el)?;
        Ok(ContextOp {
            patexp: Some(patexp),
            num,
            mask,
            shift,
        })
    }
}

/// C++ `ContextCommit`: commits a span of context downstream.
#[derive(Debug, Clone, Default)]
pub struct ContextCommit {
    /// C++ `TripleSymbol *sym` as a symbol id.
    sym: u32,
    /// Index of word containing context commit.
    num: i32,
    /// Mask of bits in word being committed (C++ `uintm`).
    mask: u32,
    /// Whether the context "flows" from the point of change.
    flow: bool,
}

impl ContextCommit {
    /// C++ `ContextCommit(TripleSymbol *s,int4 sbit,int4 ebit,bool fl)`,
    /// with the symbol passed as its id.
    pub fn new(sym: u32, sbit: i32, ebit: i32, fl: bool) -> SlaResult<ContextCommit> {
        let (num, _shift, mask) = calc_maskword(sbit, ebit)?;
        Ok(ContextCommit {
            sym,
            num,
            mask,
            flow: fl,
        })
    }

    /// C++ `ContextCommit::apply`.
    pub fn apply(&self, walker: &mut (impl SymbolWalkerChange + ?Sized)) {
        walker.add_commit(self.sym, self.num, self.mask, self.flow);
    }

    /// The committed-to symbol id (for renumber remapping).
    pub fn get_sym(&self) -> u32 {
        self.sym
    }
    /// Update the committed-to symbol id during symbol-table compaction.
    pub fn set_sym(&mut self, sym: u32) {
        self.sym = sym;
    }

    /// C++ `ContextCommit::encode`.
    pub fn encode(&self, encoder: &mut dyn Encoder) {
        encoder.open_element(&sla::ELEM_COMMIT);
        encoder.write_unsigned_integer(&sla::ATTRIB_ID, u64::from(self.sym));
        encoder.write_signed_integer(&sla::ATTRIB_NUMBER, i64::from(self.num));
        encoder.write_unsigned_integer(&sla::ATTRIB_MASK, u64::from(self.mask));
        encoder.write_bool(&sla::ATTRIB_FLOW, self.flow);
        encoder.close_element(&sla::ELEM_COMMIT);
    }

    /// C++ `ContextCommit::decode`.
    pub fn decode(decoder: &mut dyn Decoder) -> SlaResult<ContextCommit> {
        let el = decoder.open_element_id(&sla::ELEM_COMMIT)?;
        let sym = decoder.read_unsigned_integer_id(&sla::ATTRIB_ID)? as u32; // C++ implicit uintb -> uintm
        let num = decoder.read_signed_integer_id(&sla::ATTRIB_NUMBER)? as i32; // C++ implicit intb -> int4
        let mask = decoder.read_unsigned_integer_id(&sla::ATTRIB_MASK)? as u32; // C++ implicit uintb -> uintm
        let flow = decoder.read_bool_id(&sla::ATTRIB_FLOW)?;
        decoder.close_element(el)?;
        Ok(ContextCommit {
            sym,
            num,
            mask,
            flow,
        })
    }
}

/// The C++ `ContextChange` virtual base over its two subclasses (the
/// `clone()` virtual becomes `derive(Clone)`).
#[derive(Debug, Clone)]
pub enum ContextChange {
    /// C++ `ContextOp`.
    Op(ContextOp),
    /// C++ `ContextCommit`.
    Commit(ContextCommit),
}

impl ContextChange {
    /// C++ virtual `validate` (`ContextCommit::validate` is a no-op).
    pub fn validate(&self, table: &SymbolTable) -> SlaResult<()> {
        match self {
            ContextChange::Op(op) => op.validate(table),
            ContextChange::Commit(_) => Ok(()),
        }
    }

    /// C++ virtual `apply`.
    pub fn apply(&self, walker: &mut (impl SymbolWalkerChange + ?Sized)) -> SlaResult<()> {
        match self {
            ContextChange::Op(op) => op.apply(walker),
            ContextChange::Commit(c) => {
                c.apply(walker);
                Ok(())
            }
        }
    }

    /// C++ virtual `encode`.
    pub fn encode(&self, encoder: &mut dyn Encoder) -> SlaResult<()> {
        match self {
            ContextChange::Op(op) => op.encode(encoder),
            ContextChange::Commit(c) => {
                c.encode(encoder);
                Ok(())
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Constructor
// ---------------------------------------------------------------------------

/// Instruction constructor with owned print pieces and context commands.
/// Operands are symbol ids; p-code sections are template-arena handles.
/// Compilation also stores a pattern equation, built pattern and error state.
#[derive(Debug, Clone, Default)]
pub struct Constructor {
    /// Owning `SubtableSymbol` id (C++ null parent of a decode shell is
    /// `None`).
    pub(super) parent: Option<u32>,
    /// `OperandSymbol` ids.
    pub(super) operands: Vec<u32>,
    /// Print pieces; an operand placeholder is the 2-byte string
    /// `[b'\n', b'A' + index]` exactly as in C++.
    pub(super) printpiece: Vec<Vec<u8>>,
    /// Context commands.
    pub(super) context: Vec<ContextChange>,
    /// The main p-code section, indexed in the constructor-template arena.
    templ: Option<ConstructTplHandle>,
    /// Other named p-code sections.
    namedtempl: Vec<Option<ConstructTplHandle>>,
    /// Minimum length taken up by this constructor in bytes.
    pub(super) minimumlength: i32,
    /// Unique id of constructor within subtable (C++ `uintm`).
    id: u32,
    /// Index of first whitespace piece in `printpiece` (-1 if none).
    firstwhitespace: i32,
    /// If >= 0 then print only a single operand, no markup.
    flowthruindex: i32,
    lineno: i32,
    /// Source file index.
    src_index: i32,
    /// Pattern equation id in the compiler's [`EquationArena`].
    /// Absent in decoded constructors.
    pateq: Option<EqId>,
    /// Pattern produced during compilation; absent in decoded constructors.
    pub(super) pattern: Option<TokenPattern>,
    /// Whether compilation reported an error for this constructor.
    inerror: bool,
    /// Operand reordering map: `handmap[original_index] = new_index`. The
    /// compiler applies it to template sections; empty until operands are ordered.
    pub(super) handmap: Vec<i32>,
}

impl Constructor {
    /// C++ `Constructor(void)` (decode shell): `firstwhitespace`/
    /// `flowthruindex` start at -1.
    pub fn new() -> Constructor {
        Constructor {
            firstwhitespace: -1,
            flowthruindex: -1,
            ..Default::default()
        }
    }

    /// C++ `Constructor::addEquation(PatternEquation *pe)`: set the pattern
    /// equation (as its arena id).
    pub fn add_equation(&mut self, pe: EqId) {
        self.pateq = Some(pe);
    }

    /// C++ `Constructor::getPatternEquation` (the arena id).
    pub fn get_pattern_equation(&self) -> Option<EqId> {
        self.pateq
    }

    /// Map original operand indices to their reordered indices. The compiler
    /// applies this map to template sections with `change_handle_index`.
    /// Empty if no operand ordering ran.
    pub fn get_handmap(&self) -> &[i32] {
        &self.handmap
    }

    /// C++ `Constructor::getPattern` (the built [`TokenPattern`]).
    pub fn get_pattern(&self) -> Option<&TokenPattern> {
        self.pattern.as_ref()
    }

    /// Set a prebuilt [`TokenPattern`].
    pub fn set_built_pattern_for_test(&mut self, tp: TokenPattern) {
        self.pattern = Some(tp);
    }

    /// C++ `Constructor::setError`.
    pub fn set_error(&mut self, val: bool) {
        self.inerror = val;
    }

    /// C++ `Constructor::isError`.
    pub fn is_error(&self) -> bool {
        self.inerror
    }

    /// C++ `Constructor::setMinimumLength`.
    pub fn set_minimum_length(&mut self, l: i32) {
        self.minimumlength = l;
    }

    /// C++ `Constructor::getMinimumLength`.
    pub fn get_minimum_length(&self) -> i32 {
        self.minimumlength
    }

    /// C++ `Constructor::setId`.
    pub fn set_id(&mut self, i: u32) {
        self.id = i;
    }

    /// C++ `Constructor::getId`.
    pub fn get_id(&self) -> u32 {
        self.id
    }

    /// C++ `Constructor::setLineno`.
    pub fn set_lineno(&mut self, ln: i32) {
        self.lineno = ln;
    }

    /// C++ `Constructor::getLineno`.
    pub fn get_lineno(&self) -> i32 {
        self.lineno
    }

    /// C++ `Constructor::setSrcIndex`.
    pub fn set_src_index(&mut self, index: i32) {
        self.src_index = index;
    }

    /// C++ `Constructor::getSrcIndex`.
    pub fn get_src_index(&self) -> i32 {
        self.src_index
    }

    /// C++ `Constructor::getParent` (the owning subtable's symbol id).
    pub fn get_parent(&self) -> Option<u32> {
        self.parent
    }

    /// C++ `Constructor(SubtableSymbol *p)` parent wiring (split out since
    /// the port stores ids).
    pub fn set_parent(&mut self, parent: u32) {
        self.parent = Some(parent);
    }

    /// C++ `Constructor::addInvisibleOperand` (operand passed as its
    /// symbol id).
    pub fn add_invisible_operand(&mut self, sym: u32) {
        self.operands.push(sym);
    }

    /// C++ `Constructor::addOperand` (operand passed as its symbol id).
    pub fn add_operand(&mut self, sym: u32) {
        // C++ `operstring[1] = ('A'+operands.size())`: int -> char
        // truncation encodes the operand index
        let operstring = vec![b'\n', (i32::from(b'A') + self.operands.len() as i32) as u8];
        self.operands.push(sym);
        self.printpiece.push(operstring); // Placeholder for operand's string
    }

    /// C++ `Constructor::addSyntax`.
    pub fn add_syntax(&mut self, syn: &[u8]) {
        if syn.is_empty() {
            return;
        }
        let has_non_space = syn.iter().any(|&c| c != b' ');
        let syntrim: &[u8] = if has_non_space { syn } else { b" " };
        if self.firstwhitespace == -1 && syntrim == b" " {
            self.firstwhitespace = self.printpiece.len() as i32; // size_t -> int4 as in C++
        }
        match self.printpiece.last_mut() {
            Some(last) if last.as_slice() == b" " && syntrim == b" " => {}
            Some(last)
                if last.first() != Some(&b'\n') && last.as_slice() != b" " && syntrim != b" " =>
            {
                last.extend_from_slice(syntrim);
            }
            _ => self.printpiece.push(syntrim.to_vec()),
        }
    }

    /// C++ `Constructor::removeTrailingSpace`.
    pub fn remove_trailing_space(&mut self) {
        // Allow for user to force extra space at end of printing
        if self.printpiece.last().map(|p| p == b" ").unwrap_or(false) {
            self.printpiece.pop();
        }
    }

    /// C++ `Constructor::addContext`.
    pub fn add_context(&mut self, vec: Vec<ContextChange>) {
        self.context = vec;
    }

    /// C++ `Constructor::getNumOperands` (`size_t` returned as `int4`).
    pub fn get_num_operands(&self) -> i32 {
        self.operands.len() as i32 // size_t -> int4 as in C++
    }

    /// C++ `Constructor::getOperand(int4 i)` — the operand's symbol id
    /// (unchecked vector indexing in C++; an error here).
    #[inline]
    pub fn get_operand(&self, i: i32) -> SlaResult<u32> {
        self.operands
            .get(i as usize)
            .copied()
            .ok_or_else(|| SlaError::sleigh("operand index out of range (C++ indexes unchecked)"))
    }

    /// C++ `Constructor::getTempl`.
    pub fn get_templ(&self) -> Option<ConstructTplHandle> {
        self.templ
    }

    /// C++ `Constructor::getNamedTempl(int4 secnum)`: null past the end of
    /// the vector.
    pub fn get_named_templ(&self, secnum: i32) -> Option<ConstructTplHandle> {
        // C++ `if (secnum < namedtempl.size())`: int4 vs size_t mixed
        // comparison — secnum sign-extends to 64-bit unsigned, so a
        // negative secnum fails the test and returns null, as in C++.
        if (secnum as i64 as u64) < self.namedtempl.len() as u64 {
            self.namedtempl[secnum as usize]
        } else {
            None
        }
    }

    /// C++ `Constructor::getNumSections` (`size_t` returned as `int4`).
    pub fn get_num_sections(&self) -> i32 {
        self.namedtempl.len() as i32 // size_t -> int4 as in C++
    }

    /// The operand symbol ids (C++ `vector<OperandSymbol *> operands`).
    pub fn get_operands(&self) -> &[u32] {
        &self.operands
    }

    /// Store the main section's handle. The template remains owned by the
    /// `SleighBase` template arena.
    pub fn set_main_section(&mut self, handle: ConstructTplHandle) {
        self.templ = Some(handle);
    }

    /// C++ `Constructor::setNamedSection(ConstructTpl *tpl,int4 id)`
    /// (slghsymbol.cc): grow `namedtempl` to fit `id`, then store the handle.
    pub fn set_named_section(&mut self, handle: ConstructTplHandle, id: i32) {
        while self_namedtempl_len_i64(&self.namedtempl) <= i64::from(id) {
            self.namedtempl.push(None);
        }
        self.namedtempl[id as usize] = Some(handle);
    }

    /// The raw print pieces (test/inspection surface).
    pub fn get_print_pieces(&self) -> &[Vec<u8>] {
        &self.printpiece
    }

    /// C++ `flowthruindex` (>= 0 when printing flows through one operand).
    pub fn get_flowthru_index(&self) -> i32 {
        self.flowthruindex
    }

    /// C++ `firstwhitespace`.
    pub fn get_first_whitespace(&self) -> i32 {
        self.firstwhitespace
    }

    /// Borrow the constructor's context commands in execution order.
    pub fn get_context_changes(&self) -> &[ContextChange] {
        &self.context
    }

    /// C++ `Constructor::print`.
    pub fn print(
        &self,
        s: &mut String,
        walker: &mut (impl SymbolWalker + ?Sized),
        table: &SymbolTable,
    ) -> SlaResult<()> {
        for piece in &self.printpiece {
            self.print_piece(s, walker, table, piece)?;
        }
        Ok(())
    }

    /// Write a literal display piece or its encoded operand reference.
    fn print_piece(
        &self,
        s: &mut String,
        walker: &mut (impl SymbolWalker + ?Sized),
        table: &SymbolTable,
        piece: &[u8],
    ) -> SlaResult<()> {
        if piece.first() == Some(&b'\n') {
            let index = i32::from(piece[1]) - i32::from(b'A');
            let opid = self.get_operand(index)?;
            table.symbol(opid)?.print(s, walker, table)?;
        } else {
            s.push_str(&String::from_utf8_lossy(piece));
        }
        Ok(())
    }

    /// C++ `Constructor::printMnemonic`.
    pub fn print_mnemonic(
        &self,
        s: &mut String,
        walker: &mut (impl SymbolWalker + ?Sized),
        table: &SymbolTable,
    ) -> SlaResult<()> {
        if self.flowthruindex != -1 && self.flowthru_subtable(table)?.is_some() {
            walker.push_operand(self.flowthruindex)?;
            let ctref = walker.get_constructor()?;
            table
                .get_constructor(ctref)?
                .print_mnemonic(s, walker, table)?;
            walker.pop_operand()?;
            return Ok(());
        }
        let endind = if self.firstwhitespace == -1 {
            self.printpiece.len() as i32 // size_t -> int4 as in C++
        } else {
            self.firstwhitespace
        };
        for i in 0..endind {
            let piece = &self.printpiece[i as usize];
            self.print_piece(s, walker, table, piece)?;
        }
        Ok(())
    }

    /// C++ `Constructor::printBody`.
    pub fn print_body(
        &self,
        s: &mut String,
        walker: &mut (impl SymbolWalker + ?Sized),
        table: &SymbolTable,
    ) -> SlaResult<()> {
        if self.flowthruindex != -1 && self.flowthru_subtable(table)?.is_some() {
            walker.push_operand(self.flowthruindex)?;
            let ctref = walker.get_constructor()?;
            table.get_constructor(ctref)?.print_body(s, walker, table)?;
            walker.pop_operand()?;
            return Ok(());
        }
        if self.firstwhitespace == -1 {
            return Ok(()); // Nothing to print after firstwhitespace
        }
        let mut i = self.firstwhitespace + 1;
        // C++ `i < printpiece.size()`: int4 vs size_t mixed comparison —
        // i sign-extends to 64-bit unsigned (i is >= 0 here in practice).
        while (i as i64 as u64) < self.printpiece.len() as u64 {
            let piece = &self.printpiece[i as usize];
            self.print_piece(s, walker, table, piece)?;
            i += 1;
        }
        Ok(())
    }

    /// The `dynamic_cast<SubtableSymbol*>(operands[flowthruindex]->
    /// getDefiningSymbol())` test shared by printMnemonic/printBody:
    /// `Some(subtable symbol id)` when the flow-through operand is defined
    /// by a subtable.
    fn flowthru_subtable(&self, table: &SymbolTable) -> SlaResult<Option<u32>> {
        let opid = self.get_operand(self.flowthruindex)?;
        let opsym = table.operand_symbol(opid)?;
        match opsym.get_defining_symbol() {
            Some(tid) if table.symbol(tid)?.get_type() == SymbolType::Subtable => Ok(Some(tid)),
            _ => Ok(None),
        }
    }

    /// C++ `Constructor::applyContext`.
    pub fn apply_context(&self, walker: &mut (impl SymbolWalkerChange + ?Sized)) -> SlaResult<()> {
        for change in &self.context {
            change.apply(walker)?;
        }
        Ok(())
    }

    /// C++ `Constructor::printInfo`: identifying information for error
    /// messages.
    pub fn print_info(&self, s: &mut String, table: &SymbolTable) -> SlaResult<()> {
        // C++ dereferences parent unconditionally
        let parent = self
            .parent
            .ok_or_else(|| SlaError::sleigh("constructor has no parent table"))?;
        s.push_str(&format!(
            "table \"{}\" constructor starting at line {}",
            name_text(table.symbol(parent)?.get_name()),
            self.lineno
        ));
        Ok(())
    }

    /// C++ `Constructor::encode`.
    pub fn encode(
        &self,
        encoder: &mut dyn OpcodeEncoder,
        templates: &[ConstructTpl],
    ) -> SlaResult<()> {
        encoder.open_element(&sla::ELEM_CONSTRUCTOR);
        // C++ dereferences parent unconditionally
        let parent = self
            .parent
            .ok_or_else(|| SlaError::sleigh("constructor has no parent table"))?;
        encoder.write_unsigned_integer(&sla::ATTRIB_PARENT, u64::from(parent));
        encoder.write_signed_integer(&sla::ATTRIB_FIRST, i64::from(self.firstwhitespace));
        encoder.write_signed_integer(&sla::ATTRIB_LENGTH, i64::from(self.minimumlength));
        encoder.write_signed_integer(&sla::ATTRIB_SOURCE, i64::from(self.src_index));
        encoder.write_signed_integer(&sla::ATTRIB_LINE, i64::from(self.lineno));
        for opid in &self.operands {
            encoder.open_element(&sla::ELEM_OPER);
            encoder.write_unsigned_integer(&sla::ATTRIB_ID, u64::from(*opid));
            encoder.close_element(&sla::ELEM_OPER);
        }
        for piece in &self.printpiece {
            if piece.first() == Some(&b'\n') {
                let index = i32::from(piece[1]) - i32::from(b'A');
                encoder.open_element(&sla::ELEM_OPPRINT);
                encoder.write_signed_integer(&sla::ATTRIB_ID, i64::from(index));
                encoder.close_element(&sla::ELEM_OPPRINT);
            } else {
                encoder.open_element(&sla::ELEM_PRINT);
                encoder.write_string(&sla::ATTRIB_PIECE, piece);
                encoder.close_element(&sla::ELEM_PRINT);
            }
        }
        for change in &self.context {
            change.encode(encoder)?;
        }
        let sections = std::iter::once((-1, self.templ)).chain(
            self.namedtempl
                .iter()
                .enumerate()
                .map(|(i, handle)| (i as i32, *handle)),
        );
        for (section_id, handle) in sections {
            if let Some(handle) = handle {
                templates
                    .get(handle)
                    .ok_or_else(|| SlaError::sleigh("bad ConstructTpl handle"))?
                    .encode(encoder, section_id);
            }
        }
        encoder.close_element(&sla::ELEM_CONSTRUCTOR);
        Ok(())
    }

    /// C++ `Constructor::decode`.  `trans` resolves OperandValue validation
    /// (the [`OperandValueResolver`] boundary) and decodes ConstructTpl
    /// sections (the [`SleighBaseTrans`] boundary); symbol cross-references are
    /// stored as ids.
    pub fn decode(
        decoder: &mut dyn OpcodeDecoder,
        resolver: &dyn OperandValueResolver,
        trans: &mut dyn SleighBaseTrans,
    ) -> SlaResult<Constructor> {
        let el = decoder.open_element_id(&sla::ELEM_CONSTRUCTOR)?;
        let mut ct = Constructor::new();
        let parent = decoder.read_unsigned_integer_id(&sla::ATTRIB_PARENT)? as u32; // C++ implicit uintb -> uintm
        ct.parent = Some(parent);
        ct.firstwhitespace = decoder.read_signed_integer_id(&sla::ATTRIB_FIRST)? as i32; // C++ implicit intb -> int4
        ct.minimumlength = decoder.read_signed_integer_id(&sla::ATTRIB_LENGTH)? as i32; // C++ implicit intb -> int4
        ct.src_index = decoder.read_signed_integer_id(&sla::ATTRIB_SOURCE)? as i32; // C++ implicit intb -> int4
        ct.lineno = decoder.read_signed_integer_id(&sla::ATTRIB_LINE)? as i32; // C++ implicit intb -> int4
        let mut subel = decoder.peek_element()?;
        while subel != 0 {
            if subel == sla::ELEM_OPER {
                decoder.open_element()?;
                let id = decoder.read_unsigned_integer_id(&sla::ATTRIB_ID)? as u32; // C++ implicit uintb -> uintm
                ct.operands.push(id);
                decoder.close_element(subel)?;
            } else if subel == sla::ELEM_PRINT {
                decoder.open_element()?;
                ct.printpiece
                    .push(decoder.read_string_id(&sla::ATTRIB_PIECE)?);
                decoder.close_element(subel)?;
            } else if subel == sla::ELEM_OPPRINT {
                decoder.open_element()?;
                let index = decoder.read_signed_integer_id(&sla::ATTRIB_ID)? as i32; // C++ implicit intb -> int4
                                                                                     // C++ `operstring[1] = ('A' + index)`: int -> char
                                                                                     // truncation
                let operstring = vec![b'\n', (i32::from(b'A') + index) as u8];
                ct.printpiece.push(operstring);
                decoder.close_element(subel)?;
            } else if subel == sla::ELEM_CONTEXT_OP {
                let c_op = ContextOp::decode(decoder, resolver)?;
                ct.context.push(ContextChange::Op(c_op));
            } else if subel == sla::ELEM_COMMIT {
                let c_op = ContextCommit::decode(decoder)?;
                ct.context.push(ContextChange::Commit(c_op));
            } else {
                // C++: ConstructTpl().decode(decoder) — through the boundary
                let (sectionid, handle) = trans.decode_construct_tpl(decoder)?;
                if sectionid < 0 {
                    if ct.templ.is_some() {
                        return Err(SlaError::lowlevel("Duplicate main section"));
                    }
                    ct.templ = Some(handle);
                } else {
                    // C++ `while(namedtempl.size() <= sectionid)`: int4 vs
                    // size_t mixed comparison (sectionid is >= 0 here)
                    while self_namedtempl_len_i64(&ct.namedtempl) <= i64::from(sectionid) {
                        ct.namedtempl.push(None);
                    }
                    if ct.namedtempl[sectionid as usize].is_some() {
                        return Err(SlaError::lowlevel("Duplicate named section"));
                    }
                    ct.namedtempl[sectionid as usize] = Some(handle);
                }
            }
            subel = decoder.peek_element()?;
        }
        if ct.printpiece.len() == 1 && ct.printpiece[0].first() == Some(&b'\n') {
            ct.flowthruindex = i32::from(ct.printpiece[0][1]) - i32::from(b'A');
        } else {
            ct.flowthruindex = -1;
        }
        decoder.close_element(el)?;
        Ok(ct)
    }
}

/// Helper for the `namedtempl.size() <= sectionid` mixed comparison.
fn self_namedtempl_len_i64(v: &[Option<ConstructTplHandle>]) -> i64 {
    v.len() as i64 // size_t -> i64: section counts are tiny
}

/// C++ `dynamic_cast<SpecificSymbol *>` predicate: the symbol kinds that
/// override `SpecificSymbol::getVarnode`.
pub(super) fn is_specific_symbol(kind: &SymbolKind) -> bool {
    matches!(
        kind,
        SymbolKind::Epsilon(_)
            | SymbolKind::Varnode(_)
            | SymbolKind::Operand(_)
            | SymbolKind::Start(_)
            | SymbolKind::End(_)
            | SymbolKind::Next2(_)
            | SymbolKind::FlowDest(_)
            | SymbolKind::FlowRef(_)
    )
}
