//! Runtime symbol payload types: space, token, userop, value, valuemap, name, varnode, context, operand and flow symbols.

use super::*;

// ---------------------------------------------------------------------------
// Symbol kind payloads (the C++ subclass data)
// ---------------------------------------------------------------------------

/// C++ `SpaceSymbol`: wraps an address space (never decoded from `.sla`;
/// built programmatically by the compiler/console sides).
#[derive(Debug, Clone)]
pub struct SpaceSymbol {
    pub(super) space: Rc<AddrSpace>,
}

impl SpaceSymbol {
    /// C++ `SpaceSymbol::getSpace`.
    pub fn get_space(&self) -> &Rc<AddrSpace> {
        &self.space
    }
}

/// C++ `TokenSymbol`: wraps a [`Token`] (never decoded from `.sla`).
#[derive(Debug, Clone)]
pub struct TokenSymbol {
    pub(super) tok: Token,
}

impl TokenSymbol {
    /// C++ `TokenSymbol::getToken`.
    pub fn get_token(&self) -> &Token {
        &self.tok
    }
}

/// C++ `UserOpSymbol`: a user-defined pcode-op.
#[derive(Debug, Clone, Default)]
pub struct UserOpSymbol {
    pub(super) index: u32,
}

impl UserOpSymbol {
    /// C++ `UserOpSymbol::setIndex`.
    pub fn set_index(&mut self, ind: u32) {
        self.index = ind;
    }

    /// C++ `UserOpSymbol::getIndex`.
    pub fn get_index(&self) -> u32 {
        self.index
    }
}

/// C++ `EpsilonSymbol`: another name for the zero pattern/value.  The
/// `PatternlessSymbol` base's `ConstantValue(0)` pattern expression is
/// stateless and constructed on demand by
/// [`SleighSymbol::get_pattern_expression`].
#[derive(Debug, Clone, Default)]
pub struct EpsilonSymbol {
    pub(super) const_space: Option<Rc<AddrSpace>>,
}

/// C++ `ValueSymbol`: a value computed from a pattern (also the base data
/// of ValueMap/Name/Context/VarnodeList symbols, embedded by composition).
#[derive(Debug, Clone, Default)]
pub struct ValueSymbol {
    /// C++ `PatternValue *patval` (null until decoded).
    pub(super) patval: Option<PatternValue>,
}

impl ValueSymbol {
    /// C++ `ValueSymbol::getPatternValue` (None mirrors the C++ null of an
    /// undecoded shell).
    pub fn get_pattern_value(&self) -> Option<&PatternValue> {
        self.patval.as_ref()
    }

    /// The C++ null-`patval` dereference sites (getValue paths) as an error.
    pub(super) fn patval(&self) -> SlaResult<&PatternValue> {
        self.patval
            .as_ref()
            .ok_or_else(|| SlaError::sleigh("value symbol has no pattern value (not decoded)"))
    }
}

/// C++ `ValueMapSymbol`: maps the pattern value through a lookup table.
#[derive(Debug, Clone, Default)]
pub struct ValueMapSymbol {
    pub(super) value: ValueSymbol,
    pub(super) valuetable: Vec<i64>,
    pub(super) tableisfilled: bool,
}

impl ValueMapSymbol {
    /// The decoded value table.
    pub fn get_value_table(&self) -> &[i64] {
        &self.valuetable
    }

    /// C++ `ValueMapSymbol::checkTableFill`.
    pub(super) fn check_table_fill(&mut self) -> SlaResult<()> {
        let min = self.value.patval()?.min_value()?;
        let max = self.value.patval()?.max_value()?;
        // C++ `max < valuetable.size()`: intb vs size_t comparison — max
        // converts to 64-bit unsigned (negative max becomes huge => false).
        self.tableisfilled = (min >= 0) && ((max as u64) < self.valuetable.len() as u64);
        for i in 0..self.valuetable.len() {
            if self.valuetable[i] == 0xBADBEEF {
                self.tableisfilled = false;
            }
        }
        Ok(())
    }

    /// C++ `ValueMapSymbol::resolve` (always returns null Constructor).
    pub(super) fn resolve(&self, walker: &(impl SymbolWalker + ?Sized)) -> SlaResult<()> {
        if !self.tableisfilled {
            let ind = self.value.patval()?.get_value(walker)?;
            // C++ `(ind >= valuetable.size())||(ind<0)||...`: the first is
            // an intb vs size_t mixed comparison (ind converts to u64).
            if (ind as u64) >= self.valuetable.len() as u64
                || ind < 0
                || self.valuetable[ind as usize] == 0xBADBEEF
            {
                let mut s = String::new();
                s.push(walker.get_addr().get_shortcut());
                walker.get_addr().print_raw(&mut s)?;
                s.push_str(": No corresponding entry in valuetable");
                return Err(SlaError::bad_data(s));
            }
        }
        Ok(())
    }
}

/// C++ `NameSymbol`: maps the pattern value through a name table.
#[derive(Debug, Clone, Default)]
pub struct NameSymbol {
    pub(super) value: ValueSymbol,
    pub(super) nametable: Vec<Vec<u8>>,
    pub(super) tableisfilled: bool,
}

impl NameSymbol {
    /// The decoded name table (a 1-byte TAB entry marks an illegal index).
    pub fn get_name_table(&self) -> &[Vec<u8>] {
        &self.nametable
    }

    /// C++ `NameSymbol::checkTableFill`.
    pub(super) fn check_table_fill(&mut self) -> SlaResult<()> {
        let min = self.value.patval()?.min_value()?;
        let max = self.value.patval()?.max_value()?;
        // intb vs size_t mixed comparison as in ValueMapSymbol.
        self.tableisfilled = (min >= 0) && ((max as u64) < self.nametable.len() as u64);
        for i in 0..self.nametable.len() {
            if self.nametable[i] == b"_" || self.nametable[i] == b"\t" {
                self.nametable[i] = b"\t".to_vec(); // TAB indicates illegal index
                self.tableisfilled = false;
            }
        }
        Ok(())
    }

    /// C++ `NameSymbol::resolve` (always returns null Constructor).
    pub(super) fn resolve(&self, walker: &(impl SymbolWalker + ?Sized)) -> SlaResult<()> {
        if !self.tableisfilled {
            let ind = self.value.patval()?.get_value(walker)?;
            // C++ `(ind >= nametable.size())||(ind<0)||...`: intb vs size_t
            // mixed comparison first (ind converts to u64).
            if (ind as u64) >= self.nametable.len() as u64
                || ind < 0
                || (self.nametable[ind as usize].len() == 1
                    && self.nametable[ind as usize][0] == b'\t')
            {
                let mut s = String::new();
                s.push(walker.get_addr().get_shortcut());
                walker.get_addr().print_raw(&mut s)?;
                s.push_str(": No corresponding entry in nametable");
                return Err(SlaError::bad_data(s));
            }
        }
        Ok(())
    }
}

/// C++ `VarnodeSymbol`: a global varnode (e.g. a register).
#[derive(Debug, Clone, Default)]
pub struct VarnodeSymbol {
    pub(super) fix: VarnodeData,
    /// Compiler-side flag (`markAsContext`); never set by decode.
    pub(super) context_bits: bool,
}

impl VarnodeSymbol {
    /// C++ `VarnodeSymbol::markAsContext`.
    pub fn mark_as_context(&mut self) {
        self.context_bits = true;
    }

    /// C++ `VarnodeSymbol::getFixedVarnode`.
    pub fn get_fixed_varnode(&self) -> &VarnodeData {
        &self.fix
    }

    /// C++ `VarnodeSymbol::getSize`: `fix.size` (uint4 returned as int4).
    pub fn get_size(&self) -> i32 {
        self.fix.size as i32 // uint4 -> int4 implicit in C++
    }
}

/// C++ `ContextSymbol`: a value taken from the context bits of a varnode.
#[derive(Debug, Clone, Default)]
pub struct ContextSymbol {
    pub(super) value: ValueSymbol,
    /// C++ `VarnodeSymbol *vn` as a symbol id (None for an undecoded shell).
    pub(super) vn: Option<u32>,
    pub(super) low: u32,
    pub(super) high: u32,
    pub(super) flow: bool,
}

impl ContextSymbol {
    /// C++ `ContextSymbol::getVarnode` (the backing varnode's symbol id).
    pub fn get_varnode(&self) -> Option<u32> {
        self.vn
    }

    /// C++ `ContextSymbol::getLow`.
    pub fn get_low(&self) -> u32 {
        self.low
    }

    /// C++ `ContextSymbol::getHigh`.
    pub fn get_high(&self) -> u32 {
        self.high
    }

    /// C++ `ContextSymbol::getFlow`.
    pub fn get_flow(&self) -> bool {
        self.flow
    }
}

/// C++ `VarnodeListSymbol`: selects one of a list of varnodes by pattern
/// value.
#[derive(Debug, Clone, Default)]
pub struct VarnodeListSymbol {
    pub(super) value: ValueSymbol,
    /// C++ `vector<VarnodeSymbol *>` as symbol ids; `None` is the C++ null
    /// entry (illegal index).
    pub(super) varnode_table: Vec<Option<u32>>,
    pub(super) tableisfilled: bool,
}

impl VarnodeListSymbol {
    /// The decoded varnode table (symbol ids; `None` marks an illegal
    /// index).
    pub fn get_varnode_table(&self) -> &[Option<u32>] {
        &self.varnode_table
    }

    /// C++ `VarnodeListSymbol::checkTableFill`.
    pub(super) fn check_table_fill(&mut self) -> SlaResult<()> {
        let min = self.value.patval()?.min_value()?;
        let max = self.value.patval()?.max_value()?;
        // intb vs size_t mixed comparison as in ValueMapSymbol.
        self.tableisfilled = (min >= 0) && ((max as u64) < self.varnode_table.len() as u64);
        for entry in &self.varnode_table {
            if entry.is_none() {
                self.tableisfilled = false;
            }
        }
        Ok(())
    }

    /// C++ `VarnodeListSymbol::resolve` (always returns null Constructor).
    pub(super) fn resolve(&self, walker: &(impl SymbolWalker + ?Sized)) -> SlaResult<()> {
        if !self.tableisfilled {
            let ind = self.value.patval()?.get_value(walker)?;
            // C++ `(ind<0)||(ind>=varnode_table.size())||(null entry)`: the
            // middle test is intb vs size_t (ind converts to u64), but a
            // negative ind is already caught by the first test.
            if ind < 0
                || (ind as u64) >= self.varnode_table.len() as u64
                || self.varnode_table[ind as usize].is_none()
            {
                let mut s = String::new();
                s.push(walker.get_addr().get_shortcut());
                walker.get_addr().print_raw(&mut s)?;
                s.push_str(": No corresponding entry in varnode list");
                return Err(SlaError::bad_data(s));
            }
        }
        Ok(())
    }

    /// C++ `VarnodeListSymbol::getSize` (`name` is the symbol name for the
    /// error message; the table resolves the varnode entries).
    pub(super) fn get_size(&self, name: &[u8], table: &SymbolTable) -> SlaResult<i32> {
        // C++ loop returns at the first non-null entry (assume all are
        // same size)
        if let Some(id) = self.varnode_table.iter().flatten().next() {
            return Ok(table.varnode_symbol(*id)?.get_size());
        }
        Err(SlaError::sleigh(format!(
            "No register attached to: {}",
            name_text(name)
        )))
    }
}

/// C++ `OperandSymbol`: an operand of a constructor.
#[derive(Debug, Clone, Default)]
pub struct OperandSymbol {
    /// Relative offset (C++ `uint4 reloffset`).
    pub(super) reloffset: u32,
    /// Base operand the offset is relative to (-1 = constructor start).
    pub(super) offsetbase: i32,
    /// Minimum size of operand (within instruction tokens).
    pub(super) minimumlength: i32,
    /// Handle index.
    pub(super) hand: i32,
    /// C++ `OperandValue *localexp` (null until decoded).
    pub(super) localexp: Option<OperandValue>,
    /// C++ `TripleSymbol *triple` (defining symbol) as a symbol id.
    pub(super) triple: Option<u32>,
    /// C++ `PatternExpression *defexp` (OR defining expression).
    pub(super) defexp: Option<PatternExpression>,
    pub(super) flags: u32,
}

impl OperandSymbol {
    /// C++ `OperandSymbol::code_address` flag.
    pub const CODE_ADDRESS: u32 = 1;
    /// C++ `OperandSymbol::offset_irrel` flag.
    pub const OFFSET_IRREL: u32 = 2;
    /// C++ `OperandSymbol::variable_len` flag.
    pub const VARIABLE_LEN: u32 = 4;
    /// C++ `OperandSymbol::marked` flag.
    pub const MARKED: u32 = 8;

    /// C++ `OperandSymbol::getRelativeOffset`.
    pub fn get_relative_offset(&self) -> u32 {
        self.reloffset
    }

    /// C++ `OperandSymbol::getOffsetBase`.
    pub fn get_offset_base(&self) -> i32 {
        self.offsetbase
    }

    /// C++ `OperandSymbol::getMinimumLength`.
    pub fn get_minimum_length(&self) -> i32 {
        self.minimumlength
    }

    /// C++ `OperandSymbol::getDefiningExpression`.
    pub fn get_defining_expression(&self) -> Option<&PatternExpression> {
        self.defexp.as_ref()
    }

    /// C++ `OperandSymbol::getDefiningSymbol` (a TripleSymbol id).
    pub fn get_defining_symbol(&self) -> Option<u32> {
        self.triple
    }

    /// C++ `OperandSymbol::getIndex` (the handle index).
    pub fn get_index(&self) -> i32 {
        self.hand
    }

    /// C++ `OperandSymbol::isCodeAddress`.
    pub fn is_code_address(&self) -> bool {
        (self.flags & Self::CODE_ADDRESS) != 0
    }

    /// C++ `OperandSymbol::isOffsetIrrelevant`.
    pub fn is_offset_irrelevant(&self) -> bool {
        (self.flags & Self::OFFSET_IRREL) != 0
    }

    /// C++ `OperandSymbol::setOffsetIrrelevant`.
    pub fn set_offset_irrelevant(&mut self) {
        self.flags |= Self::OFFSET_IRREL;
    }

    /// C++ `OperandSymbol::setCodeAddress`.
    pub fn set_code_address(&mut self) {
        self.flags |= Self::CODE_ADDRESS;
    }

    /// The local operand expression (C++ `getPatternExpression` returns it).
    pub fn get_local_expression(&self) -> Option<&OperandValue> {
        self.localexp.as_ref()
    }

    /// C++ `OperandSymbol::defineOperand(PatternExpression *pe)`.
    pub fn define_operand_expression(&mut self, pe: PatternExpression) -> SlaResult<()> {
        if self.defexp.is_some() || self.triple.is_some() {
            return Err(SlaError::sleigh("Redefining operand"));
        }
        self.defexp = Some(pe);
        Ok(())
    }

    /// C++ `OperandSymbol::defineOperand(TripleSymbol *tri)` (the defining
    /// symbol passed as its id).
    pub fn define_operand_symbol(&mut self, tri: u32) -> SlaResult<()> {
        if self.defexp.is_some() || self.triple.is_some() {
            return Err(SlaError::sleigh("Redefining operand"));
        }
        self.triple = Some(tri);
        Ok(())
    }

    // ---- build side (ws4a) ----

    /// C++ `OperandSymbol::isMarked`.
    pub fn is_marked(&self) -> bool {
        (self.flags & Self::MARKED) != 0
    }

    /// C++ `OperandSymbol::setMark`.
    pub fn set_mark(&mut self) {
        self.flags |= Self::MARKED;
    }

    /// C++ `OperandSymbol::clearMark`.
    pub fn clear_mark(&mut self) {
        self.flags &= !Self::MARKED;
    }

    /// C++ `OperandSymbol::isVariableLength`.
    pub fn is_variable_length(&self) -> bool {
        (self.flags & Self::VARIABLE_LEN) != 0
    }

    /// C++ `OperandSymbol::setVariableLength`.
    pub fn set_variable_length(&mut self) {
        self.flags |= Self::VARIABLE_LEN;
    }

    /// C++ direct member writes `sym->offsetbase = ...; sym->reloffset = ...`.
    pub fn set_offset(&mut self, offsetbase: i32, reloffset: u32) {
        self.offsetbase = offsetbase;
        self.reloffset = reloffset;
    }

    /// C++ direct member write `sym->offsetbase = ...`.
    pub fn set_offset_base(&mut self, offsetbase: i32) {
        self.offsetbase = offsetbase;
    }

    /// C++ direct member write `sym->minimumlength = ...`.
    pub fn set_minimum_length(&mut self, l: i32) {
        self.minimumlength = l;
    }

    /// C++ direct member write `newops[i]->hand = i`.
    pub fn set_hand(&mut self, hand: i32) {
        self.hand = hand;
    }

    /// C++ `newops[i]->localexp->changeIndex(i)`.
    pub fn change_local_index(&mut self, newind: i32) {
        if let Some(le) = self.localexp.as_mut() {
            le.change_index(newind);
        }
    }

    /// Remap this operand's owned defining expression separately from its local
    /// expression, using `handmap[original_index] = new_index`.
    pub fn remap_defexp_operand_index(&mut self, handmap: &[i32]) {
        if let Some(de) = self.defexp.as_mut() {
            de.remap_operand_index(handmap);
        }
    }

    /// C++ `OperandSymbol::print`.
    pub(super) fn print(
        &self,
        s: &mut String,
        walker: &mut (impl SymbolWalker + ?Sized),
        table: &SymbolTable,
    ) -> SlaResult<()> {
        walker.push_operand(self.get_index())?;
        if let Some(triple_id) = self.triple {
            let tsym = table.symbol(triple_id)?;
            if tsym.get_type() == SymbolType::Subtable {
                let ctref = walker.get_constructor()?;
                table.get_constructor(ctref)?.print(s, walker, table)?;
            } else {
                tsym.print(s, walker, table)?;
            }
        } else {
            // C++ dereferences defexp unconditionally here (null would be UB)
            let defexp = self
                .defexp
                .as_ref()
                .ok_or_else(|| SlaError::sleigh("operand has no defining expression"))?;
            let val = defexp.get_value(walker)?;
            push_hex_intb(s, val);
        }
        walker.pop_operand()?;
        Ok(())
    }
}

/// C++ `StartSymbol`: the current instruction address.  Its
/// `StartInstructionValue` pattern expression is stateless and built on
/// demand.
#[derive(Debug, Clone, Default)]
pub struct StartSymbol {
    pub(super) const_space: Option<Rc<AddrSpace>>,
}

/// C++ `EndSymbol`: the next instruction address.
#[derive(Debug, Clone, Default)]
pub struct EndSymbol {
    pub(super) const_space: Option<Rc<AddrSpace>>,
}

/// C++ `Next2Symbol`: the address of the instruction after the next.
#[derive(Debug, Clone, Default)]
pub struct Next2Symbol {
    pub(super) const_space: Option<Rc<AddrSpace>>,
}

/// C++ `FlowDestSymbol`: the destination address of a flow override (never
/// decoded from `.sla`; constructed programmatically).
#[derive(Debug, Clone, Default)]
pub struct FlowDestSymbol {
    pub(super) const_space: Option<Rc<AddrSpace>>,
}

/// C++ `FlowRefSymbol`: the reference address of a flow override (never
/// decoded from `.sla`; constructed programmatically).
#[derive(Debug, Clone, Default)]
pub struct FlowRefSymbol {
    pub(super) const_space: Option<Rc<AddrSpace>>,
}
