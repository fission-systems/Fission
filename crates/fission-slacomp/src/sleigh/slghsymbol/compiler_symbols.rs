//! Compiler-only symbol kinds: section, bitrange, macro and label.

use super::*;

// ---------------------------------------------------------------------------
// Compiler-only symbol kinds (Macro / Section / Bitrange / Label)
//
// These compiler-only symbols are removed by `SymbolTable::purge` before
// encoding and have no runtime encode/decode methods.
// ---------------------------------------------------------------------------

/// C++ `SectionSymbol` (slghsymbol.hh:120): a named p-code section.
#[derive(Debug, Clone)]
pub struct SectionSymbol {
    /// C++ `templateid`: index into the ConstructTpl array.
    templateid: i32,
    /// C++ `define_count`: number of definitions of this named section.
    define_count: i32,
    /// C++ `ref_count`: number of references to this named section.
    ref_count: i32,
}

impl SectionSymbol {
    /// C++ `SectionSymbol(const string &nm,int4 id)`.
    pub fn new(id: i32) -> SectionSymbol {
        SectionSymbol {
            templateid: id,
            define_count: 0,
            ref_count: 0,
        }
    }
    /// C++ `SectionSymbol::getTemplateId`.
    pub fn get_template_id(&self) -> i32 {
        self.templateid
    }
    /// C++ `SectionSymbol::incrementDefineCount`.
    pub fn increment_define_count(&mut self) {
        self.define_count += 1;
    }
    /// C++ `SectionSymbol::incrementRefCount`.
    pub fn increment_ref_count(&mut self) {
        self.ref_count += 1;
    }
    /// C++ `SectionSymbol::getDefineCount`.
    pub fn get_define_count(&self) -> i32 {
        self.define_count
    }
    /// C++ `SectionSymbol::getRefCount`.
    pub fn get_ref_count(&self) -> i32 {
        self.ref_count
    }
}

/// C++ `BitrangeSymbol` (slghsymbol.hh:266): a smaller bitrange within a varnode.
#[derive(Debug, Clone)]
pub struct BitrangeSymbol {
    /// C++ `varsym`: id of the varnode containing the bitrange.
    varsym: u32,
    /// C++ `bitoffset`: least significant bit of the range.
    bitoffset: u32,
    /// C++ `numbits`: number of bits in the range.
    numbits: u32,
}

impl BitrangeSymbol {
    /// C++ `BitrangeSymbol(const string &nm,VarnodeSymbol *sym,uint4 bitoff,uint4 num)`.
    pub fn new(varsym: u32, bitoff: u32, num: u32) -> BitrangeSymbol {
        BitrangeSymbol {
            varsym,
            bitoffset: bitoff,
            numbits: num,
        }
    }
    /// C++ `BitrangeSymbol::getParentSymbol` (the varnode symbol id).
    pub fn get_parent_symbol(&self) -> u32 {
        self.varsym
    }
    /// C++ `BitrangeSymbol::getBitOffset`.
    pub fn get_bit_offset(&self) -> u32 {
        self.bitoffset
    }
    /// C++ `BitrangeSymbol::numBits`.
    pub fn num_bits(&self) -> u32 {
        self.numbits
    }
}

/// C++ `MacroSymbol` (slghsymbol.hh:607): a user-defined p-code macro.
#[derive(Debug, Clone)]
pub struct MacroSymbol {
    /// C++ `index`: the macro's slot in the macro table.
    index: i32,
    /// C++ `ConstructTpl *construct`: the macro body (set by `buildMacro`).
    construct: Option<Rc<ConstructTpl>>,
    /// C++ `vector<OperandSymbol *> operands`: parameter operand symbol ids.
    operands: Vec<u32>,
}

impl MacroSymbol {
    /// C++ `MacroSymbol(const string &nm,int4 i)`.
    pub fn new(i: i32) -> MacroSymbol {
        MacroSymbol {
            index: i,
            construct: None,
            operands: Vec::new(),
        }
    }
    /// C++ `MacroSymbol::getIndex`.
    pub fn get_index(&self) -> i32 {
        self.index
    }
    /// C++ `MacroSymbol::setConstruct`.
    pub fn set_construct(&mut self, ct: ConstructTpl) {
        self.set_shared_construct(Rc::new(ct));
    }
    /// Shares a finalized macro body with the compiler's expansion table.
    pub fn set_shared_construct(&mut self, ct: Rc<ConstructTpl>) {
        self.construct = Some(ct);
    }
    /// C++ `MacroSymbol::getConstruct`.
    pub fn get_construct(&self) -> Option<&ConstructTpl> {
        self.construct.as_deref()
    }
    /// C++ `MacroSymbol::addOperand`.
    pub fn add_operand(&mut self, sym: u32) {
        self.operands.push(sym);
    }
    /// C++ `MacroSymbol::getNumOperands`.
    pub fn get_num_operands(&self) -> usize {
        self.operands.len()
    }
    /// C++ `MacroSymbol::getOperand`.
    pub fn get_operand(&self, i: usize) -> u32 {
        self.operands[i]
    }
    /// The operand symbol ids (for purge: macro operand locals are dropped too).
    pub fn operand_ids(&self) -> &[u32] {
        &self.operands
    }
}

/// C++ `LabelSymbol` (slghsymbol.hh:623): a branch label living in the symbol
/// table.  (The p-code compiler also owns a `pcodecompile::LabelSymbol` carrying
/// the same fields; this symbol-table kind is what `checkSymbols` walks the
/// constructor scope for to detect unplaced/unreferenced labels.)
#[derive(Debug, Clone)]
pub struct LabelTableSymbol {
    /// C++ `index`: local 1-up index of the label.
    index: u32,
    /// C++ `isplaced`: has the label been placed (not just referenced).
    isplaced: bool,
    /// C++ `refcount`: number of references to this label.
    refcount: u32,
}

impl LabelTableSymbol {
    /// C++ `LabelSymbol(const string &nm,uint4 i)`.
    pub fn new(i: u32) -> LabelTableSymbol {
        LabelTableSymbol {
            index: i,
            isplaced: false,
            refcount: 0,
        }
    }
    /// C++ `LabelSymbol::getIndex`.
    pub fn get_index(&self) -> u32 {
        self.index
    }
    /// C++ `LabelSymbol::incrementRefCount`.
    pub fn increment_ref_count(&mut self) {
        self.refcount += 1;
    }
    /// C++ `LabelSymbol::getRefCount`.
    pub fn get_ref_count(&self) -> u32 {
        self.refcount
    }
    /// C++ `LabelSymbol::setPlaced`.
    pub fn set_placed(&mut self) {
        self.isplaced = true;
    }
    /// C++ `LabelSymbol::isPlaced`.
    pub fn is_placed(&self) -> bool {
        self.isplaced
    }
}
