//! SymbolKind and the SleighSymbol header with its accessors, printing and encoding.

use super::*;

// ---------------------------------------------------------------------------
// SleighSymbol
// ---------------------------------------------------------------------------

/// Runtime and compiler symbol payloads. [`SymbolTable::purge`] removes the
/// compiler-only variants before encoding.
#[derive(Debug, Clone)]
pub enum SymbolKind {
    /// C++ `SpaceSymbol`.
    Space(SpaceSymbol),
    /// C++ `TokenSymbol`.
    Token(TokenSymbol),
    /// C++ `UserOpSymbol`.
    UserOp(UserOpSymbol),
    /// C++ `EpsilonSymbol`.
    Epsilon(EpsilonSymbol),
    /// C++ `ValueSymbol`.
    Value(ValueSymbol),
    /// C++ `ValueMapSymbol`.
    ValueMap(ValueMapSymbol),
    /// C++ `NameSymbol`.
    Name(NameSymbol),
    /// C++ `VarnodeSymbol`.
    Varnode(VarnodeSymbol),
    /// C++ `ContextSymbol`.
    Context(ContextSymbol),
    /// C++ `VarnodeListSymbol`.
    VarnodeList(VarnodeListSymbol),
    /// C++ `OperandSymbol`.
    Operand(OperandSymbol),
    /// C++ `StartSymbol`.
    Start(StartSymbol),
    /// C++ `EndSymbol`.
    End(EndSymbol),
    /// C++ `Next2Symbol`.
    Next2(Next2Symbol),
    /// C++ `FlowDestSymbol`.
    FlowDest(FlowDestSymbol),
    /// C++ `FlowRefSymbol`.
    FlowRef(FlowRefSymbol),
    /// C++ `SubtableSymbol`.
    Subtable(SubtableSymbol),
    /// C++ `MacroSymbol` (compiler-only; purged before encode).
    Macro(MacroSymbol),
    /// C++ `SectionSymbol` (compiler-only; purged before encode).
    Section(SectionSymbol),
    /// C++ `BitrangeSymbol` (compiler-only; purged before encode).
    Bitrange(BitrangeSymbol),
    /// C++ `LabelSymbol` (compiler-only; purged before encode).
    Label(LabelTableSymbol),
}

/// C++ `SleighSymbol`: the name/id/scope header common to every symbol,
/// wrapping the subclass payload.
#[derive(Debug, Clone)]
pub struct SleighSymbol {
    pub(super) name: Vec<u8>,
    /// Unique id across all symbols (C++ `uintm`).
    pub(super) id: u32,
    /// Unique id of scope this symbol is in (C++ `uintm`).
    pub(super) scopeid: u32,
    pub(super) kind: SymbolKind,
}

impl SleighSymbol {
    /// C++ `SleighSymbol(const string &nm)` with an explicit payload
    /// (id/scopeid are filled in by [`SymbolTable::add_symbol`] or decode).
    pub fn new(nm: &[u8], kind: SymbolKind) -> SleighSymbol {
        SleighSymbol {
            name: nm.to_vec(),
            id: 0,
            scopeid: 0,
            kind,
        }
    }

    /// C++ `SpaceSymbol(AddrSpace *spc)` (named after the space).
    pub fn new_space(spc: Rc<AddrSpace>) -> SleighSymbol {
        let name = spc.get_name().as_bytes().to_vec();
        SleighSymbol::new(&name, SymbolKind::Space(SpaceSymbol { space: spc }))
    }

    /// C++ `TokenSymbol(Token *t)` (named after the token).
    pub fn new_token(tok: Token) -> SleighSymbol {
        let name = tok.get_name().to_vec();
        SleighSymbol::new(&name, SymbolKind::Token(TokenSymbol { tok }))
    }

    /// C++ `UserOpSymbol(const string &nm)`.
    pub fn new_userop(nm: &[u8]) -> SleighSymbol {
        SleighSymbol::new(nm, SymbolKind::UserOp(UserOpSymbol { index: 0 }))
    }

    /// C++ `EpsilonSymbol(const string &nm,AddrSpace *spc)`.
    pub fn new_epsilon(nm: &[u8], spc: Rc<AddrSpace>) -> SleighSymbol {
        SleighSymbol::new(
            nm,
            SymbolKind::Epsilon(EpsilonSymbol {
                const_space: Some(spc),
            }),
        )
    }

    /// C++ `ValueSymbol(const string &nm,PatternValue *pv)`.
    pub fn new_value(nm: &[u8], pv: PatternValue) -> SleighSymbol {
        SleighSymbol::new(nm, SymbolKind::Value(ValueSymbol { patval: Some(pv) }))
    }

    /// C++ `ValueMapSymbol(const string &nm,PatternValue *pv,const
    /// vector<intb> &vt)`.
    pub fn new_valuemap(nm: &[u8], pv: PatternValue, vt: Vec<i64>) -> SlaResult<SleighSymbol> {
        let mut vm = ValueMapSymbol {
            value: ValueSymbol { patval: Some(pv) },
            valuetable: vt,
            tableisfilled: false,
        };
        vm.check_table_fill()?;
        Ok(SleighSymbol::new(nm, SymbolKind::ValueMap(vm)))
    }

    /// C++ `NameSymbol(const string &nm,PatternValue *pv,const
    /// vector<string> &nt)`.
    pub fn new_name_symbol(
        nm: &[u8],
        pv: PatternValue,
        nt: Vec<Vec<u8>>,
    ) -> SlaResult<SleighSymbol> {
        let mut ns = NameSymbol {
            value: ValueSymbol { patval: Some(pv) },
            nametable: nt,
            tableisfilled: false,
        };
        ns.check_table_fill()?;
        Ok(SleighSymbol::new(nm, SymbolKind::Name(ns)))
    }

    /// C++ `VarnodeSymbol(const string &nm,AddrSpace *base,uintb offset,
    /// int4 size)`.
    pub fn new_varnode(nm: &[u8], base: Rc<AddrSpace>, offset: u64, size: i32) -> SleighSymbol {
        SleighSymbol::new(
            nm,
            SymbolKind::Varnode(VarnodeSymbol {
                fix: VarnodeData {
                    space: Some(base),
                    offset,
                    size: size as u32, // C++ implicit int4 -> uint4 (VarnodeData::size)
                },
                context_bits: false,
            }),
        )
    }

    /// C++ `ContextSymbol(const string &nm,ContextField *pate,
    /// VarnodeSymbol *v,uint4 l,uint4 h,bool flow)` with the varnode passed
    /// as its symbol id.
    pub fn new_context(
        nm: &[u8],
        pate: ContextField,
        v: u32,
        l: u32,
        h: u32,
        flow: bool,
    ) -> SleighSymbol {
        SleighSymbol::new(
            nm,
            SymbolKind::Context(ContextSymbol {
                value: ValueSymbol {
                    patval: Some(PatternValue::ContextField(pate)),
                },
                vn: Some(v),
                low: l,
                high: h,
                flow,
            }),
        )
    }

    /// C++ `VarnodeListSymbol(const string &nm,PatternValue *pv,const
    /// vector<SleighSymbol *> &vt)` with varnodes passed as symbol ids.
    pub fn new_varnodelist(
        nm: &[u8],
        pv: PatternValue,
        vt: Vec<Option<u32>>,
    ) -> SlaResult<SleighSymbol> {
        let mut vl = VarnodeListSymbol {
            value: ValueSymbol { patval: Some(pv) },
            varnode_table: vt,
            tableisfilled: false,
        };
        vl.check_table_fill()?;
        Ok(SleighSymbol::new(nm, SymbolKind::VarnodeList(vl)))
    }

    /// C++ `OperandSymbol(const string &nm,int4 index,Constructor *ct)`
    /// with the constructor identified by reference.
    pub fn new_operand(nm: &[u8], index: i32, ct: ConstructorRef) -> SleighSymbol {
        SleighSymbol::new(
            nm,
            SymbolKind::Operand(OperandSymbol {
                hand: index,
                localexp: Some(OperandValue::new(index, ct.table_id, ct.ct_id)),
                ..Default::default()
            }),
        )
    }

    /// C++ `StartSymbol(const string &nm,AddrSpace *cspc)`.
    pub fn new_start(nm: &[u8], cspc: Rc<AddrSpace>) -> SleighSymbol {
        SleighSymbol::new(
            nm,
            SymbolKind::Start(StartSymbol {
                const_space: Some(cspc),
            }),
        )
    }

    /// C++ `EndSymbol(const string &nm,AddrSpace *cspc)`.
    pub fn new_end(nm: &[u8], cspc: Rc<AddrSpace>) -> SleighSymbol {
        SleighSymbol::new(
            nm,
            SymbolKind::End(EndSymbol {
                const_space: Some(cspc),
            }),
        )
    }

    /// C++ `Next2Symbol(const string &nm,AddrSpace *cspc)`.
    pub fn new_next2(nm: &[u8], cspc: Rc<AddrSpace>) -> SleighSymbol {
        SleighSymbol::new(
            nm,
            SymbolKind::Next2(Next2Symbol {
                const_space: Some(cspc),
            }),
        )
    }

    /// C++ `FlowDestSymbol(const string &nm,AddrSpace *cspc)`.
    pub fn new_flowdest(nm: &[u8], cspc: Rc<AddrSpace>) -> SleighSymbol {
        SleighSymbol::new(
            nm,
            SymbolKind::FlowDest(FlowDestSymbol {
                const_space: Some(cspc),
            }),
        )
    }

    /// C++ `FlowRefSymbol(const string &nm,AddrSpace *cspc)`.
    pub fn new_flowref(nm: &[u8], cspc: Rc<AddrSpace>) -> SleighSymbol {
        SleighSymbol::new(
            nm,
            SymbolKind::FlowRef(FlowRefSymbol {
                const_space: Some(cspc),
            }),
        )
    }

    /// C++ `SubtableSymbol(const string &nm)`.
    pub fn new_subtable(nm: &[u8]) -> SleighSymbol {
        SleighSymbol::new(nm, SymbolKind::Subtable(SubtableSymbol::default()))
    }

    /// C++ `SleighSymbol::getName`.
    pub fn get_name(&self) -> &[u8] {
        &self.name
    }

    /// C++ `SleighSymbol::getId`.
    pub fn get_id(&self) -> u32 {
        self.id
    }

    /// The scope id (C++ private `scopeid`, exposed for inspection).
    pub fn get_scope_id(&self) -> u32 {
        self.scopeid
    }

    /// The subclass payload.
    pub fn kind(&self) -> &SymbolKind {
        &self.kind
    }

    /// `&SubtableSymbol` when this symbol is a subtable (C++
    /// `dynamic_cast<SubtableSymbol*>`), else `None`.
    pub fn as_subtable(&self) -> Option<&SubtableSymbol> {
        match &self.kind {
            SymbolKind::Subtable(v) => Some(v),
            _ => None,
        }
    }

    /// Mutable access to the subtable payload, if this is a subtable symbol.
    pub fn as_subtable_mut(&mut self) -> Option<&mut SubtableSymbol> {
        match &mut self.kind {
            SymbolKind::Subtable(v) => Some(v),
            _ => None,
        }
    }

    /// Mutable access to the subclass payload (compiler-style setup such as
    /// `UserOpSymbol::setIndex` / `VarnodeSymbol::markAsContext`).
    pub fn kind_mut(&mut self) -> &mut SymbolKind {
        &mut self.kind
    }

    /// Remap symbol references after compaction. Ids without a replacement in
    /// `remap` retain their original value.
    pub(super) fn remap_symbol_refs(&mut self, remap: &[Option<u32>]) {
        let map = |id: u32| remap.get(id as usize).copied().flatten().unwrap_or(id);
        match &mut self.kind {
            SymbolKind::Context(c) => {
                if let Some(vn) = c.vn {
                    c.vn = Some(map(vn));
                }
                remap_patval_table(c.value.patval.as_mut(), &map);
            }
            SymbolKind::VarnodeList(v) => {
                for e in v.varnode_table.iter_mut() {
                    if let Some(id) = e {
                        *e = Some(map(*id));
                    }
                }
                remap_patval_table(v.value.patval.as_mut(), &map);
            }
            SymbolKind::Operand(o) => {
                if let Some(t) = o.triple {
                    o.triple = Some(map(t));
                }
                if let Some(le) = o.localexp.as_mut() {
                    le.set_table_id(map(le.table_id()));
                }
                // The operand's defining expression may embed OperandValue
                // references to other operands (their `table_id` must remap too).
                if let Some(de) = o.defexp.as_mut() {
                    de.remap_table_id(&map);
                }
            }
            SymbolKind::Value(v) => remap_patval_table(v.patval.as_mut(), &map),
            SymbolKind::ValueMap(v) => remap_patval_table(v.value.patval.as_mut(), &map),
            SymbolKind::Name(v) => remap_patval_table(v.value.patval.as_mut(), &map),
            SymbolKind::Subtable(st) => {
                for ct in st.construct.iter_mut() {
                    if let Some(p) = ct.parent {
                        ct.parent = Some(map(p));
                    }
                    // The constructor references its operands by symbol id; C++
                    // keeps `OperandSymbol *` pointers (immune to renumber), so
                    // the kuna port must remap each id here.
                    for opid in ct.operands.iter_mut() {
                        *opid = map(*opid);
                    }
                    // ContextCommit references a `TripleSymbol *` (the globalset
                    // address symbol) by id; remap it too.  ContextOp embeds a
                    // PatternExpression that may reference operands of OTHER
                    // constructors by table id (`OperandValue.table_id`); remap
                    // those as well (C++ keeps `Constructor *` pointers).
                    for cc in ct.context.iter_mut() {
                        match cc {
                            ContextChange::Commit(commit) => {
                                commit.set_sym(map(commit.get_sym()));
                            }
                            ContextChange::Op(op) => {
                                op.remap_table_id(&map);
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    /// C++ virtual `getType`.
    pub fn get_type(&self) -> SymbolType {
        match &self.kind {
            SymbolKind::Space(_) => SymbolType::Space,
            SymbolKind::Token(_) => SymbolType::Token,
            SymbolKind::UserOp(_) => SymbolType::UserOp,
            SymbolKind::Epsilon(_) => SymbolType::Epsilon,
            SymbolKind::Value(_) => SymbolType::Value,
            SymbolKind::ValueMap(_) => SymbolType::ValueMap,
            SymbolKind::Name(_) => SymbolType::Name,
            SymbolKind::Varnode(_) => SymbolType::Varnode,
            SymbolKind::Context(_) => SymbolType::Context,
            SymbolKind::VarnodeList(_) => SymbolType::VarnodeList,
            SymbolKind::Operand(_) => SymbolType::Operand,
            SymbolKind::Start(_) => SymbolType::Start,
            SymbolKind::End(_) => SymbolType::End,
            SymbolKind::Next2(_) => SymbolType::Next2,
            SymbolKind::FlowDest(_) => SymbolType::FlowDest,
            SymbolKind::FlowRef(_) => SymbolType::FlowRef,
            SymbolKind::Subtable(_) => SymbolType::Subtable,
            SymbolKind::Macro(_) => SymbolType::Macro,
            SymbolKind::Section(_) => SymbolType::Section,
            SymbolKind::Bitrange(_) => SymbolType::Bitrange,
            SymbolKind::Label(_) => SymbolType::Label,
        }
    }

    /// `&MacroSymbol` when this symbol is a macro, else `None`.
    pub fn as_macro(&self) -> Option<&MacroSymbol> {
        match &self.kind {
            SymbolKind::Macro(m) => Some(m),
            _ => None,
        }
    }
    /// Mutable access to the macro payload, if this is a macro symbol.
    pub fn as_macro_mut(&mut self) -> Option<&mut MacroSymbol> {
        match &mut self.kind {
            SymbolKind::Macro(m) => Some(m),
            _ => None,
        }
    }
    /// `&SectionSymbol` when this symbol is a section, else `None`.
    pub fn as_section(&self) -> Option<&SectionSymbol> {
        match &self.kind {
            SymbolKind::Section(s) => Some(s),
            _ => None,
        }
    }
    /// Mutable section access (`incrementDefineCount`/`incrementRefCount`).
    pub fn as_section_mut(&mut self) -> Option<&mut SectionSymbol> {
        match &mut self.kind {
            SymbolKind::Section(s) => Some(s),
            _ => None,
        }
    }
    /// `&BitrangeSymbol` when this symbol is a bitrange, else `None`.
    pub fn as_bitrange(&self) -> Option<&BitrangeSymbol> {
        match &self.kind {
            SymbolKind::Bitrange(b) => Some(b),
            _ => None,
        }
    }
    /// `&LabelTableSymbol` when this symbol is a label, else `None`.
    pub fn as_label(&self) -> Option<&LabelTableSymbol> {
        match &self.kind {
            SymbolKind::Label(l) => Some(l),
            _ => None,
        }
    }
    /// Mutable label access (`incrementRefCount`/`setPlaced`).
    pub fn as_label_mut(&mut self) -> Option<&mut LabelTableSymbol> {
        match &mut self.kind {
            SymbolKind::Label(l) => Some(l),
            _ => None,
        }
    }

    /// C++ `FamilySymbol::getPatternValue` for the value-family kinds;
    /// `None` for everything else (no such virtual in C++) and for an
    /// undecoded shell (C++ null).
    pub fn get_pattern_value(&self) -> Option<&PatternValue> {
        match &self.kind {
            SymbolKind::Value(v) => v.get_pattern_value(),
            SymbolKind::ValueMap(v) => v.value.get_pattern_value(),
            SymbolKind::Name(v) => v.value.get_pattern_value(),
            SymbolKind::Context(v) => v.value.get_pattern_value(),
            SymbolKind::VarnodeList(v) => v.value.get_pattern_value(),
            _ => None,
        }
    }

    /// C++ virtual `TripleSymbol::getPatternExpression`.  `Ok(None)`
    /// mirrors a C++ null return (the engine checks for it, see the
    /// `operand_value` boundary docs in [`crate::sleigh::slghpatexpress`]); FlowDest/
    /// FlowRef/Subtable throw exactly the C++ `SleighError`s.  Returns an
    /// owned expression (C++ shares an interior pointer).
    pub fn get_pattern_expression(&self) -> SlaResult<Option<PatternExpression>> {
        match &self.kind {
            // PatternlessSymbol: the constant-0 expression
            SymbolKind::Epsilon(_) | SymbolKind::Varnode(_) => Ok(Some(PatternExpression::Value(
                PatternValue::ConstantValue(ConstantValue::new(0)),
            ))),
            SymbolKind::Value(v) => Ok(v.patval.clone().map(PatternExpression::Value)),
            SymbolKind::ValueMap(v) => Ok(v.value.patval.clone().map(PatternExpression::Value)),
            SymbolKind::Name(v) => Ok(v.value.patval.clone().map(PatternExpression::Value)),
            SymbolKind::Context(v) => Ok(v.value.patval.clone().map(PatternExpression::Value)),
            SymbolKind::VarnodeList(v) => Ok(v.value.patval.clone().map(PatternExpression::Value)),
            SymbolKind::Operand(op) => Ok(op
                .localexp
                .clone()
                .map(|ov| PatternExpression::Value(PatternValue::OperandValue(ov)))),
            SymbolKind::Start(_) => Ok(Some(PatternExpression::Value(
                PatternValue::StartInstructionValue(StartInstructionValue),
            ))),
            SymbolKind::End(_) => Ok(Some(PatternExpression::Value(
                PatternValue::EndInstructionValue(EndInstructionValue),
            ))),
            SymbolKind::Next2(_) => Ok(Some(PatternExpression::Value(
                PatternValue::Next2InstructionValue(Next2InstructionValue),
            ))),
            SymbolKind::FlowDest(_) | SymbolKind::FlowRef(_) => {
                Err(SlaError::sleigh("Cannot use symbol in pattern"))
            }
            SymbolKind::Subtable(_) => Err(SlaError::sleigh("Cannot use subtable in expression")),
            // Not a TripleSymbol in C++ (unreachable through ported paths)
            SymbolKind::Space(_)
            | SymbolKind::Token(_)
            | SymbolKind::UserOp(_)
            | SymbolKind::Macro(_)
            | SymbolKind::Section(_)
            | SymbolKind::Bitrange(_)
            | SymbolKind::Label(_) => Err(SlaError::sleigh(
                "symbol has no pattern expression (not a TripleSymbol in C++)",
            )),
        }
    }

    /// C++ virtual `TripleSymbol::resolve(ParserWalker&)`: `Some(ct_id)`
    /// only for a subtable; the table-driven family symbols validate their
    /// index and return `None` (C++ null), everything else is the base
    /// no-op.
    pub fn resolve(&self, walker: &(impl SymbolWalker + ?Sized)) -> SlaResult<Option<u32>> {
        match &self.kind {
            SymbolKind::ValueMap(v) => {
                v.resolve(walker)?;
                Ok(None)
            }
            SymbolKind::Name(v) => {
                v.resolve(walker)?;
                Ok(None)
            }
            SymbolKind::VarnodeList(v) => {
                v.resolve(walker)?;
                Ok(None)
            }
            SymbolKind::Subtable(v) => Ok(Some(v.resolve(walker)?)),
            _ => Ok(None), // TripleSymbol::resolve base: null
        }
    }

    /// Resolve and clone the matched subtable pattern under the active decode
    /// context. Other symbols retain the validation performed by [`Self::resolve`]
    /// and return no pattern.
    pub fn resolve_matched(
        &self,
        walker: &(impl SymbolWalker + ?Sized),
    ) -> SlaResult<(Option<u32>, Option<DisjointPattern>)> {
        match &self.kind {
            SymbolKind::Subtable(v) => {
                let (pat, ct) = v.resolve_matched(walker)?;
                Ok((Some(*ct), Some(pat.clone())))
            }
            _ => Ok((self.resolve(walker)?, None)),
        }
    }

    /// C++ virtual `TripleSymbol::getSize` (size out of context).
    pub fn get_size(&self, table: &SymbolTable) -> SlaResult<i32> {
        match &self.kind {
            SymbolKind::Varnode(v) => Ok(v.get_size()),
            SymbolKind::VarnodeList(v) => v.get_size(&self.name, table),
            SymbolKind::Operand(op) => match op.triple {
                Some(tid) => table.symbol(tid)?.get_size(table),
                None => Ok(0),
            },
            SymbolKind::Subtable(_) => Ok(-1),
            _ => Ok(0), // TripleSymbol::getSize base
        }
    }

    /// C++ virtual `TripleSymbol::getFixedHandle(FixedHandle&,
    /// ParserWalker&)`.  Only the C++-assigned fields of `hand` are
    /// touched (callers reuse handle storage).
    pub fn get_fixed_handle(
        &self,
        hand: &mut FixedHandle,
        walker: &(impl SymbolWalker + ?Sized),
        table: &SymbolTable,
    ) -> SlaResult<()> {
        match &self.kind {
            SymbolKind::Epsilon(e) => {
                // C++ reads the (decode-initialized) const_space field
                hand.space = Some(e.const_space.clone().ok_or_else(|| {
                    SlaError::sleigh("epsilon symbol has no constant space (not decoded)")
                })?);
                hand.offset_space = None; // Not a dynamic value
                hand.offset_offset = 0;
                hand.size = 0; // Cannot provide size
            }
            // NameSymbol/ContextSymbol inherit ValueSymbol::getFixedHandle
            SymbolKind::Value(_) | SymbolKind::Name(_) | SymbolKind::Context(_) => {
                let v = match &self.kind {
                    SymbolKind::Value(v) => v,
                    SymbolKind::Name(n) => &n.value,
                    SymbolKind::Context(c) => &c.value,
                    _ => unreachable!("outer match restricts the kind"),
                };
                hand.space = Some(walker.get_const_space());
                hand.offset_space = None;
                // C++ `(uintb) patval->getValue(walker)`: intb -> uintb
                // two's-complement reinterpret
                hand.offset_offset = v.patval()?.get_value(walker)? as u64;
                hand.size = 0; // Cannot provide size
            }
            SymbolKind::ValueMap(v) => {
                // C++ `(uint4) patval->getValue(walker)`: intb -> uint4
                // truncation
                let ind = v.value.patval()?.get_value(walker)? as u32;
                // The resolve routine has checked that -ind- must be a
                // valid index (C++ indexes unchecked: panic on violation)
                hand.space = Some(walker.get_const_space());
                hand.offset_space = None; // Not a dynamic value
                                          // C++ `(uintb)valuetable[ind]`: intb -> uintb reinterpret
                hand.offset_offset = v.valuetable[ind as usize] as u64;
                hand.size = 0; // Cannot provide size
            }
            SymbolKind::Varnode(v) => {
                hand.space = v.fix.space.clone();
                hand.offset_space = None; // Not a dynamic symbol
                hand.offset_offset = v.fix.offset;
                hand.size = v.fix.size;
            }
            SymbolKind::VarnodeList(v) => {
                // C++ `(uint4) patval->getValue(walker)`: intb -> uint4
                // truncation
                let ind = v.value.patval()?.get_value(walker)? as u32;
                // The resolve routine has checked that -ind- must be a
                // valid index; C++ dereferences the table entry unchecked
                let vnid = v.varnode_table[ind as usize].ok_or_else(|| {
                    SlaError::sleigh("null varnode list entry (C++ dereferences unchecked)")
                })?;
                let fix = table.varnode_symbol(vnid)?.get_fixed_varnode();
                hand.space = fix.space.clone();
                hand.offset_space = None; // Not a dynamic value
                hand.offset_offset = fix.offset;
                hand.size = fix.size;
            }
            SymbolKind::Operand(op) => {
                // C++ `hnd = walker.getFixedHandle(hand)`: whole-struct copy
                *hand = walker.borrow_fixed_handle(op.hand)?.into_owned();
            }
            SymbolKind::Start(_) => {
                let spc = walker.get_cur_space();
                hand.size = spc.get_addr_size();
                hand.space = Some(spc);
                hand.offset_space = None;
                hand.offset_offset = walker.get_addr().get_offset();
            }
            SymbolKind::End(_) => {
                let spc = walker.get_cur_space();
                hand.size = spc.get_addr_size();
                hand.space = Some(spc);
                hand.offset_space = None;
                hand.offset_offset = walker.get_naddr().get_offset();
            }
            SymbolKind::Next2(_) => {
                let spc = walker.get_cur_space();
                hand.size = spc.get_addr_size();
                hand.space = Some(spc);
                hand.offset_space = None;
                hand.offset_offset = walker.get_n2addr()?.get_offset();
            }
            SymbolKind::FlowDest(f) => {
                let ref_addr = walker.get_dest_addr()?;
                hand.space =
                    Some(f.const_space.clone().ok_or_else(|| {
                        SlaError::sleigh("flowdest symbol has no constant space")
                    })?);
                hand.offset_space = None;
                hand.offset_offset = ref_addr.get_offset();
                hand.size = ref_addr.get_addr_size() as u32; // C++ implicit int4 -> uint4
            }
            SymbolKind::FlowRef(f) => {
                let ref_addr = walker.get_ref_addr()?;
                hand.space = Some(
                    f.const_space
                        .clone()
                        .ok_or_else(|| SlaError::sleigh("flowref symbol has no constant space"))?,
                );
                hand.offset_space = None;
                hand.offset_offset = ref_addr.get_offset();
                hand.size = ref_addr.get_addr_size() as u32; // C++ implicit int4 -> uint4
            }
            SymbolKind::Subtable(_) => {
                return Err(SlaError::sleigh("Cannot use subtable in expression"));
            }
            // Not a TripleSymbol in C++ (unreachable through ported paths)
            SymbolKind::Space(_)
            | SymbolKind::Token(_)
            | SymbolKind::UserOp(_)
            | SymbolKind::Macro(_)
            | SymbolKind::Section(_)
            | SymbolKind::Bitrange(_)
            | SymbolKind::Label(_) => {
                return Err(SlaError::sleigh(
                    "symbol has no fixed handle (not a TripleSymbol in C++)",
                ));
            }
        }
        Ok(())
    }

    /// C++ virtual `TripleSymbol::print(ostream&,ParserWalker&)`.
    pub fn print(
        &self,
        s: &mut String,
        walker: &mut (impl SymbolWalker + ?Sized),
        table: &SymbolTable,
    ) -> SlaResult<()> {
        match &self.kind {
            SymbolKind::Epsilon(_) => {
                s.push('0');
                Ok(())
            }
            SymbolKind::Value(v) => {
                let val = v.patval()?.get_value(walker)?;
                push_hex_intb(s, val);
                Ok(())
            }
            SymbolKind::ValueMap(v) => {
                // C++ `(uint4)patval->getValue(walker)`: intb -> uint4
                // truncation; ind already checked by the resolve routine
                // (C++ indexes unchecked: panic on violation)
                let ind = v.value.patval()?.get_value(walker)? as u32;
                let val = v.valuetable[ind as usize];
                push_hex_intb(s, val);
                Ok(())
            }
            SymbolKind::Name(v) => {
                // C++ `(uint4)patval->getValue(walker)`: intb -> uint4
                // truncation; ind already checked by the resolve routine
                let ind = v.value.patval()?.get_value(walker)? as u32;
                s.push_str(&String::from_utf8_lossy(&v.nametable[ind as usize]));
                Ok(())
            }
            SymbolKind::Varnode(_) => {
                // C++ `s << getName()`
                s.push_str(name_text(&self.name).as_ref());
                Ok(())
            }
            SymbolKind::Context(v) => {
                // ContextSymbol inherits ValueSymbol::print
                let val = v.value.patval()?.get_value(walker)?;
                push_hex_intb(s, val);
                Ok(())
            }
            SymbolKind::VarnodeList(v) => {
                // C++ `(uint4)patval->getValue(walker)`: intb -> uint4
                let ind = v.value.patval()?.get_value(walker)? as u32;
                // C++ `if (ind >= varnode_table.size())`: uint4 vs size_t
                // (ind zero-extends)
                if u64::from(ind) >= v.varnode_table.len() as u64 {
                    return Err(SlaError::sleigh("Value out of range for varnode table"));
                }
                // C++ dereferences the entry unchecked (null would be UB)
                let vnid = v.varnode_table[ind as usize].ok_or_else(|| {
                    SlaError::sleigh("null varnode list entry (C++ dereferences unchecked)")
                })?;
                s.push_str(name_text(table.symbol(vnid)?.get_name()).as_ref());
                Ok(())
            }
            SymbolKind::Operand(op) => op.print(s, walker, table),
            SymbolKind::Start(_) => {
                // C++ `(intb) walker.getAddr().getOffset()` printed in hex
                push_hex_offset(s, walker.get_addr().get_offset());
                Ok(())
            }
            SymbolKind::End(_) => {
                push_hex_offset(s, walker.get_naddr().get_offset());
                Ok(())
            }
            SymbolKind::Next2(_) => {
                push_hex_offset(s, walker.get_n2addr()?.get_offset());
                Ok(())
            }
            SymbolKind::FlowDest(_) => {
                push_hex_offset(s, walker.get_dest_addr()?.get_offset());
                Ok(())
            }
            SymbolKind::FlowRef(_) => {
                push_hex_offset(s, walker.get_ref_addr()?.get_offset());
                Ok(())
            }
            SymbolKind::Subtable(_) => Err(SlaError::sleigh("Cannot use subtable in expression")),
            // Not a TripleSymbol in C++ (unreachable through ported paths)
            SymbolKind::Space(_)
            | SymbolKind::Token(_)
            | SymbolKind::UserOp(_)
            | SymbolKind::Macro(_)
            | SymbolKind::Section(_)
            | SymbolKind::Bitrange(_)
            | SymbolKind::Label(_) => Err(SlaError::sleigh(
                "symbol is not printable (not a TripleSymbol in C++)",
            )),
        }
    }

    /// C++ virtual `encodeHeader`: the 13 decodable kinds wrap the base
    /// attributes in their `*_head` element; other kinds reproduce the base
    /// class behavior (bare attributes, no element — C++ only ever reaches
    /// it through a subclass wrapper).
    pub fn encode_header(&self, encoder: &mut dyn Encoder) {
        let head = match &self.kind {
            SymbolKind::UserOp(_) => Some(&sla::ELEM_USEROP_HEAD),
            SymbolKind::Epsilon(_) => Some(&sla::ELEM_EPSILON_SYM_HEAD),
            SymbolKind::Value(_) => Some(&sla::ELEM_VALUE_SYM_HEAD),
            SymbolKind::ValueMap(_) => Some(&sla::ELEM_VALUEMAP_SYM_HEAD),
            SymbolKind::Name(_) => Some(&sla::ELEM_NAME_SYM_HEAD),
            SymbolKind::Varnode(_) => Some(&sla::ELEM_VARNODE_SYM_HEAD),
            SymbolKind::Context(_) => Some(&sla::ELEM_CONTEXT_SYM_HEAD),
            SymbolKind::VarnodeList(_) => Some(&sla::ELEM_VARLIST_SYM_HEAD),
            SymbolKind::Operand(_) => Some(&sla::ELEM_OPERAND_SYM_HEAD),
            SymbolKind::Start(_) => Some(&sla::ELEM_START_SYM_HEAD),
            SymbolKind::End(_) => Some(&sla::ELEM_END_SYM_HEAD),
            SymbolKind::Next2(_) => Some(&sla::ELEM_NEXT2_SYM_HEAD),
            SymbolKind::Subtable(_) => Some(&sla::ELEM_SUBTABLE_SYM_HEAD),
            _ => None,
        };
        if let Some(elem) = head {
            encoder.open_element(elem);
        }
        // SleighSymbol::encodeHeader: the basic attributes of a symbol
        encoder.write_string(&sla::ATTRIB_NAME, &self.name);
        encoder.write_unsigned_integer(&sla::ATTRIB_ID, u64::from(self.id));
        encoder.write_unsigned_integer(&sla::ATTRIB_SCOPE, u64::from(self.scopeid));
        if let Some(elem) = head {
            encoder.close_element(elem);
        }
    }

    /// C++ `SleighSymbol::decodeHeader`.
    pub fn decode_header(&mut self, decoder: &mut dyn Decoder) -> SlaResult<()> {
        let el = decoder.open_element()?;
        self.name = decoder.read_string_id(&sla::ATTRIB_NAME)?;
        self.id = decoder.read_unsigned_integer_id(&sla::ATTRIB_ID)? as u32; // C++ implicit uintb -> uintm
        self.scopeid = decoder.read_unsigned_integer_id(&sla::ATTRIB_SCOPE)? as u32; // C++ implicit uintb -> uintm
        decoder.close_element(el)?;
        Ok(())
    }

    /// C++ virtual `encode` (symbol content).  Kinds without a content
    /// encode throw the base `LowlevelError`; `SubtableSymbol::encode` is
    /// silently skipped when not fully formed, as upstream.
    pub fn encode(
        &self,
        encoder: &mut dyn OpcodeEncoder,
        templates: &[ConstructTpl],
    ) -> SlaResult<()> {
        match &self.kind {
            SymbolKind::UserOp(v) => {
                encoder.open_element(&sla::ELEM_USEROP);
                encoder.write_unsigned_integer(&sla::ATTRIB_ID, u64::from(self.id));
                encoder.write_signed_integer(&sla::ATTRIB_INDEX, i64::from(v.index));
                encoder.close_element(&sla::ELEM_USEROP);
            }
            SymbolKind::Epsilon(_) => {
                encoder.open_element(&sla::ELEM_EPSILON_SYM);
                encoder.write_unsigned_integer(&sla::ATTRIB_ID, u64::from(self.id));
                encoder.close_element(&sla::ELEM_EPSILON_SYM);
            }
            SymbolKind::Value(v) => {
                encoder.open_element(&sla::ELEM_VALUE_SYM);
                encoder.write_unsigned_integer(&sla::ATTRIB_ID, u64::from(self.id));
                v.patval()?.encode(encoder);
                encoder.close_element(&sla::ELEM_VALUE_SYM);
            }
            SymbolKind::ValueMap(v) => {
                encoder.open_element(&sla::ELEM_VALUEMAP_SYM);
                encoder.write_unsigned_integer(&sla::ATTRIB_ID, u64::from(self.id));
                v.value.patval()?.encode(encoder);
                for val in &v.valuetable {
                    encoder.open_element(&sla::ELEM_VALUETAB);
                    encoder.write_signed_integer(&sla::ATTRIB_VAL, *val);
                    encoder.close_element(&sla::ELEM_VALUETAB);
                }
                encoder.close_element(&sla::ELEM_VALUEMAP_SYM);
            }
            SymbolKind::Name(v) => {
                encoder.open_element(&sla::ELEM_NAME_SYM);
                encoder.write_unsigned_integer(&sla::ATTRIB_ID, u64::from(self.id));
                v.value.patval()?.encode(encoder);
                for nm in &v.nametable {
                    encoder.open_element(&sla::ELEM_NAMETAB);
                    if nm == b"\t" {
                        // TAB indicates an illegal index: tag with no name
                        // attribute
                    } else {
                        encoder.write_string(&sla::ATTRIB_NAME, nm);
                    }
                    encoder.close_element(&sla::ELEM_NAMETAB);
                }
                encoder.close_element(&sla::ELEM_NAME_SYM);
            }
            SymbolKind::Varnode(v) => {
                encoder.open_element(&sla::ELEM_VARNODE_SYM);
                encoder.write_unsigned_integer(&sla::ATTRIB_ID, u64::from(self.id));
                let spc = v.fix.space.as_ref().ok_or_else(|| {
                    SlaError::sleigh("varnode symbol has no space (C++ dereferences unchecked)")
                })?;
                encoder.write_space(&sla::ATTRIB_SPACE, spc);
                encoder.write_unsigned_integer(&sla::ATTRIB_OFF, v.fix.offset);
                encoder.write_signed_integer(&sla::ATTRIB_SIZE, i64::from(v.fix.size));
                encoder.close_element(&sla::ELEM_VARNODE_SYM);
            }
            SymbolKind::Context(v) => {
                encoder.open_element(&sla::ELEM_CONTEXT_SYM);
                encoder.write_unsigned_integer(&sla::ATTRIB_ID, u64::from(self.id));
                // C++ writes vn->getId() (deref unchecked)
                let vn = v.vn.ok_or_else(|| {
                    SlaError::sleigh("context symbol has no varnode (C++ dereferences unchecked)")
                })?;
                encoder.write_unsigned_integer(&sla::ATTRIB_VARNODE, u64::from(vn));
                encoder.write_signed_integer(&sla::ATTRIB_LOW, i64::from(v.low));
                encoder.write_signed_integer(&sla::ATTRIB_HIGH, i64::from(v.high));
                encoder.write_bool(&sla::ATTRIB_FLOW, v.flow);
                v.value.patval()?.encode(encoder);
                encoder.close_element(&sla::ELEM_CONTEXT_SYM);
            }
            SymbolKind::VarnodeList(v) => {
                encoder.open_element(&sla::ELEM_VARLIST_SYM);
                encoder.write_unsigned_integer(&sla::ATTRIB_ID, u64::from(self.id));
                v.value.patval()?.encode(encoder);
                for entry in &v.varnode_table {
                    match entry {
                        None => {
                            encoder.open_element(&sla::ELEM_NULL);
                            encoder.close_element(&sla::ELEM_NULL);
                        }
                        Some(vnid) => {
                            encoder.open_element(&sla::ELEM_VAR);
                            encoder.write_unsigned_integer(&sla::ATTRIB_ID, u64::from(*vnid));
                            encoder.close_element(&sla::ELEM_VAR);
                        }
                    }
                }
                encoder.close_element(&sla::ELEM_VARLIST_SYM);
            }
            SymbolKind::Operand(op) => {
                encoder.open_element(&sla::ELEM_OPERAND_SYM);
                encoder.write_unsigned_integer(&sla::ATTRIB_ID, u64::from(self.id));
                if let Some(triple) = op.triple {
                    encoder.write_unsigned_integer(&sla::ATTRIB_SUBSYM, u64::from(triple));
                }
                // C++ writeSignedInteger(ATTRIB_OFF, reloffset): uint4 ->
                // intb zero-extends
                encoder.write_signed_integer(&sla::ATTRIB_OFF, i64::from(op.reloffset));
                encoder.write_signed_integer(&sla::ATTRIB_BASE, i64::from(op.offsetbase));
                encoder.write_signed_integer(&sla::ATTRIB_MINLEN, i64::from(op.minimumlength));
                if op.is_code_address() {
                    encoder.write_bool(&sla::ATTRIB_CODE, true);
                }
                encoder.write_signed_integer(&sla::ATTRIB_INDEX, i64::from(op.hand));
                op.localexp
                    .as_ref()
                    .ok_or_else(|| {
                        SlaError::sleigh("operand has no local expression (not decoded)")
                    })?
                    .encode(encoder);
                if let Some(defexp) = &op.defexp {
                    defexp.encode(encoder);
                }
                encoder.close_element(&sla::ELEM_OPERAND_SYM);
            }
            SymbolKind::Start(_) => {
                encoder.open_element(&sla::ELEM_START_SYM);
                encoder.write_unsigned_integer(&sla::ATTRIB_ID, u64::from(self.id));
                encoder.close_element(&sla::ELEM_START_SYM);
            }
            SymbolKind::End(_) => {
                encoder.open_element(&sla::ELEM_END_SYM);
                encoder.write_unsigned_integer(&sla::ATTRIB_ID, u64::from(self.id));
                encoder.close_element(&sla::ELEM_END_SYM);
            }
            SymbolKind::Next2(_) => {
                encoder.open_element(&sla::ELEM_NEXT2_SYM);
                encoder.write_unsigned_integer(&sla::ATTRIB_ID, u64::from(self.id));
                encoder.close_element(&sla::ELEM_NEXT2_SYM);
            }
            SymbolKind::Subtable(v) => {
                if v.decisiontree.is_none() {
                    return Ok(()); // Not fully formed
                }
                encoder.open_element(&sla::ELEM_SUBTABLE_SYM);
                encoder.write_unsigned_integer(&sla::ATTRIB_ID, u64::from(self.id));
                // C++ writeSignedInteger(ATTRIB_NUMCT, construct.size()):
                // size_t -> intb
                encoder.write_signed_integer(&sla::ATTRIB_NUMCT, v.construct.len() as i64);
                for ct in &v.construct {
                    ct.encode(encoder, templates)?;
                }
                v.decisiontree
                    .as_ref()
                    .expect("checked above")
                    .encode(encoder);
                encoder.close_element(&sla::ELEM_SUBTABLE_SYM);
            }
            // SleighSymbol::encode base: not directly encodable
            SymbolKind::Space(_)
            | SymbolKind::Token(_)
            | SymbolKind::FlowDest(_)
            | SymbolKind::FlowRef(_)
            // Compiler-only kinds are purged before encode (never reached).
            | SymbolKind::Macro(_)
            | SymbolKind::Section(_)
            | SymbolKind::Bitrange(_)
            | SymbolKind::Label(_) => {
                return Err(SlaError::lowlevel(format!(
                    "Symbol {} cannot be encoded to stream directly",
                    name_text(&self.name)
                )));
            }
        }
        Ok(())
    }
}
