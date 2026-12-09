//! SymbolTable encoding and decoding, and the resolvers used while decoding.

use super::*;

impl SymbolTable {
    /// C++ `SymbolTable::encode`.
    pub fn encode(
        &self,
        encoder: &mut dyn OpcodeEncoder,
        templates: &[ConstructTpl],
    ) -> SlaResult<()> {
        encoder.open_element(&sla::ELEM_SYMBOL_TABLE);
        // size_t -> intb counts as in C++ writeSignedInteger(..., size())
        encoder.write_signed_integer(&sla::ATTRIB_SCOPESIZE, self.table.len() as i64);
        encoder.write_signed_integer(&sla::ATTRIB_SYMBOLSIZE, self.symbollist.len() as i64);
        for scope in &self.table {
            // C++ dereferences table[i] unconditionally (null after a
            // purge would be UB)
            let scope = scope
                .as_ref()
                .ok_or_else(|| SlaError::sleigh("undefined scope (C++ dereferences unchecked)"))?;
            encoder.open_element(&sla::ELEM_SCOPE);
            encoder.write_unsigned_integer(&sla::ATTRIB_ID, u64::from(scope.get_id()));
            let parent = match scope.get_parent() {
                None => 0,
                Some(p) => u64::from(p),
            };
            encoder.write_unsigned_integer(&sla::ATTRIB_PARENT, parent);
            encoder.close_element(&sla::ELEM_SCOPE);
        }
        // First save the headers
        for sym in &self.symbollist {
            let sym = sym
                .as_ref()
                .ok_or_else(|| SlaError::sleigh("undefined symbol (C++ dereferences unchecked)"))?;
            sym.encode_header(encoder);
        }
        // Now save the content of each symbol (must save IN ORDER)
        for sym in &self.symbollist {
            let sym = sym.as_ref().expect("checked in header loop");
            sym.encode(encoder, templates)?;
        }
        encoder.close_element(&sla::ELEM_SYMBOL_TABLE);
        Ok(())
    }

    /// C++ `SymbolTable::decode`: scopes, then the two-pass symbol restore
    /// (headers, then contents in stream order).
    pub fn decode(
        &mut self,
        decoder: &mut dyn OpcodeDecoder,
        trans: &mut dyn SleighBaseTrans,
    ) -> SlaResult<()> {
        let el = decoder.open_element_id(&sla::ELEM_SYMBOL_TABLE)?;
        let table_size = decoder.read_signed_integer_id(&sla::ATTRIB_SCOPESIZE)?;
        let symbol_size = decoder.read_signed_integer_id(&sla::ATTRIB_SYMBOLSIZE)?;
        if table_size < 0 || symbol_size < 0 {
            return Err(SlaError::sleigh("Bad symbol table size"));
        }
        if table_size > MAX_TABLES {
            return Err(SlaError::sleigh("Maximum scopes exceeded"));
        }
        if symbol_size > MAX_SYMBOLS {
            return Err(SlaError::sleigh("Maximum symbols exceeded"));
        }
        self.table.resize_with(table_size as usize, || None); // bounded by MAX_TABLES
        self.symbollist.resize_with(symbol_size as usize, || None); // bounded by MAX_SYMBOLS
        for _ in 0..self.table.len() {
            // Decode the scopes
            let subel = decoder.open_element_id(&sla::ELEM_SCOPE)?;
            let id = decoder.read_unsigned_integer_id(&sla::ATTRIB_ID)? as u32; // C++ implicit uintb -> uintm
                                                                                // C++ `id >= table.size()`: uintm vs size_t (id zero-extends)
            if u64::from(id) >= self.table.len() as u64 {
                return Err(SlaError::sleigh(
                    "Bad symbol scope id: exceeds symbol scope table size",
                ));
            }
            let parent = decoder.read_unsigned_integer_id(&sla::ATTRIB_PARENT)? as u32; // C++ implicit uintb -> uintm
            if u64::from(parent) >= self.table.len() as u64 {
                return Err(SlaError::sleigh(
                    "Bad symbol scope parent id: exceeds symbol scope table size",
                ));
            }
            // C++ stores the table[parent] POINTER at this moment: a
            // not-yet-decoded parent slot is captured as null and stays
            // null, replicated via the is_some() check.
            let parscope = if parent == id {
                None
            } else if self.table[parent as usize].is_some() {
                Some(parent)
            } else {
                None
            };
            if self.table[id as usize].is_some() {
                // (C++ message quirk: complains about the parent id)
                return Err(SlaError::sleigh("Bad symbol scope parent id: not unique"));
            }
            self.table[id as usize] = Some(SymbolScope::new(parscope, id));
            decoder.close_element(subel)?;
        }
        // C++ `curscope = table[0]` (empty table would be an OOB read; the
        // null-slot case maps to None)
        self.curscope = match self.table.first() {
            Some(Some(scope)) => Some(scope.get_id()),
            _ => None,
        };
        // Now decode the symbol shells
        for _ in 0..self.symbollist.len() {
            self.decode_symbol_header(decoder)?;
        }
        // Now decode the symbol content
        while decoder.peek_element()? != 0 {
            decoder.open_element()?;
            let id = decoder.read_unsigned_integer_id(&sla::ATTRIB_ID)? as u32; // C++ implicit uintb -> uintm
                                                                                // C++ findSymbol(id)->decode(...): unchecked symbollist[id]
            self.decode_symbol_content(decoder, trans, id)?;
            // Tag closed by the per-kind decode
        }
        decoder.close_element(el)?;
        Ok(())
    }

    /// C++ `SymbolTable::decodeSymbolHeader`: put the shell of a symbol in
    /// the symbol table in order to allow recursion.
    pub fn decode_symbol_header(&mut self, decoder: &mut dyn Decoder) -> SlaResult<()> {
        let el = decoder.peek_element()?;
        let kind = if el == sla::ELEM_USEROP_HEAD {
            SymbolKind::UserOp(UserOpSymbol::default())
        } else if el == sla::ELEM_EPSILON_SYM_HEAD {
            SymbolKind::Epsilon(EpsilonSymbol::default())
        } else if el == sla::ELEM_VALUE_SYM_HEAD {
            SymbolKind::Value(ValueSymbol::default())
        } else if el == sla::ELEM_VALUEMAP_SYM_HEAD {
            SymbolKind::ValueMap(ValueMapSymbol::default())
        } else if el == sla::ELEM_NAME_SYM_HEAD {
            SymbolKind::Name(NameSymbol::default())
        } else if el == sla::ELEM_VARNODE_SYM_HEAD {
            SymbolKind::Varnode(VarnodeSymbol::default())
        } else if el == sla::ELEM_CONTEXT_SYM_HEAD {
            SymbolKind::Context(ContextSymbol::default())
        } else if el == sla::ELEM_VARLIST_SYM_HEAD {
            SymbolKind::VarnodeList(VarnodeListSymbol::default())
        } else if el == sla::ELEM_OPERAND_SYM_HEAD {
            SymbolKind::Operand(OperandSymbol::default())
        } else if el == sla::ELEM_START_SYM_HEAD {
            SymbolKind::Start(StartSymbol::default())
        } else if el == sla::ELEM_END_SYM_HEAD {
            SymbolKind::End(EndSymbol::default())
        } else if el == sla::ELEM_NEXT2_SYM_HEAD {
            SymbolKind::Next2(Next2Symbol::default())
        } else if el == sla::ELEM_SUBTABLE_SYM_HEAD {
            SymbolKind::Subtable(SubtableSymbol::default())
        } else {
            return Err(SlaError::sleigh("Bad symbol xml"));
        };
        let mut sym = SleighSymbol::new(b"", kind);
        sym.decode_header(decoder)?; // Restore basic elements of symbol
                                     // C++ `sym->id >= symbollist.size()`: uintm vs size_t (zero-extends)
        if u64::from(sym.id) >= self.symbollist.len() as u64 {
            return Err(SlaError::sleigh("Bad symbol id: exceeds symbollist size"));
        }
        if self.symbollist[sym.id as usize].is_some() {
            return Err(SlaError::sleigh("Bad symbol id: not unique"));
        }
        // C++ `sym->scopeid >= table.size()`: uintm vs size_t
        if u64::from(sym.scopeid) >= self.table.len() as u64 {
            return Err(SlaError::sleigh("Bad symbol scope id: too large"));
        }
        if self.table[sym.scopeid as usize].is_none() {
            return Err(SlaError::sleigh("Bad symbol scope id: undefined"));
        }
        let id = sym.id;
        let scopeid = sym.scopeid;
        let name = sym.name.clone();
        self.symbollist[id as usize] = Some(sym); // Put the basic symbol in the table
        self.table[scopeid as usize]
            .as_mut()
            .expect("checked above")
            .add_symbol(name, id); // to allow recursion
        Ok(())
    }

    /// The per-kind content decode dispatch (the C++ virtual
    /// `sym->decode(decoder,trans)` call in `SymbolTable::decode`).  The
    /// caller has already opened the content element and read `ATTRIB_ID`.
    fn decode_symbol_content(
        &mut self,
        decoder: &mut dyn OpcodeDecoder,
        trans: &mut dyn SleighBaseTrans,
        id: u32,
    ) -> SlaResult<()> {
        let sym_type = self
            .find_symbol_by_id(id)
            .ok_or_else(|| {
                SlaError::decoder(format!(
                    "symbol content references undefined id {id} (C++ dereferences unchecked)"
                ))
            })?
            .get_type();
        match sym_type {
            SymbolType::UserOp => {
                // C++ UserOpSymbol::decode
                let index = decoder.read_signed_integer_id(&sla::ATTRIB_INDEX)? as u32; // C++ implicit intb -> uint4
                decoder.close_element(sla::ELEM_USEROP.get_id())?;
                if let SymbolKind::UserOp(v) = &mut self.kind_of_mut(id) {
                    v.index = index;
                }
            }
            SymbolType::Epsilon => {
                // C++ EpsilonSymbol::decode
                let cspace = trans.get_constant_space();
                decoder.close_element(sla::ELEM_EPSILON_SYM.get_id())?;
                if let SymbolKind::Epsilon(v) = &mut self.kind_of_mut(id) {
                    v.const_space = Some(cspace);
                }
            }
            SymbolType::Value => {
                // C++ ValueSymbol::decode
                if let SymbolKind::Value(v) = self.kind_of(id) {
                    if v.patval.is_some() {
                        return Err(SlaError::decoder("Already decoded symbol"));
                    }
                }
                let patval = {
                    let resolver = TableResolver {
                        table: self,
                        current: None,
                    };
                    decode_pattern_value(decoder, &resolver)?
                };
                decoder.close_element(sla::ELEM_VALUE_SYM.get_id())?;
                if let SymbolKind::Value(v) = &mut self.kind_of_mut(id) {
                    v.patval = Some(patval);
                }
            }
            SymbolType::ValueMap => {
                // C++ ValueMapSymbol::decode
                if let SymbolKind::ValueMap(v) = self.kind_of(id) {
                    if v.value.patval.is_some() {
                        return Err(SlaError::decoder("Already decoded symbol"));
                    }
                }
                let (patval, valuetable) = {
                    let resolver = TableResolver {
                        table: self,
                        current: None,
                    };
                    let patval = decode_pattern_value(decoder, &resolver)?;
                    let mut valuetable: Vec<i64> = Vec::new();
                    while decoder.peek_element()? != 0 {
                        let subel = decoder.open_element()?;
                        let val = decoder.read_signed_integer_id(&sla::ATTRIB_VAL)?;
                        valuetable.push(val);
                        decoder.close_element(subel)?;
                    }
                    (patval, valuetable)
                };
                decoder.close_element(sla::ELEM_VALUEMAP_SYM.get_id())?;
                if let SymbolKind::ValueMap(v) = &mut self.kind_of_mut(id) {
                    v.value.patval = Some(patval);
                    v.valuetable = valuetable;
                    v.check_table_fill()?;
                }
            }
            SymbolType::Name => {
                // C++ NameSymbol::decode
                if let SymbolKind::Name(v) = self.kind_of(id) {
                    if v.value.patval.is_some() {
                        return Err(SlaError::decoder("Already decoded symbol"));
                    }
                }
                let (patval, nametable) = {
                    let resolver = TableResolver {
                        table: self,
                        current: None,
                    };
                    let patval = decode_pattern_value(decoder, &resolver)?;
                    let mut nametable: Vec<Vec<u8>> = Vec::new();
                    while decoder.peek_element()? != 0 {
                        let subel = decoder.open_element()?;
                        if decoder.get_next_attribute_id()? == sla::ATTRIB_NAME.get_id() {
                            nametable.push(decoder.read_string()?);
                        } else {
                            nametable.push(b"\t".to_vec()); // TAB indicates an illegal index
                        }
                        decoder.close_element(subel)?;
                    }
                    (patval, nametable)
                };
                decoder.close_element(sla::ELEM_NAME_SYM.get_id())?;
                if let SymbolKind::Name(v) = &mut self.kind_of_mut(id) {
                    v.value.patval = Some(patval);
                    v.nametable = nametable;
                    v.check_table_fill()?;
                }
            }
            SymbolType::Varnode => {
                // C++ VarnodeSymbol::decode
                let space = decoder.read_space_id(&sla::ATTRIB_SPACE)?;
                let offset = decoder.read_unsigned_integer_id(&sla::ATTRIB_OFF)?;
                let size = decoder.read_signed_integer_id(&sla::ATTRIB_SIZE)? as u32; // C++ implicit intb -> uint4
                                                                                      // PatternlessSymbol does not need restoring
                decoder.close_element(sla::ELEM_VARNODE_SYM.get_id())?;
                if let SymbolKind::Varnode(v) = &mut self.kind_of_mut(id) {
                    v.fix = VarnodeData {
                        space: Some(space),
                        offset,
                        size,
                    };
                }
            }
            SymbolType::Context => {
                // C++ ContextSymbol::decode (header already filled in)
                let mut flow = false;
                let mut high_missing = true;
                let mut low_missing = true;
                let mut vn: Option<u32> = None;
                let mut low: u32 = 0;
                let mut high: u32 = 0;
                let mut attrib = decoder.get_next_attribute_id()?;
                while attrib != 0 {
                    if attrib == sla::ATTRIB_VARNODE {
                        // C++ (VarnodeSymbol*)trans->findSymbol(id): stored
                        // as the id (uintb -> uintm)
                        vn = Some(decoder.read_unsigned_integer()? as u32);
                    } else if attrib == sla::ATTRIB_LOW {
                        low = decoder.read_signed_integer()? as u32; // C++ implicit intb -> uint4
                        low_missing = false;
                    } else if attrib == sla::ATTRIB_HIGH {
                        high = decoder.read_signed_integer()? as u32; // C++ implicit intb -> uint4
                        high_missing = false;
                    } else if attrib == sla::ATTRIB_FLOW {
                        flow = decoder.read_bool()?;
                    }
                    attrib = decoder.get_next_attribute_id()?;
                }
                if low_missing || high_missing {
                    return Err(SlaError::decoder("Missing high/low attributes"));
                }
                if let SymbolKind::Context(v) = self.kind_of(id) {
                    if v.value.patval.is_some() {
                        return Err(SlaError::decoder("Already decoded symbol"));
                    }
                }
                let patval = {
                    let resolver = TableResolver {
                        table: self,
                        current: None,
                    };
                    decode_pattern_value(decoder, &resolver)?
                };
                decoder.close_element(sla::ELEM_CONTEXT_SYM.get_id())?;
                if let SymbolKind::Context(v) = &mut self.kind_of_mut(id) {
                    v.value.patval = Some(patval);
                    v.vn = vn;
                    v.low = low;
                    v.high = high;
                    v.flow = flow;
                }
            }
            SymbolType::VarnodeList => {
                // C++ VarnodeListSymbol::decode
                if let SymbolKind::VarnodeList(v) = self.kind_of(id) {
                    if v.value.patval.is_some() {
                        return Err(SlaError::decoder("Already decoded symbol"));
                    }
                }
                let (patval, varnode_table) = {
                    let resolver = TableResolver {
                        table: self,
                        current: None,
                    };
                    let patval = decode_pattern_value(decoder, &resolver)?;
                    let mut varnode_table: Vec<Option<u32>> = Vec::new();
                    while decoder.peek_element()? != 0 {
                        let subel = decoder.open_element()?;
                        if subel == sla::ELEM_VAR {
                            // C++ (VarnodeSymbol*)trans->findSymbol(id):
                            // stored as the id (uintb -> uintm)
                            let vnid = decoder.read_unsigned_integer_id(&sla::ATTRIB_ID)? as u32;
                            varnode_table.push(Some(vnid));
                        } else {
                            varnode_table.push(None);
                        }
                        decoder.close_element(subel)?;
                    }
                    (patval, varnode_table)
                };
                decoder.close_element(sla::ELEM_VARLIST_SYM.get_id())?;
                if let SymbolKind::VarnodeList(v) = &mut self.kind_of_mut(id) {
                    v.value.patval = Some(patval);
                    v.varnode_table = varnode_table;
                    v.check_table_fill()?;
                }
            }
            SymbolType::Operand => {
                // C++ OperandSymbol::decode
                if let SymbolKind::Operand(v) = self.kind_of(id) {
                    if v.defexp.is_some() || v.localexp.is_some() {
                        return Err(SlaError::decoder("Already decoded symbol"));
                    }
                }
                let mut reloffset: u32 = 0;
                let mut offsetbase: i32 = 0;
                let mut minimumlength: i32 = 0;
                let mut hand: i32 = 0;
                let mut triple: Option<u32> = None;
                let mut flags: u32 = 0;
                // C++ reads getNextAttributeId at the TOP of the loop body,
                // so the first peeked attribute (ATTRIB_ID, already consumed
                // by SymbolTable::decode) only feeds the loop condition.
                let mut attrib = decoder.get_next_attribute_id()?;
                while attrib != 0 {
                    attrib = decoder.get_next_attribute_id()?;
                    if attrib == sla::ATTRIB_INDEX {
                        hand = decoder.read_signed_integer()? as i32; // C++ implicit intb -> int4
                    } else if attrib == sla::ATTRIB_OFF {
                        reloffset = decoder.read_signed_integer()? as u32; // C++ implicit intb -> uint4
                    } else if attrib == sla::ATTRIB_BASE {
                        offsetbase = decoder.read_signed_integer()? as i32; // C++ implicit intb -> int4
                    } else if attrib == sla::ATTRIB_MINLEN {
                        minimumlength = decoder.read_signed_integer()? as i32; // C++ implicit intb -> int4
                    } else if attrib == sla::ATTRIB_SUBSYM {
                        // C++ (TripleSymbol*)trans->findSymbol(id): stored
                        // as the id (uintb -> uintm)
                        triple = Some(decoder.read_unsigned_integer()? as u32);
                    } else if attrib == sla::ATTRIB_CODE && decoder.read_bool()? {
                        flags |= OperandSymbol::CODE_ADDRESS;
                    }
                }
                let (localexp, defexp) = {
                    let resolver = TableResolver {
                        table: self,
                        current: None,
                    };
                    // C++ (OperandValue*)decodeExpression(...): unchecked
                    // cast (UB on a non-operand expression); an error here
                    let localexp = match PatternExpression::decode_expression(decoder, &resolver)? {
                        PatternExpression::Value(PatternValue::OperandValue(ov)) => ov,
                        _ => {
                            return Err(SlaError::decoder(
                                "Expecting operand expression (C++ casts unchecked)",
                            ))
                        }
                    };
                    let defexp = if decoder.peek_element()? != 0 {
                        Some(PatternExpression::decode_expression(decoder, &resolver)?)
                    } else {
                        None
                    };
                    (localexp, defexp)
                };
                decoder.close_element(sla::ELEM_OPERAND_SYM.get_id())?;
                if let SymbolKind::Operand(v) = &mut self.kind_of_mut(id) {
                    v.reloffset = reloffset;
                    v.offsetbase = offsetbase;
                    v.minimumlength = minimumlength;
                    v.hand = hand;
                    v.localexp = Some(localexp);
                    v.triple = triple;
                    v.defexp = defexp;
                    v.flags = flags;
                }
            }
            SymbolType::Start => {
                // C++ StartSymbol::decode
                let cspace = trans.get_constant_space();
                decoder.close_element(sla::ELEM_START_SYM.get_id())?;
                if let SymbolKind::Start(v) = &mut self.kind_of_mut(id) {
                    v.const_space = Some(cspace);
                }
            }
            SymbolType::End => {
                // C++ EndSymbol::decode
                let cspace = trans.get_constant_space();
                decoder.close_element(sla::ELEM_END_SYM.get_id())?;
                if let SymbolKind::End(v) = &mut self.kind_of_mut(id) {
                    v.const_space = Some(cspace);
                }
            }
            SymbolType::Next2 => {
                // C++ Next2Symbol::decode
                let cspace = trans.get_constant_space();
                decoder.close_element(sla::ELEM_NEXT2_SYM.get_id())?;
                if let SymbolKind::Next2(v) = &mut self.kind_of_mut(id) {
                    v.const_space = Some(cspace);
                }
            }
            SymbolType::Subtable => {
                // C++ SubtableSymbol::decode
                let (construct, decisiontree) = decode_subtable_content(decoder, self, trans, id)?;
                if let SymbolKind::Subtable(v) = &mut self.kind_of_mut(id) {
                    v.construct = construct;
                    v.decisiontree = decisiontree;
                }
            }
            // C++ SleighSymbol::decode base: no content decode for this kind
            _ => {
                return Err(SlaError::lowlevel(format!(
                    "Symbol {} cannot be decoded from stream directly",
                    name_text(self.symbol(id)?.get_name())
                )));
            }
        }
        Ok(())
    }

    /// Immutable kind access during content decode (slot existence was
    /// checked by the dispatch).
    fn kind_of(&self, id: u32) -> &SymbolKind {
        &self.symbollist[id as usize]
            .as_ref()
            .expect("checked by decode_symbol_content")
            .kind
    }

    /// Mutable kind access during content decode.
    fn kind_of_mut(&mut self, id: u32) -> &mut SymbolKind {
        &mut self.symbollist[id as usize]
            .as_mut()
            .expect("checked by decode_symbol_content")
            .kind
    }
}

impl OperandValueResolver for SymbolTable {
    /// C++ `OperandValue::decode` resolution:
    /// `dynamic_cast<SubtableSymbol*>(trans->findSymbol(tabid))
    /// ->getNumConstructors()` — a failed lookup/downcast is UB in C++ and
    /// an error here (per the boundary contract).
    fn num_constructors(&self, table_id: u32) -> SlaResult<i32> {
        Ok(self.subtable_symbol(table_id)?.get_num_constructors())
    }
}

/// The resolver used while `SymbolTable::decode` is in progress: identical
/// to the post-decode [`SymbolTable`] resolver, except that the subtable
/// whose content is currently being decoded reports its live constructor
/// count (in C++ the `construct` vector grows in place during
/// `SubtableSymbol::decode`).
struct TableResolver<'a> {
    table: &'a SymbolTable,
    /// `(subtable symbol id, constructors decoded so far incl. current)`.
    current: Option<(u32, i32)>,
}

impl OperandValueResolver for TableResolver<'_> {
    fn num_constructors(&self, table_id: u32) -> SlaResult<i32> {
        if let Some((cur_id, cur_num)) = self.current {
            if cur_id == table_id {
                return Ok(cur_num);
            }
        }
        self.table.num_constructors(table_id)
    }
}

/// C++ `SubtableSymbol::decode` body: constructors (`addConstructor` then
/// `Constructor::decode`, so the live count includes the current one) and
/// the decision tree.  Runs against `&SymbolTable` so expression decode can
/// validate operand values mid-restore.
fn decode_subtable_content(
    decoder: &mut dyn OpcodeDecoder,
    table: &SymbolTable,
    trans: &mut dyn SleighBaseTrans,
    self_id: u32,
) -> SlaResult<(Vec<Constructor>, Option<DecisionNode>)> {
    // C++ reads ATTRIB_NUMCT only to reserve()
    let _numct = decoder.read_signed_integer_id(&sla::ATTRIB_NUMCT)? as i32; // C++ implicit intb -> int4
    let mut construct: Vec<Constructor> = Vec::new();
    let mut decisiontree: Option<DecisionNode> = None;
    let mut subel = decoder.peek_element()?;
    while subel != 0 {
        if subel == sla::ELEM_CONSTRUCTOR {
            // C++ addConstructor(ct) BEFORE ct->decode: the table's live
            // count during this constructor's decode includes it.
            let ct_index = construct.len();
            let resolver = TableResolver {
                table,
                // usize -> i32 count: bounded by MAX_SYMBOLS-scale tables
                current: Some((self_id, ct_index as i32 + 1)),
            };
            let mut ct = Constructor::decode(decoder, &resolver, trans)?;
            ct.set_id(ct_index as u32); // C++ setId(construct.size())
            construct.push(ct);
        } else if subel == sla::ELEM_DECISION {
            // size_t -> int4 live count as C++ getNumConstructors()
            let tree = DecisionNode::decode(decoder, construct.len() as i32)?;
            decisiontree = Some(tree);
        }
        subel = decoder.peek_element()?;
    }
    decoder.close_element(sla::ELEM_SUBTABLE_SYM.get_id())?;
    Ok((construct, decisiontree))
}
