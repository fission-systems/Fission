//! SymbolScope, SymbolTable storage and symbol lookup.

use super::*;

// ---------------------------------------------------------------------------
// SymbolScope / SymbolTable
// ---------------------------------------------------------------------------

/// C++ `SymbolScope`: one scope of the symbol table.  The C++
/// `SymbolTree` (`set<SleighSymbol*,SymbolCompare>` ordered by name) is a
/// `BTreeMap<name, symbol id>` — same lexicographic byte order, same
/// reject-on-duplicate insert semantics.
#[derive(Debug, Clone)]
pub struct SymbolScope {
    /// Parent scope id (`None` is the C++ null parent of the root).
    pub(super) parent: Option<u32>,
    /// Name-ordered symbol ids (C++ `SymbolTree`).
    pub(super) tree: BTreeMap<Vec<u8>, u32>,
    /// Scope id (C++ `uintm`).
    pub(super) id: u32,
}

impl SymbolScope {
    /// C++ `SymbolScope(SymbolScope *p,uintm i)` with the parent as an id.
    pub fn new(parent: Option<u32>, id: u32) -> SymbolScope {
        SymbolScope {
            parent,
            tree: BTreeMap::new(),
            id,
        }
    }

    /// C++ `SymbolScope::getParent` (the parent scope id).
    pub fn get_parent(&self) -> Option<u32> {
        self.parent
    }

    /// C++ `SymbolScope::addSymbol`: `set::insert` keeps the existing
    /// entry on a name collision and returns it; the resident symbol id is
    /// returned either way.
    pub fn add_symbol(&mut self, name: Vec<u8>, id: u32) -> u32 {
        *self.tree.entry(name).or_insert(id)
    }

    /// C++ `SymbolScope::findSymbol` (the symbol id, or `None` for the C++
    /// null).
    pub fn find_symbol(&self, nm: &[u8]) -> Option<u32> {
        self.tree.get(nm).copied()
    }

    /// C++ `SymbolScope::getId`.
    pub fn get_id(&self) -> u32 {
        self.id
    }

    /// C++ `SymbolScope::removeSymbol` (by name, which is the tree key).
    pub fn remove_symbol(&mut self, nm: &[u8]) {
        self.tree.remove(nm);
    }

    /// C++ `begin()`/`end()` iteration: symbol ids in `SymbolCompare`
    /// (name) order.
    pub fn symbol_ids(&self) -> impl Iterator<Item = u32> + '_ {
        self.tree.values().copied()
    }

    /// Whether the scope holds no symbols (C++ `tree.empty()`).
    pub fn is_empty(&self) -> bool {
        self.tree.is_empty()
    }
}

/// Owns symbols and scopes, with lookup, compiler transformations and serialization.
#[derive(Debug, Clone, Default)]
pub struct SymbolTable {
    pub(super) symbollist: Vec<Option<SleighSymbol>>,
    pub(super) table: Vec<Option<SymbolScope>>,
    /// Current scope id (C++ `SymbolScope *curscope`, null = `None`).
    pub(super) curscope: Option<u32>,
}

/// C++ `SymbolTable::MAX_TABLES`.
pub(super) const MAX_TABLES: i64 = 0x0010_0000;
/// C++ `SymbolTable::MAX_SYMBOLS`.
pub(super) const MAX_SYMBOLS: i64 = 0x0100_0000;

impl SymbolTable {
    /// C++ `SymbolTable(void)`.
    pub fn new() -> SymbolTable {
        SymbolTable::default()
    }

    /// C++ `SymbolTable::getCurrentScope` (as a scope id).
    pub fn get_current_scope(&self) -> Option<u32> {
        self.curscope
    }

    /// C++ `SymbolTable::getGlobalScope` (`table[0]`; `None` when the
    /// table is empty, where C++ would index out of bounds).
    pub fn get_global_scope(&self) -> Option<&SymbolScope> {
        self.table.first().and_then(|s| s.as_ref())
    }

    /// C++ `SymbolTable::setCurrentScope` (by scope id).
    pub fn set_current_scope(&mut self, scope: Option<u32>) {
        self.curscope = scope;
    }

    /// Access a scope by id.
    pub fn get_scope(&self, id: u32) -> Option<&SymbolScope> {
        self.table.get(id as usize).and_then(|s| s.as_ref())
    }

    /// Number of scope slots (C++ `table.size()`).
    pub fn num_scopes(&self) -> usize {
        self.table.len()
    }

    /// Number of symbol slots (C++ `symbollist.size()`).
    pub fn num_symbols(&self) -> usize {
        self.symbollist.len()
    }

    /// C++ `SymbolTable::addScope`: add new scope off of current scope,
    /// make it current.
    pub fn add_scope(&mut self) {
        // size_t -> uintm scope id as in C++ `SymbolScope(curscope,
        // table.size())`
        let id = self.table.len() as u32;
        let scope = SymbolScope::new(self.curscope, id);
        self.table.push(Some(scope));
        self.curscope = Some(id);
    }

    /// C++ `SymbolTable::popScope`: make parent of current scope current.
    pub fn pop_scope(&mut self) {
        if let Some(cur) = self.curscope {
            self.curscope = self.get_scope(cur).and_then(|s| s.get_parent());
        }
    }

    /// C++ `SymbolTable::skipScope(int4 i)`.
    fn skip_scope(&self, mut i: i32) -> Option<u32> {
        let mut res = self.curscope;
        while i > 0 {
            let scope = self.get_scope(res?)?;
            match scope.get_parent() {
                None => return res,
                Some(p) => res = Some(p),
            }
            i -= 1;
        }
        res
    }

    /// C++ `SymbolTable::addGlobalSymbol`.  Returns the assigned symbol id.
    pub fn add_global_symbol(&mut self, mut sym: SleighSymbol) -> SlaResult<u32> {
        // size_t -> uintm symbol id as in C++ `a->id = symbollist.size()`
        let id = self.symbollist.len() as u32;
        sym.id = id;
        let scope = self
            .table
            .first_mut()
            .and_then(|s| s.as_mut())
            .ok_or_else(|| SlaError::sleigh("symbol table has no global scope"))?;
        sym.scopeid = scope.get_id();
        let name = sym.name.clone();
        // C++ pushes onto symbollist before the duplicate check throws
        self.symbollist.push(Some(sym));
        let res = scope.add_symbol(name, id);
        if res != id {
            return Err(SlaError::sleigh(format!(
                "Duplicate symbol name '{}'",
                name_text(self.symbol(id)?.get_name())
            )));
        }
        Ok(id)
    }

    /// C++ `SymbolTable::addSymbol` (into the current scope).  Returns the
    /// assigned symbol id.
    pub fn add_symbol(&mut self, mut sym: SleighSymbol) -> SlaResult<u32> {
        // size_t -> uintm symbol id as in C++
        let id = self.symbollist.len() as u32;
        sym.id = id;
        let curid = self
            .curscope
            .ok_or_else(|| SlaError::sleigh("symbol table has no current scope"))?;
        sym.scopeid = curid;
        let name = sym.name.clone();
        // C++ pushes onto symbollist before the duplicate check throws
        self.symbollist.push(Some(sym));
        let scope = self
            .table
            .get_mut(curid as usize)
            .and_then(|s| s.as_mut())
            .ok_or_else(|| SlaError::sleigh("current scope is undefined"))?;
        let res = scope.add_symbol(name, id);
        if res != id {
            return Err(SlaError::sleigh(format!(
                "Duplicate symbol name: {}",
                name_text(self.symbol(id)?.get_name())
            )));
        }
        Ok(id)
    }

    /// C++ `SymbolTable::findSymbolInternal`.
    fn find_symbol_internal(&self, scope: Option<u32>, nm: &[u8]) -> Option<&SleighSymbol> {
        let mut scope = scope;
        while let Some(sid) = scope {
            let sc = self.get_scope(sid)?;
            if let Some(symid) = sc.find_symbol(nm) {
                return self.symbollist.get(symid as usize).and_then(|s| s.as_ref());
            }
            scope = sc.get_parent(); // Try higher scope
        }
        None
    }

    /// C++ `SymbolTable::findSymbol(const string&)` (current scope chain).
    pub fn find_symbol(&self, nm: &[u8]) -> Option<&SleighSymbol> {
        self.find_symbol_internal(self.curscope, nm)
    }

    /// C++ `SymbolTable::findSymbol(const string&,int4 skip)`.
    pub fn find_symbol_skip(&self, nm: &[u8], skip: i32) -> Option<&SleighSymbol> {
        self.find_symbol_internal(self.skip_scope(skip), nm)
    }

    /// C++ `SymbolTable::findGlobalSymbol`.
    pub fn find_global_symbol(&self, nm: &[u8]) -> Option<&SleighSymbol> {
        self.find_symbol_internal(Some(0), nm)
    }

    /// C++ `SymbolTable::findSymbol(uintm id)` — `symbollist[id]`, indexed
    /// unchecked in C++ (UB out of range); `None` here for both an
    /// out-of-range id and an undecoded slot.
    pub fn find_symbol_by_id(&self, id: u32) -> Option<&SleighSymbol> {
        self.symbollist.get(id as usize).and_then(|s| s.as_ref())
    }

    /// Look up a symbol id for mutation. Returns `None` for an out-of-range id
    /// or an empty slot.
    pub fn find_symbol_by_id_mut(&mut self, id: u32) -> Option<&mut SleighSymbol> {
        self.symbollist
            .get_mut(id as usize)
            .and_then(|s| s.as_mut())
    }

    /// `findSymbol(id)` at sites where C++ dereferences the result
    /// immediately (an error instead of UB).
    #[inline]
    pub(super) fn symbol(&self, id: u32) -> SlaResult<&SleighSymbol> {
        self.find_symbol_by_id(id).ok_or_else(|| {
            SlaError::sleigh(format!(
                "symbol id {id} is undefined (C++ dereferences unchecked)"
            ))
        })
    }

    /// Resolve a symbol id that C++ blind-casts to `VarnodeSymbol*`.
    pub(super) fn varnode_symbol(&self, id: u32) -> SlaResult<&VarnodeSymbol> {
        match &self.symbol(id)?.kind {
            SymbolKind::Varnode(v) => Ok(v),
            _ => Err(SlaError::sleigh(format!(
                "symbol id {id} is not a varnode symbol (C++ casts unchecked)"
            ))),
        }
    }

    /// Resolve a symbol id that C++ blind-casts to `OperandSymbol*`.
    pub(super) fn operand_symbol(&self, id: u32) -> SlaResult<&OperandSymbol> {
        match &self.symbol(id)?.kind {
            SymbolKind::Operand(v) => Ok(v),
            _ => Err(SlaError::sleigh(format!(
                "symbol id {id} is not an operand symbol (C++ casts unchecked)"
            ))),
        }
    }

    /// Resolve a symbol id that C++ blind-casts to `SubtableSymbol*`.
    #[inline]
    pub(super) fn subtable_symbol(&self, id: u32) -> SlaResult<&SubtableSymbol> {
        match &self.symbol(id)?.kind {
            SymbolKind::Subtable(v) => Ok(v),
            _ => Err(SlaError::sleigh(format!(
                "symbol id {id} is not a subtable symbol (C++ casts unchecked)"
            ))),
        }
    }

    /// Look up a [`Constructor`] by reference (C++ navigates
    /// `SubtableSymbol*`/`Constructor*` pointers).
    #[inline]
    pub fn get_constructor(&self, ctref: ConstructorRef) -> SlaResult<&Constructor> {
        self.subtable_symbol(ctref.table_id)?
            .get_constructor(ctref.ct_id)
    }

    /// C++ `OperandValue::isConstructorRelative` (slghpatexpress.cc:800):
    /// `ct->getOperand(index)->getOffsetBase() == -1`, resolved through
    /// this table (see the module docs of [`crate::sleigh::slghpatexpress`]).
    pub fn operand_value_is_constructor_relative(&self, ov: &OperandValue) -> SlaResult<bool> {
        let ct = self.get_constructor(ConstructorRef {
            table_id: ov.table_id(),
            ct_id: ov.ct_id(),
        })?;
        let sym = self.operand_symbol(ct.get_operand(ov.index())?)?;
        Ok(sym.get_offset_base() == -1)
    }

    /// C++ `OperandValue::getName` (slghpatexpress.cc:807):
    /// `ct->getOperand(index)->getName()`, resolved through this table.
    pub fn operand_value_name(&self, ov: &OperandValue) -> SlaResult<&[u8]> {
        let ct = self.get_constructor(ConstructorRef {
            table_id: ov.table_id(),
            ct_id: ov.ct_id(),
        })?;
        let opid = ct.get_operand(ov.index())?;
        Ok(self.symbol(opid)?.get_name())
    }

    /// C++ `SpecificSymbol::getVarnode()` (slghsymbol.cc): build the
    /// `VarnodeTpl` for a symbol used directly in a p-code expression.  Driven
    /// through the symbol table because `OperandSymbol::getVarnode` recurses
    /// into its defining triple symbol.
    pub fn get_varnode(&self, id: u32) -> SlaResult<VarnodeTpl> {
        let sym = self.symbol(id)?;
        match &sym.kind {
            SymbolKind::Epsilon(e) => {
                let cs = e
                    .const_space
                    .clone()
                    .ok_or_else(|| SlaError::sleigh("epsilon symbol has no constant space"))?;
                Ok(VarnodeTpl::new(
                    ConstTpl::new_space(cs),
                    ConstTpl::new_real(ConstType::Real, 0),
                    ConstTpl::new_real(ConstType::Real, 0),
                ))
            }
            SymbolKind::Varnode(v) => {
                let spc = v
                    .fix
                    .space
                    .clone()
                    .ok_or_else(|| SlaError::sleigh("varnode symbol has no space"))?;
                Ok(VarnodeTpl::new(
                    ConstTpl::new_space(spc),
                    ConstTpl::new_real(ConstType::Real, v.fix.offset),
                    ConstTpl::new_real(ConstType::Real, u64::from(v.fix.size)),
                ))
            }
            SymbolKind::Start(s) => self.jump_varnode(s.const_space.as_ref(), ConstType::JStart),
            SymbolKind::End(s) => self.jump_varnode(s.const_space.as_ref(), ConstType::JNext),
            SymbolKind::Next2(s) => self.jump_varnode(s.const_space.as_ref(), ConstType::JNext2),
            SymbolKind::FlowDest(s) => {
                self.jump_varnode(s.const_space.as_ref(), ConstType::JFlowdest)
            }
            SymbolKind::FlowRef(s) => {
                self.jump_varnode(s.const_space.as_ref(), ConstType::JFlowref)
            }
            SymbolKind::Operand(op) => {
                if op.defexp.is_some() {
                    // Definite constant handle.
                    return Ok(VarnodeTpl::new_from_handle(op.hand, true));
                }
                match op.triple {
                    Some(tid) => {
                        let tsym = self.symbol(tid)?;
                        if is_specific_symbol(&tsym.kind) {
                            self.get_varnode(tid)
                        } else if matches!(tsym.get_type(), SymbolType::ValueMap | SymbolType::Name)
                        {
                            Ok(VarnodeTpl::new_from_handle(op.hand, true)) // Zero-size symbols
                        } else {
                            Ok(VarnodeTpl::new_from_handle(op.hand, false)) // Possible dynamic handle
                        }
                    }
                    None => Ok(VarnodeTpl::new_from_handle(op.hand, false)),
                }
            }
            _ => Err(SlaError::sleigh(format!(
                "symbol id {id} has no varnode (not a SpecificSymbol in C++)"
            ))),
        }
    }

    /// C++ `dynamic_cast<SpecificSymbol *>` predicate over a symbol kind.
    fn jump_varnode(
        &self,
        const_space: Option<&Rc<AddrSpace>>,
        jtype: ConstType,
    ) -> SlaResult<VarnodeTpl> {
        let cs = const_space
            .cloned()
            .ok_or_else(|| SlaError::sleigh("jump symbol has no constant space"))?;
        Ok(VarnodeTpl::new(
            ConstTpl::new_space(cs),
            ConstTpl::new_type(jtype),
            ConstTpl::new_real(ConstType::Real, 0),
        ))
    }
}
