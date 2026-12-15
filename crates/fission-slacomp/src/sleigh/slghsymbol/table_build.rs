//! SymbolTable compiler-side transformations: pattern building, decision trees, replace, purge and renumber.

use super::*;

impl SymbolTable {
    /// C++ `SleighCompile::checkSymbols(SymbolScope *scope)` (slgh_compile.cc:2334):
    /// walk the scope's label symbols, reporting any placed-but-unused or
    /// referenced-but-never-placed.  Returns the (possibly empty) error string.
    pub fn check_symbols(&self, scope_id: u32) -> String {
        let mut msg = String::new();
        let scope = match self.get_scope(scope_id) {
            Some(s) => s,
            None => return msg,
        };
        for symid in scope.symbol_ids() {
            let sym = match self.find_symbol_by_id(symid) {
                Some(s) => s,
                None => continue,
            };
            let lab = match sym.as_label() {
                Some(l) => l,
                None => continue, // not a label symbol
            };
            if lab.get_ref_count() == 0 {
                msg.push_str(&format!(
                    "   Label <{}> was placed but not used\n",
                    name_text(sym.get_name())
                ));
            } else if !lab.is_placed() {
                msg.push_str(&format!(
                    "   Label <{}> was referenced but never placed\n",
                    name_text(sym.get_name())
                ));
            }
        }
        msg
    }

    /// C++ `Constructor::markSubtableOperands(vector<int4> &check)`
    /// (slghsymbol.cc:1577): one entry per operand — 0 if the operand's
    /// defining symbol is a subtable, else 2.  Driven through the symbol table
    /// since operands store ids.
    pub fn mark_subtable_operands(&self, operand_ids: &[u32]) -> Vec<i32> {
        let mut check = vec![2i32; operand_ids.len()];
        for (i, &opid) in operand_ids.iter().enumerate() {
            let is_subtable = self
                .find_symbol_by_id(opid)
                .and_then(|s| match &s.kind {
                    SymbolKind::Operand(op) => op.get_defining_symbol(),
                    _ => None,
                })
                .and_then(|defid| self.find_symbol_by_id(defid))
                .map(|d| d.get_type() == SymbolType::Subtable)
                .unwrap_or(false);
            check[i] = if is_subtable { 0 } else { 2 };
        }
        check
    }

    // -----------------------------------------------------------------
    // Build side (ws4a): constructor / subtable / decision-tree build
    // -----------------------------------------------------------------

    /// Mutable `SubtableSymbol` by id (build side; C++ casts unchecked).
    fn subtable_symbol_mut(&mut self, id: u32) -> SlaResult<&mut SubtableSymbol> {
        let sym = self
            .symbollist
            .get_mut(id as usize)
            .and_then(|s| s.as_mut())
            .ok_or_else(|| SlaError::sleigh(format!("symbol id {id} is undefined")))?;
        match &mut sym.kind {
            SymbolKind::Subtable(v) => Ok(v),
            _ => Err(SlaError::sleigh(format!(
                "symbol id {id} is not a subtable symbol (C++ casts unchecked)"
            ))),
        }
    }

    /// Mutable `OperandSymbol` by id (build side; C++ casts unchecked).
    pub(super) fn operand_symbol_mut(&mut self, id: u32) -> SlaResult<&mut OperandSymbol> {
        let sym = self
            .symbollist
            .get_mut(id as usize)
            .and_then(|s| s.as_mut())
            .ok_or_else(|| SlaError::sleigh(format!("symbol id {id} is undefined")))?;
        match &mut sym.kind {
            SymbolKind::Operand(v) => Ok(v),
            _ => Err(SlaError::sleigh(format!(
                "symbol id {id} is not an operand symbol (C++ casts unchecked)"
            ))),
        }
    }

    /// C++ `SubtableSymbol::buildPattern(ostream &s)` driven from the symbol
    /// table.  Builds each constructor's pattern, folds the subtable pattern
    /// as the common subpattern, sets `beingbuilt`/`errors`.  Errors are
    /// accumulated into `errs` (the C++ `ostream &s`) rather than thrown so a
    /// faulty constructor does not abort the whole table — exactly as C++.
    pub fn build_subtable_pattern(
        &mut self,
        table_id: u32,
        arena: &EquationArena,
        errs: &mut Vec<String>,
    ) -> SlaResult<()> {
        // Already built?
        if self.subtable_symbol(table_id)?.pattern.is_some() {
            return Ok(());
        }
        {
            let sub = self.subtable_symbol_mut(table_id)?;
            sub.errors = false;
            sub.beingbuilt = true;
            // C++ sets `pattern = new TokenPattern()` then overwrites it.
            sub.pattern = Some(TokenPattern::new_true());
        }
        let numct = self.subtable_symbol(table_id)?.construct.len();
        if numct == 0 {
            errs.push(format!(
                "Error: There are no constructors in table: {}",
                name_text(self.symbol(table_id)?.get_name())
            ));
            self.subtable_symbol_mut(table_id)?.errors = true;
            return Ok(());
        }
        // First constructor seeds the pattern.
        match self.build_constructor_pattern(table_id, 0, arena, errs) {
            Ok(()) => {}
            Err(e) => {
                let info = self.constructor_info(table_id, 0)?;
                errs.push(format!("Error: {}: for {}", e.explain(), info));
                self.subtable_symbol_mut(table_id)?.errors = true;
            }
        }
        let mut acc = self.subtable_symbol(table_id)?.construct[0]
            .pattern
            .clone()
            .unwrap_or_else(TokenPattern::new_true);
        for i in 1..numct {
            match self.build_constructor_pattern(table_id, i as u32, arena, errs) {
                Ok(()) => {}
                Err(e) => {
                    let info = self.constructor_info(table_id, i as u32)?;
                    errs.push(format!("Error: {}: for {}", e.explain(), info));
                    self.subtable_symbol_mut(table_id)?.errors = true;
                }
            }
            acc = self.subtable_symbol(table_id)?.construct[i]
                .pattern
                .as_ref()
                .unwrap_or(&TokenPattern::new_true())
                .common_sub_pattern(&acc)?;
        }
        let sub = self.subtable_symbol_mut(table_id)?;
        sub.pattern = Some(acc);
        sub.beingbuilt = false;
        Ok(())
    }

    /// C++ `Constructor::printInfo` text without the double-borrow (reads
    /// the parent name + lineno).
    fn constructor_info(&self, table_id: u32, ct_id: u32) -> SlaResult<String> {
        let ct = self.subtable_symbol(table_id)?.get_constructor(ct_id)?;
        let lineno = ct.get_lineno();
        Ok(format!(
            "table \"{}\" constructor starting at line {}",
            name_text(self.symbol(table_id)?.get_name()),
            lineno
        ))
    }

    /// C++ `Constructor::buildPattern(ostream &s)` driven from the symbol
    /// table.  Generates a [`TokenPattern`] per operand, runs the
    /// constructor's pattern equation, resolves operand offsets, validates
    /// context, and orders the operands.
    fn build_constructor_pattern(
        &mut self,
        table_id: u32,
        ct_id: u32,
        arena: &EquationArena,
        errs: &mut Vec<String>,
    ) -> SlaResult<()> {
        // Already built?
        if self
            .subtable_symbol(table_id)?
            .get_constructor(ct_id)?
            .pattern
            .is_some()
        {
            return Ok(());
        }
        let operand_ids: Vec<u32> = self
            .subtable_symbol(table_id)?
            .get_constructor(ct_id)?
            .operands
            .clone();
        let mut oppattern: Vec<TokenPattern> = Vec::with_capacity(operand_ids.len());
        let mut recursion = false;

        for &opid in &operand_ids {
            let operand = self.operand_symbol(opid)?;
            let sympat: TokenPattern = if let Some(tripid) = operand.get_defining_symbol() {
                let is_subtable = self.symbol(tripid)?.get_type() == SymbolType::Subtable;
                if is_subtable {
                    if self.subtable_symbol(tripid)?.is_being_built() {
                        // Detected recursion
                        if recursion {
                            return Err(SlaError::sleigh("Illegal recursion"));
                        }
                        recursion = true;
                        TokenPattern::new_true()
                    } else {
                        self.build_subtable_pattern(tripid, arena, errs)?;
                        self.subtable_symbol(tripid)?
                            .get_pattern()
                            .cloned()
                            .unwrap_or_else(TokenPattern::new_true)
                    }
                } else {
                    let patexp = self.symbol(tripid)?.get_pattern_expression()?;
                    match patexp {
                        Some(pe) => pe.gen_min_pattern(&oppattern),
                        None => TokenPattern::new_true(),
                    }
                }
            } else if let Some(pe) = operand.get_defining_expression() {
                pe.gen_min_pattern(&oppattern)
            } else {
                let nm = name_text(self.symbol(opid)?.get_name()).to_string();
                return Err(SlaError::sleigh(format!("{nm}: operand is undefined")));
            };

            let min_len = sympat.get_minimum_length();
            let var_len = sympat.get_left_ellipsis() || sympat.get_right_ellipsis();
            {
                let op = self.operand_symbol_mut(opid)?;
                op.set_minimum_length(min_len);
                if var_len {
                    op.set_variable_length();
                }
            }
            oppattern.push(sympat);
        }

        let pateq = self
            .subtable_symbol(table_id)?
            .get_constructor(ct_id)?
            .get_pattern_equation()
            .ok_or_else(|| SlaError::sleigh("Missing equation"))?;

        // Build the entire pattern
        let mut pattern = arena.gen_pattern(pateq, &oppattern)?;
        if pattern.always_false() {
            return Err(SlaError::sleigh("Impossible pattern"));
        }
        if recursion {
            pattern.set_right_ellipsis(true);
        }
        let minimumlength = pattern.get_minimum_length();
        {
            let ct = self.subtable_symbol_mut(table_id)?.construct_mut(ct_id)?;
            ct.pattern = Some(pattern);
            ct.minimumlength = minimumlength;
        }

        // Resolve offsets of the operands.
        let mut resolve = OperandResolve::new();
        {
            let mut sink = ConstructorOperandSink {
                table: self,
                operand_ids: &operand_ids,
            };
            if !arena.resolve_operand_left(pateq, &mut resolve, &oppattern, &mut sink)? {
                return Err(SlaError::sleigh("Unable to resolve operand offsets"));
            }
        }

        // Unravel relative offsets to absolute (if possible).
        for &opid in &operand_ids {
            let (irrel, mut base, mut offset) = {
                let op = self.operand_symbol(opid)?;
                (
                    op.is_offset_irrelevant(),
                    op.get_offset_base(),
                    op.get_relative_offset() as i32,
                )
            };
            if irrel {
                self.operand_symbol_mut(opid)?.set_offset(-1, 0);
                continue;
            }
            while base >= 0 {
                let baseid = operand_ids[base as usize];
                let bop = self.operand_symbol(baseid)?;
                if bop.is_variable_length() {
                    break; // Cannot resolve to absolute
                }
                let bbase = bop.get_offset_base();
                offset += bop.get_minimum_length();
                offset += bop.get_relative_offset() as i32;
                base = bbase;
                if base < 0 {
                    self.operand_symbol_mut(opid)?
                        .set_offset(base, offset as u32);
                }
            }
        }

        // Make sure context expressions are valid.
        let context = &self
            .subtable_symbol(table_id)?
            .get_constructor(ct_id)?
            .context;
        for change in context {
            change.validate(self)?;
        }

        // Order the operands based on offset dependency.
        self.order_operands(table_id, ct_id, arena)?;
        Ok(())
    }

    /// C++ `Constructor::orderOperands` driven from the symbol table.
    fn order_operands(
        &mut self,
        table_id: u32,
        ct_id: u32,
        arena: &EquationArena,
    ) -> SlaResult<()> {
        let operand_ids: Vec<u32> = self
            .subtable_symbol(table_id)?
            .get_constructor(ct_id)?
            .operands
            .clone();
        let n = operand_ids.len();
        let pateq = self
            .subtable_symbol(table_id)?
            .get_constructor(ct_id)?
            .get_pattern_equation()
            .ok_or_else(|| SlaError::sleigh("Missing equation"))?;

        // operandOrder fills patternorder with the operand indices
        let mut patternorder: Vec<i32> = Vec::new();
        {
            let mut seen = vec![false; n];
            arena.operand_order(pateq, &mut patternorder, &mut seen);
            // Marking mirrors C++ setMark during operandOrder; reflect it.
            for (i, &s) in seen.iter().enumerate() {
                if s {
                    self.operand_symbol_mut(operand_ids[i])?.set_mark();
                }
            }
        }
        // Make sure patternorder contains all operands (mark the rest).
        for i in 0..n {
            if !self.operand_symbol(operand_ids[i])?.is_marked() {
                patternorder.push(i as i32);
                self.operand_symbol_mut(operand_ids[i])?.set_mark();
            }
        }

        // Build the new operand order honoring offset dependencies.
        let mut neworder: Vec<i32> = Vec::new();
        loop {
            let lastsize = neworder.len();
            for &idx in &patternorder {
                let op = self.operand_symbol(operand_ids[idx as usize])?;
                if !op.is_marked() {
                    continue; // already in neworder
                }
                if op.is_offset_irrelevant() {
                    continue; // expression operands come last
                }
                let base = op.get_offset_base();
                let base_marked =
                    base != -1 && self.operand_symbol(operand_ids[base as usize])?.is_marked();
                if base == -1 || !base_marked {
                    neworder.push(idx);
                    self.operand_symbol_mut(operand_ids[idx as usize])?
                        .clear_mark();
                }
            }
            if neworder.len() == lastsize {
                break;
            }
        }
        // Tack on expression operands.
        for &idx in &patternorder {
            if self
                .operand_symbol(operand_ids[idx as usize])?
                .is_offset_irrelevant()
            {
                neworder.push(idx);
                self.operand_symbol_mut(operand_ids[idx as usize])?
                    .clear_mark();
            }
        }

        if neworder.len() != n {
            return Err(SlaError::sleigh(
                "Circular offset dependency between operands",
            ));
        }

        // Fix up operand indices.
        for (i, &idx) in neworder.iter().enumerate() {
            let op = self.operand_symbol_mut(operand_ids[idx as usize])?;
            op.set_hand(i as i32);
            op.change_local_index(i as i32);
        }
        // handmap: original operand index -> new hand index
        let mut handmap: Vec<i32> = Vec::with_capacity(n);
        for &opid in &operand_ids {
            handmap.push(self.operand_symbol(opid)?.get_index());
        }
        // Fix up offsetbase through the handmap.
        for &idx in &neworder {
            let opid = operand_ids[idx as usize];
            let base = self.operand_symbol(opid)?.get_offset_base();
            if base == -1 {
                continue;
            }
            let newbase = handmap[base as usize];
            self.operand_symbol_mut(opid)?.set_offset_base(newbase);
        }

        // Reorder the constructor's operand id vector + fix printpiece refs.
        let new_operand_ids: Vec<u32> = neworder
            .iter()
            .map(|&idx| operand_ids[idx as usize])
            .collect();
        // Remap operand-value indices embedded in each operand's defining
        // expression (`op << 8 | op` etc.) through the handmap (C++ shares the
        // operand `localexp` pointers; the kuna port clones them).  Done before
        // re-borrowing the constructor below.
        for &opid in &operand_ids {
            self.operand_symbol_mut(opid)?
                .remap_defexp_operand_index(&handmap);
        }
        let ct = self.subtable_symbol_mut(table_id)?.construct_mut(ct_id)?;
        // Fix up printpiece operand refs through the handmap.
        for piece in ct.printpiece.iter_mut() {
            if piece.first() == Some(&b'\n') {
                let index = i32::from(piece[1]) - i32::from(b'A');
                let newindex = handmap[index as usize];
                piece[1] = (i32::from(b'A') + newindex) as u8;
            }
        }
        ct.operands = new_operand_ids;
        // Remap operand-value indices embedded in the constructor's ContextOps
        // through the handmap (C++ shares the operand's localexp pointer; the
        // kuna port clones it into the ContextOp, so it must be remapped here).
        for cc in ct.context.iter_mut() {
            if let ContextChange::Op(op) = cc {
                op.remap_operand_index(&handmap);
            }
        }
        ct.handmap = handmap;
        Ok(())
    }

    /// C++ `SubtableSymbol::buildDecisionTree(DecisionProperties &props)`
    /// driven from the symbol table.
    pub fn build_decision_tree(
        &mut self,
        table_id: u32,
        props: &mut DecisionProperties,
    ) -> SlaResult<()> {
        let table = self.subtable_symbol(table_id)?;
        if table.pattern.is_none() {
            return Ok(());
        }
        let mut tree = DecisionNode::default();
        for (i, constructor) in table.construct.iter().enumerate() {
            let pat = match constructor.get_pattern() {
                Some(tp) => tp.get_pattern(),
                None => continue,
            };
            let ndisjoint = pat.num_disjoint();
            if ndisjoint == 0 {
                let dp = expect_disjoint(pat)?;
                tree.add_constructor_pair(dp, i as u32);
            } else {
                for j in 0..ndisjoint {
                    let dp = pat.get_disjoint(j).ok_or_else(|| {
                        SlaError::sleigh("decision tree: missing disjoint pattern")
                    })?;
                    tree.add_constructor_pair(dp, i as u32);
                }
            }
        }
        tree.split(props);
        self.subtable_symbol_mut(table_id)?.decisiontree = Some(tree);
        Ok(())
    }

    /// C++ `SymbolTable::replaceSymbol(SleighSymbol *a, SleighSymbol *b)`
    /// (slghsymbol.cc:123).  Replace the symbol named like `b` (assumed equal
    /// to the existing symbol `a`'s name) in place, preserving `a`'s id and
    /// scopeid.  Used by the `attach*` directives to swap a `ValueSymbol` for
    /// a `ValueMapSymbol`/`NameSymbol`/`VarnodeListSymbol`.
    pub fn replace_symbol(&mut self, a_id: u32, mut b: SleighSymbol) -> SlaResult<()> {
        let (name, scopeid) = {
            let a = self.symbol(a_id)?;
            (a.name.clone(), a.scopeid)
        };
        if let Some(scope) = self
            .table
            .get_mut(scopeid as usize)
            .and_then(|s| s.as_mut())
        {
            b.id = a_id;
            b.scopeid = scopeid;
            scope.tree.insert(name, a_id);
        }
        self.symbollist[a_id as usize] = Some(b);
        Ok(())
    }

    /// Remove transient global symbols, non-operand locals, and unused subtables.
    /// Macros and unused subtables also lose their operand locals, then symbol
    /// and scope ids are compacted (`SymbolTable::purge`, slghsymbol.cc:281).
    pub fn purge(&mut self) {
        for i in 0..self.symbollist.len() {
            let Some(symbol) = self.symbollist[i].as_ref() else {
                continue;
            };
            let remove = if symbol.scopeid != 0 {
                symbol.get_type() != SymbolType::Operand
            } else {
                match &symbol.kind {
                    SymbolKind::Space(_)
                    | SymbolKind::Token(_)
                    | SymbolKind::Epsilon(_)
                    | SymbolKind::Section(_)
                    | SymbolKind::Bitrange(_)
                    | SymbolKind::Macro(_) => true,
                    SymbolKind::Subtable(table) => table.get_pattern().is_none(),
                    _ => false,
                }
            };
            if !remove {
                continue;
            }
            let symbol = self.remove_symbol(i as u32).expect("symbol exists");
            if symbol.scopeid == 0 {
                match &symbol.kind {
                    SymbolKind::Macro(macro_symbol) => {
                        for &id in macro_symbol.operand_ids() {
                            let _ = self.remove_symbol(id);
                        }
                    }
                    SymbolKind::Subtable(table) => {
                        for constructor in &table.construct {
                            for &id in constructor.get_operands() {
                                let _ = self.remove_symbol(id);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        // Remove any empty scopes (except the global scope 0).
        for i in 1..self.table.len() {
            let empty = self.table[i]
                .as_ref()
                .map(|s| s.is_empty())
                .unwrap_or(false);
            if empty {
                self.table[i] = None;
            }
        }
        self.renumber();
    }

    fn remove_symbol(&mut self, id: u32) -> Option<SleighSymbol> {
        let symbol = self.symbollist.get_mut(id as usize)?.take()?;
        if let Some(scope) = self
            .table
            .get_mut(symbol.scopeid as usize)
            .and_then(|s| s.as_mut())
        {
            scope.remove_symbol(&symbol.name);
        }
        Some(symbol)
    }

    /// Compact symbol and scope ids, remapping name bindings, parent scopes
    /// and symbol references (`SymbolTable::renumber`, slghsymbol.cc).
    fn renumber(&mut self) {
        // First renumber the scopes: new scope id = position in the compacted
        // table.  Build old-id -> new-id map.
        let mut scope_remap: Vec<Option<u32>> = vec![None; self.table.len()];
        let mut newtable: Vec<Option<SymbolScope>> = Vec::new();
        for i in 0..self.table.len() {
            if self.table[i].is_some() {
                let newid = newtable.len() as u32;
                scope_remap[i] = Some(newid);
                let mut scope = self.table[i].take().unwrap();
                scope.id = newid;
                newtable.push(Some(scope));
            }
        }
        // Fix parent ids through the remap (C++ keeps the pointer, whose id was
        // updated in place; we remap the stored parent id).
        for slot in newtable.iter_mut() {
            if let Some(scope) = slot.as_mut() {
                if let Some(p) = scope.parent {
                    scope.parent = scope_remap.get(p as usize).copied().flatten();
                }
            }
        }
        // Build the symbol-id remap (old id -> new id) first, so cross-refs
        // inside symbol contents can be rewritten.
        let mut sym_remap: Vec<Option<u32>> = vec![None; self.symbollist.len()];
        {
            let mut next = 0u32;
            for (i, slot) in self.symbollist.iter().enumerate() {
                if slot.is_some() {
                    sym_remap[i] = Some(next);
                    next += 1;
                }
            }
        }
        for scope in newtable.iter_mut().flatten() {
            scope.tree.retain(|_, id| {
                if let Some(newid) = sym_remap.get(*id as usize).copied().flatten() {
                    *id = newid;
                    true
                } else {
                    false
                }
            });
        }
        // Now renumber the symbols.
        let mut newsymbol: Vec<Option<SleighSymbol>> = Vec::new();
        for i in 0..self.symbollist.len() {
            if self.symbollist[i].is_some() {
                let newid = newsymbol.len() as u32;
                let mut sym = self.symbollist[i].take().unwrap();
                sym.scopeid = scope_remap
                    .get(sym.scopeid as usize)
                    .copied()
                    .flatten()
                    .unwrap_or(0);
                sym.id = newid;
                // Re-point every encoded symbol-id cross-reference.
                sym.remap_symbol_refs(&sym_remap);
                newsymbol.push(Some(sym));
            }
        }
        self.table = newtable;
        self.symbollist = newsymbol;
        self.curscope = self
            .table
            .first()
            .and_then(|s| s.as_ref())
            .map(|s| s.get_id());
    }
}
