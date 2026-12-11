//! Post-parse subsystems and pattern equation/expression builders of `SleighCompile`.

use super::*;

impl SleighCompile {
    // --- post-parse subsystems ---

    /// `calcContextVarLayout` (slgh_compile.cc:2025).
    pub(super) fn calc_context_var_layout(&mut self, start: i32, sz: i32, numbits: i32) -> i32 {
        let mut numbits = numbits;
        let sym = self.contexttable[start as usize].sym;
        let vsize = match self.base.symtab().find_symbol_by_id(sym) {
            Some(s) => match s.kind() {
                crate::sleigh::slghsymbol::SymbolKind::Varnode(v) => v.get_size(),
                _ => 0,
            },
            None => 0,
        };
        if vsize % 4 != 0 {
            let loc = self.current_location();
            self.report_error_loc(
                Some(&loc),
                "Invalid size of context register: must be a multiple of 4 bytes",
            );
        }
        let maxbits = vsize * 8 - 1;
        let mut i = 0i32;
        while i < sz {
            let (min, mut max) = {
                let q = &self.contexttable[(i + start) as usize].qual;
                (q.low as i32, q.high as i32)
            };
            if (max - min) > 32 {
                let loc = self.current_location();
                self.report_error_loc(Some(&loc), "Size of bitfield larger than 32 bits");
            }
            if max > maxbits {
                let loc = self.current_location();
                self.report_error_loc(
                    Some(&loc),
                    "Scope of bitfield extends beyond the size of context register",
                );
            }
            let mut j = i + 1;
            while j < sz {
                let qlow = self.contexttable[(j + start) as usize].qual.low as i32;
                let qhigh = self.contexttable[(j + start) as usize].qual.high as i32;
                if qlow <= max {
                    if qhigh > max {
                        max = qhigh;
                    }
                } else {
                    break;
                }
                j += 1;
            }
            let alloc = max - min + 1;
            let startword = numbits / 32;
            let endword = (numbits + alloc - 1) / 32;
            if startword != endword {
                numbits = endword * 32;
            }
            let low = numbits;
            numbits += alloc;
            while i < j {
                let (qlow, qhigh, qsign, qname, qflow) = {
                    let q = &self.contexttable[(i + start) as usize].qual;
                    (
                        q.low as i32,
                        q.high as i32,
                        q.signext,
                        q.name.clone(),
                        q.flow,
                    )
                };
                let l = qlow - min + low;
                let h = numbits - 1 - (max - qhigh);
                let field = ContextField::new(qsign, l, h);
                self.add_sleigh_symbol(SleighSymbol::new_context(
                    &qname,
                    field,
                    sym,
                    qlow as u32,
                    qhigh as u32,
                    qflow,
                ));
                i += 1;
            }
        }
        if let Some(s) = self.base.symtab_mut().find_symbol_by_id_mut(sym) {
            if let crate::sleigh::slghsymbol::SymbolKind::Varnode(v) = s.kind_mut() {
                v.mark_as_context();
            }
        }
        numbits
    }

    /// `buildPatterns` (slgh_compile.cc:2122).
    pub(super) fn build_patterns(&mut self) -> SlaResult<()> {
        let root = match self.base.get_root() {
            Some(r) => r,
            None => {
                self.report_error("No patterns to match.");
                return Ok(());
            }
        };
        let mut errs: Vec<String> = Vec::new();
        // C++ `root->buildPattern(msg)` "should recursively hit everything":
        // `Constructor::buildPattern` recurses into subtable operands, so the
        // single root build reaches every *reachable* subtable.  An unreferenced
        // subtable is intentionally left pattern-less (warned + purged) — do NOT
        // build the `tables` list directly (that would give unused subtables a
        // pattern and keep them through purge, diverging from C++).
        self.base
            .symtab_mut()
            .build_subtable_pattern(root, &self.arena, &mut errs)?;
        self.apply_handmaps(root);
        for i in 0..self.tables.len() {
            self.apply_handmaps(self.tables[i]);
        }
        let mut message = errs.join("\n");
        if !errs.is_empty() {
            message.push('\n');
        }
        if self.subtable_is_error(root) {
            self.errors += 1;
            self.report_error(&message);
        }
        for i in 0..self.tables.len() {
            let t = self.tables[i];
            if self.subtable_is_error(t) {
                self.errors += 1;
                let loc = self.symbol_loc.get(&t).cloned();
                let name = self.symbol_name(t);
                self.report_error_loc(
                    loc.as_ref(),
                    &format!(
                        "Problem in table '{}':{message}",
                        String::from_utf8_lossy(&name)
                    ),
                );
            }
            if self.subtable_pattern_none(t) {
                let loc = self.symbol_loc.get(&t).cloned();
                let name = self.symbol_name(t);
                self.report_warning_loc(
                    loc.as_ref(),
                    &format!("Unreferenced table '{}'", String::from_utf8_lossy(&name)),
                );
            }
        }
        Ok(())
    }

    /// Apply each constructor's stashed handmap to its `ConstructTpl` sections.
    fn apply_handmaps(&mut self, table_id: SymbolId) {
        let numct = self.constructor_count(table_id);
        for ci in 0..numct {
            let ctor = ConstructorRef {
                table_id,
                ct_id: ci,
            };
            let handmap = self.constructor(ctor).get_handmap().to_vec();
            if handmap.is_empty() {
                continue;
            }
            if let Some(h) = self.constructor(ctor).get_templ() {
                if let Some(tpl) = self.base.template_mut(h) {
                    tpl.change_handle_index(&handmap);
                }
            }
            let nsec = self.constructor(ctor).get_num_sections();
            for s in 0..nsec {
                if let Some(h) = self.constructor(ctor).get_named_templ(s) {
                    if let Some(tpl) = self.base.template_mut(h) {
                        tpl.change_handle_index(&handmap);
                    }
                }
            }
        }
    }

    /// `buildDecisionTrees` (slgh_compile.cc:2086).
    pub(super) fn build_decision_trees(&mut self) -> SlaResult<()> {
        let root = self.base.get_root().expect("root set");
        let mut ident = Vec::new();
        let mut conflicts = Vec::new();
        for table_index in 0..=self.tables.len() {
            let table_id = if table_index == 0 {
                root
            } else {
                self.tables[table_index - 1]
            };
            let mut props = DecisionProperties::new();
            self.base
                .symtab_mut()
                .build_decision_tree(table_id, &mut props)?;
            let qualify = |&(a, b)| {
                (
                    ConstructorRef { table_id, ct_id: a },
                    ConstructorRef { table_id, ct_id: b },
                )
            };
            ident.extend(props.get_ident_errors().iter().map(qualify));
            if !self.lenientconflicterrors {
                conflicts.extend(props.get_conflict_errors().iter().map(qualify));
            }
        }
        for (a, b) in ident {
            self.report_pattern_error(a, b, "Constructor has identical pattern to constructor at ");
        }
        for (a, b) in conflicts {
            self.report_pattern_error(
                a,
                b,
                "Constructor pattern cannot be distinguished from constructor at ",
            );
        }
        Ok(())
    }

    fn report_pattern_error(&mut self, a: ConstructorRef, b: ConstructorRef, message: &str) {
        let loc_a = self.constructor_location(a);
        let loc_b = self.constructor_location(b);
        self.errors += 1;
        self.report_error_loc(Some(&loc_a), &format!("{message}{}", loc_b.format()));
        self.report_error_loc(Some(&loc_b), &format!("{message}{}", loc_a.format()));
    }

    /// Warn about operands sharing exported temporaries
    /// (`checkLocalCollisions`, slgh_compile.cc:2250).
    pub(super) fn check_local_collisions(&mut self) {
        let Some(root) = self.base.get_root() else {
            return;
        };
        let mut count = 0usize;
        for table_index in 0..=self.tables.len() {
            let table = if table_index == 0 {
                root
            } else {
                self.tables[table_index - 1]
            };
            for ct_idx in 0..self.constructor_count(table) {
                let ctor = ConstructorRef {
                    table_id: table,
                    ct_id: ct_idx,
                };
                let collision = crate::compiler::local_collisions::find_collision(
                    &self.base,
                    self.constructor(ctor),
                );
                if let Some((first, second)) = collision {
                    count += 1;
                    if self.warnalllocalcollisions {
                        let loc = self.constructor_location(ctor);
                        let first = self.symbol_name(first);
                        let second = self.symbol_name(second);
                        self.report_warning_loc(
                            Some(&loc),
                            &format!(
                                "Possible operand collision between symbols '{}' and '{}'",
                                String::from_utf8_lossy(&first),
                                String::from_utf8_lossy(&second),
                            ),
                        );
                    }
                }
            }
        }
        if count > 0 {
            self.report_warning(&format!(
                "{count} constructors with local collisions between operands"
            ));
            if !self.warnalllocalcollisions {
                self.report_warning("Use -c switch to list each individually");
            }
        }
    }

    /// `checkNops` (slgh_compile.cc:2277).
    pub(super) fn check_nops(&mut self) {
        if !self.noplist.is_empty() {
            if self.warnallnops {
                let nops = self.noplist.clone();
                for n in &nops {
                    self.report_warning(&String::from_utf8_lossy(n));
                }
            }
            let count = self.noplist.len();
            self.report_warning(&format!("{count} NOP constructors found"));
            if !self.warnallnops {
                self.report_warning("Use -n switch to list each individually");
            }
        }
    }

    /// `checkCaseSensitivity` (slgh_compile.cc:2297).
    pub(super) fn check_case_sensitivity(&mut self) {
        if !self.failinsensitivedups {
            return;
        }
        let mut register_map: BTreeMap<Vec<u8>, SymbolId> = BTreeMap::new();
        let Some(global) = self.base.symtab().get_global_scope() else {
            return;
        };
        let mut collisions: Vec<(SymbolId, SymbolId)> = Vec::new();
        for id in global.symbol_ids() {
            let Some(symbol) = self.base.symtab().find_symbol_by_id(id) else {
                continue;
            };
            let SymbolKind::Varnode(varnode) = symbol.kind() else {
                continue;
            };
            if !varnode
                .get_fixed_varnode()
                .space
                .as_ref()
                .is_some_and(|sp| sp.get_type() == crate::base::space::spacetype::IPTR_PROCESSOR)
            {
                continue;
            }
            let upper: Vec<u8> = symbol
                .get_name()
                .iter()
                .map(|c| c.to_ascii_uppercase())
                .collect();
            if let Some(&old) = register_map.get(&upper) {
                collisions.push((id, old));
            } else {
                register_map.insert(upper, id);
            }
        }
        for (id, old) in collisions {
            let n = self.symbol_name(id);
            let on = self.symbol_name(old);
            let loc = self.symbol_loc.get(&id).cloned();
            self.report_error_loc(
                loc.as_ref(),
                &format!(
                    "Name collision: {} --- Duplicate symbol {}",
                    String::from_utf8_lossy(&n),
                    String::from_utf8_lossy(&on)
                ),
            );
        }
    }

    // --- helpers over the symbol table / constructors ---

    pub(super) fn symbol_name(&self, id: SymbolId) -> Vec<u8> {
        self.base
            .symtab()
            .find_symbol_by_id(id)
            .map(|s| s.get_name().to_vec())
            .unwrap_or_default()
    }

    pub(super) fn value_symbol_patval(&self, id: SymbolId) -> Option<PatternValue> {
        self.base
            .symtab()
            .find_symbol_by_id(id)
            .and_then(|s| s.get_pattern_value().cloned())
    }

    pub(super) fn check_attach_size(
        &mut self,
        sym: SymbolId,
        maxv: i64,
        listlen: usize,
        kind: &str,
    ) {
        if maxv + 1 != listlen as i64 {
            let nm = self.symbol_name(sym);
            let loc = self.current_location();
            self.report_error_loc(
                Some(&loc),
                &format!(
                    "Attach {} '{}' (range 0..{}) is wrong size for list (of {} entries)",
                    kind,
                    String::from_utf8_lossy(&nm),
                    maxv,
                    listlen
                ),
            );
        }
    }

    pub(super) fn constructor_count(&self, table_id: SymbolId) -> u32 {
        self.base
            .symtab()
            .find_symbol_by_id(table_id)
            .and_then(|s| s.as_subtable())
            .map(|st| st.get_num_constructors() as u32)
            .unwrap_or(0)
    }

    pub(super) fn constructor(&self, ctor: ConstructorRef) -> &Constructor {
        self.base
            .symtab()
            .get_constructor(ctor)
            .ok()
            .expect("constructor exists")
    }

    pub(super) fn constructor_location(&self, ctor: ConstructorRef) -> Location {
        let ct = self.constructor(ctor);
        let filename = self.base.indexer().get_filename(ct.get_src_index());
        Location::new(&filename, ct.get_lineno())
    }

    pub(super) fn constructor_mut(&mut self, ctor: ConstructorRef) -> &mut Constructor {
        self.base
            .symtab_mut()
            .find_symbol_by_id_mut(ctor.table_id)
            .and_then(|s| s.as_subtable_mut())
            .and_then(|st| st.get_constructor_mut(ctor.ct_id))
            .expect("constructor exists")
    }

    fn subtable_is_error(&self, table_id: SymbolId) -> bool {
        self.base
            .symtab()
            .find_symbol_by_id(table_id)
            .and_then(|s| s.as_subtable())
            .map(|st| st.is_error())
            .unwrap_or(false)
    }

    fn subtable_pattern_none(&self, table_id: SymbolId) -> bool {
        self.base
            .symtab()
            .find_symbol_by_id(table_id)
            .and_then(|s| s.as_subtable())
            .map(|st| st.get_pattern().is_none())
            .unwrap_or(true)
    }

    // --- pattern equation / expression builders ---

    pub(super) fn patexp_get(&self, id: u32) -> PatternExpression {
        self.patexp[id as usize].clone()
    }

    pub(super) fn family_patval(&self, fam: SymbolId) -> Option<PatternValue> {
        self.value_symbol_patval(fam)
    }

    pub(super) fn build_cmp_equation(&mut self, fam: SymbolId, rhs: u32, mk: CmpKind) -> u32 {
        let lhs = match self.family_patval(fam) {
            Some(p) => p,
            None => {
                self.report_error("comparison on non-family symbol");
                PatternValue::ConstantValue(ConstantValue::new(0))
            }
        };
        let rhs = self.patexp_get(rhs);
        let eq = match mk {
            CmpKind::Equal => PatternEquation::Equal { lhs, rhs },
            CmpKind::NotEqual => PatternEquation::NotEqual { lhs, rhs },
            CmpKind::Less => PatternEquation::Less { lhs, rhs },
            CmpKind::LessEqual => PatternEquation::LessEqual { lhs, rhs },
            CmpKind::Greater => PatternEquation::Greater { lhs, rhs },
            CmpKind::GreaterEqual => PatternEquation::GreaterEqual { lhs, rhs },
        };
        self.arena.alloc(eq)
    }

    pub(super) fn build_binexp(&mut self, l: u32, r: u32, mk: BinKind) -> u32 {
        let left = self.patexp_get(l);
        let right = self.patexp_get(r);
        let be = crate::sleigh::slghpatexpress::BinaryExpression::new(left, right);
        let e = match mk {
            BinKind::Plus => PatternExpression::Plus(be),
            BinKind::Sub => PatternExpression::Sub(be),
            BinKind::Mult => PatternExpression::Mult(be),
            BinKind::LeftShift => PatternExpression::LeftShift(be),
            BinKind::RightShift => PatternExpression::RightShift(be),
            BinKind::And => PatternExpression::And(be),
            BinKind::Or => PatternExpression::Or(be),
            BinKind::Xor => PatternExpression::Xor(be),
            BinKind::Div => PatternExpression::Div(be),
        };
        let id = self.patexp.len() as u32;
        self.patexp.push(e);
        id
    }
}
