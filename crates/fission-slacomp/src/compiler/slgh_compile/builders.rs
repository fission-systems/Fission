//! Parser-facing builder methods and the p-code RTL arena accessors of `SleighCompile`.

use super::*;

impl SleighCompile {
    // --- parser-facing builder methods (slgh_compile.cc:2640-3759) ---

    /// `setEndian` (slgh_compile.cc:2761).
    pub fn set_endian(&mut self, end: i32) {
        self.base.set_big_endian(end == 1);
        if let Err(e) = self.predefined_symbols() {
            self.report_error(&e.explain());
        }
    }

    /// `setAlignment` (slgh_compile.hh:437).
    pub fn set_alignment(&mut self, val: i32) {
        self.base.set_alignment(val);
    }

    /// `newSpace` (slgh_compile.cc:2713).
    pub fn new_space(&mut self, qual: SpaceQuality) {
        if qual.size == 0 {
            let loc = self.current_location();
            self.report_error_loc(
                Some(&loc),
                &format!(
                    "Space definition '{}' missing size attribute",
                    String::from_utf8_lossy(&qual.name)
                ),
            );
            return;
        }
        let is_register = qual.kind == SpaceType::Register;
        let nm = String::from_utf8_lossy(&qual.name).into_owned();
        let spc = match self
            .base
            .new_processor_space(&nm, qual.size, qual.wordsize, is_register)
        {
            Ok(s) => s,
            Err(e) => {
                self.report_error(&e.explain());
                return;
            }
        };
        if qual.isdefault {
            if self.base.default_code_space().is_some() {
                let loc = self.current_location();
                self.report_error_loc(Some(&loc), "Multiple default spaces");
            } else if let Err(e) = self.base.set_default_code_space(spc.get_index()) {
                self.report_error(&e.explain());
            } else {
                // C++ slgh_compile.cc:2731 `pcode.setDefaultSpace(spc)`.
                self.default_space = Some(Rc::clone(&spc));
            }
        }
        self.add_sleigh_symbol(SleighSymbol::new_space(spc));
    }

    /// `defineVarnodes` (slgh_compile.cc:2776).
    pub fn define_varnodes(
        &mut self,
        spacesym: SymbolId,
        off: u64,
        size: u64,
        names: Vec<Vec<u8>>,
    ) {
        let spc = match self.base.symtab().find_symbol_by_id(spacesym) {
            Some(s) => match s.kind() {
                crate::sleigh::slghsymbol::SymbolKind::Space(sp) => Rc::clone(sp.get_space()),
                _ => return,
            },
            None => return,
        };
        let mut myoff = off;
        for nm in &names {
            if nm != b"_" {
                self.add_sleigh_symbol(SleighSymbol::new_varnode(
                    nm,
                    Rc::clone(&spc),
                    myoff,
                    size as i32,
                ));
            }
            myoff += size;
        }
    }

    /// `defineToken` (slgh_compile.cc:2640).
    pub fn define_token(&mut self, name: &[u8], sz: u64, endian: i32) -> SymbolId {
        let mut size = sz as u32;
        if size & 7 != 0 {
            let loc = self.current_location();
            self.report_error_loc(
                Some(&loc),
                &format!(
                    "'{}': token size must be multiple of 8",
                    String::from_utf8_lossy(name)
                ),
            );
            size = size / 8 + 1;
        } else {
            size /= 8;
        }
        let is_big = if endian == 0 {
            self.base.is_big_endian()
        } else {
            endian > 0
        };
        let index = self.token_count;
        self.token_count += 1;
        let tok = crate::sleigh::context::Token::new(name, size as i32, is_big, index as i32);
        self.add_sleigh_symbol(SleighSymbol::new_token(tok))
    }

    /// `addTokenField` (slgh_compile.cc:2668).
    pub fn add_token_field(&mut self, sym: SymbolId, qual: FieldQuality) {
        if qual.high < qual.low {
            let loc = self.current_location();
            self.report_error_loc(
                Some(&loc),
                &format!(
                    "Field '{}' starts at {} and ends at {}",
                    String::from_utf8_lossy(&qual.name),
                    qual.low,
                    qual.high
                ),
            );
        }
        let (tok_size, tok_big, tok_index) = match self.base.symtab().find_symbol_by_id(sym) {
            Some(s) => match s.kind() {
                crate::sleigh::slghsymbol::SymbolKind::Token(t) => {
                    let tk = t.get_token();
                    (tk.get_size(), tk.is_big_endian(), tk.get_index())
                }
                _ => return,
            },
            None => return,
        };
        if tok_size * 8 <= qual.high as i32 {
            let loc = self.current_location();
            self.report_error_loc(
                Some(&loc),
                &format!(
                    "Field '{}' high must be less than token size",
                    String::from_utf8_lossy(&qual.name)
                ),
            );
        }
        let field = crate::sleigh::slghpatexpress::TokenField::new_for_build(
            tok_size,
            tok_big,
            tok_index,
            qual.signext,
            qual.low as i32,
            qual.high as i32,
        );
        self.add_sleigh_symbol(SleighSymbol::new_value(
            &qual.name,
            PatternValue::TokenField(field),
        ));
    }

    /// `addContextField` (slgh_compile.cc:2690).
    pub fn add_context_field(&mut self, sym: SymbolId, qual: FieldQuality) -> bool {
        if qual.high < qual.low {
            let loc = self.current_location();
            self.report_error_loc(
                Some(&loc),
                &format!(
                    "Context field '{}' starts at {} and ends at {}",
                    String::from_utf8_lossy(&qual.name),
                    qual.low,
                    qual.high
                ),
            );
        }
        let vsize = match self.base.symtab().find_symbol_by_id(sym) {
            Some(s) => match s.kind() {
                crate::sleigh::slghsymbol::SymbolKind::Varnode(v) => v.get_size(),
                _ => return false,
            },
            None => return false,
        };
        if vsize * 8 <= qual.high as i32 {
            let loc = self.current_location();
            self.report_error_loc(
                Some(&loc),
                &format!(
                    "Context field '{}' high must be less than context size",
                    String::from_utf8_lossy(&qual.name)
                ),
            );
        }
        if self.contextlock {
            return false;
        }
        self.contexttable.push(FieldContext { sym, qual });
        true
    }

    /// Define a register alias (`defineBitrange`, slgh_compile.cc:2800).
    pub fn define_bitrange(&mut self, name: &[u8], sym: SymbolId, bitoffset: u32, numb: u32) {
        let (space, offset, vbytes) = match self.base.symtab().find_symbol_by_id(sym) {
            Some(s) => match s.kind() {
                crate::sleigh::slghsymbol::SymbolKind::Varnode(v) => {
                    let fv = v.get_fixed_varnode();
                    (fv.space.clone(), fv.offset, v.get_size())
                }
                _ => return,
            },
            None => return,
        };
        let size = 8 * vbytes as u32;
        if numb == 0 {
            self.report_error(&format!(
                "'{}': size of bitrange is zero",
                String::from_utf8_lossy(name)
            ));
            return;
        }
        if bitoffset >= size || (bitoffset + numb) > size {
            self.report_error(&format!(
                "'{}': bad bitrange",
                String::from_utf8_lossy(name)
            ));
            return;
        }
        if bitoffset % 8 == 0 && numb % 8 == 0 {
            let newspace = space.expect("varnode has space");
            let mut newoffset = offset;
            let newsize = numb / 8;
            if self.base.is_big_endian() {
                newoffset += u64::from((size - bitoffset - numb) / 8);
            } else {
                newoffset += u64::from(bitoffset / 8);
            }
            self.add_sleigh_symbol(SleighSymbol::new_varnode(
                name,
                newspace,
                newoffset,
                newsize as i32,
            ));
        } else {
            self.add_sleigh_symbol(SleighSymbol::new(
                name,
                SymbolKind::Bitrange(BitrangeSymbol::new(sym, bitoffset, numb)),
            ));
        }
    }

    /// `addUserOp` (slgh_compile.cc:2833).
    pub fn add_user_op(&mut self, names: Vec<Vec<u8>>) {
        for nm in &names {
            let mut sym = SleighSymbol::new_userop(nm);
            if let crate::sleigh::slghsymbol::SymbolKind::UserOp(u) = sym.kind_mut() {
                u.set_index(self.userop_count as u32);
            }
            self.userop_count += 1;
            self.add_sleigh_symbol(sym);
        }
    }

    /// `dedupSymbolList` (slgh_compile.cc:2849).
    fn dedup_symbol_list(symlist: &mut [SymbolId]) -> Option<SymbolId> {
        let mut res = None;
        for i in 0..symlist.len() {
            let sym = symlist[i];
            if sym == NO_SYMBOL {
                continue;
            }
            for j in (i + 1)..symlist.len() {
                if symlist[j] == sym {
                    res = Some(sym);
                    symlist[j] = NO_SYMBOL;
                }
            }
        }
        res
    }

    fn warn_attach_duplicates(&mut self, symlist: &mut [SymbolId], kind: &str) {
        if let Some(dup) = Self::dedup_symbol_list(symlist) {
            let nm = self.symbol_name(dup);
            let loc = self.current_location();
            self.report_warning_loc(
                Some(&loc),
                &format!(
                    "'attach {kind}' list contains duplicate entries: {}",
                    String::from_utf8_lossy(&nm)
                ),
            );
        }
    }

    fn attach_symbols(
        &mut self,
        symlist: Vec<SymbolId>,
        table_len: usize,
        kind: &str,
        build: impl Fn(&[u8], PatternValue) -> SlaResult<SleighSymbol>,
    ) {
        for sym in symlist {
            if sym == NO_SYMBOL {
                continue;
            }
            let patval = match self.value_symbol_patval(sym) {
                Some(p) => p,
                None => continue,
            };
            let maxv = match patval.max_value() {
                Ok(maxv) => maxv,
                Err(error) => {
                    self.report_error(&error.explain());
                    continue;
                }
            };
            self.check_attach_size(sym, maxv, table_len, kind);
            let nm = self.symbol_name(sym);
            match build(&nm, patval) {
                Ok(newsym) => {
                    let _ = self.base.symtab_mut().replace_symbol(sym, newsym);
                }
                Err(e) => self.report_error(&e.explain()),
            }
        }
    }

    /// `attachValues` (slgh_compile.cc:2872).
    pub fn attach_values(&mut self, mut symlist: Vec<SymbolId>, numlist: Vec<i64>) {
        self.warn_attach_duplicates(&mut symlist, "values");
        self.attach_symbols(symlist, numlist.len(), "value", |nm, patval| {
            SleighSymbol::new_valuemap(nm, patval, numlist.clone())
        });
    }

    /// `attachNames` (slgh_compile.cc:2900).
    pub fn attach_names(&mut self, mut symlist: Vec<SymbolId>, names: Vec<Vec<u8>>) {
        self.warn_attach_duplicates(&mut symlist, "names");
        self.attach_symbols(symlist, names.len(), "name", |nm, patval| {
            SleighSymbol::new_name_symbol(nm, patval, names.clone())
        });
    }

    /// `attachVarnodes` (slgh_compile.cc:2928).
    pub fn attach_varnodes(&mut self, mut symlist: Vec<SymbolId>, varlist: Vec<SymbolId>) {
        self.warn_attach_duplicates(&mut symlist, "variables");
        let var_ids: Vec<Option<u32>> = varlist
            .iter()
            .map(|&v| if v == NO_SYMBOL { None } else { Some(v) })
            .collect();
        let mut sz = 0i32;
        for &v in &varlist {
            if v == NO_SYMBOL {
                continue;
            }
            if let Some(s) = self.base.symtab().find_symbol_by_id(v) {
                if let crate::sleigh::slghsymbol::SymbolKind::Varnode(vs) = s.kind() {
                    let vsz = vs.get_size();
                    if sz == 0 {
                        sz = vsz;
                    } else if sz != vsz {
                        let loc = self.current_location();
                        self.report_error_loc(
                            Some(&loc),
                            &format!(
                                "Attach statement contains varnodes of different sizes -- {sz} != {vsz}"
                            ),
                        );
                        break;
                    }
                }
            }
        }
        self.attach_symbols(symlist, varlist.len(), "varnode", |nm, patval| {
            SleighSymbol::new_varnodelist(nm, patval, var_ids.clone())
        });
    }

    /// `newTable` (slgh_compile.cc:2968).
    pub fn new_table(&mut self, nm: &[u8]) -> SymbolId {
        let id = self.add_sleigh_symbol(SleighSymbol::new_subtable(nm));
        self.tables.push(id);
        id
    }

    /// `newOperand` (slgh_compile.cc:2984).
    pub fn new_operand(&mut self, ct: u32, nm: &[u8]) {
        let ctor = self.constructor_refs[ct as usize];
        let index = self.constructor(ctor).get_num_operands();
        let opid = self.add_sleigh_symbol(SleighSymbol::new_operand(nm, index, ctor));
        self.constructor_mut(ctor).add_operand(opid);
    }

    /// `createConstructor` (slgh_compile.cc:3364).
    pub fn create_constructor(&mut self, sym: Option<SymbolId>) -> u32 {
        let mut table_id = sym;
        if table_id.is_none() {
            table_id = self.with_block_current_subtable();
        }
        let table_id = table_id.unwrap_or_else(|| self.base.get_root().expect("root set"));
        self.curmacro = None;
        let lineno = self.lineno.last().copied().unwrap_or(0);
        let loc = self.current_location();
        let src_index = self.base.indexer_mut().index(loc.get_filename());
        let mut ct = Constructor::new();
        ct.set_parent(table_id);
        ct.set_lineno(lineno);
        ct.set_src_index(src_index);
        let ct_idx = self.constructor_count(table_id);
        if let Some(s) = self.base.symtab_mut().find_symbol_by_id_mut(table_id) {
            if let crate::sleigh::slghsymbol::SymbolKind::Subtable(st) = s.kind_mut() {
                st.add_constructor(ct);
            }
        }
        let id = self.constructor_refs.len() as u32;
        self.constructor_refs.push(ConstructorRef {
            table_id,
            ct_id: ct_idx,
        });
        self.base.symtab_mut().add_scope();
        self.pcode.local_labelcount = 0; // C++ pcode.resetLabelCount() (cc:3377)
        self.curct = Some(id);
        id
    }

    /// `resetConstructors` (slgh_compile.cc:3384).
    pub fn reset_constructors(&mut self) {
        let global = self.base.symtab().get_global_scope().map(|s| s.get_id());
        self.base.symtab_mut().set_current_scope(global);
    }

    /// `addSyntax` on the current constructor (slghparse.y:275).
    pub fn add_syntax(&mut self, ct: u32, syntax: &[u8]) {
        let ctor = self.constructor_refs[ct as usize];
        self.constructor_mut(ctor).add_syntax(syntax);
    }

    /// `pushWith` (slgh_compile.cc:3676).
    pub fn push_with(
        &mut self,
        ss: Option<SymbolId>,
        pateq: Option<u32>,
        contvec: Option<Vec<u32>>,
    ) {
        let contvec = contvec
            .into_iter()
            .flatten()
            .map(|id| self.take_context_change(id))
            .collect();
        let mut block = WithBlock { ss, pateq, contvec };
        if block.ss.is_none() {
            block.ss = self.with_block_current_subtable();
        }
        self.withstack.push(block);
    }

    /// `popWith` (slgh_compile.cc:3684).
    pub fn pop_with(&mut self) {
        self.withstack.pop();
    }

    /// `WithBlock::getCurrentSubtable` (slgh_compile.cc:203).
    fn with_block_current_subtable(&self) -> Option<SymbolId> {
        for block in self.withstack.iter().rev() {
            if block.ss.is_some() {
                return block.ss;
            }
        }
        None
    }

    /// C++ `SleighCompile::buildConstructor(...)` (slgh_compile.cc:3698).
    /// Section handles belong to this compiler's parser arena.
    pub fn build_constructor(
        &mut self,
        big: u32,
        pateq: Option<u32>,
        contvec: Option<Vec<u32>>,
        vec: Option<SectionVector>,
    ) {
        let ctor = self.constructor_refs[big as usize];
        let mut noerrors = true;
        if let Some(mut sections) = vec {
            noerrors = self.finalize_sections(big, &sections);
            if noerrors {
                let main = sections.release_main_section();
                if let Some(secid) = main {
                    let ct = self.take_section(secid);
                    let handle = self.base.add_template(ct);
                    self.constructor_mut(ctor).set_main_section(handle);
                }
                let maxid = sections.get_max_id();
                for i in 0..maxid {
                    let named = sections.release_named_section(i);
                    if let Some(secid) = named {
                        let ct = self.take_section(secid);
                        let handle = self.base.add_template(ct);
                        self.constructor_mut(ctor).set_named_section(handle, i);
                    }
                }
            }
        }
        if noerrors {
            let pateq = self.collect_and_prepend_pattern(pateq);
            if let Some(eq) = pateq {
                self.constructor_mut(ctor).add_equation(eq);
            } else {
                let eps = self.arena.alloc(PatternEquation::Unconstrained {
                    patex: PatternExpression::Value(PatternValue::ConstantValue(
                        ConstantValue::new(0),
                    )),
                });
                self.constructor_mut(ctor).add_equation(eps);
            }
            self.constructor_mut(ctor).remove_trailing_space();
            let changes = self.collect_and_prepend_context(contvec);
            self.constructor_mut(ctor).add_context(changes);
        }
        self.base.symtab_mut().pop_scope();
    }

    /// `WithBlock::collectAndPrependPattern` (slgh_compile.cc:152).
    fn collect_and_prepend_pattern(&mut self, pateq: Option<u32>) -> Option<u32> {
        let mut res = pateq;
        for wpat in self.withstack.iter().rev().filter_map(|b| b.pateq) {
            res = Some(match res {
                Some(r) => self.arena.alloc(PatternEquation::And {
                    left: wpat,
                    right: r,
                }),
                None => wpat,
            });
        }
        res
    }

    /// `getUniqueAddr` (slgh_compile.cc:2465).
    pub fn get_unique_addr(&mut self) -> u32 {
        let base = self.base.get_unique_base();
        // SleighBase::MAX_UNIQUE_SIZE == 256 (sleighbase.cc:20).
        self.base.set_unique_base(base + 256);
        base
    }

    // --- p-code RTL arena accessors ---
    //
    // A SINGLE arena (`rtl_arena`) of a tagged enum backs every heterogeneous
    // bison semantic value, so ids are globally unique across value kinds
    // (per-arena id counters would collide numerically — a `VarnodeTpl` id `n`
    // and an `ExprTree` id `n` would alias).  The `take_*`/`*_mut` helpers
    // assert the tag, catching any cross-kind threading bug immediately.

    fn alloc_rtl(&mut self, v: RtlValue) -> u32 {
        let id = self.rtl_arena.len() as u32;
        self.rtl_arena.push(Some(v));
        id
    }
    pub(super) fn alloc_vntpl(&mut self, vn: VarnodeTpl) -> u32 {
        self.alloc_rtl(RtlValue::Varnode(vn))
    }
    pub(super) fn take_vntpl(&mut self, id: u32) -> VarnodeTpl {
        match self.rtl_arena[id as usize].take() {
            Some(RtlValue::Varnode(v)) => v,
            other => panic!("rtl id {id} is not a VarnodeTpl: {:?}", other.is_some()),
        }
    }
    pub(super) fn alloc_expr(&mut self, e: ExprTree) -> u32 {
        self.alloc_rtl(RtlValue::Expr(e))
    }
    pub(super) fn take_expr(&mut self, id: u32) -> ExprTree {
        match self.rtl_arena[id as usize].take() {
            Some(RtlValue::Expr(e)) => e,
            _ => panic!("rtl id {id} is not an ExprTree"),
        }
    }
    pub(super) fn alloc_oplist(&mut self, ops: Vec<OpTpl>) -> u32 {
        self.alloc_rtl(RtlValue::OpList(ops))
    }
    pub(super) fn take_oplist(&mut self, id: u32) -> Vec<OpTpl> {
        match self.rtl_arena[id as usize].take() {
            Some(RtlValue::OpList(ops)) => ops,
            _ => panic!("rtl id {id} is not an OpTpl list"),
        }
    }
    pub(super) fn alloc_star(&mut self, s: StarQuality) -> u32 {
        self.alloc_rtl(RtlValue::Star(s))
    }
    pub(super) fn take_star(&mut self, id: u32) -> StarQuality {
        match self.rtl_arena[id as usize].take() {
            Some(RtlValue::Star(s)) => s,
            _ => panic!("rtl id {id} is not a StarQuality"),
        }
    }
    pub(super) fn alloc_section(&mut self, ct: ConstructTpl) -> u32 {
        self.alloc_rtl(RtlValue::Section(ct))
    }
    pub(super) fn section_mut(&mut self, id: u32) -> &mut ConstructTpl {
        match self.rtl_arena[id as usize].as_mut() {
            Some(RtlValue::Section(ct)) => ct,
            _ => panic!("rtl id {id} is not a section"),
        }
    }
    pub(super) fn take_section(&mut self, id: u32) -> ConstructTpl {
        match self.rtl_arena[id as usize].take() {
            Some(RtlValue::Section(ct)) => ct,
            _ => panic!("rtl id {id} is not a section"),
        }
    }
    pub(super) fn put_section(&mut self, id: u32, ct: ConstructTpl) {
        self.rtl_arena[id as usize] = Some(RtlValue::Section(ct));
    }
    pub(super) fn section_ref(&self, id: u32) -> Option<&ConstructTpl> {
        match self.rtl_arena.get(id as usize).and_then(|s| s.as_ref()) {
            Some(RtlValue::Section(ct)) => Some(ct),
            _ => None,
        }
    }
    pub(super) fn alloc_secvec(&mut self, v: SectionVector) -> u32 {
        self.alloc_rtl(RtlValue::SecVec(v))
    }
    pub(super) fn secvec_mut(&mut self, id: u32) -> &mut SectionVector {
        match self.rtl_arena.get_mut(id as usize).and_then(|s| s.as_mut()) {
            Some(RtlValue::SecVec(v)) => v,
            _ => panic!("rtl id {id} is not a section vector"),
        }
    }
    pub(super) fn take_secvec(&mut self, id: u32) -> SectionVector {
        match self.rtl_arena[id as usize].take() {
            Some(RtlValue::SecVec(sections)) => sections,
            _ => panic!("rtl id {id} is not a section vector"),
        }
    }
}
