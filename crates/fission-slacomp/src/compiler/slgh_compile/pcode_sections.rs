//! P-code section RTL construction methods of `SleighCompile`.

use super::*;

// ===========================================================================
// P-code section RTL construction
//
// Inherent methods backing the parser's p-code-section actions, plus the
// per-constructor section finalize (finalizeSections / forceExportSize /
// expandMacros), macro definition/use, and crossbuild unique allocation.
// ===========================================================================

impl SleighCompile {
    /// C++ `SleighCompile::recordNop()` (slgh_compile.cc:3758): record a NOP
    /// constructor at the current location for later reporting.
    pub fn record_nop(&mut self) {
        let loc = self.current_location();
        let msg = SleighCompile::format_status_message(Some(&loc), "NOP detected");
        self.noplist.push(msg.into_bytes());
    }

    /// C++ `SleighCompile::newSectionSymbol(const string &nm)`
    /// (slgh_compile.cc:2742): find or create the named section symbol.
    pub fn new_section_symbol(&mut self, nm: &[u8]) -> SymbolId {
        // C++ `SleighCompile::newSectionSymbol` (slgh_compile.cc:2742): always
        // create a fresh SectionSymbol (templateid = sections.size()) and add it
        // to the *global* scope, so the lexer's find_symbol recognizes repeat
        // `<<name>>` occurrences as SECTIONSYM (reused via the
        // `OP_LEFT SECTIONSYM OP_RIGHT` production) rather than re-creating a
        // section for every occurrence.  This production fires only on the STRING
        // form (a name not yet defined), so no dedup is needed here.
        let templateid = self.sections.len() as i32;
        let sym = SleighSymbol::new(nm, SymbolKind::Section(SectionSymbol::new(templateid)));
        let loc = self.current_location();
        let id = match self.base.symtab_mut().add_global_symbol(sym) {
            Ok(id) => {
                self.symbol_loc.insert(id, loc);
                id
            }
            Err(e) => {
                self.report_error_loc(Some(&loc), &e.explain());
                NO_SYMBOL
            }
        };
        self.sections.push(id);
        // C++ `numSections = sections.size();` (slgh_compile.cc:2752): the sla
        // header's `numsections` attribute is the count of named p-code sections.
        self.base.set_num_sections(self.sections.len() as u32);
        id
    }

    /// C++ `SleighCompile::enterSection()` (slgh_compile.cc:3351): a fresh empty
    /// ConstructTpl section; resets the label count.
    pub fn enter_section(&mut self) -> u32 {
        self.pcode.local_labelcount = 0; // C++ pcode.resetLabelCount()
        self.alloc_section(ConstructTpl::new())
    }

    /// C++ `rtl: rtlmid` finalize (slghparse.y:355): if the section produced
    /// neither ops nor a result, record a NOP.  Returns the section id.
    pub fn finish_main_rtl(&mut self, rtlmid: u32) -> u32 {
        let isnop = {
            let sec = self.section_mut(rtlmid);
            sec.get_opvec().is_empty() && sec.get_result().is_none()
        };
        if isnop {
            self.record_nop();
        }
        rtlmid
    }

    /// C++ `SleighCompile::setResultVarnode(ConstructTpl *ct,VarnodeTpl *vn)`
    /// (slgh_compile.cc:3099).
    pub fn set_result_varnode(&mut self, ct: u32, vn: u32) -> u32 {
        let vn = self.take_vntpl(vn);
        let res = HandleTpl::new_from_varnode(&vn);
        self.section_mut(ct).set_result(Some(res));
        ct
    }

    /// C++ `SleighCompile::setResultStarVarnode(ConstructTpl *ct,StarQuality *star,VarnodeTpl *vn)`
    /// (slgh_compile.cc:3115).
    pub fn set_result_star_varnode(&mut self, ct: u32, star: u32, vn: u32) -> u32 {
        let star = self.take_star(star);
        let vn = self.take_vntpl(vn);
        let uspace = self.get_unique_space_rc();
        let uaddr = self.get_unique_addr();
        let res = HandleTpl::new_ptr(
            &star.id,
            &ConstTpl::new_real(ConstType::Real, u64::from(star.size)),
            &vn,
            uspace,
            u64::from(uaddr),
        );
        self.section_mut(ct).set_result(Some(res));
        ct
    }

    /// C++ `rtlmid statement` (slghparse.y:362): append the statement's ops.
    /// Returns false on a multiple-delayslot error (C++ `addOpList`).
    pub fn rtl_add_oplist(&mut self, sec: u32, stmt: u32) -> bool {
        let ops = self.take_oplist(stmt);
        self.section_mut(sec).add_op_list(ops)
    }

    /// C++ `SleighCompile::standaloneSection(ConstructTpl *main)`
    /// (slgh_compile.cc:3257).
    pub fn standalone_section(&mut self, main: u32) -> u32 {
        let scope = self.base.symtab().get_current_scope();
        let sv = SectionVector::new(main, scope);
        self.alloc_secvec(sv)
    }

    /// C++ `SleighCompile::firstNamedSection(ConstructTpl *main,SectionSymbol *sym)`
    /// (slgh_compile.cc:3272).
    pub fn first_named_section(&mut self, main: u32, sym: SymbolId) -> u32 {
        if let Some(s) = self.base.symtab_mut().find_symbol_by_id_mut(sym) {
            if let Some(sec) = s.as_section_mut() {
                sec.increment_define_count();
            }
        }
        let curscope = self.base.symtab().get_current_scope();
        self.base.symtab_mut().add_scope();
        let mut sv = SectionVector::new(main, curscope);
        let templateid = self
            .base
            .symtab()
            .find_symbol_by_id(sym)
            .and_then(|s| s.as_section())
            .map(|sec| sec.get_template_id())
            .unwrap_or(0);
        sv.set_next_index(templateid);
        self.alloc_secvec(sv)
    }

    /// C++ `SleighCompile::nextNamedSection(SectionVector *vec,ConstructTpl *section,SectionSymbol *sym)`
    /// (slgh_compile.cc:3295).
    pub fn next_named_section(&mut self, vec: u32, section: u32, sym: SymbolId) -> u32 {
        if let Some(s) = self.base.symtab_mut().find_symbol_by_id_mut(sym) {
            if let Some(sec) = s.as_section_mut() {
                sec.increment_define_count();
            }
        }
        let curscope = self.base.symtab().get_current_scope();
        self.base.symtab_mut().pop_scope(); // Pop last named section scope
        self.base.symtab_mut().add_scope(); // New scope under the Constructor
        self.secvec_mut(vec).append(section, curscope);
        let templateid = self
            .base
            .symtab()
            .find_symbol_by_id(sym)
            .and_then(|s| s.as_section())
            .map(|sec| sec.get_template_id())
            .unwrap_or(0);
        self.secvec_mut(vec).set_next_index(templateid);
        vec
    }

    /// C++ `SleighCompile::finalNamedSection(SectionVector *vec,ConstructTpl *section)`
    /// (slgh_compile.cc:3317).
    pub fn final_named_section(&mut self, vec: u32, section: u32) -> u32 {
        let curscope = self.base.symtab().get_current_scope();
        self.secvec_mut(vec).append(section, curscope);
        self.base.symtab_mut().pop_scope(); // Pop the section scope
        vec
    }

    pub(super) fn get_unique_space_rc(&self) -> Rc<AddrSpace> {
        PcodeCompile::get_unique_space(self).expect("unique space")
    }
    pub(super) fn get_constant_space_rc(&self) -> Rc<AddrSpace> {
        PcodeCompile::get_constant_space(self).expect("constant space")
    }
    fn get_default_code_space_rc(&self) -> Rc<AddrSpace> {
        PcodeCompile::get_default_space(self).expect("default code space")
    }

    // -----------------------------------------------------------------------
    // p-code statement / expression / varnode builders (the bison `expr` /
    // `statement` / `varnode` / `jumpdest` / `sizedstar` actions; all forward
    // to the inherited `PcodeCompile` machinery).
    // -----------------------------------------------------------------------

    /// `statement: lhsvarnode '=' expr ';'` (slghparse.y:366).
    pub fn stmt_assign(&mut self, lhs: u32, expr: u32) -> u32 {
        let lhsvn = self.take_vntpl(lhs);
        let mut e = self.take_expr(expr);
        if let Err(err) = e.set_output(lhsvn) {
            self.report_current_error(&err.explain());
        }
        let ops = ExprTree::to_vector(e);
        self.alloc_oplist(ops)
    }

    /// `expr: varnode` (slghparse.y:392): `new ExprTree($1)`.
    pub fn expr_from_varnode(&mut self, vn: u32) -> u32 {
        let v = self.take_vntpl(vn);
        self.alloc_expr(ExprTree::new(v))
    }

    /// `expr op expr` / unary `expr` (slghparse.y) -> `pcode.createOp`.
    pub fn pcode_create_op(&mut self, opc: PcodeOpc, a: u32, b: Option<u32>) -> u32 {
        let oc = pcode_opc_to_opcode(opc);
        let av = self.take_expr(a);
        let res = match b {
            None => self.create_op(oc, av),
            Some(bid) => {
                let bv = self.take_expr(bid);
                self.create_op2(oc, av, bv)
            }
        };
        self.alloc_expr(res)
    }

    /// `goto`/`call`/`return`/`cbranch` statements -> `pcode.createOpNoOut`.
    ///
    /// The `a` argument arrives as a `jumpdest` (a [`VarnodeTpl`] id, wrapped
    /// here in a fresh `ExprTree` as the C++ `new ExprTree($2)`) for the direct
    /// BRANCH/CALL forms and for the CBRANCH destination; for the indirect
    /// BRANCHIND/CALLIND/RETURN forms it is already an `ExprTree` id.
    pub fn pcode_create_op_noout(&mut self, opc: PcodeOpc, a: u32, cond: Option<u32>) -> u32 {
        let oc = pcode_opc_to_opcode(opc);
        let av = match opc {
            // Direct branch/call destinations and the CBRANCH dest are jumpdests.
            PcodeOpc::Branch | PcodeOpc::Call | PcodeOpc::Cbranch => {
                let vn = self.take_vntpl(a);
                ExprTree::new(vn)
            }
            // Indirect forms (BRANCHIND/CALLIND/RETURN) are already expressions.
            _ => self.take_expr(a),
        };
        let ops = match cond {
            None => self.create_op_no_out(oc, av),
            Some(cid) => {
                let cv = self.take_expr(cid);
                // C++ `createOpNoOut(CPUI_CBRANCH, dest, cond)`: dest then cond.
                self.create_op_no_out2(oc, av, cv)
            }
        };
        self.alloc_oplist(ops)
    }

    /// `BUILD`/`DELAY_SLOT` statements -> `pcode.createOpConst`.
    pub fn pcode_create_op_const(&mut self, op: ConstOp, val: u64) -> u32 {
        let oc = match op {
            ConstOp::Build => BUILD,
            ConstOp::DelaySlot => DELAY_SLOT,
        };
        let ops = self.create_op_const(oc, val);
        self.alloc_oplist(ops)
    }

    /// `*[space]:sz expr '=' expr` -> `pcode.createStore`.
    pub fn pcode_create_store(&mut self, star: u32, ptr: u32, val: u32) -> u32 {
        let s = self.take_star(star);
        let p = self.take_expr(ptr);
        let v = self.take_expr(val);
        let ops = match self.create_store(s, p, v) {
            Ok(ops) => ops,
            Err(err) => {
                self.report_current_error(&err.explain());
                Vec::new()
            }
        };
        self.alloc_oplist(ops)
    }

    /// `*[space]:sz expr` load -> `pcode.createLoad`.
    pub fn pcode_create_load(&mut self, star: u32, ptr: u32) -> u32 {
        let s = self.take_star(star);
        let p = self.take_expr(ptr);
        let res = match self.create_load(s, p) {
            Ok(e) => e,
            Err(err) => {
                self.report_current_error(&err.explain());
                ExprTree::default()
            }
        };
        self.alloc_expr(res)
    }

    /// `USEROPSYM '(' paramlist ')'` no-out statement.
    pub fn pcode_create_user_op_noout(&mut self, sym: SymbolId, params: Vec<u32>) -> u32 {
        let pv: Vec<ExprTree> = params.into_iter().map(|p| self.take_expr(p)).collect();
        let usym = self.userop_symbol_clone(sym);
        let ops = match usym {
            Some(u) => self.create_user_op_no_out(&u, pv),
            None => Vec::new(),
        };
        self.alloc_oplist(ops)
    }

    /// `USEROPSYM '(' paramlist ')'` expr.
    pub fn pcode_create_user_op(&mut self, sym: SymbolId, params: Vec<u32>) -> u32 {
        let pv: Vec<ExprTree> = params.into_iter().map(|p| self.take_expr(p)).collect();
        let usym = self.userop_symbol_clone(sym);
        let res = match usym {
            Some(u) => self.create_user_op(&u, pv),
            None => ExprTree::default(),
        };
        self.alloc_expr(res)
    }

    /// `OP_CPOOLREF '(' paramlist ')'` -> `pcode.createVariadic(CPUI_CPOOLREF,...)`.
    pub fn pcode_create_variadic_cpoolref(&mut self, params: Vec<u32>) -> u32 {
        let pv: Vec<ExprTree> = params.into_iter().map(|p| self.take_expr(p)).collect();
        let res = self.create_variadic(OpCode::CPUI_CPOOLREF, pv);
        self.alloc_expr(res)
    }

    /// `specificsymbol '(' integervarnode ')'` -> SUBPIECE
    /// (`createOp(CPUI_SUBPIECE, ExprTree(sym->getVarnode()), ExprTree(intvn))`).
    /// `off` is the raw `integervarnode: INTEGER` value; build its constant
    /// varnode here (C++ `new VarnodeTpl(constspace, real(off), real(0))`).
    pub fn pcode_create_subpiece(&mut self, spec: SymbolId, off: u32) -> u32 {
        let vn = self.symbol_varnode(spec);
        let cs = self.get_constant_space_rc();
        let offvn = VarnodeTpl::new(
            ConstTpl::new_space(cs),
            ConstTpl::new_real(ConstType::Real, u64::from(off)),
            ConstTpl::new_real(ConstType::Real, 0),
        );
        let a = ExprTree::new(vn);
        let b = ExprTree::new(offvn);
        let res = self.create_op2(OpCode::CPUI_SUBPIECE, a, b);
        self.alloc_expr(res)
    }

    /// `specificsymbol ':' INTEGER` -> `createBitRange(sym,0,nbytes*8)`.
    pub fn pcode_create_bitrange_colon(&mut self, spec: SymbolId, nbytes: u64) -> u32 {
        self.create_bit_range_action(spec, 0, (nbytes as u32).wrapping_mul(8))
    }

    /// `specificsymbol '[' INTEGER ',' INTEGER ']'` -> `createBitRange(sym,off,size)`.
    pub fn pcode_create_bitrange_idx(&mut self, spec: SymbolId, off: u32, size: u32) -> u32 {
        self.create_bit_range_action(spec, off, size)
    }

    /// `BITSYM` -> `createBitRange(bitsym->getParentSymbol(),bitoffset,numbits)`.
    pub fn pcode_create_bitrange_bitsym(&mut self, bitsym: SymbolId) -> u32 {
        let (parent, off, num) = self
            .base
            .symtab()
            .find_symbol_by_id(bitsym)
            .and_then(|s| s.as_bitrange())
            .map(|b| (b.get_parent_symbol(), b.get_bit_offset(), b.num_bits()))
            .expect("bitrange symbol");
        self.create_bit_range_action(parent, off, num)
    }

    fn create_bit_range_action(&mut self, spec: SymbolId, off: u32, size: u32) -> u32 {
        // C++ `pcode.createBitRange(sym, off, size)`: the trait takes the
        // symbol's varnode + its name (for error messages / temp naming).
        let vn = self.symbol_varnode(spec);
        let name = self.symbol_name(spec);
        let res = match self.create_bit_range(vn, &name, off, size) {
            Ok(e) => e,
            Err(err) => {
                self.report_current_error(&err.explain());
                ExprTree::default()
            }
        };
        self.alloc_expr(res)
    }

    /// `lhsvarnode lvalue '[' off ',' size ']' '=' expr` -> assignBitRange.
    pub fn pcode_assign_bitrange_idx(&mut self, lhs: u32, off: u32, size: u32, expr: u32) -> u32 {
        let vn = self.take_vntpl(lhs);
        let e = self.take_expr(expr);
        let ops = match self.assign_bit_range(vn, off, size, e) {
            Ok(ops) => ops,
            Err(err) => {
                self.report_current_error(&err.explain());
                Vec::new()
            }
        };
        self.alloc_oplist(ops)
    }

    /// `BITSYM '=' expr` -> assignBitRange via the bitrange's parent varnode.
    pub fn pcode_assign_bitrange_bitsym(&mut self, bitsym: SymbolId, expr: u32) -> u32 {
        let (parent, off, num) = self
            .base
            .symtab()
            .find_symbol_by_id(bitsym)
            .and_then(|s| s.as_bitrange())
            .map(|b| (b.get_parent_symbol(), b.get_bit_offset(), b.num_bits()))
            .expect("bitrange symbol");
        let vn = self.symbol_varnode(parent);
        let e = self.take_expr(expr);
        let ops = match self.assign_bit_range(vn, off, num, e) {
            Ok(ops) => ops,
            Err(err) => {
                self.report_current_error(&err.explain());
                Vec::new()
            }
        };
        self.alloc_oplist(ops)
    }

    /// `String '=' expr` / `String ':' INTEGER '=' expr` -> `pcode.newOutput`.
    pub fn pcode_new_output(
        &mut self,
        islocal: bool,
        expr: u32,
        name: &[u8],
        size: Option<u64>,
    ) -> u32 {
        let e = self.take_expr(expr);
        let sz = size.unwrap_or(0) as u32;
        let ops = match self.new_output(islocal, e, name, sz) {
            Ok(ops) => ops,
            Err(err) => {
                self.report_current_error(&err.explain());
                Vec::new()
            }
        };
        self.alloc_oplist(ops)
    }

    /// `LOCAL_KEY String [':' INTEGER]` declaration -> `pcode.newLocalDefinition`.
    pub fn pcode_new_local_definition(&mut self, name: &[u8], size: Option<u64>) {
        let sz = size.unwrap_or(0) as u32;
        self.new_local_definition(name, sz);
    }

    /// `sizedstar` builders (slghparse.y:485-488).
    pub fn sizedstar_space_sz(&mut self, spacesym: SymbolId, size: u64) -> u32 {
        let spc = self.space_symbol_space(spacesym);
        self.alloc_star(StarQuality {
            id: ConstTpl::new_space(spc),
            size: size as u32,
        })
    }
    pub fn sizedstar_space(&mut self, spacesym: SymbolId) -> u32 {
        let spc = self.space_symbol_space(spacesym);
        self.alloc_star(StarQuality {
            id: ConstTpl::new_space(spc),
            size: 0,
        })
    }
    pub fn sizedstar_default_sz(&mut self, size: u64) -> u32 {
        let spc = self.get_default_code_space_rc();
        self.alloc_star(StarQuality {
            id: ConstTpl::new_space(spc),
            size: size as u32,
        })
    }
    pub fn sizedstar_default(&mut self) -> u32 {
        let spc = self.get_default_code_space_rc();
        self.alloc_star(StarQuality {
            id: ConstTpl::new_space(spc),
            size: 0,
        })
    }

    /// `jumpdest` builders (slghparse.y:490-497).
    pub fn jumpdest_jumpsym(&mut self, sym: SymbolId) -> u32 {
        let symvn = self.symbol_varnode(sym);
        let vn = VarnodeTpl::new(
            ConstTpl::new_type(ConstType::JCurspace),
            symvn.get_offset().clone(),
            ConstTpl::new_type(ConstType::JCurspaceSize),
        );
        self.alloc_vntpl(vn)
    }
    pub fn jumpdest_integer(&mut self, val: u64) -> u32 {
        let vn = VarnodeTpl::new(
            ConstTpl::new_type(ConstType::JCurspace),
            ConstTpl::new_real(ConstType::Real, val),
            ConstTpl::new_type(ConstType::JCurspaceSize),
        );
        self.alloc_vntpl(vn)
    }
    pub fn jumpdest_operandsym(&mut self, sym: SymbolId) -> u32 {
        let vn = self.symbol_varnode(sym);
        if let Some(s) = self.base.symtab_mut().find_symbol_by_id_mut(sym) {
            if let SymbolKind::Operand(op) = s.kind_mut() {
                op.set_code_address();
            }
        }
        self.alloc_vntpl(vn)
    }
    pub fn jumpdest_integer_space(&mut self, val: u64, spacesym: SymbolId) -> u32 {
        let spc = self.space_symbol_space(spacesym);
        let addr_size = spc.get_addr_size();
        let vn = VarnodeTpl::new(
            ConstTpl::new_space(spc),
            ConstTpl::new_real(ConstType::Real, val),
            ConstTpl::new_real(ConstType::Real, u64::from(addr_size)),
        );
        self.alloc_vntpl(vn)
    }
    pub fn jumpdest_label(&mut self, label: SymbolId) -> u32 {
        let idx = self
            .base
            .symtab()
            .find_symbol_by_id(label)
            .and_then(|s| s.as_label())
            .map(|l| l.get_index())
            .unwrap_or(0);
        let cs = self.get_constant_space_rc();
        let vn = VarnodeTpl::new(
            ConstTpl::new_space(cs),
            ConstTpl::new_real(ConstType::JRelative, u64::from(idx)),
            ConstTpl::new_real(ConstType::Real, 4), // sizeof(uintm) == 4
        );
        if let Some(s) = self.base.symtab_mut().find_symbol_by_id_mut(label) {
            if let Some(l) = s.as_label_mut() {
                l.increment_ref_count();
            }
        }
        self.alloc_vntpl(vn)
    }

    /// `varnode: specificsymbol` / `lhsvarnode: specificsymbol` /
    /// `exportvarnode: specificsymbol` -> `sym->getVarnode()`.
    pub fn varnode_spec(&mut self, spec: SymbolId) -> u32 {
        let vn = self.symbol_varnode(spec);
        self.alloc_vntpl(vn)
    }
    pub fn lhsvarnode_spec(&mut self, spec: SymbolId) -> u32 {
        let vn = self.symbol_varnode(spec);
        self.alloc_vntpl(vn)
    }
    pub fn exportvarnode_spec(&mut self, spec: SymbolId) -> u32 {
        let vn = self.symbol_varnode(spec);
        self.alloc_vntpl(vn)
    }
    pub fn exportvarnode_integer_colon(&mut self, val: u64, size: u64) -> u32 {
        let cs = self.get_constant_space_rc();
        let vn = VarnodeTpl::new(
            ConstTpl::new_space(cs),
            ConstTpl::new_real(ConstType::Real, val),
            ConstTpl::new_real(ConstType::Real, size),
        );
        self.alloc_vntpl(vn)
    }

    /// `integervarnode: INTEGER` (slghparse.y:476).
    pub fn intvn_integer(&mut self, val: u64) -> u32 {
        let cs = self.get_constant_space_rc();
        let vn = VarnodeTpl::new(
            ConstTpl::new_space(cs),
            ConstTpl::new_real(ConstType::Real, val),
            ConstTpl::new_real(ConstType::Real, 0),
        );
        self.alloc_vntpl(vn)
    }
    /// `integervarnode: INTEGER ':' INTEGER` (slghparse.y:478).
    pub fn intvn_integer_colon(&mut self, val: u64, size: u64) -> u32 {
        let cs = self.get_constant_space_rc();
        let vn = VarnodeTpl::new(
            ConstTpl::new_space(cs),
            ConstTpl::new_real(ConstType::Real, val),
            ConstTpl::new_real(ConstType::Real, size),
        );
        self.alloc_vntpl(vn)
    }
    /// `integervarnode: '&' varnode` / `'&' ':' INTEGER varnode` -> addressOf.
    pub fn pcode_address_of(&mut self, vn: u32, size: u64) -> u32 {
        let v = self.take_vntpl(vn);
        let res = self.address_of(v, size as u32);
        self.alloc_vntpl(res)
    }

    /// `label: LABELSYM` -> the existing label symbol id.
    pub fn label_sym(&mut self, sym: SymbolId) -> u32 {
        sym
    }
    /// `label: '<' STRING '>'` -> `pcode.defineLabel`: create a LabelTableSymbol.
    pub fn pcode_define_label(&mut self, name: &[u8]) -> u32 {
        let count = self.pcode.local_labelcount;
        self.pcode.local_labelcount = count.wrapping_add(1);
        let sym = SleighSymbol::new(name, SymbolKind::Label(LabelTableSymbol::new(count)));
        self.add_sleigh_symbol(sym)
    }

    /// `statement: label` -> `pcode.placeLabel`: build the LABELBUILD op.
    pub fn pcode_place_label(&mut self, label: SymbolId) -> u32 {
        let placed = self
            .base
            .symtab()
            .find_symbol_by_id(label)
            .and_then(|s| s.as_label())
            .map(|l| l.is_placed())
            .unwrap_or(false);
        if placed {
            let loc = self.symbol_location(label);
            let nm = self.symbol_name(label);
            self.report_error_loc(
                loc.as_ref(),
                &format!(
                    "Label '{}' is placed more than once",
                    String::from_utf8_lossy(&nm)
                ),
            );
        }
        let idx = self
            .base
            .symtab()
            .find_symbol_by_id(label)
            .and_then(|s| s.as_label())
            .map(|l| l.get_index())
            .unwrap_or(0);
        if let Some(s) = self.base.symtab_mut().find_symbol_by_id_mut(label) {
            if let Some(l) = s.as_label_mut() {
                l.set_placed();
            }
        }
        let cs = self.get_constant_space_rc();
        let mut op = OpTpl::new(LABELBUILD);
        op.add_input(VarnodeTpl::new(
            ConstTpl::new_space(cs),
            ConstTpl::new_real(ConstType::Real, u64::from(idx)),
            ConstTpl::new_real(ConstType::Real, 4),
        ));
        self.alloc_oplist(vec![op])
    }

    /// `MACROSYM '(' paramlist ')'` statement -> macro expansion placeholder.
    pub fn create_macro_use_stmt(&mut self, sym: SymbolId, param: Vec<u32>) -> u32 {
        let pv: Vec<ExprTree> = param.into_iter().map(|p| self.take_expr(p)).collect();
        let ops = self.create_macro_use(sym, pv);
        self.alloc_oplist(ops)
    }

    // ----- small symbol helpers -----

    fn symbol_varnode(&mut self, sym: SymbolId) -> VarnodeTpl {
        match self.base.symtab().get_varnode(sym) {
            Ok(v) => v,
            Err(err) => {
                self.report_current_error(&err.explain());
                VarnodeTpl::default()
            }
        }
    }
    fn space_symbol_space(&mut self, sym: SymbolId) -> Rc<AddrSpace> {
        self.base
            .symtab()
            .find_symbol_by_id(sym)
            .and_then(|s| match s.kind() {
                SymbolKind::Space(sp) => Some(Rc::clone(sp.get_space())),
                _ => None,
            })
            .unwrap_or_else(|| self.get_default_code_space_rc())
    }
    fn userop_symbol_clone(
        &mut self,
        sym: SymbolId,
    ) -> Option<crate::sleigh::slghsymbol::UserOpSymbol> {
        self.base
            .symtab()
            .find_symbol_by_id(sym)
            .and_then(|s| match s.kind() {
                SymbolKind::UserOp(u) => Some(u.clone()),
                _ => None,
            })
    }
    fn symbol_location(&self, sym: SymbolId) -> Option<Location> {
        self.symbol_loc.get(&sym).cloned()
    }
    pub(super) fn report_current_error(&mut self, msg: &str) {
        let loc = self.current_location();
        self.report_error_loc(Some(&loc), msg);
    }
}
