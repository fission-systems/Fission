//! The `ParserActions` trait impl for `SleighCompile`.

use super::*;

impl ParserActions for SleighCompile {
    fn set_endian(&mut self, big: i32) {
        SleighCompile::set_endian(self, big)
    }
    fn set_alignment(&mut self, val: i32) {
        SleighCompile::set_alignment(self, val)
    }
    fn define_token(&mut self, name: &[u8], sz: u64, endian: i32) -> SymbolId {
        SleighCompile::define_token(self, name, sz, endian)
    }
    fn add_token_field(&mut self, sym: SymbolId, qual: FieldQual) {
        SleighCompile::add_token_field(self, sym, FieldQuality::from_qual(qual))
    }
    fn context_prop_begin(&mut self, varsym: SymbolId) -> SymbolId {
        varsym
    }
    fn add_context_field(&mut self, sym: SymbolId, qual: FieldQual) -> bool {
        SleighCompile::add_context_field(self, sym, FieldQuality::from_qual(qual))
    }
    fn new_space(&mut self, qual: SpaceQual) {
        let kind = if qual.is_register {
            SpaceType::Register
        } else {
            SpaceType::Ram
        };
        SleighCompile::new_space(
            self,
            SpaceQuality {
                name: qual.name,
                kind,
                size: qual.size as u32,
                wordsize: qual.wordsize as u32,
                isdefault: qual.isdefault,
            },
        )
    }
    fn define_varnodes(&mut self, spacesym: SymbolId, off: u64, size: u64, names: Vec<Vec<u8>>) {
        SleighCompile::define_varnodes(self, spacesym, off, size, names)
    }
    fn define_bitrange(&mut self, name: &[u8], sym: SymbolId, bitoffset: u32, numb: u32) {
        SleighCompile::define_bitrange(self, name, sym, bitoffset, numb)
    }
    fn add_user_op(&mut self, names: Vec<Vec<u8>>) {
        SleighCompile::add_user_op(self, names)
    }
    fn attach_values(&mut self, symlist: Vec<SymbolId>, numlist: Vec<i64>) {
        SleighCompile::attach_values(self, symlist, numlist)
    }
    fn attach_names(&mut self, symlist: Vec<SymbolId>, names: Vec<Vec<u8>>) {
        SleighCompile::attach_names(self, symlist, names)
    }
    fn attach_varnodes(&mut self, symlist: Vec<SymbolId>, varlist: Vec<SymbolId>) {
        SleighCompile::attach_varnodes(self, symlist, varlist)
    }
    fn build_macro(&mut self, sym: SymbolId, rtl: u32) {
        SleighCompile::build_macro(self, sym, rtl)
    }
    fn create_macro(&mut self, name: &[u8], params: Vec<Vec<u8>>) -> SymbolId {
        SleighCompile::create_macro(self, name, params)
    }
    fn push_with(&mut self, ss: Option<SymbolId>, pateq: Option<u32>, contvec: Option<Vec<u32>>) {
        SleighCompile::push_with(self, ss, pateq, contvec)
    }
    fn pop_with(&mut self) {
        SleighCompile::pop_with(self)
    }
    fn new_table(&mut self, nm: &[u8]) -> SymbolId {
        SleighCompile::new_table(self, nm)
    }
    fn create_constructor(&mut self, sym: Option<SymbolId>) -> u32 {
        SleighCompile::create_constructor(self, sym)
    }
    fn add_syntax(&mut self, ct: u32, syntax: &[u8]) {
        SleighCompile::add_syntax(self, ct, syntax)
    }
    fn new_operand(&mut self, ct: u32, nm: &[u8]) {
        SleighCompile::new_operand(self, ct, nm)
    }
    fn is_in_root(&self, ct: u32) -> bool {
        self.base.get_root() == Some(self.constructor_refs[ct as usize].table_id)
    }
    fn build_constructor(
        &mut self,
        big: u32,
        pateq: Option<u32>,
        contvec: Option<Vec<u32>>,
        vec: u32,
    ) {
        let v = if vec == u32::MAX { None } else { Some(vec) };
        SleighCompile::build_constructor_ws4c(self, big, pateq, contvec, v)
    }
    fn standalone_section(&mut self, main: u32) -> u32 {
        SleighCompile::standalone_section(self, main)
    }
    fn final_named_section(&mut self, vec: u32, section: u32) -> u32 {
        SleighCompile::final_named_section(self, vec, section)
    }
    fn first_named_section(&mut self, main: u32, sym: SymbolId) -> u32 {
        SleighCompile::first_named_section(self, main, sym)
    }
    fn next_named_section(&mut self, vec: u32, section: u32, sym: SymbolId) -> u32 {
        SleighCompile::next_named_section(self, vec, section, sym)
    }
    fn new_section_symbol(&mut self, nm: &[u8]) -> SymbolId {
        SleighCompile::new_section_symbol(self, nm)
    }
    fn enter_section(&mut self) -> u32 {
        SleighCompile::enter_section(self)
    }
    fn finish_main_rtl(&mut self, rtlmid: u32) -> u32 {
        SleighCompile::finish_main_rtl(self, rtlmid)
    }
    fn set_result_varnode(&mut self, ct: u32, vn: u32) -> u32 {
        SleighCompile::set_result_varnode(self, ct, vn)
    }
    fn set_result_star_varnode(&mut self, ct: u32, star: u32, vn: u32) -> u32 {
        SleighCompile::set_result_star_varnode(self, ct, star, vn)
    }
    fn rtl_add_oplist(&mut self, sec: u32, stmt: u32) -> bool {
        SleighCompile::rtl_add_oplist(self, sec, stmt)
    }
    fn peq_and(&mut self, l: u32, r: u32) -> u32 {
        self.arena.alloc(PatternEquation::And { left: l, right: r })
    }
    fn peq_or(&mut self, l: u32, r: u32) -> u32 {
        self.arena.alloc(PatternEquation::Or { left: l, right: r })
    }
    fn peq_cat(&mut self, l: u32, r: u32) -> u32 {
        self.arena.alloc(PatternEquation::Cat { left: l, right: r })
    }
    fn peq_left_ellipsis(&mut self, e: u32) -> u32 {
        self.arena.alloc(PatternEquation::LeftEllipsis { eq: e })
    }
    fn peq_right_ellipsis(&mut self, e: u32) -> u32 {
        self.arena.alloc(PatternEquation::RightEllipsis { eq: e })
    }
    fn peq_equal(&mut self, fam: SymbolId, rhs: u32) -> u32 {
        self.build_cmp_equation(fam, rhs, CmpKind::Equal)
    }
    fn peq_notequal(&mut self, fam: SymbolId, rhs: u32) -> u32 {
        self.build_cmp_equation(fam, rhs, CmpKind::NotEqual)
    }
    fn peq_less(&mut self, fam: SymbolId, rhs: u32) -> u32 {
        self.build_cmp_equation(fam, rhs, CmpKind::Less)
    }
    fn peq_lessequal(&mut self, fam: SymbolId, rhs: u32) -> u32 {
        self.build_cmp_equation(fam, rhs, CmpKind::LessEqual)
    }
    fn peq_greater(&mut self, fam: SymbolId, rhs: u32) -> u32 {
        self.build_cmp_equation(fam, rhs, CmpKind::Greater)
    }
    fn peq_greaterequal(&mut self, fam: SymbolId, rhs: u32) -> u32 {
        self.build_cmp_equation(fam, rhs, CmpKind::GreaterEqual)
    }
    fn constrain_operand(&mut self, sym: SymbolId, patexp: u32) -> Option<u32> {
        SleighCompile::constrain_operand(self, sym, patexp)
    }
    fn peq_operand_equation(&mut self, sym: SymbolId) -> u32 {
        let index = self
            .base
            .symtab()
            .find_symbol_by_id(sym)
            .and_then(|s| match s.kind() {
                crate::sleigh::slghsymbol::SymbolKind::Operand(o) => Some(o.get_index()),
                _ => None,
            })
            .unwrap_or(0);
        self.arena.alloc(PatternEquation::Operand { index })
    }
    fn self_define(&mut self, sym: SymbolId) {
        SleighCompile::self_define(self, sym)
    }
    fn peq_unconstrained(&mut self, spec: SymbolId) -> u32 {
        let patex = self
            .base
            .symtab()
            .find_symbol_by_id(spec)
            .and_then(|s| s.get_pattern_expression().ok().flatten())
            .unwrap_or(PatternExpression::Value(PatternValue::ConstantValue(
                ConstantValue::new(0),
            )));
        self.arena.alloc(PatternEquation::Unconstrained { patex })
    }
    fn define_invisible_operand(&mut self, sym: SymbolId) -> Option<u32> {
        SleighCompile::define_invisible_operand(self, sym)
    }
    fn pexp_constant(&mut self, val: i64) -> u32 {
        let id = self.patexp.len() as u32;
        self.patexp
            .push(PatternExpression::Value(PatternValue::ConstantValue(
                ConstantValue::new(val),
            )));
        id
    }
    fn pexp_family_value(&mut self, fam: SymbolId) -> u32 {
        let pv = self
            .family_patval(fam)
            .unwrap_or(PatternValue::ConstantValue(ConstantValue::new(0)));
        let id = self.patexp.len() as u32;
        self.patexp.push(PatternExpression::Value(pv));
        id
    }
    fn pexp_spec_expression(&mut self, spec: SymbolId) -> u32 {
        let pe = self
            .base
            .symtab()
            .find_symbol_by_id(spec)
            .and_then(|s| s.get_pattern_expression().ok().flatten())
            .unwrap_or(PatternExpression::Value(PatternValue::ConstantValue(
                ConstantValue::new(0),
            )));
        let id = self.patexp.len() as u32;
        self.patexp.push(pe);
        id
    }
    fn pexp_plus(&mut self, l: u32, r: u32) -> u32 {
        self.build_binexp(l, r, BinKind::Plus)
    }
    fn pexp_sub(&mut self, l: u32, r: u32) -> u32 {
        self.build_binexp(l, r, BinKind::Sub)
    }
    fn pexp_mult(&mut self, l: u32, r: u32) -> u32 {
        self.build_binexp(l, r, BinKind::Mult)
    }
    fn pexp_leftshift(&mut self, l: u32, r: u32) -> u32 {
        self.build_binexp(l, r, BinKind::LeftShift)
    }
    fn pexp_rightshift(&mut self, l: u32, r: u32) -> u32 {
        self.build_binexp(l, r, BinKind::RightShift)
    }
    fn pexp_and(&mut self, l: u32, r: u32) -> u32 {
        self.build_binexp(l, r, BinKind::And)
    }
    fn pexp_or(&mut self, l: u32, r: u32) -> u32 {
        self.build_binexp(l, r, BinKind::Or)
    }
    fn pexp_xor(&mut self, l: u32, r: u32) -> u32 {
        self.build_binexp(l, r, BinKind::Xor)
    }
    fn pexp_div(&mut self, l: u32, r: u32) -> u32 {
        self.build_binexp(l, r, BinKind::Div)
    }
    fn pexp_minus(&mut self, e: u32) -> u32 {
        let u = crate::sleigh::slghpatexpress::UnaryExpression::new(self.patexp_get(e));
        let id = self.patexp.len() as u32;
        self.patexp.push(PatternExpression::Minus(u));
        id
    }
    fn pexp_not(&mut self, e: u32) -> u32 {
        let u = crate::sleigh::slghpatexpress::UnaryExpression::new(self.patexp_get(e));
        let id = self.patexp.len() as u32;
        self.patexp.push(PatternExpression::Not(u));
        id
    }
    fn context_mod(&mut self, vec: &mut Vec<u32>, sym: SymbolId, pe: u32) -> bool {
        SleighCompile::context_mod(self, vec, sym, pe)
    }
    fn context_set(&mut self, vec: &mut Vec<u32>, sym: SymbolId, cvar: SymbolId) {
        SleighCompile::context_set(self, vec, sym, cvar)
    }
    fn define_operand(&mut self, sym: SymbolId, patexp: u32) {
        SleighCompile::define_operand(self, sym, patexp)
    }
    fn pcode_new_local_definition(&mut self, name: &[u8], size: Option<u64>) {
        SleighCompile::pcode_new_local_definition(self, name, size)
    }
    fn pcode_new_output(
        &mut self,
        islocal: bool,
        expr: u32,
        name: &[u8],
        size: Option<u64>,
    ) -> u32 {
        SleighCompile::pcode_new_output(self, islocal, expr, name, size)
    }
    fn stmt_assign(&mut self, lhs: u32, expr: u32) -> u32 {
        SleighCompile::stmt_assign(self, lhs, expr)
    }
    fn pcode_create_store(&mut self, star: u32, ptr: u32, val: u32) -> u32 {
        SleighCompile::pcode_create_store(self, star, ptr, val)
    }
    fn pcode_create_user_op_noout(&mut self, sym: SymbolId, params: Vec<u32>) -> u32 {
        SleighCompile::pcode_create_user_op_noout(self, sym, params)
    }
    fn pcode_assign_bitrange_idx(&mut self, lhs: u32, off: u32, size: u32, expr: u32) -> u32 {
        SleighCompile::pcode_assign_bitrange_idx(self, lhs, off, size, expr)
    }
    fn pcode_assign_bitrange_bitsym(&mut self, bitsym: SymbolId, expr: u32) -> u32 {
        SleighCompile::pcode_assign_bitrange_bitsym(self, bitsym, expr)
    }
    fn pcode_create_op_const(&mut self, op: ConstOp, val: u64) -> u32 {
        SleighCompile::pcode_create_op_const(self, op, val)
    }
    fn create_cross_build(&mut self, addr: u32, sym: SymbolId) -> u32 {
        SleighCompile::create_cross_build(self, addr, sym)
    }
    fn pcode_create_op_noout(&mut self, opc: PcodeOpc, a: u32, cond: Option<u32>) -> u32 {
        SleighCompile::pcode_create_op_noout(self, opc, a, cond)
    }
    fn create_macro_use_stmt(&mut self, sym: SymbolId, param: Vec<u32>) -> u32 {
        SleighCompile::create_macro_use_stmt(self, sym, param)
    }
    fn pcode_place_label(&mut self, label: SymbolId) -> u32 {
        SleighCompile::pcode_place_label(self, label)
    }
    fn expr_from_varnode(&mut self, vn: u32) -> u32 {
        SleighCompile::expr_from_varnode(self, vn)
    }
    fn pcode_create_load(&mut self, star: u32, ptr: u32) -> u32 {
        SleighCompile::pcode_create_load(self, star, ptr)
    }
    fn pcode_create_op(&mut self, opc: PcodeOpc, a: u32, b: Option<u32>) -> u32 {
        SleighCompile::pcode_create_op(self, opc, a, b)
    }
    fn pcode_create_bitrange_colon(&mut self, spec: SymbolId, nbytes: u64) -> u32 {
        SleighCompile::pcode_create_bitrange_colon(self, spec, nbytes)
    }
    fn pcode_create_bitrange_idx(&mut self, spec: SymbolId, off: u32, size: u32) -> u32 {
        SleighCompile::pcode_create_bitrange_idx(self, spec, off, size)
    }
    fn pcode_create_bitrange_bitsym(&mut self, bitsym: SymbolId) -> u32 {
        SleighCompile::pcode_create_bitrange_bitsym(self, bitsym)
    }
    fn pcode_create_user_op(&mut self, sym: SymbolId, params: Vec<u32>) -> u32 {
        SleighCompile::pcode_create_user_op(self, sym, params)
    }
    fn pcode_create_variadic_cpoolref(&mut self, params: Vec<u32>) -> u32 {
        SleighCompile::pcode_create_variadic_cpoolref(self, params)
    }
    fn pcode_create_subpiece(&mut self, spec: SymbolId, off: u32) -> u32 {
        SleighCompile::pcode_create_subpiece(self, spec, off)
    }
    fn sizedstar_space_sz(&mut self, spacesym: SymbolId, size: u64) -> u32 {
        SleighCompile::sizedstar_space_sz(self, spacesym, size)
    }
    fn sizedstar_space(&mut self, spacesym: SymbolId) -> u32 {
        SleighCompile::sizedstar_space(self, spacesym)
    }
    fn sizedstar_default_sz(&mut self, size: u64) -> u32 {
        SleighCompile::sizedstar_default_sz(self, size)
    }
    fn sizedstar_default(&mut self) -> u32 {
        SleighCompile::sizedstar_default(self)
    }
    fn jumpdest_jumpsym(&mut self, sym: SymbolId) -> u32 {
        SleighCompile::jumpdest_jumpsym(self, sym)
    }
    fn jumpdest_integer(&mut self, val: u64) -> u32 {
        SleighCompile::jumpdest_integer(self, val)
    }
    fn jumpdest_operandsym(&mut self, sym: SymbolId) -> u32 {
        SleighCompile::jumpdest_operandsym(self, sym)
    }
    fn jumpdest_integer_space(&mut self, val: u64, spacesym: SymbolId) -> u32 {
        SleighCompile::jumpdest_integer_space(self, val, spacesym)
    }
    fn jumpdest_label(&mut self, label: SymbolId) -> u32 {
        SleighCompile::jumpdest_label(self, label)
    }
    fn varnode_spec(&mut self, spec: SymbolId) -> u32 {
        SleighCompile::varnode_spec(self, spec)
    }
    fn intvn_integer(&mut self, val: u64) -> u32 {
        SleighCompile::intvn_integer(self, val)
    }
    fn intvn_integer_colon(&mut self, val: u64, size: u64) -> u32 {
        SleighCompile::intvn_integer_colon(self, val, size)
    }
    fn pcode_address_of(&mut self, vn: u32, size: u64) -> u32 {
        SleighCompile::pcode_address_of(self, vn, size)
    }
    fn lhsvarnode_spec(&mut self, spec: SymbolId) -> u32 {
        SleighCompile::lhsvarnode_spec(self, spec)
    }
    fn exportvarnode_spec(&mut self, spec: SymbolId) -> u32 {
        SleighCompile::exportvarnode_spec(self, spec)
    }
    fn exportvarnode_integer_colon(&mut self, val: u64, size: u64) -> u32 {
        SleighCompile::exportvarnode_integer_colon(self, val, size)
    }
    fn label_sym(&mut self, sym: SymbolId) -> u32 {
        SleighCompile::label_sym(self, sym)
    }
    fn pcode_define_label(&mut self, name: &[u8]) -> u32 {
        SleighCompile::pcode_define_label(self, name)
    }
    fn resolve_symbol(&mut self, name: &[u8]) -> SymbolId {
        self.base
            .symtab()
            .find_symbol(name)
            .map(|s| s.get_id())
            .unwrap_or(NO_SYMBOL)
    }
    fn operand_index(&mut self, sym: SymbolId) -> u32 {
        self.base
            .symtab()
            .find_symbol_by_id(sym)
            .and_then(|s| match s.kind() {
                crate::sleigh::slghsymbol::SymbolKind::Operand(o) => Some(o.get_index() as u32),
                _ => None,
            })
            .unwrap_or(0)
    }
    fn report_error(&mut self, msg: &str) {
        SleighCompile::report_error(self, msg)
    }
}
