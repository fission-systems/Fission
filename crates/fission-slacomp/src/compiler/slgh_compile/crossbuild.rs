//! Crossbuild and per-constructor section finalize methods of `SleighCompile`.

use super::*;

impl SleighCompile {
    // -----------------------------------------------------------------------
    // crossbuild
    // -----------------------------------------------------------------------

    /// C++ `SleighCompile::createCrossBuild(VarnodeTpl *addr,SectionSymbol *sym)`
    /// (slgh_compile.cc:3330).
    pub fn create_cross_build(&mut self, addr: u32, sym: SymbolId) -> u32 {
        self.unique_allocatemask = 1;
        let templateid = self
            .base
            .symtab()
            .find_symbol_by_id(sym)
            .and_then(|s| s.as_section())
            .map(|sec| sec.get_template_id())
            .unwrap_or(0);
        let addrvn = self.take_vntpl(addr);
        let cs = self.get_constant_space_rc();
        let sectionid = VarnodeTpl::new(
            ConstTpl::new_space(cs),
            ConstTpl::new_real(ConstType::Real, templateid as u64),
            ConstTpl::new_real(ConstType::Real, 4),
        );
        let mut op = OpTpl::new(CROSSBUILD);
        op.add_input(addrvn);
        op.add_input(sectionid);
        if let Some(s) = self.base.symtab_mut().find_symbol_by_id_mut(sym) {
            if let Some(sec) = s.as_section_mut() {
                sec.increment_ref_count();
            }
        }
        self.alloc_oplist(vec![op])
    }

    // -----------------------------------------------------------------------
    // per-constructor section finalize + the process()-time crossbuild shift
    // -----------------------------------------------------------------------

    /// Takes the parser arena's section vector and builds the constructor.
    pub fn build_constructor_ws4c(
        &mut self,
        big: u32,
        pateq: Option<u32>,
        contvec: Option<Vec<u32>>,
        vec: Option<u32>,
    ) {
        let sections = vec.map(|id| self.take_secvec(id));
        self.build_constructor(big, pateq, contvec, sections);
    }

    /// C++ `WithBlock::collectAndPrependContext` (slgh_compile.hh): prepend each
    /// with-block's context changes (outermost first) to this ctor's.
    pub(super) fn collect_and_prepend_context(
        &mut self,
        contvec: Option<Vec<u32>>,
    ) -> Vec<ContextChange> {
        let mut changes: Vec<_> = self
            .withstack
            .iter()
            .flat_map(|block| block.contvec.iter().cloned())
            .collect();
        if let Some(local) = contvec {
            changes.extend(local.into_iter().map(|id| self.take_context_change(id)));
        }
        changes
    }

    /// C++ `SleighCompile::finalizeSections(Constructor *big,SectionVector *vec)`
    /// (slgh_compile.cc:3436).
    pub(super) fn finalize_sections(&mut self, big: u32, sections: &SectionVector) -> bool {
        let ctor = self.constructor_refs[big as usize];
        let parent = self.constructor_parent(ctor);
        let root = self.base.get_root();
        let mut errors: Vec<String> = Vec::new();

        let mut cur = sections.get_main_pair();
        let mut i: i32 = -1;
        let mut sectionstring = String::from("   Main section: ");
        let max = sections.get_max_id();
        loop {
            let errstring = self.base.symtab().check_symbols(cur.scope.unwrap_or(0));
            if !errstring.is_empty() {
                errors.push(format!("{sectionstring}{errstring}"));
            } else if let Some(secid) = cur.section {
                let mut body = self.take_section(secid);
                if !self.expand_macros(&mut body) {
                    errors.push(format!("{sectionstring}Could not expand macros"));
                }
                let operand_ids = self.constructor_operands(ctor);
                let mut check = self.base.symtab().mark_subtable_operands(operand_ids);
                let cs = self.get_constant_space_rc();
                let res = body.fillin_build(&mut check, &cs);
                if res == 1 {
                    errors.push(format!("{sectionstring}Duplicate BUILD statements"));
                }
                if res == 2 {
                    errors.push(format!("{sectionstring}Unnecessary BUILD statements"));
                }
                if !crate::sleigh::pcodecompile::propagate_size(&mut body).unwrap_or(false) {
                    errors.push(format!(
                        "{sectionstring}Could not resolve at least 1 variable size"
                    ));
                }
                // put the (mutated) section back
                self.put_section(secid, body);
            }
            if i < 0 {
                // Main-section-only potential errors.
                let has_result = cur
                    .section
                    .map(|sid| {
                        self.section_ref(sid)
                            .map(|s| s.get_result().is_some())
                            .unwrap_or(false)
                    })
                    .unwrap_or(false);
                if has_result {
                    if parent == root {
                        errors.push("   Cannot have export statement in root constructor".into());
                    } else if !self.force_export_size(cur.section.unwrap()) {
                        errors.push("   Size of export is unknown".into());
                    }
                }
            }
            // Delay slot handling.
            if let Some(sid) = cur.section {
                let delay = self.section_ref(sid).map(|s| s.delay_slot()).unwrap_or(0);
                if delay != 0 {
                    if root != parent {
                        let loc = self.constructor_location(ctor);
                        self.report_warning_loc(
                            Some(&loc),
                            "Delay slot used in non-root constructor",
                        );
                    }
                    if delay > self.maxdelayslotbytes {
                        self.maxdelayslotbytes = delay;
                    }
                }
            }
            // Advance to the next non-null named section.
            loop {
                i += 1;
                if i >= max {
                    break;
                }
                cur = sections.get_named_pair(i);
                if cur.section.is_some() {
                    break;
                }
            }
            if i >= max {
                break;
            }
            let secsym = self.sections[i as usize];
            let nm = self.symbol_name(secsym);
            sectionstring = format!("   {} section: ", String::from_utf8_lossy(&nm));
        }
        if !errors.is_empty() {
            let loc = self.constructor_location(ctor);
            let mut info = String::from("in ");
            self.constructor_print_info(ctor, &mut info);
            self.report_error_loc(Some(&loc), &info);
            for e in &errors {
                self.report_error_loc(Some(&loc), e);
            }
            return false;
        }
        // Update the base maxdelayslotbytes (C++ stores it on SleighBase).
        self.base.set_max_delay_slot_bytes(self.maxdelayslotbytes);
        true
    }

    /// C++ `SleighCompile::forceExportSize(ConstructTpl *ct)` (slgh_compile.cc:3541).
    fn force_export_size(&mut self, secid: u32) -> bool {
        // Operate on the owned section in the arena.
        let mut body = self.take_section(secid);
        let ok = self.force_export_size_inner(&mut body);
        self.put_section(secid, body);
        ok
    }

    fn force_export_size_inner(&mut self, ct: &mut ConstructTpl) -> bool {
        let (ptr_uniq_zero, space_uniq_zero, offset) = match ct.get_result() {
            None => return true,
            Some(result) => (
                result.get_ptr_space().is_unique_space() && result.get_ptr_size().is_zero(),
                result.get_space().is_unique_space() && result.get_size().is_zero(),
                result.get_ptr_offset().clone(),
            ),
        };
        if ptr_uniq_zero {
            match find_size(&offset, ct) {
                Some(sz) => ct.get_result_mut().unwrap().set_ptr_size(sz),
                None => return false,
            }
        } else if space_uniq_zero {
            match find_size(&offset, ct) {
                Some(sz) => ct.get_result_mut().unwrap().set_size(sz),
                None => return false,
            }
        }
        true
    }

    /// C++ `SleighCompile::expandMacros(ConstructTpl *ctpl)` (slgh_compile.cc:3397).
    pub(super) fn expand_macros(&mut self, ctpl: &mut ConstructTpl) -> bool {
        use crate::sleigh::semantics::PcodeBuilder;
        let oldops = std::mem::take(ctpl.get_opvec_mut());
        let mut newvec: Vec<OpTpl> = Vec::new();
        for op in oldops {
            if op.get_opcode() == MACROBUILD {
                let index = op.get_in(0).get_offset().get_real() as usize;
                let Some(macro_tpl) = self.macro_bodies.get(index).cloned() else {
                    *ctpl.get_opvec_mut() = newvec;
                    return false;
                };
                let labelbase = ctpl.num_labels();
                let haserror = {
                    let mut builder = crate::compiler::pcodecompile_actions::MacroBuilder::new(
                        self,
                        &mut newvec,
                        labelbase,
                    );
                    if builder.set_macro_op(&op).is_err() {
                        true
                    } else {
                        let r = builder.build(Some(&macro_tpl), -1);
                        r.is_err() || builder.has_error()
                    }
                };
                ctpl.set_num_labels(ctpl.num_labels() + macro_tpl.num_labels());
                if haserror {
                    *ctpl.get_opvec_mut() = newvec;
                    return false;
                }
            } else {
                newvec.push(op);
            }
        }
        *ctpl.get_opvec_mut() = newvec;
        true
    }

    /// C++ `SleighCompile::checkUniqueAllocation` (slgh_compile.cc:3638).
    pub(super) fn check_unique_allocation(&mut self) {
        if self.unique_allocatemask == 0 {
            return;
        }
        self.unique_allocatemask = 0xff; // 8 bits of free space
                                         // C++ `unique_allocatemask` is a SleighBase member; the compile-side
                                         // mirror above must be written through so the sla header's `uniqmask`
                                         // attribute is emitted (encode reads SleighBase::unique_allocatemask).
        self.base.set_unique_allocatemask(self.unique_allocatemask);
        if let Some(root) = self.base.get_root() {
            self.shift_unique_table(root);
        }
        for i in 0..self.tables.len() {
            self.shift_unique_table(self.tables[i]);
        }
        let mut ubase = self.base.get_unique_base();
        ubase += 1 << UNIQUE_CROSSBUILD_POSITION;
        ubase <<= UNIQUE_CROSSBUILD_NUMBITS;
        self.base.set_unique_base(ubase);
    }

    fn shift_unique_table(&mut self, table_id: SymbolId) {
        for ct_id in 0..self.constructor_count(table_id) {
            let ctor = ConstructorRef { table_id, ct_id };
            if let Some(handle) = self.constructor(ctor).get_templ() {
                if let Some(tpl) = self.base.template_mut(handle) {
                    shift_unique_construct(tpl);
                }
            }
            let sections = self.constructor(ctor).get_num_sections();
            for section in 0..sections {
                if let Some(handle) = self.constructor(ctor).get_named_templ(section) {
                    if let Some(tpl) = self.base.template_mut(handle) {
                        shift_unique_construct(tpl);
                    }
                }
            }
        }
    }

    // ---- small constructor helpers ----

    fn constructor_parent(&self, ctor: ConstructorRef) -> Option<SymbolId> {
        self.base
            .symtab()
            .get_constructor(ctor)
            .ok()
            .and_then(|ct| ct.get_parent())
    }
    fn constructor_operands(&self, ctor: ConstructorRef) -> &[SymbolId] {
        self.base
            .symtab()
            .get_constructor(ctor)
            .map(|ct| ct.get_operands())
            .unwrap_or_default()
    }
    fn constructor_print_info(&self, ctor: ConstructorRef, out: &mut String) {
        if let Ok(ct) = self.base.symtab().get_constructor(ctor) {
            let _ = ct.print_info(out, self.base.symtab());
        }
    }
}
