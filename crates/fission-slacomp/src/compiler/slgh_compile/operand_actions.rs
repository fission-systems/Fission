//! Operand, equation, context and macro action methods of `SleighCompile`.

use super::*;

impl SleighCompile {
    // -----------------------------------------------------------------------
    // operand / equation / context actions
    // -----------------------------------------------------------------------

    /// C++ `SleighCompile::constrainOperand(OperandSymbol *sym,PatternExpression *patexp)`
    /// (slgh_compile.cc:3000).
    pub fn constrain_operand(&mut self, sym: SymbolId, patexp: u32) -> Option<u32> {
        // If the operand is already defined as a family symbol, this must be a
        // constraint (an EqualEquation on the family's pattern value).
        let defining = self
            .base
            .symtab()
            .find_symbol_by_id(sym)
            .and_then(|s| match s.kind() {
                SymbolKind::Operand(op) => op.get_defining_symbol(),
                _ => None,
            });
        let fam_patval = defining.and_then(|d| self.family_patval(d));
        match fam_patval {
            Some(lhs) => {
                let rhs = self.patexp_get(patexp);
                Some(self.arena.alloc(PatternEquation::Equal { lhs, rhs }))
            }
            None => {
                // Operand currently undefined — cannot constrain.
                None
            }
        }
    }

    /// C++ `SleighCompile::defineOperand(OperandSymbol *sym,PatternExpression *patexp)`
    /// (slgh_compile.cc:3022).
    pub fn define_operand(&mut self, sym: SymbolId, patexp: u32) {
        let pe = self.patexp_get(patexp);
        let res = self
            .base
            .symtab_mut()
            .find_symbol_by_id_mut(sym)
            .and_then(|s| match s.kind_mut() {
                SymbolKind::Operand(op) => Some(op.define_operand_expression(pe)),
                _ => None,
            });
        match res {
            Some(Ok(())) => {
                // Offset is irrelevant: no pattern directly on this operand.
                if let Some(s) = self.base.symtab_mut().find_symbol_by_id_mut(sym) {
                    if let SymbolKind::Operand(op) = s.kind_mut() {
                        op.set_offset_irrelevant();
                    }
                }
            }
            Some(Err(err)) => self.report_current_error(&err.explain()),
            None => {}
        }
    }

    /// C++ `SleighCompile::defineInvisibleOperand(TripleSymbol *sym)`
    /// (slgh_compile.cc:3044).
    pub fn define_invisible_operand(&mut self, sym: SymbolId) -> Option<u32> {
        let curct = self.curct?;
        let ctor = self.constructor_refs[curct as usize];
        let index = self.constructor(ctor).get_num_operands();
        let name = self.symbol_name(sym);
        let opsym = SleighSymbol::new_operand(&name, index, ctor);
        let opid = self.add_sleigh_symbol(opsym);
        self.constructor_mut(ctor).add_invisible_operand(opid);
        let res = self.arena.alloc(PatternEquation::Operand { index });
        // Define the operand from the triple symbol.
        let tp = self
            .base
            .symtab()
            .find_symbol_by_id(sym)
            .map(|s| s.get_type());
        let defres = match tp {
            Some(SymbolType::Value) | Some(SymbolType::Context) => {
                let pe = self
                    .base
                    .symtab()
                    .find_symbol_by_id(sym)
                    .and_then(|s| s.get_pattern_expression().ok().flatten());
                pe.map(|pe| {
                    self.base
                        .symtab_mut()
                        .find_symbol_by_id_mut(opid)
                        .and_then(|s| match s.kind_mut() {
                            SymbolKind::Operand(op) => Some(op.define_operand_expression(pe)),
                            _ => None,
                        })
                })
            }
            _ => Some(
                self.base
                    .symtab_mut()
                    .find_symbol_by_id_mut(opid)
                    .and_then(|s| match s.kind_mut() {
                        SymbolKind::Operand(op) => Some(op.define_operand_symbol(sym)),
                        _ => None,
                    }),
            ),
        };
        if let Some(Some(Err(err))) = defres {
            self.report_current_error(&err.explain());
        }
        Some(res)
    }

    /// C++ `SleighCompile::selfDefine(OperandSymbol *sym)` (slgh_compile.cc:3072).
    pub fn self_define(&mut self, sym: SymbolId) {
        let name = self.symbol_name(sym);
        // glob = symtab.findSymbol(name, 1)  (skip the current scope)
        let glob = self
            .base
            .symtab()
            .find_symbol_skip(&name, 1)
            .map(|s| s.get_id());
        let glob = match glob {
            Some(g) => g,
            None => {
                self.report_current_error(&format!(
                    "No matching global symbol '{}'",
                    String::from_utf8_lossy(&name)
                ));
                return;
            }
        };
        let tp = self
            .base
            .symtab()
            .find_symbol_by_id(glob)
            .map(|s| s.get_type());
        let defres = match tp {
            Some(SymbolType::Value) | Some(SymbolType::Context) => {
                let pe = self
                    .base
                    .symtab()
                    .find_symbol_by_id(glob)
                    .and_then(|s| s.get_pattern_expression().ok().flatten());
                pe.map(|pe| {
                    self.base
                        .symtab_mut()
                        .find_symbol_by_id_mut(sym)
                        .and_then(|s| match s.kind_mut() {
                            SymbolKind::Operand(op) => Some(op.define_operand_expression(pe)),
                            _ => None,
                        })
                })
            }
            _ => Some(
                self.base
                    .symtab_mut()
                    .find_symbol_by_id_mut(sym)
                    .and_then(|s| match s.kind_mut() {
                        SymbolKind::Operand(op) => Some(op.define_operand_symbol(glob)),
                        _ => None,
                    }),
            ),
        };
        if let Some(Some(Err(err))) = defres {
            self.report_current_error(&err.explain());
        }
    }

    /// C++ `SleighCompile::contextMod(...)` (slgh_compile.cc:3137): a temporary
    /// context change.  Returns false if the value uses inst_next/inst_next2.
    pub fn context_mod(&mut self, vec: &mut Vec<u32>, sym: SymbolId, pe: u32) -> bool {
        let pexpr = self.patexp_get(pe);
        // The value expression must not use inst_next / inst_next2.
        if pattern_expression_uses_end_or_next2(&pexpr) {
            return false;
        }
        let (startbit, endbit) = self.context_field_bits(sym);
        let cop = match ContextOp::new(startbit, endbit, pexpr) {
            Ok(c) => c,
            Err(err) => {
                self.report_current_error(&err.explain());
                return true;
            }
        };
        let id = self.alloc_context_change(ContextChange::Op(cop));
        vec.push(id);
        true
    }

    /// C++ `SleighCompile::contextSet(...)` (slgh_compile.cc:3164): a permanent
    /// context commit.
    pub fn context_set(&mut self, vec: &mut Vec<u32>, sym: SymbolId, cvar: SymbolId) {
        let (startbit, endbit) = self.context_field_bits(cvar);
        let flow = self
            .base
            .symtab()
            .find_symbol_by_id(cvar)
            .and_then(|s| match s.kind() {
                SymbolKind::Context(c) => Some(c.get_flow()),
                _ => None,
            })
            .unwrap_or(true);
        let cc = match ContextCommit::new(sym, startbit, endbit, flow) {
            Ok(c) => c,
            Err(err) => {
                self.report_current_error(&err.explain());
                return;
            }
        };
        let id = self.alloc_context_change(ContextChange::Commit(cc));
        vec.push(id);
    }

    fn context_field_bits(&self, sym: SymbolId) -> (i32, i32) {
        self.base
            .symtab()
            .find_symbol_by_id(sym)
            .and_then(|s| s.get_pattern_value())
            .and_then(|pv| match pv {
                PatternValue::ContextField(cf) => Some((cf.get_start_bit(), cf.get_end_bit())),
                _ => None,
            })
            .unwrap_or((0, 0))
    }

    /// Driver-owned ContextChange arena (the `context_mod`/`context_set` vec
    /// threads `u32` ids the driver owns).
    fn alloc_context_change(&mut self, cc: ContextChange) -> u32 {
        let id = self.contextchange_arena.len() as u32;
        self.contextchange_arena.push(Some(cc));
        id
    }
    pub(super) fn take_context_change(&mut self, id: u32) -> ContextChange {
        self.contextchange_arena[id as usize]
            .take()
            .expect("context change consumed")
    }

    // -----------------------------------------------------------------------
    // macros
    // -----------------------------------------------------------------------

    /// C++ `SleighCompile::createMacro(string *name,vector<string> *params)`
    /// (slgh_compile.cc:3180).
    pub fn create_macro(&mut self, name: &[u8], params: Vec<Vec<u8>>) -> SymbolId {
        self.curct = None; // Not currently defining a Constructor
        let macroindex = self.macro_bodies.len() as i32;
        let macsym = SleighSymbol::new(name, SymbolKind::Macro(MacroSymbol::new(macroindex)));
        let macid = self.add_sleigh_symbol(macsym);
        self.curmacro = Some(macid);
        self.base.symtab_mut().add_scope(); // New scope for the macro body
        self.pcode.local_labelcount = 0; // Macros have their own labels
        for (i, p) in params.iter().enumerate() {
            let oper = SleighSymbol::new_operand(
                p,
                i as i32,
                ConstructorRef {
                    table_id: u32::MAX,
                    ct_id: 0,
                },
            );
            let opid = self.add_sleigh_symbol(oper);
            if let Some(s) = self.base.symtab_mut().find_symbol_by_id_mut(macid) {
                if let Some(m) = s.as_macro_mut() {
                    m.add_operand(opid);
                }
            }
        }
        macid
    }

    /// C++ `SleighCompile::buildMacro(MacroSymbol *sym,ConstructTpl *rtl)`
    /// (slgh_compile.cc:3737).
    pub fn build_macro(&mut self, sym: SymbolId, rtl: u32) {
        let scope = self.base.symtab().get_current_scope().unwrap_or(0);
        let errstring = self.base.symtab().check_symbols(scope);
        if !errstring.is_empty() {
            let name = self.symbol_name(sym);
            self.report_current_error(&format!(
                "In definition of macro '{}': {}",
                String::from_utf8_lossy(&name),
                errstring
            ));
            return;
        }
        let mut body = self.take_section(rtl);
        if !self.expand_macros(&mut body) {
            let name = self.symbol_name(sym);
            self.report_current_error(&format!(
                "Could not expand submacro in definition of macro '{}'",
                String::from_utf8_lossy(&name)
            ));
            return;
        }
        let _ = crate::sleigh::pcodecompile::propagate_size(&mut body); // as much as possible
        let body = Rc::new(body);
        if let Some(s) = self.base.symtab_mut().find_symbol_by_id_mut(sym) {
            if let Some(m) = s.as_macro_mut() {
                m.set_shared_construct(Rc::clone(&body));
            }
        }
        self.base.symtab_mut().pop_scope(); // Pop local macro variables
        self.macro_bodies.push(body);
    }

    /// C++ `SleighCompile::createMacroUse(MacroSymbol *sym,vector<ExprTree *> *param)`
    /// (slgh_compile.cc:3235).
    pub fn create_macro_use(&mut self, sym: SymbolId, param: Vec<ExprTree>) -> Vec<OpTpl> {
        let numops = self
            .base
            .symtab()
            .find_symbol_by_id(sym)
            .and_then(|s| s.as_macro())
            .map(|m| m.get_num_operands())
            .unwrap_or(0);
        let macroindex = self
            .base
            .symtab()
            .find_symbol_by_id(sym)
            .and_then(|s| s.as_macro())
            .map(|m| m.get_index())
            .unwrap_or(0);
        if numops != param.len() {
            let too_many = param.len() > numops;
            let name = self.symbol_name(sym);
            self.report_current_error(&format!(
                "Invocation of macro '{}' passes too {} parameters",
                String::from_utf8_lossy(&name),
                if too_many { "many" } else { "few" }
            ));
            return Vec::new();
        }
        self.compare_macro_params(sym, &param);
        let mut op = OpTpl::new(MACROBUILD);
        let cs = self.get_constant_space_rc();
        let idvn = VarnodeTpl::new(
            ConstTpl::new_space(cs),
            ConstTpl::new_real(ConstType::Real, macroindex as u64),
            ConstTpl::new_real(ConstType::Real, 4),
        );
        op.add_input(idvn);
        ExprTree::append_params(op, param)
    }

    /// C++ `SleighCompile::compareMacroParams(MacroSymbol *sym,...)`
    /// (slgh_compile.cc:3204): pass `code_address` through to the parent operand.
    fn compare_macro_params(&mut self, sym: SymbolId, param: &[ExprTree]) {
        for (i, p) in param.iter().enumerate() {
            let outvn = match p.get_out() {
                Some(v) => v,
                None => continue,
            };
            if outvn.get_offset().get_type() != ConstType::Handle {
                continue;
            }
            let hand = outvn.get_offset().get_handle_index();
            let macroop = self
                .base
                .symtab()
                .find_symbol_by_id(sym)
                .and_then(|s| s.as_macro())
                .map(|m| m.get_operand(i));
            let is_code = macroop
                .and_then(|mid| self.base.symtab().find_symbol_by_id(mid))
                .and_then(|s| match s.kind() {
                    SymbolKind::Operand(op) => Some(op.is_code_address()),
                    _ => None,
                })
                .unwrap_or(false);
            if !is_code {
                continue;
            }
            let parentop = if let Some(curct) = self.curct {
                let ctor = self.constructor_refs[curct as usize];
                self.base
                    .symtab()
                    .get_constructor(ctor)
                    .ok()
                    .and_then(|ct| ct.get_operand(hand).ok())
            } else {
                self.curmacro
                    .and_then(|mid| self.base.symtab().find_symbol_by_id(mid))
                    .and_then(|s| s.as_macro())
                    .map(|m| m.get_operand(hand as usize))
            };
            if let Some(pid) = parentop {
                if let Some(s) = self.base.symtab_mut().find_symbol_by_id_mut(pid) {
                    if let SymbolKind::Operand(op) = s.kind_mut() {
                        op.set_code_address();
                    }
                }
            }
        }
    }
}
