//! Saves of callee-saved registers that no path restores.
//!
//! A compiler may push the registers it borrows after an early exit instead
//! of at the entry (shrink-wrapping):
//!
//! ```text
//! if (!state) return -1;
//! local_18 = rbx;     // the caller's value of rbx
//! rbx = state[2];
//! ```
//!
//! The restores are dead at the return and are gone by now, so nothing reads
//! the slot. `remove_entry_stack_scaffold_stores` looks at the first
//! statements of the function only, and `remove_entry_register_spills` at
//! registers that are written nowhere, so such a save stayed and read a
//! register before the function gives it a value.
//!
//! A save goes when all of this holds:
//! 1. it copies a register the convention preserves into a stack slot;
//! 2. no statement and no initializer reads the slot or takes its address;
//! 3. the register still holds the caller's value: no write to it comes
//!    earlier. The walk goes through the statements in their order and ends
//!    at the first loop or label, so every statement that can run before a
//!    save has been seen by then.
//!
//! "Nothing reads the slot" is judged by the variable's name, not by its
//! bytes. Hand-written code that reads part of a saved slot, or reads it
//! through a computed address, can still lose the save: such a read does not
//! name the slot's variable. Those reads were not linked to the save before
//! this pass either.

use super::prologue::{looks_like_stack_slot_name, var_name_through_cast};
use crate::HashSet;
use crate::analysis::defuse::{DefUseMap, names_read_by_initializers};
use crate::prelude::*;
use std::rc::Rc;

/// Remove every save described above. Returns whether one went.
pub fn remove_unread_entry_saves(func: &mut PreHirFunction) -> bool {
    let reads = DefUseMap::build(&func.body).use_count;
    let mut read = names_read_by_initializers(func);
    read.extend(
        reads
            .into_iter()
            .filter(|(_, count)| *count > 0)
            .map(|(name, _)| name),
    );
    // A parameter is a value of the function, whatever register it came in.
    let written = func.params.iter().map(|param| param.name.clone()).collect();
    let mut walk = Walk {
        names: &func.abi_register_names,
        read,
        written,
        ended: false,
        changed: false,
    };
    walk.stmts(&mut func.body);
    walk.changed
}

struct Walk<'a> {
    names: &'a AbiRegisterNames,
    /// Names some statement or initializer reads or takes the address of.
    read: HashSet<String>,
    /// Names that no longer hold what they held at the entry.
    written: HashSet<String>,
    ended: bool,
    changed: bool,
}

impl Walk<'_> {
    fn stmts(&mut self, stmts: &mut Vec<PreHirStmt>) {
        let mut at = 0;
        while at < stmts.len() && !self.ended {
            if self.is_unread_save(&stmts[at]) {
                stmts.remove(at);
                self.changed = true;
            } else {
                self.stmt(&mut stmts[at]);
                at += 1;
            }
        }
    }

    fn stmt(&mut self, stmt: &mut PreHirStmt) {
        match stmt {
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                ..
            } => {
                self.written.insert(name.clone());
            }
            PreHirStmt::Block(body) => self.nested(body),
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                self.nested(then_body);
                self.nested(else_body);
            }
            PreHirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    self.nested(&mut case.body);
                }
                self.nested(default);
            }
            PreHirStmt::Label(_)
            | PreHirStmt::While { .. }
            | PreHirStmt::DoWhile { .. }
            | PreHirStmt::For { .. } => self.ended = true,
            PreHirStmt::Assign { .. }
            | PreHirStmt::VaStart { .. }
            | PreHirStmt::Expr(..)
            | PreHirStmt::Goto(_)
            | PreHirStmt::Return(..)
            | PreHirStmt::Break
            | PreHirStmt::Continue => {}
        }
    }

    fn nested(&mut self, body: &mut Rc<Vec<PreHirStmt>>) {
        if self.ended || body.is_empty() {
            return;
        }
        self.stmts(Rc::make_mut(body));
    }

    fn is_unread_save(&self, stmt: &PreHirStmt) -> bool {
        let PreHirStmt::Assign {
            lhs: PreHirLValue::Var(slot),
            rhs,
            ..
        } = stmt
        else {
            return false;
        };
        looks_like_stack_slot_name(slot)
            && !self.read.contains(slot)
            && var_name_through_cast(rhs)
                .is_some_and(|reg| self.names.is_preserved(reg) && !self.written.contains(reg))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn var(name: &str) -> PreHirExpr {
        PreHirExpr::Var(name.to_owned())
    }

    fn set(name: &str, rhs: PreHirExpr) -> PreHirStmt {
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var(name.to_owned()),
            rhs,
        }
    }

    fn ret(value: &str) -> PreHirStmt {
        PreHirStmt::Return(Some(var(value)), Default::default())
    }

    fn if_param(then_body: Vec<PreHirStmt>) -> PreHirStmt {
        PreHirStmt::If {
            origin: Default::default(),
            cond: var("param_1"),
            then_body: then_body.into(),
            else_body: vec![].into(),
        }
    }

    fn repeat(body: Vec<PreHirStmt>) -> PreHirStmt {
        PreHirStmt::DoWhile {
            origin: Default::default(),
            body: body.into(),
            cond: var("rbx"),
        }
    }

    fn function(body: Vec<PreHirStmt>) -> PreHirFunction {
        PreHirFunction {
            abi_register_names: AbiRegisterNames {
                preserved: ["rbx", "r12"].iter().map(|name| (*name).into()).collect(),
                ..Default::default()
            },
            body,
            ..Default::default()
        }
    }

    fn binding(name: &str, initializer: Option<PreHirExpr>) -> PreHirBinding {
        PreHirBinding {
            name: name.to_owned(),
            ty: NirType::Unknown,
            surface_type_name: None,
            origin: None,
            initializer,
        }
    }

    fn kept(body: Vec<PreHirStmt>) {
        let mut func = function(body.clone());
        assert!(!remove_unread_entry_saves(&mut func));
        assert_eq!(func.body, body);
    }

    #[test]
    fn saves_behind_an_early_return_go() {
        let rest = vec![set("rbx", var("param_2")), repeat(vec![]), ret("rbx")];
        let mut body = vec![
            if_param(vec![ret("param_1")]),
            set("local_8", var("r12")),
            set("local_10", var("rbx")),
        ];
        body.extend(rest.clone());
        let mut func = function(body);
        assert!(remove_unread_entry_saves(&mut func));
        assert_eq!(func.body[0], if_param(vec![ret("param_1")]));
        assert_eq!(func.body[1..], rest);
    }

    #[test]
    fn a_save_inside_the_arm_that_needs_the_register_goes() {
        let mut func = function(vec![if_param(vec![
            set("local_8", var("rbx")),
            set("rbx", var("param_2")),
        ])]);
        assert!(remove_unread_entry_saves(&mut func));
        assert_eq!(func.body, vec![if_param(vec![set("rbx", var("param_2"))])]);
    }

    #[test]
    fn a_slot_that_is_read_stays() {
        kept(vec![set("local_8", var("rbx")), ret("local_8")]);
    }

    #[test]
    fn a_slot_whose_address_is_taken_stays() {
        kept(vec![
            set("local_8", var("rbx")),
            PreHirStmt::Return(
                Some(PreHirExpr::AddressOfLocal("local_8".to_owned())),
                Default::default(),
            ),
        ]);
    }

    #[test]
    fn a_value_the_function_computed_stays() {
        kept(vec![
            if_param(vec![set("rbx", var("param_2"))]),
            set("local_8", var("rbx")),
        ]);
    }

    #[test]
    fn a_register_the_convention_does_not_preserve_stays() {
        kept(vec![set("local_8", var("rcx"))]);
    }

    #[test]
    fn a_parameter_that_came_in_a_preserved_register_stays() {
        let body = vec![set("local_8", var("rbx"))];
        let mut func = function(body.clone());
        func.params = vec![binding("rbx", None)];
        assert!(!remove_unread_entry_saves(&mut func));
        assert_eq!(func.body, body);
    }

    #[test]
    fn a_slot_an_initializer_reads_stays() {
        let body = vec![set("local_8", var("rbx"))];
        let mut func = function(body.clone());
        func.locals = vec![binding("local_10", Some(var("local_8")))];
        assert!(!remove_unread_entry_saves(&mut func));
        assert_eq!(func.body, body);
    }

    /// The write below runs before the store on the second round.
    #[test]
    fn a_store_a_back_edge_reaches_stays() {
        kept(vec![repeat(vec![
            set("local_8", var("rbx")),
            set("rbx", var("param_2")),
        ])]);
        kept(vec![
            PreHirStmt::Label("again".to_owned()),
            set("local_8", var("rbx")),
            set("rbx", var("param_2")),
            if_param(vec![PreHirStmt::Goto("again".to_owned())]),
        ]);
    }
}
