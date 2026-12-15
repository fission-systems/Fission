//! Entry-value pointer constraints through exact COPYs in bounded regions.
//!
//! Local declarations are deliberately not seeds: one PreHIR name can carry
//! an address and later an unrelated integer. A use constrains the unchanged
//! entry origin, not every value ever assigned to its current carrier.

use super::*;

#[derive(Clone, Debug)]
struct Value<'a> {
    ty: NirType,
    input: Option<&'a str>,
}

struct EntryUses<'a> {
    seeds: HashMap<&'a str, Value<'a>>,
    evidence: HashMap<&'a str, NirType>,
    rejected: HashSet<&'a str>,
    escaped: &'a HashSet<String>,
    pointer_bits: u32,
}

type Overlay<'a> = HashMap<&'a str, Option<Value<'a>>>;

pub(super) fn pointer_input_uses(
    func: &PreHirFunction,
    definitions: &HashMap<String, usize>,
    metatypes: &HashSet<String>,
) -> HashMap<String, NirType> {
    let escaped = super::super::super::analysis::defuse::collect_address_taken_locals(&func.body);
    pointer_input_uses_with_escaped(func, definitions, metatypes, &escaped)
}

pub(super) fn pointer_input_uses_with_escaped(
    func: &PreHirFunction,
    definitions: &HashMap<String, usize>,
    metatypes: &HashSet<String>,
    escaped: &HashSet<String>,
) -> HashMap<String, NirType> {
    if func.params.is_empty() {
        return HashMap::default();
    }
    let pointer_bits = if func.is_64bit { 64 } else { 32 };
    let mut any_eligible = false;
    let mut seeds = HashMap::default();
    for binding in &func.params {
        if definitions.contains_key(&binding.name)
            || escaped.contains(&binding.name)
            || binding.initializer.is_some()
        {
            continue;
        }
        let eligible = binding.surface_type_name.is_none()
            && !metatypes.contains(&binding.name)
            && matches!(binding.ty, NirType::Unknown | NirType::Int { .. })
            && type_bits(&binding.ty, pointer_bits).is_none_or(|bits| bits == pointer_bits);
        any_eligible |= eligible;
        seeds.insert(
            binding.name.as_str(),
            Value {
                ty: binding.ty.clone(),
                input: eligible.then_some(binding.name.as_str()),
            },
        );
    }
    if !any_eligible {
        return HashMap::default();
    }
    let mut overlay: Overlay<'_> = HashMap::default();
    let mut uses = EntryUses {
        seeds,
        evidence: HashMap::default(),
        rejected: HashSet::default(),
        escaped,
        pointer_bits,
    };
    uses.statements(&func.body, &mut overlay);
    uses.evidence
        .into_iter()
        .filter(|(input, _)| !uses.rejected.contains(input))
        .map(|(input, ty)| (input.to_string(), ty))
        .collect()
}

impl<'a> EntryUses<'a> {
    #[inline]
    fn lookup_var(&self, name: &str, overlay: &Overlay<'a>) -> Option<Value<'a>> {
        match overlay.get(name) {
            Some(Some(value)) => Some(value.clone()),
            Some(None) => None,
            None => self.seeds.get(name).cloned(),
        }
    }

    fn evidence(&mut self, value: &Value<'a>, ty: NirType) {
        let Some(input) = value.input else {
            return;
        };
        if let Some(previous) = self.evidence.get(input) {
            if previous != &ty {
                self.rejected.insert(input);
            }
        } else {
            self.evidence.insert(input, ty);
        }
    }

    fn scalar(&mut self, value: &Value<'a>) {
        if let Some(input) = value.input {
            self.rejected.insert(input);
        }
    }

    fn expression(&mut self, expr: &PreHirExpr, overlay: &Overlay<'a>) -> Value<'a> {
        let mut result = Value {
            ty: expr_type(expr),
            input: None,
        };
        match expr {
            PreHirExpr::Var(name) => {
                if let Some(value) = self.lookup_var(name.as_str(), overlay) {
                    result = value;
                }
            }
            PreHirExpr::Cast { ty, expr } => {
                let inner = self.expression(expr, overlay);
                if matches!(ty, NirType::Ptr(_))
                    && compatible_width(&inner.ty, ty, self.pointer_bits)
                {
                    // A conversion alone (including a dead converted COPY)
                    // is not an address use. Preserve the exact origin until
                    // a memory operation or typed comparison constrains it.
                    result.input = inner.input;
                } else {
                    self.scalar(&inner);
                }
            }
            PreHirExpr::Unary { op, expr, .. } => {
                let inner = self.expression(expr, overlay);
                if *op != PreHirUnaryOp::Not {
                    self.scalar(&inner);
                }
            }
            PreHirExpr::Binary { op, lhs, rhs, .. } => {
                let lhs_value = self.expression(lhs, overlay);
                let rhs_value = self.expression(rhs, overlay);
                match op {
                    PreHirBinaryOp::Lt
                    | PreHirBinaryOp::Le
                    | PreHirBinaryOp::Gt
                    | PreHirBinaryOp::Ge => {
                        if matches!(lhs_value.ty, NirType::Ptr(_)) {
                            self.evidence(&rhs_value, lhs_value.ty.clone());
                        }
                        if matches!(rhs_value.ty, NirType::Ptr(_)) {
                            self.evidence(&lhs_value, rhs_value.ty.clone());
                        }
                    }
                    // Truth tests and address differences do not independently
                    // establish a pointee, but are not scalar counterevidence.
                    // Do not transport origins through arithmetic here.
                    PreHirBinaryOp::Eq
                    | PreHirBinaryOp::Ne
                    | PreHirBinaryOp::Add
                    | PreHirBinaryOp::Sub
                    | PreHirBinaryOp::LogicalAnd
                    | PreHirBinaryOp::LogicalOr => {}
                    _ => {
                        self.scalar(&lhs_value);
                        self.scalar(&rhs_value);
                    }
                }
            }
            PreHirExpr::Load { ptr, ty } => {
                let pointer = self.expression(ptr, overlay);
                self.evidence(&pointer, NirType::Ptr(Box::new(ty.clone())));
                // The loaded value is a new value, not the address origin.
            }
            PreHirExpr::Index {
                base,
                index,
                elem_ty,
            } => {
                let pointer = self.expression(base, overlay);
                self.evidence(&pointer, NirType::Ptr(Box::new(elem_ty.clone())));
                let index = self.expression(index, overlay);
                self.scalar(&index);
            }
            PreHirExpr::FieldAccess { base, .. } => {
                self.expression(base, overlay);
            }
            PreHirExpr::AggregateCopy { src, .. } => {
                self.expression(src, overlay);
            }
            PreHirExpr::PtrOffset { base, .. } => {
                // Exact COPY provenance intentionally stops at arithmetic.
                self.expression(base, overlay);
            }
            PreHirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ..
            } => {
                self.expression(cond, overlay);
                self.expression(then_expr, overlay);
                self.expression(else_expr, overlay);
            }
            PreHirExpr::Call { args, .. } => {
                for arg in args {
                    self.expression(arg, overlay);
                }
            }
            PreHirExpr::AddressOfLocal(_)
            | PreHirExpr::AddressOfGlobal(_)
            | PreHirExpr::Const(_, _) => {}
        }
        result
    }

    fn statements(&mut self, body: &'a [PreHirStmt], overlay: &mut Overlay<'a>) {
        let empty: Overlay<'a> = HashMap::default();
        for stmt in body {
            match stmt {
                PreHirStmt::Assign { lhs, rhs, .. } => {
                    let value = self.expression(rhs, overlay);
                    match lhs {
                        PreHirLValue::Var(name) => {
                            if self.escaped.contains(name.as_str()) {
                                if self.seeds.contains_key(name.as_str())
                                    || overlay.contains_key(name.as_str())
                                {
                                    overlay.insert(name.as_str(), None);
                                }
                            } else {
                                // Every definition replaces this value's exact
                                // COPY origin, including a load into itself.
                                overlay.insert(name.as_str(), Some(value));
                            }
                        }
                        PreHirLValue::Deref { ptr, ty } => {
                            let pointer = self.expression(ptr, overlay);
                            self.evidence(&pointer, NirType::Ptr(Box::new(ty.clone())));
                        }
                        PreHirLValue::Index {
                            base,
                            index,
                            elem_ty,
                        } => {
                            let pointer = self.expression(base, overlay);
                            self.evidence(&pointer, NirType::Ptr(Box::new(elem_ty.clone())));
                            let index = self.expression(index, overlay);
                            self.scalar(&index);
                        }
                        PreHirLValue::FieldAccess { base, .. } => {
                            self.expression(base, overlay);
                        }
                    }
                }
                PreHirStmt::Expr(expr, _) | PreHirStmt::Return(Some(expr), _) => {
                    self.expression(expr, overlay);
                    if matches!(stmt, PreHirStmt::Return(_, _)) {
                        overlay.clear();
                    }
                }
                PreHirStmt::If {
                    cond,
                    then_body,
                    else_body,
                    ..
                } => {
                    self.expression(cond, overlay);
                    if else_body.is_empty() {
                        self.statements(then_body, overlay);
                    } else {
                        let mut else_overlay = overlay.clone();
                        self.statements(then_body, overlay);
                        self.statements(else_body, &mut else_overlay);
                    }
                    overlay.clear();
                }
                PreHirStmt::Block(body) => {
                    self.statements(body, overlay);
                    overlay.clear();
                }
                PreHirStmt::While { cond, body, .. } | PreHirStmt::DoWhile { cond, body, .. } => {
                    // A loop may begin with a value from a preceding iteration.
                    overlay.clear();
                    self.expression(cond, &empty);
                    self.statements(body, overlay);
                    overlay.clear();
                }
                PreHirStmt::For {
                    init,
                    cond,
                    update,
                    body,
                    ..
                } => {
                    if let Some(init) = init {
                        self.statements(std::slice::from_ref(init.as_ref()), overlay);
                        overlay.clear();
                    }
                    if let Some(cond) = cond {
                        self.expression(cond, &empty);
                    }
                    overlay.clear();
                    self.statements(body, overlay);
                    overlay.clear();
                    if let Some(update) = update {
                        self.statements(std::slice::from_ref(update.as_ref()), overlay);
                        overlay.clear();
                    }
                }
                PreHirStmt::Switch {
                    expr,
                    cases,
                    default,
                    ..
                } => {
                    self.expression(expr, overlay);
                    for case in cases {
                        overlay.clear();
                        self.statements(&case.body, overlay);
                    }
                    overlay.clear();
                    self.statements(default, overlay);
                    overlay.clear();
                }
                PreHirStmt::VaStart { va_list, .. } => {
                    self.expression(va_list, overlay);
                }
                PreHirStmt::Label(_)
                | PreHirStmt::Goto(_)
                | PreHirStmt::Break
                | PreHirStmt::Continue
                | PreHirStmt::Return(None, _) => overlay.clear(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fission_midend_prehir::PreHirBinding;
    use std::rc::Rc;

    #[test]
    fn overlay_reset_and_branch_scopes_match_control_flow_provenance() {
        let u64_ty = NirType::Int {
            bits: 64,
            signed: false,
        };
        let u32_ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let func = PreHirFunction {
            name: "f".to_string(),
            is_64bit: true,
            params: vec![
                PreHirBinding {
                    name: "p_ptr".to_string(),
                    ty: NirType::Unknown,
                    surface_type_name: None,
                    origin: None,
                    initializer: None,
                },
                PreHirBinding {
                    name: "p_conflict".to_string(),
                    ty: NirType::Unknown,
                    surface_type_name: None,
                    origin: None,
                    initializer: None,
                },
                PreHirBinding {
                    name: "p_reset".to_string(),
                    ty: NirType::Unknown,
                    surface_type_name: None,
                    origin: None,
                    initializer: None,
                },
            ],
            body: vec![
                PreHirStmt::Assign {
                    lhs: PreHirLValue::Var("tmp".to_string()),
                    rhs: PreHirExpr::Var("p_ptr".to_string()),
                    origin: StmtOrigin::NONE,
                },
                PreHirStmt::If {
                    cond: PreHirExpr::Var("cond".to_string()),
                    then_body: Rc::new(vec![PreHirStmt::Assign {
                        lhs: PreHirLValue::Deref {
                            ptr: Box::new(PreHirExpr::Var("tmp".to_string())),
                            ty: u32_ty.clone(),
                        },
                        rhs: PreHirExpr::Const(1, u32_ty.clone()),
                        origin: StmtOrigin::NONE,
                    }]),
                    else_body: Rc::new(vec![
                        PreHirStmt::Assign {
                            lhs: PreHirLValue::Var("p_reset".to_string()),
                            rhs: PreHirExpr::Const(0, u64_ty.clone()),
                            origin: StmtOrigin::NONE,
                        },
                        PreHirStmt::Expr(
                            PreHirExpr::Load {
                                ptr: Box::new(PreHirExpr::Var("p_reset".to_string())),
                                ty: u32_ty.clone(),
                            },
                            StmtOrigin::NONE,
                        ),
                    ]),
                    origin: StmtOrigin::NONE,
                },
                // Post-if reset restores p_reset to entry seed.
                PreHirStmt::Expr(
                    PreHirExpr::Load {
                        ptr: Box::new(PreHirExpr::Var("p_reset".to_string())),
                        ty: u64_ty.clone(),
                    },
                    StmtOrigin::NONE,
                ),
                // Conflicting evidence on p_conflict rejects it.
                PreHirStmt::Expr(
                    PreHirExpr::Load {
                        ptr: Box::new(PreHirExpr::Var("p_conflict".to_string())),
                        ty: u32_ty.clone(),
                    },
                    StmtOrigin::NONE,
                ),
                PreHirStmt::Expr(
                    PreHirExpr::Load {
                        ptr: Box::new(PreHirExpr::Var("p_conflict".to_string())),
                        ty: u64_ty.clone(),
                    },
                    StmtOrigin::NONE,
                ),
            ],
            ..Default::default()
        };

        let out = pointer_input_uses(&func, &HashMap::default(), &HashSet::default());
        assert_eq!(out.get("p_ptr"), Some(&NirType::Ptr(Box::new(u32_ty))));
        assert_eq!(out.get("p_reset"), Some(&NirType::Ptr(Box::new(u64_ty))));
        assert!(!out.contains_key("p_conflict"));
    }
}
