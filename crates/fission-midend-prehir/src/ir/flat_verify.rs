//! Structural validator for [`FlatPreHirFunction`] (ADR 0046).
//!
//! Checks graph density/reachability, switch well-formedness, absence of
//! structured statements inside flat blocks, storage/binding/parameter ID
//! integrity, declared lvalue targets, types, and callee summaries. All errors
//! are collected deterministically instead of stopping at the first failure.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

use fission_midend_core::ir::{
    IrInvariant, IrInvariantSet, IrStage, StructuralValidationReport, StructuralViolation,
    ValidationSite, validate_callee_summaries, validate_nir_type,
};

use super::validation::{validate_prehir_expr, validate_prehir_lvalue};
use super::{
    BindingId, BlockId, FlatPreHirFunction, FlatTerm, PreHirLValue, PreHirStmt, StorageId,
};

/// One structural violation found in a [`FlatPreHirFunction`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FlatPreHirValidationError {
    EmptyBlocks,
    NonDenseBlockId {
        index: usize,
        actual: BlockId,
    },
    DuplicateTargetKey {
        target_key: u64,
        first: BlockId,
        second: BlockId,
    },
    InvalidEntry {
        entry: BlockId,
        block_count: usize,
    },
    NonZeroEntry {
        entry: BlockId,
    },
    InvalidLandingPad {
        block: BlockId,
        detail: &'static str,
    },
    InvalidSuccessor {
        from: BlockId,
        target: BlockId,
    },
    UnreachableBlock {
        block: BlockId,
    },
    EmptySwitchCases {
        block: BlockId,
    },
    EmptySwitchCaseValues {
        block: BlockId,
        case_index: usize,
    },
    DuplicateSwitchCaseValue {
        block: BlockId,
        value: i64,
    },
    SwitchBothDefaultAndFallback {
        block: BlockId,
    },
    StructuredStmtInFlatBlock {
        block: BlockId,
        stmt_index: usize,
        kind: &'static str,
    },
    InvalidTerminalPayload {
        block: BlockId,
        detail: &'static str,
    },
    NonDenseStorageId {
        index: usize,
        actual: StorageId,
    },
    ZeroSizedStorage {
        id: StorageId,
    },
    NonDenseBindingId {
        index: usize,
        actual: BindingId,
    },
    EmptyBindingName {
        id: BindingId,
    },
    DuplicateBindingName {
        name: String,
        first: BindingId,
        second: BindingId,
    },
    InvalidBindingStorage {
        binding: BindingId,
        storage: StorageId,
    },
    InvalidParamId {
        param: BindingId,
    },
    DuplicateParamId {
        param: BindingId,
    },
    UndeclaredLValueBinding {
        block: BlockId,
        name: String,
    },
    InvalidType {
        site: String,
        detail: String,
    },
    InvalidCalleeSummary {
        name: String,
        detail: String,
    },
}

impl FlatPreHirValidationError {
    fn invariant(&self) -> IrInvariant {
        match self {
            Self::EmptyBlocks
            | Self::NonDenseBlockId { .. }
            | Self::DuplicateTargetKey { .. }
            | Self::InvalidEntry { .. }
            | Self::NonZeroEntry { .. }
            | Self::InvalidLandingPad { .. }
            | Self::InvalidSuccessor { .. }
            | Self::UnreachableBlock { .. } => IrInvariant::CfgEdgeSymmetry,
            Self::EmptySwitchCases { .. }
            | Self::EmptySwitchCaseValues { .. }
            | Self::DuplicateSwitchCaseValue { .. }
            | Self::SwitchBothDefaultAndFallback { .. }
            | Self::StructuredStmtInFlatBlock { .. }
            | Self::InvalidTerminalPayload { .. } => IrInvariant::StructuredControlExits,
            Self::NonDenseStorageId { .. } | Self::ZeroSizedStorage { .. } => {
                IrInvariant::StorageAccessPieces
            }
            Self::NonDenseBindingId { .. }
            | Self::EmptyBindingName { .. }
            | Self::DuplicateBindingName { .. }
            | Self::InvalidBindingStorage { .. }
            | Self::InvalidParamId { .. }
            | Self::DuplicateParamId { .. }
            | Self::UndeclaredLValueBinding { .. } => IrInvariant::BindingScope,
            Self::InvalidType { .. } | Self::InvalidCalleeSummary { .. } => {
                IrInvariant::EffectRepresentation
            }
        }
    }

    fn site(&self, function: &str) -> ValidationSite {
        match self {
            Self::EmptyBlocks | Self::NonZeroEntry { .. } | Self::InvalidEntry { .. } => {
                ValidationSite::Function {
                    name: function.to_string(),
                }
            }
            Self::NonDenseBlockId { actual, .. }
            | Self::DuplicateTargetKey { second: actual, .. }
            | Self::InvalidLandingPad { block: actual, .. }
            | Self::InvalidSuccessor { from: actual, .. }
            | Self::UnreachableBlock { block: actual }
            | Self::EmptySwitchCases { block: actual }
            | Self::EmptySwitchCaseValues { block: actual, .. }
            | Self::DuplicateSwitchCaseValue { block: actual, .. }
            | Self::SwitchBothDefaultAndFallback { block: actual }
            | Self::InvalidTerminalPayload { block: actual, .. } => {
                ValidationSite::Block { block: actual.0 }
            }
            Self::StructuredStmtInFlatBlock {
                stmt_index, kind, ..
            } => ValidationSite::StmtPath {
                path: vec![*stmt_index as u32],
                kind,
            },
            Self::NonDenseStorageId { actual, .. } | Self::ZeroSizedStorage { id: actual } => {
                ValidationSite::Function {
                    name: format!("{function}:storage_{}", actual.0),
                }
            }
            Self::NonDenseBindingId { actual, .. }
            | Self::EmptyBindingName { id: actual }
            | Self::InvalidBindingStorage {
                binding: actual, ..
            }
            | Self::InvalidParamId { param: actual }
            | Self::DuplicateParamId { param: actual } => ValidationSite::Binding {
                name: format!("binding_{}", actual.0),
            },
            Self::DuplicateBindingName { name, .. }
            | Self::UndeclaredLValueBinding { name, .. } => {
                ValidationSite::Binding { name: name.clone() }
            }
            Self::InvalidType { site, .. } => ValidationSite::Function { name: site.clone() },
            Self::InvalidCalleeSummary { name, .. } => {
                ValidationSite::Binding { name: name.clone() }
            }
        }
    }
}

impl fmt::Display for FlatPreHirValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyBlocks => write!(f, "flat function has no blocks"),
            Self::NonDenseBlockId { index, actual } => {
                write!(f, "block at index {index} has non-dense id {}", actual.0)
            }
            Self::DuplicateTargetKey {
                target_key,
                first,
                second,
            } => write!(
                f,
                "duplicate block target_key 0x{target_key:x} on blocks {} and {}",
                first.0, second.0
            ),
            Self::InvalidEntry { entry, block_count } => {
                write!(
                    f,
                    "entry block {} out of bounds (block_count={block_count})",
                    entry.0
                )
            }
            Self::NonZeroEntry { entry } => {
                write!(f, "canonical entry block must be 0, got {}", entry.0)
            }
            Self::InvalidLandingPad { block, detail } => {
                write!(f, "invalid landing pad block {}: {detail}", block.0)
            }
            Self::InvalidSuccessor { from, target } => {
                write!(
                    f,
                    "block {} terminator targets out-of-bounds block {}",
                    from.0, target.0
                )
            }
            Self::UnreachableBlock { block } => {
                write!(
                    f,
                    "block {} is unreachable from entry and landing pads",
                    block.0
                )
            }
            Self::EmptySwitchCases { block } => {
                write!(f, "switch in block {} has no cases", block.0)
            }
            Self::EmptySwitchCaseValues { block, case_index } => {
                write!(
                    f,
                    "switch case {case_index} in block {} has no values",
                    block.0
                )
            }
            Self::DuplicateSwitchCaseValue { block, value } => {
                write!(f, "switch in block {} repeats case value {value}", block.0)
            }
            Self::SwitchBothDefaultAndFallback { block } => {
                write!(
                    f,
                    "switch in block {} sets both default and fallback_stmt",
                    block.0
                )
            }
            Self::StructuredStmtInFlatBlock {
                block,
                stmt_index,
                kind,
            } => write!(
                f,
                "structured statement {kind} forbidden in flat block {} at index {stmt_index}",
                block.0
            ),
            Self::InvalidTerminalPayload { block, detail } => {
                write!(f, "invalid terminal payload in block {}: {detail}", block.0)
            }
            Self::NonDenseStorageId { index, actual } => {
                write!(f, "storage at index {index} has non-dense id {}", actual.0)
            }
            Self::ZeroSizedStorage { id } => {
                write!(f, "storage {} has zero byte size", id.0)
            }
            Self::NonDenseBindingId { index, actual } => {
                write!(f, "binding at index {index} has non-dense id {}", actual.0)
            }
            Self::EmptyBindingName { id } => {
                write!(f, "binding {} has empty name", id.0)
            }
            Self::DuplicateBindingName {
                name,
                first,
                second,
            } => write!(
                f,
                "duplicate binding name '{name}' on bindings {} and {}",
                first.0, second.0
            ),
            Self::InvalidBindingStorage { binding, storage } => {
                write!(
                    f,
                    "binding {} references out-of-bounds storage {}",
                    binding.0, storage.0
                )
            }
            Self::InvalidParamId { param } => {
                write!(f, "param_ids references out-of-bounds binding {}", param.0)
            }
            Self::DuplicateParamId { param } => {
                write!(f, "param_ids repeats binding {}", param.0)
            }
            Self::UndeclaredLValueBinding { block, name } => {
                write!(
                    f,
                    "block {} writes undeclared local binding '{name}'",
                    block.0
                )
            }
            Self::InvalidType { site, detail } => {
                write!(f, "invalid type at {site}: {detail}")
            }
            Self::InvalidCalleeSummary { name, detail } => {
                write!(f, "invalid callee summary '{name}': {detail}")
            }
        }
    }
}

/// Collection of all structural errors detected in a [`FlatPreHirFunction`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlatPreHirValidationReport {
    pub function: String,
    pub errors: Vec<FlatPreHirValidationError>,
}

impl FlatPreHirValidationReport {
    /// Project this report into the shared [`StructuralValidationReport`] format
    /// at [`IrStage::PreHir`].
    #[must_use]
    pub fn into_structural_report(&self, pass: &str, revision: u64) -> StructuralValidationReport {
        let violations = self
            .errors
            .iter()
            .map(|error| {
                let message = error.to_string();
                StructuralViolation::new(
                    IrStage::PreHir,
                    pass,
                    revision,
                    error.invariant(),
                    error.site(&self.function),
                    message.clone(),
                    &message,
                )
            })
            .collect();
        StructuralValidationReport::new(
            IrStage::PreHir,
            pass,
            revision,
            IrInvariantSet::PREHIR_STAGE,
            violations,
        )
    }
}

impl fmt::Display for FlatPreHirValidationReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "FlatPreHir validation failed for '{}' ({} error(s)):",
            self.function,
            self.errors.len()
        )?;
        for err in &self.errors {
            write!(f, "\n  - {err}")?;
        }
        Ok(())
    }
}

/// Validate every structural invariant of `func`.
pub fn validate_flat_prehir(func: &FlatPreHirFunction) -> Result<(), FlatPreHirValidationReport> {
    let mut errors = Vec::new();
    let block_count = func.blocks.len();

    validate_storages(func, &mut errors);
    let declared_names = validate_bindings_and_params(func, &mut errors);
    validate_types_and_summaries(func, &mut errors);

    if block_count == 0 {
        errors.push(FlatPreHirValidationError::EmptyBlocks);
        return Err(FlatPreHirValidationReport {
            function: func.name.clone(),
            errors,
        });
    }

    validate_block_ids_and_entries(func, &mut errors);
    validate_blocks_and_terminators(func, &declared_names, &mut errors);
    validate_reachability(func, &mut errors);

    if errors.is_empty() {
        Ok(())
    } else {
        Err(FlatPreHirValidationReport {
            function: func.name.clone(),
            errors,
        })
    }
}

fn validate_storages(func: &FlatPreHirFunction, errors: &mut Vec<FlatPreHirValidationError>) {
    for (index, entry) in func.storages.iter().enumerate() {
        if entry.id.index() != index {
            errors.push(FlatPreHirValidationError::NonDenseStorageId {
                index,
                actual: entry.id,
            });
        }
        if entry.storage.byte_size() == 0 {
            errors.push(FlatPreHirValidationError::ZeroSizedStorage { id: entry.id });
        }
    }
}

fn validate_bindings_and_params<'a>(
    func: &'a FlatPreHirFunction,
    errors: &mut Vec<FlatPreHirValidationError>,
) -> BTreeSet<&'a str> {
    let mut seen_names: BTreeMap<&'a str, BindingId> = BTreeMap::new();
    let mut declared_names = BTreeSet::new();
    let storage_count = func.storages.len();

    for (index, binding) in func.bindings.iter().enumerate() {
        if binding.id.0 as usize != index {
            errors.push(FlatPreHirValidationError::NonDenseBindingId {
                index,
                actual: binding.id,
            });
        }
        if binding.name.is_empty() {
            errors.push(FlatPreHirValidationError::EmptyBindingName { id: binding.id });
        } else if let Some(&first) = seen_names.get(binding.name.as_str()) {
            errors.push(FlatPreHirValidationError::DuplicateBindingName {
                name: binding.name.clone(),
                first,
                second: binding.id,
            });
        } else {
            seen_names.insert(binding.name.as_str(), binding.id);
            declared_names.insert(binding.name.as_str());
        }
        if binding.storage.index() >= storage_count {
            errors.push(FlatPreHirValidationError::InvalidBindingStorage {
                binding: binding.id,
                storage: binding.storage,
            });
        }
    }

    let binding_count = func.bindings.len();
    let mut seen_params = BTreeSet::new();
    for &param in &func.param_ids {
        if param.0 as usize >= binding_count {
            errors.push(FlatPreHirValidationError::InvalidParamId { param });
        } else if !seen_params.insert(param) {
            errors.push(FlatPreHirValidationError::DuplicateParamId { param });
        }
    }

    declared_names
}

fn validate_types_and_summaries(
    func: &FlatPreHirFunction,
    errors: &mut Vec<FlatPreHirValidationError>,
) {
    let mut type_violations = Vec::new();
    let fn_site = ValidationSite::Function {
        name: func.name.clone(),
    };
    validate_nir_type(
        &func.return_type,
        IrStage::PreHir,
        "flat_verify",
        0,
        &fn_site,
        &mut type_violations,
    );
    for violation in type_violations.drain(..) {
        errors.push(FlatPreHirValidationError::InvalidType {
            site: format!("function '{}' return_type", func.name),
            detail: violation.message,
        });
    }

    for binding in &func.bindings {
        let site = ValidationSite::Binding {
            name: binding.name.clone(),
        };
        validate_nir_type(
            &binding.ty,
            IrStage::PreHir,
            "flat_verify",
            0,
            &site,
            &mut type_violations,
        );
        for violation in type_violations.drain(..) {
            errors.push(FlatPreHirValidationError::InvalidType {
                site: format!("binding '{}'", binding.name),
                detail: violation.message,
            });
        }
    }

    validate_callee_summaries(
        &func.metadata.callee_summaries,
        IrStage::PreHir,
        "flat_verify",
        0,
        &mut type_violations,
    );
    for violation in type_violations {
        let name = match violation.site {
            ValidationSite::Binding { name } => name,
            _ => func.name.clone(),
        };
        errors.push(FlatPreHirValidationError::InvalidCalleeSummary {
            name,
            detail: violation.message,
        });
    }
}

fn validate_block_ids_and_entries(
    func: &FlatPreHirFunction,
    errors: &mut Vec<FlatPreHirValidationError>,
) {
    let block_count = func.blocks.len();
    let mut seen_keys: BTreeMap<u64, BlockId> = BTreeMap::new();
    for (index, block) in func.blocks.iter().enumerate() {
        if block.id.index() != index {
            errors.push(FlatPreHirValidationError::NonDenseBlockId {
                index,
                actual: block.id,
            });
        }
        if let Some(&first) = seen_keys.get(&block.target_key) {
            errors.push(FlatPreHirValidationError::DuplicateTargetKey {
                target_key: block.target_key,
                first,
                second: block.id,
            });
        } else {
            seen_keys.insert(block.target_key, block.id);
        }
    }

    if func.entry.index() >= block_count {
        errors.push(FlatPreHirValidationError::InvalidEntry {
            entry: func.entry,
            block_count,
        });
    } else if func.entry != BlockId(0) {
        errors.push(FlatPreHirValidationError::NonZeroEntry { entry: func.entry });
    }

    let mut seen_pads = BTreeSet::new();
    for &pad in &func.landing_pads {
        if pad.index() >= block_count {
            errors.push(FlatPreHirValidationError::InvalidLandingPad {
                block: pad,
                detail: "out of bounds",
            });
        } else if pad == func.entry {
            errors.push(FlatPreHirValidationError::InvalidLandingPad {
                block: pad,
                detail: "duplicates entry block",
            });
        } else if !seen_pads.insert(pad) {
            errors.push(FlatPreHirValidationError::InvalidLandingPad {
                block: pad,
                detail: "duplicate landing pad entry",
            });
        }
    }
}

fn validate_blocks_and_terminators(
    func: &FlatPreHirFunction,
    declared_names: &BTreeSet<&str>,
    errors: &mut Vec<FlatPreHirValidationError>,
) {
    let block_count = func.blocks.len();
    let expr_invariants = IrInvariantSet::PREHIR_STAGE;

    for block in &func.blocks {
        for (stmt_index, stmt) in block.stmts.iter().enumerate() {
            if let Some(kind) = forbidden_flat_stmt_kind(stmt) {
                errors.push(FlatPreHirValidationError::StructuredStmtInFlatBlock {
                    block: block.id,
                    stmt_index,
                    kind,
                });
                continue;
            }
            if let PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                ..
            } = stmt
                && !name.is_empty()
                && !declared_names.contains(name.as_str())
            {
                errors.push(FlatPreHirValidationError::UndeclaredLValueBinding {
                    block: block.id,
                    name: name.clone(),
                });
            }
            let mut violations = Vec::new();
            let site = ValidationSite::StmtPath {
                path: vec![stmt_index as u32],
                kind: "FlatStmt",
            };
            match stmt {
                PreHirStmt::Assign { lhs, rhs, .. } => {
                    validate_prehir_lvalue(
                        lhs,
                        expr_invariants,
                        Some(declared_names),
                        IrStage::PreHir,
                        "flat_verify",
                        0,
                        &site,
                        &mut violations,
                    );
                    validate_prehir_expr(
                        rhs,
                        expr_invariants,
                        Some(declared_names),
                        IrStage::PreHir,
                        "flat_verify",
                        0,
                        &site,
                        &mut violations,
                    );
                }
                PreHirStmt::Expr(expr, _) => {
                    validate_prehir_expr(
                        expr,
                        expr_invariants,
                        Some(declared_names),
                        IrStage::PreHir,
                        "flat_verify",
                        0,
                        &site,
                        &mut violations,
                    );
                }
                PreHirStmt::VaStart { va_list, .. } => {
                    validate_prehir_expr(
                        va_list,
                        expr_invariants,
                        Some(declared_names),
                        IrStage::PreHir,
                        "flat_verify",
                        0,
                        &site,
                        &mut violations,
                    );
                }
                _ => {}
            }
            push_type_violations(
                &format!("block {} stmt {stmt_index}", block.id.0),
                violations,
                errors,
            );
        }

        for target in block.term.edge_targets() {
            if target.index() >= block_count {
                errors.push(FlatPreHirValidationError::InvalidSuccessor {
                    from: block.id,
                    target,
                });
            }
        }

        match &block.term {
            FlatTerm::Jump { .. } => {}
            FlatTerm::Branch { cond, .. } => {
                let mut violations = Vec::new();
                let site = ValidationSite::Block { block: block.id.0 };
                validate_prehir_expr(
                    cond,
                    expr_invariants,
                    Some(declared_names),
                    IrStage::PreHir,
                    "flat_verify",
                    0,
                    &site,
                    &mut violations,
                );
                push_type_violations(
                    &format!("block {} branch cond", block.id.0),
                    violations,
                    errors,
                );
            }
            FlatTerm::Switch {
                selector,
                cases,
                default,
                fallback_stmt,
                ..
            } => {
                if cases.is_empty() {
                    errors.push(FlatPreHirValidationError::EmptySwitchCases { block: block.id });
                }
                if default.is_some() && fallback_stmt.is_some() {
                    errors.push(FlatPreHirValidationError::SwitchBothDefaultAndFallback {
                        block: block.id,
                    });
                }
                let mut seen_values = BTreeSet::new();
                for (case_index, case) in cases.iter().enumerate() {
                    if case.values.is_empty() {
                        errors.push(FlatPreHirValidationError::EmptySwitchCaseValues {
                            block: block.id,
                            case_index,
                        });
                    }
                    for &value in &case.values {
                        if !seen_values.insert(value) {
                            errors.push(FlatPreHirValidationError::DuplicateSwitchCaseValue {
                                block: block.id,
                                value,
                            });
                        }
                    }
                }
                let mut violations = Vec::new();
                let site = ValidationSite::Block { block: block.id.0 };
                validate_prehir_expr(
                    selector,
                    expr_invariants,
                    Some(declared_names),
                    IrStage::PreHir,
                    "flat_verify",
                    0,
                    &site,
                    &mut violations,
                );
                push_type_violations(
                    &format!("block {} switch selector", block.id.0),
                    violations,
                    errors,
                );
                if let Some(stmt) = fallback_stmt {
                    validate_terminal_payload(block.id, stmt, errors);
                }
            }
            FlatTerm::Return {
                value: Some(value), ..
            } => {
                let mut violations = Vec::new();
                let site = ValidationSite::Block { block: block.id.0 };
                validate_prehir_expr(
                    value,
                    expr_invariants,
                    Some(declared_names),
                    IrStage::PreHir,
                    "flat_verify",
                    0,
                    &site,
                    &mut violations,
                );
                push_type_violations(
                    &format!("block {} return value", block.id.0),
                    violations,
                    errors,
                );
            }
            FlatTerm::Return { value: None, .. } => {}
            FlatTerm::Leave { stmt } => validate_terminal_payload(block.id, stmt, errors),
            FlatTerm::Trap { stmt: Some(stmt) } => {
                validate_terminal_payload(block.id, stmt, errors)
            }
            FlatTerm::Trap { stmt: None } => {}
        }
    }
}

fn validate_terminal_payload(
    block: BlockId,
    stmt: &PreHirStmt,
    errors: &mut Vec<FlatPreHirValidationError>,
) {
    match stmt {
        PreHirStmt::Label(_) => errors.push(FlatPreHirValidationError::InvalidTerminalPayload {
            block,
            detail: "contains Label",
        }),
        PreHirStmt::Goto(_) => errors.push(FlatPreHirValidationError::InvalidTerminalPayload {
            block,
            detail: "contains Goto",
        }),
        PreHirStmt::Break => errors.push(FlatPreHirValidationError::InvalidTerminalPayload {
            block,
            detail: "contains Break",
        }),
        PreHirStmt::Continue => errors.push(FlatPreHirValidationError::InvalidTerminalPayload {
            block,
            detail: "contains Continue",
        }),
        PreHirStmt::Block(body)
        | PreHirStmt::While { body, .. }
        | PreHirStmt::DoWhile { body, .. } => {
            for inner in body.iter() {
                validate_terminal_payload(block, inner, errors);
            }
        }
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => {
            for inner in then_body.iter().chain(else_body.iter()) {
                validate_terminal_payload(block, inner, errors);
            }
        }
        PreHirStmt::For {
            init, update, body, ..
        } => {
            if let Some(init) = init {
                validate_terminal_payload(block, init, errors);
            }
            if let Some(update) = update {
                validate_terminal_payload(block, update, errors);
            }
            for inner in body.iter() {
                validate_terminal_payload(block, inner, errors);
            }
        }
        PreHirStmt::Switch { cases, default, .. } => {
            for case in cases {
                for inner in case.body.iter() {
                    validate_terminal_payload(block, inner, errors);
                }
            }
            for inner in default.iter() {
                validate_terminal_payload(block, inner, errors);
            }
        }
        PreHirStmt::Assign { .. }
        | PreHirStmt::Expr(_, _)
        | PreHirStmt::VaStart { .. }
        | PreHirStmt::Return(_, _) => {}
    }
}

fn validate_reachability(func: &FlatPreHirFunction, errors: &mut Vec<FlatPreHirValidationError>) {
    let block_count = func.blocks.len();
    let mut visited = vec![false; block_count];
    let mut queue = VecDeque::new();

    for entry in func.entries() {
        if entry.index() < block_count && !visited[entry.index()] {
            visited[entry.index()] = true;
            queue.push_back(entry);
        }
    }

    while let Some(block_id) = queue.pop_front() {
        if let Some(block) = func.blocks.get(block_id.index()) {
            for target in block.term.edge_targets() {
                if target.index() < block_count && !visited[target.index()] {
                    visited[target.index()] = true;
                    queue.push_back(target);
                }
            }
        }
    }

    for (index, &seen) in visited.iter().enumerate() {
        if !seen {
            errors.push(FlatPreHirValidationError::UnreachableBlock {
                block: BlockId(index as u32),
            });
        }
    }
}

fn forbidden_flat_stmt_kind(stmt: &PreHirStmt) -> Option<&'static str> {
    match stmt {
        PreHirStmt::Assign { .. } | PreHirStmt::Expr(_, _) | PreHirStmt::VaStart { .. } => None,
        PreHirStmt::Block(_) => Some("Block"),
        PreHirStmt::Switch { .. } => Some("Switch"),
        PreHirStmt::If { .. } => Some("If"),
        PreHirStmt::While { .. } => Some("While"),
        PreHirStmt::DoWhile { .. } => Some("DoWhile"),
        PreHirStmt::For { .. } => Some("For"),
        PreHirStmt::Label(_) => Some("Label"),
        PreHirStmt::Goto(_) => Some("Goto"),
        PreHirStmt::Return(_, _) => Some("Return"),
        PreHirStmt::Break => Some("Break"),
        PreHirStmt::Continue => Some("Continue"),
    }
}

fn push_type_violations(
    site: &str,
    violations: Vec<fission_midend_core::ir::StructuralViolation>,
    errors: &mut Vec<FlatPreHirValidationError>,
) {
    for violation in violations {
        if violation.invariant == IrInvariant::EffectRepresentation {
            errors.push(FlatPreHirValidationError::InvalidType {
                site: site.to_string(),
                detail: violation.message,
            });
        }
    }
}
