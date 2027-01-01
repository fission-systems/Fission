//! Public-API invariant and negative-control tests for `FlatPreHirFunction`
//! and `validate_flat_prehir` (ADR 0046, NB-01).

use std::rc::Rc;

use fission_midend_core::ir::{IrInvariant, IrStage, NirBindingOrigin, NirType, StmtOrigin};
use fission_midend_core::vector::{LaneType, VectorType};
use fission_midend_prehir::{
    BindingId, BlockId, FlatAbiContract, FlatBinding, FlatBlock, FlatPreHirFunction,
    FlatPreHirValidationError, FlatSideMetadata, FlatStorage, FlatStorageEntry, FlatSwitchCase,
    FlatTerm, PreHirBinaryOp, PreHirExpr, PreHirLValue, PreHirStmt, StorageId,
    validate_flat_prehir,
};

fn i32_ty() -> NirType {
    NirType::Int {
        bits: 32,
        signed: true,
    }
}

fn storage(id: u32, storage: FlatStorage) -> FlatStorageEntry {
    FlatStorageEntry {
        id: StorageId(id),
        storage,
    }
}

fn binding(id: u32, name: &str, ty: NirType, storage_id: u32) -> FlatBinding {
    FlatBinding {
        id: BindingId(id),
        name: name.to_string(),
        ty,
        surface_type_name: None,
        storage: StorageId(storage_id),
        origin: None,
        initializer: None,
        register_origin: None,
        instruction_addresses: Vec::new(),
    }
}

fn block(id: u32, target_key: u64, stmts: Vec<PreHirStmt>, term: FlatTerm) -> FlatBlock {
    FlatBlock {
        id: BlockId(id),
        target_key,
        start_address: target_key,
        stmts,
        term,
        only_computes: false,
        is_synthetic_edge_block: false,
    }
}

fn assign_var(name: &str, rhs: PreHirExpr) -> PreHirStmt {
    PreHirStmt::Assign {
        lhs: PreHirLValue::Var(name.to_string()),
        rhs,
        origin: StmtOrigin::NONE,
    }
}

fn single_block_fn() -> FlatPreHirFunction {
    FlatPreHirFunction {
        name: "single_ret".to_string(),
        entry: BlockId(0),
        landing_pads: Vec::new(),
        blocks: vec![block(
            0,
            0x1000,
            Vec::new(),
            FlatTerm::Return {
                value: Some(PreHirExpr::Const(42, i32_ty())),
                origin: StmtOrigin::at(0x1000),
            },
        )],
        storages: Vec::new(),
        bindings: Vec::new(),
        param_ids: Vec::new(),
        return_type: i32_ty(),
        surface_return_type_name: None,
        abi: FlatAbiContract::default(),
        metadata: FlatSideMetadata::default(),
        stats: Default::default(),
    }
}

fn diamond_fn() -> FlatPreHirFunction {
    let mut p0 = binding(0, "a0", i32_ty(), 0);
    p0.origin = Some(NirBindingOrigin::ParamIndex(0));
    p0.register_origin = Some((0x38, 4));
    p0.instruction_addresses = vec![0x1000];

    let mut local_stack = binding(1, "local_8", i32_ty(), 1);
    local_stack.origin = Some(NirBindingOrigin::StackOffset(-8));
    local_stack.instruction_addresses = vec![0x1004, 0x100c];

    let tmp_vec = binding(
        2,
        "v0",
        NirType::Vector(VectorType::new(LaneType::F32, 4).expect("valid vector")),
        2,
    );
    let unknown_reg = binding(3, "u0", NirType::Unknown, 3);

    let mut metadata = FlatSideMetadata::default();
    metadata
        .string_literal_addresses
        .insert("str_hello".to_string(), Some(0x4000));
    metadata
        .string_literal_alternates
        .insert("str_hello".to_string(), "hello".to_string());
    metadata
        .refined_operand_metatype_names
        .insert("a0".to_string());

    let mut synth = block(
        2,
        0x1010,
        vec![assign_var("local_8", PreHirExpr::Const(2, i32_ty()))],
        FlatTerm::Jump { target: BlockId(3) },
    );
    synth.is_synthetic_edge_block = true;

    FlatPreHirFunction {
        name: "diamond".to_string(),
        entry: BlockId(0),
        landing_pads: Vec::new(),
        blocks: vec![
            block(
                0,
                0x1000,
                Vec::new(),
                FlatTerm::Branch {
                    cond: PreHirExpr::Binary {
                        op: PreHirBinaryOp::Ne,
                        lhs: Box::new(PreHirExpr::Var("a0".to_string())),
                        rhs: Box::new(PreHirExpr::Const(0, i32_ty())),
                        ty: NirType::Bool,
                    },
                    origin: StmtOrigin::at(0x1000),
                    then_target: BlockId(1),
                    else_target: BlockId(2),
                },
            ),
            block(
                1,
                0x1008,
                vec![assign_var("local_8", PreHirExpr::Const(1, i32_ty()))],
                FlatTerm::Jump { target: BlockId(3) },
            ),
            synth,
            block(
                3,
                0x1018,
                Vec::new(),
                FlatTerm::Return {
                    value: Some(PreHirExpr::Var("local_8".to_string())),
                    origin: StmtOrigin::at(0x1018),
                },
            ),
        ],
        storages: vec![
            storage(
                0,
                FlatStorage::Register {
                    space_id: 1,
                    offset: 0x38,
                    size: 4,
                },
            ),
            storage(
                1,
                FlatStorage::Stack {
                    offset: -8,
                    size: 4,
                    cfa_offset: Some(-16),
                },
            ),
            storage(2, FlatStorage::Temp { size: 16 }),
            storage(
                3,
                FlatStorage::Register {
                    space_id: 1,
                    offset: 0x80,
                    size: 8,
                },
            ),
        ],
        bindings: vec![p0, local_stack, tmp_vec, unknown_reg],
        param_ids: vec![BindingId(0)],
        return_type: i32_ty(),
        surface_return_type_name: None,
        abi: FlatAbiContract {
            is_64bit: true,
            ..FlatAbiContract::default()
        },
        metadata,
        stats: Default::default(),
    }
}

#[test]
fn valid_single_block_and_diamond_roundtrip_metadata() {
    assert!(validate_flat_prehir(&single_block_fn()).is_ok());

    let func = diamond_fn();
    assert!(validate_flat_prehir(&func).is_ok());

    assert_eq!(func.binding_bit_width("a0"), Some(32));
    assert_eq!(func.binding_bit_width("v0"), Some(128));
    assert_eq!(func.binding_bit_width("u0"), Some(64));
    assert_eq!(func.register_origins().get("a0"), Some(&(0x38, 4)));
    assert_eq!(func.stack_slot_offsets(), vec![("local_8".to_string(), -8)]);
    assert_eq!(func.stack_slot_cfa_offsets().get("local_8"), Some(&-16));
    assert_eq!(
        func.variable_instruction_addresses().get("local_8"),
        Some(&vec![0x1004, 0x100c])
    );

    let prehir = func.to_prehir_function(vec![PreHirStmt::Return(
        Some(PreHirExpr::Var("local_8".to_string())),
        StmtOrigin::NONE,
    )]);
    assert_eq!(prehir.name, "diamond");
    assert_eq!(prehir.params.len(), 1);
    assert_eq!(prehir.params[0].name, "a0");
    assert_eq!(prehir.locals.len(), 3);
    assert_eq!(prehir.locals[0].name, "local_8");
    assert_eq!(prehir.return_type, i32_ty());
}

#[test]
fn valid_irreducible_cycle_switches_landing_pad_leave_and_trap() {
    // Entry 0 branches to either 1 or 2; 1 and 2 form an irreducible cycle with
    // exit to open switch 3, which falls through to trap or returns via Leave.
    let mut func = FlatPreHirFunction {
        name: "complex_cfg".to_string(),
        entry: BlockId(0),
        landing_pads: vec![BlockId(5)],
        blocks: vec![
            block(
                0,
                0x2000,
                Vec::new(),
                FlatTerm::Branch {
                    cond: PreHirExpr::Var("p0".to_string()),
                    origin: StmtOrigin::NONE,
                    then_target: BlockId(1),
                    else_target: BlockId(2),
                },
            ),
            block(
                1,
                0x2008,
                Vec::new(),
                FlatTerm::Branch {
                    cond: PreHirExpr::Var("p0".to_string()),
                    origin: StmtOrigin::NONE,
                    then_target: BlockId(2),
                    else_target: BlockId(3),
                },
            ),
            block(
                2,
                0x2010,
                Vec::new(),
                FlatTerm::Branch {
                    cond: PreHirExpr::Var("p0".to_string()),
                    origin: StmtOrigin::NONE,
                    then_target: BlockId(1),
                    else_target: BlockId(4),
                },
            ),
            block(
                3,
                0x2018,
                Vec::new(),
                FlatTerm::Switch {
                    selector: PreHirExpr::Var("p0".to_string()),
                    origin: StmtOrigin::NONE,
                    cases: vec![
                        FlatSwitchCase {
                            values: vec![0, 1],
                            target: BlockId(4),
                        },
                        FlatSwitchCase {
                            values: vec![2],
                            target: BlockId(6),
                        },
                    ],
                    default: None,
                    fallback_stmt: Some(PreHirStmt::Expr(
                        PreHirExpr::Call {
                            origin: None,
                            target: "abort_handler".to_string(),
                            args: Vec::new(),
                            ty: NirType::Unknown,
                        },
                        StmtOrigin::NONE,
                    )),
                },
            ),
            block(
                4,
                0x2020,
                Vec::new(),
                FlatTerm::Leave {
                    stmt: PreHirStmt::Block(Rc::new(vec![
                        PreHirStmt::Expr(
                            PreHirExpr::Call {
                                origin: None,
                                target: "tail_fn".to_string(),
                                args: Vec::new(),
                                ty: NirType::Unknown,
                            },
                            StmtOrigin::NONE,
                        ),
                        PreHirStmt::Return(None, StmtOrigin::NONE),
                    ])),
                },
            ),
            block(5, 0x2028, Vec::new(), FlatTerm::Trap { stmt: None }),
            block(
                6,
                0x2030,
                Vec::new(),
                FlatTerm::Return {
                    value: None,
                    origin: StmtOrigin::NONE,
                },
            ),
        ],
        storages: vec![storage(0, FlatStorage::Temp { size: 4 })],
        bindings: vec![binding(0, "p0", i32_ty(), 0)],
        param_ids: vec![BindingId(0)],
        return_type: NirType::Unknown,
        surface_return_type_name: None,
        abi: FlatAbiContract::default(),
        metadata: FlatSideMetadata::default(),
        stats: Default::default(),
    };
    assert!(validate_flat_prehir(&func).is_ok());
    assert_eq!(func.entries(), vec![BlockId(0), BlockId(5)]);
    assert_eq!(
        func.blocks[0].term.distinct_successors(),
        vec![BlockId(1), BlockId(2)]
    );

    // Closed switch variant with explicit default is also accepted.
    if let FlatTerm::Switch {
        default,
        fallback_stmt,
        ..
    } = &mut func.blocks[3].term
    {
        *default = Some(BlockId(6));
        *fallback_stmt = None;
    }
    assert!(validate_flat_prehir(&func).is_ok());
}

#[test]
fn rejects_empty_blocks_and_bad_block_entry_metadata() {
    let mut empty = single_block_fn();
    empty.blocks.clear();
    let report = validate_flat_prehir(&empty).unwrap_err();
    assert!(
        report
            .errors
            .contains(&FlatPreHirValidationError::EmptyBlocks)
    );

    let mut bad = diamond_fn();
    bad.blocks[1].id = BlockId(99);
    bad.blocks[2].target_key = bad.blocks[1].target_key;
    bad.entry = BlockId(1);
    bad.landing_pads = vec![BlockId(9), BlockId(1), BlockId(3), BlockId(3)];
    let report = validate_flat_prehir(&bad).unwrap_err();
    assert!(
        report
            .errors
            .contains(&FlatPreHirValidationError::NonDenseBlockId {
                index: 1,
                actual: BlockId(99),
            })
    );
    assert!(
        report
            .errors
            .contains(&FlatPreHirValidationError::DuplicateTargetKey {
                target_key: 0x1008,
                first: BlockId(99),
                second: BlockId(2),
            })
    );
    assert!(
        report
            .errors
            .contains(&FlatPreHirValidationError::NonZeroEntry { entry: BlockId(1) })
    );
    assert!(
        report
            .errors
            .contains(&FlatPreHirValidationError::InvalidLandingPad {
                block: BlockId(9),
                detail: "out of bounds",
            })
    );
    assert!(
        report
            .errors
            .contains(&FlatPreHirValidationError::InvalidLandingPad {
                block: BlockId(1),
                detail: "duplicates entry block",
            })
    );
    assert!(
        report
            .errors
            .contains(&FlatPreHirValidationError::InvalidLandingPad {
                block: BlockId(3),
                detail: "duplicate landing pad entry",
            })
    );
}

#[test]
fn rejects_invalid_successor_and_unreachable_block() {
    let mut func = diamond_fn();
    func.blocks[1].term = FlatTerm::Jump {
        target: BlockId(42),
    };
    let report = validate_flat_prehir(&func).unwrap_err();
    assert!(
        report
            .errors
            .contains(&FlatPreHirValidationError::InvalidSuccessor {
                from: BlockId(1),
                target: BlockId(42),
            })
    );

    let mut unreach = single_block_fn();
    unreach.blocks.push(block(
        1,
        0x1010,
        Vec::new(),
        FlatTerm::Return {
            value: None,
            origin: StmtOrigin::NONE,
        },
    ));
    let report = validate_flat_prehir(&unreach).unwrap_err();
    assert!(
        report
            .errors
            .contains(&FlatPreHirValidationError::UnreachableBlock { block: BlockId(1) })
    );
}

#[test]
fn rejects_malformed_switch_terms() {
    let mut func = single_block_fn();
    func.blocks[0].term = FlatTerm::Switch {
        selector: PreHirExpr::Const(0, i32_ty()),
        origin: StmtOrigin::NONE,
        cases: Vec::new(),
        default: Some(BlockId(0)),
        fallback_stmt: Some(PreHirStmt::Expr(
            PreHirExpr::Const(0, i32_ty()),
            StmtOrigin::NONE,
        )),
    };
    let report = validate_flat_prehir(&func).unwrap_err();
    assert!(
        report
            .errors
            .contains(&FlatPreHirValidationError::EmptySwitchCases { block: BlockId(0) })
    );
    assert!(
        report
            .errors
            .contains(&FlatPreHirValidationError::SwitchBothDefaultAndFallback {
                block: BlockId(0)
            })
    );

    func.blocks[0].term = FlatTerm::Switch {
        selector: PreHirExpr::Const(0, i32_ty()),
        origin: StmtOrigin::NONE,
        cases: vec![
            FlatSwitchCase {
                values: Vec::new(),
                target: BlockId(0),
            },
            FlatSwitchCase {
                values: vec![7, 7],
                target: BlockId(0),
            },
        ],
        default: None,
        fallback_stmt: None,
    };
    let report = validate_flat_prehir(&func).unwrap_err();
    assert!(
        report
            .errors
            .contains(&FlatPreHirValidationError::EmptySwitchCaseValues {
                block: BlockId(0),
                case_index: 0,
            })
    );
    assert!(
        report
            .errors
            .contains(&FlatPreHirValidationError::DuplicateSwitchCaseValue {
                block: BlockId(0),
                value: 7,
            })
    );
}

#[test]
fn rejects_structured_stmts_in_flat_blocks_and_bad_terminal_payloads() {
    let forbidden_cases: Vec<(PreHirStmt, &'static str)> = vec![
        (PreHirStmt::Block(Rc::new(Vec::new())), "Block"),
        (
            PreHirStmt::If {
                cond: PreHirExpr::Const(1, NirType::Bool),
                then_body: Rc::new(Vec::new()),
                else_body: Rc::new(Vec::new()),
                origin: StmtOrigin::NONE,
            },
            "If",
        ),
        (
            PreHirStmt::While {
                cond: PreHirExpr::Const(1, NirType::Bool),
                body: Rc::new(Vec::new()),
                origin: StmtOrigin::NONE,
            },
            "While",
        ),
        (PreHirStmt::Label("L0".to_string()), "Label"),
        (PreHirStmt::Goto("L0".to_string()), "Goto"),
        (PreHirStmt::Return(None, StmtOrigin::NONE), "Return"),
    ];

    for (stmt, kind) in forbidden_cases {
        let mut func = single_block_fn();
        func.blocks[0].stmts.push(stmt);
        let report = validate_flat_prehir(&func).unwrap_err();
        assert!(
            report
                .errors
                .contains(&FlatPreHirValidationError::StructuredStmtInFlatBlock {
                    block: BlockId(0),
                    stmt_index: 0,
                    kind,
                })
        );
    }

    let mut bad_leave = single_block_fn();
    bad_leave.blocks[0].term = FlatTerm::Leave {
        stmt: PreHirStmt::Block(Rc::new(vec![PreHirStmt::Goto("escape".to_string())])),
    };
    let report = validate_flat_prehir(&bad_leave).unwrap_err();
    assert!(
        report
            .errors
            .contains(&FlatPreHirValidationError::InvalidTerminalPayload {
                block: BlockId(0),
                detail: "contains Goto",
            })
    );

    let mut bad_fallback = single_block_fn();
    bad_fallback.blocks[0].term = FlatTerm::Switch {
        selector: PreHirExpr::Const(0, i32_ty()),
        origin: StmtOrigin::NONE,
        cases: vec![FlatSwitchCase {
            values: vec![1],
            target: BlockId(0),
        }],
        default: None,
        fallback_stmt: Some(PreHirStmt::Break),
    };
    let report = validate_flat_prehir(&bad_fallback).unwrap_err();
    assert!(
        report
            .errors
            .contains(&FlatPreHirValidationError::InvalidTerminalPayload {
                block: BlockId(0),
                detail: "contains Break",
            })
    );
}

#[test]
fn rejects_bad_storages_bindings_params_undeclared_writes_and_invalid_types() {
    let mut func = diamond_fn();
    func.storages[0].id = StorageId(5);
    func.storages[2].storage = FlatStorage::Temp { size: 0 };
    func.bindings[1].id = BindingId(7);
    func.bindings[2].name.clear();
    func.bindings[3].name = "a0".to_string();
    func.bindings[3].storage = StorageId(99);
    func.param_ids = vec![BindingId(0), BindingId(0), BindingId(88)];
    func.blocks[1]
        .stmts
        .push(assign_var("ghost", PreHirExpr::Const(0, i32_ty())));
    func.return_type = NirType::Int {
        bits: 0,
        signed: false,
    };

    let report = validate_flat_prehir(&func).unwrap_err();
    assert!(
        report
            .errors
            .contains(&FlatPreHirValidationError::NonDenseStorageId {
                index: 0,
                actual: StorageId(5),
            })
    );
    assert!(
        report
            .errors
            .contains(&FlatPreHirValidationError::ZeroSizedStorage { id: StorageId(2) })
    );
    assert!(
        report
            .errors
            .contains(&FlatPreHirValidationError::NonDenseBindingId {
                index: 1,
                actual: BindingId(7),
            })
    );
    assert!(
        report
            .errors
            .contains(&FlatPreHirValidationError::EmptyBindingName { id: BindingId(2) })
    );
    assert!(
        report
            .errors
            .contains(&FlatPreHirValidationError::DuplicateBindingName {
                name: "a0".to_string(),
                first: BindingId(0),
                second: BindingId(3),
            })
    );
    assert!(
        report
            .errors
            .contains(&FlatPreHirValidationError::InvalidBindingStorage {
                binding: BindingId(3),
                storage: StorageId(99),
            })
    );
    assert!(
        report
            .errors
            .contains(&FlatPreHirValidationError::DuplicateParamId {
                param: BindingId(0),
            })
    );
    assert!(
        report
            .errors
            .contains(&FlatPreHirValidationError::InvalidParamId {
                param: BindingId(88),
            })
    );
    assert!(
        report
            .errors
            .contains(&FlatPreHirValidationError::UndeclaredLValueBinding {
                block: BlockId(1),
                name: "ghost".to_string(),
            })
    );
    assert!(report.errors.iter().any(|err| matches!(
        err,
        FlatPreHirValidationError::InvalidType { site, .. } if site.contains("return_type")
    )));

    let structural = report.into_structural_report("nb01_test", 1);
    assert_eq!(structural.stage, IrStage::PreHir);
    assert!(!structural.violations.is_empty());
    assert!(
        structural
            .violations
            .iter()
            .any(|v| v.invariant == IrInvariant::BindingScope)
    );
}
