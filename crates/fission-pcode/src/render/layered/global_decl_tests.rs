use super::*;
use crate::midend::{CallingConvention, StructuringEngineKind};

#[test]
fn layered_keeps_a_write_to_an_address_named_global_declared_as_a_local() {
    // The builder declares an unnamed global among the locals -- it has no
    // symbol to name it by -- so filtering the global set against `locals`
    // (right for deciding what to *declare*, since a local shadows a
    // global) put the write back in reach of presentation's
    // dead-assignment pass: it reached NIR and vanished from the HIR
    // surface that ships. 0x2000 is inside this fixture's mapped section.
    let options = preview_options_with_global("unused");
    let int32 = NirType::Int {
        bits: 32,
        signed: true,
    };
    let hir = HirFunction {
        name: "f".to_string(),
        locals: vec![NirBinding {
            name: "tmp_2000".to_string(),
            ty: int32.clone(),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::Temp),
            initializer: None,
        }],
        body: vec![HirStmt::Assign {
            origin: Default::default(),
            lhs: HirLValue::Var("tmp_2000".to_string()),
            rhs: HirExpr::Const(1, int32),
        }],
        ..HirFunction::default()
    };
    let layered = render_layered_pseudocode(&hir, &options);
    assert!(layered.nir.contains("tmp_2000 = 1;"), "{}", layered.nir);
    assert!(layered.hir.contains("tmp_2000 = 1;"), "{}", layered.hir);
    assert!(
        layered.nir.starts_with("int tmp_2000;\n"),
        "the mapped address must be declared at file scope:\n{}",
        layered.nir
    );
    assert!(
        !layered.nir.contains("    int tmp_2000;"),
        "the rescue binding must not shadow mapped RAM:\n{}",
        layered.nir
    );
}

#[test]
fn an_address_named_parameter_is_not_declared_at_file_scope() {
    // A parameter is never file-scope storage, whatever it is called.
    // Declaring one as a global would leave the function carrying both a
    // file-scope object and a parameter of that name, since the render
    // step only strips shadowing *locals*.
    let options = preview_options_with_global("unused");
    let int32 = NirType::Int {
        bits: 32,
        signed: true,
    };
    let hir = HirFunction {
        name: "f".to_string(),
        params: vec![NirBinding {
            name: "tmp_2000".to_string(),
            ty: int32.clone(),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::ParamIndex(0)),
            initializer: None,
        }],
        body: vec![HirStmt::Assign {
            origin: Default::default(),
            lhs: HirLValue::Var("tmp_2000".to_string()),
            rhs: HirExpr::Const(1, int32),
        }],
        ..HirFunction::default()
    };
    let layered = render_layered_pseudocode(&hir, &options);
    assert!(
        !layered.nir.starts_with("int tmp_2000;"),
        "a parameter must not gain a file-scope declaration:\n{}",
        layered.nir
    );
    assert!(layered.nir.contains("tmp_2000 = 1;"), "{}", layered.nir);
}

/// File-scope storage as normalize is told it: a symbol the function does
/// not bind itself, and a local spelled as a mapped address. A name the
/// function binds is its own, whatever symbol shares it, and a parameter is
/// never storage.
#[test]
fn file_scope_storage_is_an_unbound_symbol_or_an_address_named_local() {
    let mut options = preview_options_with_global("counter");
    options
        .global_names
        .insert(0x2008, "bound_as_param".to_string());
    options
        .global_names
        .insert(0x2010, "bound_as_local".to_string());
    let storage = file_scope_storage_names(
        ["bound_as_param", "tmp_2020"],
        [
            "bound_as_local",
            "tmp_2020",
            "tmp_2800",
            "tmp_9000",
            "plain",
        ],
        &options,
    );
    assert!(storage.contains("counter"), "a symbol nothing here binds");
    assert!(storage.contains("tmp_2800"), "a local at a mapped address");
    for own in [
        "bound_as_param",
        "bound_as_local",
        // A parameter, although a local of that name is at a mapped address.
        "tmp_2020",
        // Not mapped.
        "tmp_9000",
        "plain",
    ] {
        assert!(!storage.contains(own), "{own} is the function's own");
    }
}

/// A global the binary has no symbol for is declared under its address, and
/// that address is the one reported for it.
#[test]
fn an_address_named_global_reports_the_address_in_its_name() {
    let options = preview_options_with_global("unused");
    let int32 = NirType::Int {
        bits: 32,
        signed: true,
    };
    let unnamed = |name: &str| NirBinding {
        name: name.to_string(),
        ty: int32.clone(),
        surface_type_name: None,
        origin: Some(NirBindingOrigin::Temp),
        initializer: None,
    };
    let store = |name: &str| HirStmt::Assign {
        origin: Default::default(),
        lhs: HirLValue::Var(name.to_string()),
        rhs: HirExpr::Const(1, int32.clone()),
    };
    let hir = HirFunction {
        name: "f".to_string(),
        locals: vec![unnamed("tmp_2000"), unnamed("DAT_2800")],
        body: vec![store("tmp_2000"), store("DAT_2800")],
        ..HirFunction::default()
    };
    let globals = prepare_print(&hir, &options)
        .globals(&options, &AggregateVariantScope::enter(Default::default()));
    let address_of = |name: &str| {
        globals
            .iter()
            .find(|global| global.name == name)
            .unwrap_or_else(|| panic!("{name} is not declared: {globals:?}"))
            .address
    };
    assert_eq!(address_of("tmp_2000"), Some(0x2000));
    assert_eq!(address_of("DAT_2800"), Some(0x2800));
}

/// Presentation is told which of the names a function uses are file-scope:
/// the ones the symbol table carries. A store to one of those is an effect
/// and stays; a store to a name that is merely not declared is not one for
/// being undeclared.
#[test]
fn only_a_symbol_among_the_undeclared_names_is_file_scope_to_presentation() {
    let options = preview_options_with_global("counter");
    let int32 = NirType::Int {
        bits: 32,
        signed: true,
    };
    let store = |name: &str| HirStmt::Assign {
        origin: Default::default(),
        lhs: HirLValue::Var(name.to_string()),
        rhs: HirExpr::Const(1, int32.clone()),
    };
    let hir = HirFunction {
        name: "f".to_string(),
        body: vec![
            store("scratch"),
            store("counter"),
            HirStmt::Return(None, Default::default()),
        ],
        ..HirFunction::default()
    };
    let printed = printed_hir_tree(&hir, &options);
    let stored: Vec<&str> = printed
        .body
        .iter()
        .filter_map(|stmt| match stmt {
            HirStmt::Assign {
                lhs: HirLValue::Var(name),
                ..
            } => Some(name.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(stored, ["counter"], "{:?}", printed.body);
}

fn preview_options_with_global(name: &str) -> MlilPreviewOptions {
    let mut global_names = HashMap::new();
    global_names.insert(0x2000, name.to_string());
    MlilPreviewOptions {
        pe_x64_only: false,
        is_64bit: true,
        is_big_endian: false,
        pointer_size: 8,
        format: "ELF64".to_string(),
        image_base: 0,
        sections: vec![(0x1000, 0x3000)],
        region_linearize_structuring: false,
        force_linear_structuring: false,
        structuring_engine: StructuringEngineKind::GraphCollapseV1,
        conservative_irreducible_fallback: false,
        global_names: global_names.into(),
        global_sizes: HashMap::new().into(),
        relocation_names: HashMap::new().into(),
        calling_convention: CallingConvention::AArch64,
        ..Default::default()
    }
}

/// A global is declared with the type the file-scope collection gives it, and
/// an expression over it is cast against that type as one over a local is.
#[test]
fn an_expression_over_a_global_is_cast_against_its_declared_type() {
    let mut options = preview_options_with_global("g");
    options.global_sizes = HashMap::from([(0x2000, 4)]).into();
    let int32 = NirType::Int {
        bits: 32,
        signed: true,
    };
    let uint32 = NirType::Int {
        bits: 32,
        signed: false,
    };
    let pointer = NirType::Ptr(Box::new(uint32.clone()));
    let var = |name: &str| HirExpr::Var(name.to_string());
    let assign = |lhs: HirLValue, rhs: HirExpr| HirStmt::Assign {
        origin: Default::default(),
        lhs,
        rhs,
    };
    let local = |name: &str, ty: &NirType| NirBinding {
        name: name.to_string(),
        ty: ty.clone(),
        surface_type_name: None,
        origin: Some(NirBindingOrigin::Temp),
        initializer: None,
    };
    let hir = HirFunction {
        name: "f".to_string(),
        locals: vec![local("p", &pointer), local("n", &uint32)],
        body: vec![
            // `g < 0` is false for every unsigned `g`.
            assign(
                HirLValue::Var("n".to_string()),
                HirExpr::Binary {
                    op: fission_midend_core::ir::HirBinaryOp::SLt,
                    lhs: Box::new(var("g")),
                    rhs: Box::new(HirExpr::Const(0, int32)),
                    ty: NirType::Bool,
                },
            ),
            assign(HirLValue::Var("p".to_string()), var("g")),
            assign(
                HirLValue::Deref {
                    ptr: Box::new(var("p")),
                    ty: uint32.clone(),
                },
                var("p"),
            ),
        ],
        ..HirFunction::default()
    };
    let code = render_layered_pseudocode(&hir, &options).nir;
    assert!(code.contains("(int)g < 0"), "{code}");
    assert!(code.contains("p = (uint *)(g);"), "{code}");
    assert!(
        code.contains("*p = (uint)(unsigned long long)(p);"),
        "{code}"
    );
}

/// The declared pointee of a global is what one function inferred for it, not
/// the type of an access: the access states its own, or an unsigned shift turns
/// signed and the bits of a `float` are converted by value.
#[test]
fn an_access_through_a_pointer_global_states_the_type_it_reads() {
    let options = preview_options_with_global("g");
    let int = |signed| NirType::Int { bits: 32, signed };
    let pointer = |pointee| NirType::Ptr(Box::new(pointee));
    let global = |name: &str, pointee: NirType| NirBinding {
        name: name.to_string(),
        ty: pointer(pointee),
        surface_type_name: None,
        origin: Some(NirBindingOrigin::Temp),
        initializer: None,
    };
    let shifted = |name: &str| HirStmt::Assign {
        origin: Default::default(),
        lhs: HirLValue::Var("n".to_string()),
        rhs: HirExpr::Binary {
            op: fission_midend_core::ir::HirBinaryOp::Shr,
            lhs: Box::new(HirExpr::Load {
                ptr: Box::new(HirExpr::Cast {
                    ty: pointer(int(false)),
                    expr: Box::new(HirExpr::Var(name.to_string())),
                }),
                ty: int(false),
            }),
            rhs: Box::new(HirExpr::Const(31, int(false))),
            ty: int(false),
        },
    };
    let hir = HirFunction {
        name: "f".to_string(),
        locals: vec![
            global("tmp_2000", int(true)),
            global("tmp_2010", NirType::Float { bits: 32 }),
        ],
        body: vec![shifted("tmp_2000"), shifted("tmp_2010")],
        ..HirFunction::default()
    };
    let code = render_layered_pseudocode(&hir, &options).nir;
    for name in ["tmp_2000", "tmp_2010"] {
        assert!(!code.contains(&format!("*{name}")), "{code}");
    }
    assert_eq!(code.matches("= *(uint *)(").count(), 2, "{code}");
}

/// The passes drop `(char)` over a global their binding says is `char`, so its
/// declaration says `char` too; and a global stored a `float` is one, not the
/// integer its size suggests, which the store would convert it to.
#[test]
fn a_global_is_declared_the_type_the_tree_reads_and_writes_it_as() {
    let mut options = preview_options_with_global("g");
    options.global_sizes = HashMap::from([(0x2000, 4)]).into();
    let int = |bits, signed| NirType::Int { bits, signed };
    let float = NirType::Float { bits: 32 };
    let local = |name: &str, ty: &NirType| NirBinding {
        name: name.to_string(),
        ty: ty.clone(),
        surface_type_name: None,
        origin: Some(NirBindingOrigin::Temp),
        initializer: None,
    };
    let store = |name: &str, value: &str| HirStmt::Assign {
        origin: Default::default(),
        lhs: HirLValue::Var(name.to_string()),
        rhs: HirExpr::Var(value.to_string()),
    };
    let hir = HirFunction {
        name: "f".to_string(),
        locals: vec![
            local("tmp_2100", &int(8, true)),
            local("byte", &int(8, false)),
            local("value", &float),
            local("word", &int(32, false)),
        ],
        body: vec![store("tmp_2100", "byte"), store("g", "value")],
        ..HirFunction::default()
    };
    let decls = collect_referenced_global_decls(&hir, &options);
    assert_eq!(decls.get("tmp_2100"), Some(&int(8, true)), "{decls:?}");
    assert_eq!(decls.get("g"), Some(&float), "{decls:?}");

    // A store of an integer says the object is not only a `float`.
    let mut mixed = hir.clone();
    mixed.body.push(store("g", "word"));
    let decls = collect_referenced_global_decls(&mixed, &options);
    assert_eq!(decls.get("g"), Some(&int(32, false)), "{decls:?}");
}

/// `*q` and `q[i]` take their C type from the declaration of `q`, not from the
/// integer the machine moved through it.
#[test]
fn a_store_through_a_pointer_to_pointers_is_not_cast_to_the_access_type() {
    let uint32 = NirType::Int {
        bits: 32,
        signed: false,
    };
    let uint64 = NirType::Int {
        bits: 64,
        signed: false,
    };
    let pointer = NirType::Ptr(Box::new(uint32));
    let pointers = NirType::Ptr(Box::new(pointer.clone()));
    let words = NirType::Ptr(Box::new(uint64.clone()));
    let binding = |name: &str, ty: &NirType, origin: NirBindingOrigin| NirBinding {
        name: name.to_string(),
        ty: ty.clone(),
        surface_type_name: None,
        origin: Some(origin),
        initializer: None,
    };
    let var = |name: &str| HirExpr::Var(name.to_string());
    let assign = |lhs: HirLValue, rhs: HirExpr| HirStmt::Assign {
        origin: Default::default(),
        lhs,
        rhs,
    };
    let through = |name: &str| HirLValue::Deref {
        ptr: Box::new(var(name)),
        ty: uint64.clone(),
    };
    let hir = HirFunction {
        name: "f".to_string(),
        params: vec![
            binding("q", &pointers, NirBindingOrigin::ParamIndex(0)),
            binding("w", &words, NirBindingOrigin::ParamIndex(1)),
            binding("a", &pointer, NirBindingOrigin::ParamIndex(2)),
        ],
        locals: vec![binding("p", &pointer, NirBindingOrigin::Temp)],
        body: vec![
            // `p` stands for the global from here on.
            assign(HirLValue::Var("p".to_string()), var("g")),
            assign(through("q"), var("p")),
            assign(
                HirLValue::Index {
                    base: Box::new(var("q")),
                    index: Box::new(HirExpr::Const(1, uint64.clone())),
                    elem_ty: uint64.clone(),
                },
                var("p"),
            ),
            assign(through("w"), var("p")),
            // Not a global's value: left as it was.
            assign(through("w"), var("a")),
        ],
        ..HirFunction::default()
    };
    let code = render_layered_pseudocode(&hir, &preview_options_with_global("g")).nir;
    assert!(code.contains("*q = p;"), "{code}");
    assert!(code.contains("q[1] = p;"), "{code}");
    assert!(code.contains("*w = (unsigned long long)(p);"), "{code}");
    assert!(code.contains("*w = a;"), "{code}");
}

/// A surface type can declare a pointer for a binding whose `ty` is the integer
/// the machine moved, and C does not convert an integer to it unasked.
#[test]
fn a_surface_pointer_assigned_from_an_integer_global_is_cast() {
    let mut options = preview_options_with_global("g");
    options.global_sizes = HashMap::from([(0x2000, 8)]).into();
    let uint64 = NirType::Int {
        bits: 64,
        signed: false,
    };
    let hir = HirFunction {
        name: "f".to_string(),
        locals: vec![NirBinding {
            name: "set".to_string(),
            ty: uint64,
            surface_type_name: Some("cpu_set_t*".to_string()),
            origin: Some(NirBindingOrigin::Temp),
            initializer: None,
        }],
        body: vec![HirStmt::Assign {
            origin: Default::default(),
            lhs: HirLValue::Var("set".to_string()),
            rhs: HirExpr::Var("g".to_string()),
        }],
        ..HirFunction::default()
    };
    let code = render_layered_pseudocode(&hir, &options).nir;
    assert!(code.contains("set = (cpu_set_t*)(g);"), "{code}");
}

#[test]
fn render_hir_declares_referenced_loader_global() {
    let hir = HirFunction {
        name: "store_global".to_string(),
        int_param_offsets: Vec::new(),
        params: vec![NirBinding {
            name: "param_1".to_string(),
            ty: NirType::Int {
                bits: 32,
                signed: false,
            },
            surface_type_name: None,
            origin: Some(NirBindingOrigin::ParamIndex(0)),
            initializer: None,
        }],
        return_type: NirType::Unknown,
        body: vec![HirStmt::Assign {
            origin: Default::default(),
            lhs: HirLValue::Var("math_sink".to_string()),
            rhs: HirExpr::Var("param_1".to_string()),
        }],
        ..HirFunction::default()
    };
    let rendered =
        render_hir_function_with_global_decls(&hir, &preview_options_with_global("math_sink"));

    assert!(
        rendered.starts_with("typedef unsigned int uint;\nuint math_sink;\n\n"),
        "{rendered}"
    );
    assert!(rendered.contains("math_sink = param_1;"), "{rendered}");
}

/// `uint *slot = (uint *)(&current_user + 8);` names `current_user` as
/// surely as a statement does, but only the body was scanned for
/// declarations: the object went undeclared, and the verifier had no
/// address for it.
#[test]
fn a_global_named_only_in_a_local_initializer_is_declared() {
    let mut options = preview_options_with_global("current_user");
    options.global_sizes.insert(0x2000, 40);
    let u32_ty = NirType::Int {
        bits: 32,
        signed: false,
    };
    let hir = HirFunction {
        name: "f".to_string(),
        locals: vec![NirBinding {
            name: "slot_8".to_string(),
            ty: NirType::Ptr(Box::new(u32_ty.clone())),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::Temp),
            initializer: Some(HirExpr::PtrOffset {
                base: Box::new(HirExpr::AddressOfGlobal("current_user".to_string())),
                offset: 8,
            }),
        }],
        body: vec![HirStmt::Return(
            Some(HirExpr::Load {
                ptr: Box::new(HirExpr::Var("slot_8".to_string())),
                ty: u32_ty,
            }),
            Default::default(),
        )],
        ..HirFunction::default()
    };
    let globals = prepare_print(&hir, &options)
        .globals(&options, &AggregateVariantScope::enter(Default::default()));
    assert!(
        globals
            .iter()
            .any(|global| global.name == "current_user" && global.address == Some(0x2000)),
        "{globals:?}"
    );
}

#[test]
fn printed_global_type_name_is_the_declared_c_type() {
    let global = PrintedGlobal {
        name: "counter".to_string(),
        ty: NirType::Ptr(Box::new(NirType::Int {
            bits: 32,
            signed: false,
        })),
        address: Some(0x4010),
        printed_type: None,
    };
    assert_eq!(global.type_name(), print_type(&global.ty));
    assert!(
        global.type_name().contains("uint"),
        "{}",
        global.type_name()
    );
    assert!(global.type_name().contains('*'), "{}", global.type_name());
    let unknown = PrintedGlobal {
        ty: NirType::Unknown,
        ..global
    };
    assert_eq!(unknown.type_name(), "undefined");
}

#[test]
fn recover_global_symbol_accesses_follows_constant_pointer_alias() {
    let mut hir = HirFunction {
        name: "store_global_alias".to_string(),
        int_param_offsets: Vec::new(),
        params: vec![NirBinding {
            name: "param_1".to_string(),
            ty: NirType::Int {
                bits: 32,
                signed: false,
            },
            surface_type_name: None,
            origin: Some(NirBindingOrigin::ParamIndex(0)),
            initializer: None,
        }],
        locals: vec![NirBinding {
            name: "uVar1".to_string(),
            ty: NirType::Ptr(Box::new(NirType::Int {
                bits: 32,
                signed: false,
            })),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::TempPreserved),
            initializer: None,
        }],
        return_type: NirType::Unknown,
        body: vec![
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("uVar1".to_string()),
                rhs: HirExpr::Const(
                    0x2000,
                    NirType::Ptr(Box::new(NirType::Int {
                        bits: 32,
                        signed: false,
                    })),
                ),
            },
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Deref {
                    ptr: Box::new(HirExpr::Var("uVar1".to_string())),
                    ty: NirType::Int {
                        bits: 32,
                        signed: false,
                    },
                },
                rhs: HirExpr::Var("param_1".to_string()),
            },
        ],
        ..HirFunction::default()
    };
    let options = preview_options_with_global("math_sink");

    crate::render::recover_global_symbol_accesses(&mut hir, &options);
    let rendered = render_hir_function_with_global_decls(&hir, &options);

    assert!(
        rendered.starts_with("typedef unsigned int uint;\nuint math_sink;\n\n"),
        "{rendered}"
    );
    assert!(rendered.contains("math_sink = param_1;"), "{rendered}");
    assert!(!rendered.contains("*uVar1 = param_1;"), "{rendered}");
}

/// A function whose `uVar1` may point at the global at 0x2000, or at
/// `param_2`, depending on the path that reached each statement.
fn global_alias_function(body: Vec<HirStmt>) -> HirFunction {
    let uint = NirType::Int {
        bits: 32,
        signed: false,
    };
    let binding = |name: &str, ty: NirType, origin| NirBinding {
        name: name.to_string(),
        ty,
        surface_type_name: None,
        origin: Some(origin),
        initializer: None,
    };
    HirFunction {
        name: "store_through_label".to_string(),
        int_param_offsets: Vec::new(),
        params: vec![
            binding("param_1", uint.clone(), NirBindingOrigin::ParamIndex(0)),
            binding(
                "param_2",
                NirType::Ptr(Box::new(uint.clone())),
                NirBindingOrigin::ParamIndex(1),
            ),
        ],
        locals: vec![binding(
            "uVar1",
            NirType::Ptr(Box::new(uint)),
            NirBindingOrigin::TempPreserved,
        )],
        return_type: NirType::Unknown,
        body,
        ..HirFunction::default()
    }
}

fn assign_var(name: &str, rhs: HirExpr) -> HirStmt {
    HirStmt::Assign {
        origin: Default::default(),
        lhs: HirLValue::Var(name.to_string()),
        rhs,
    }
}

fn point_at_global() -> HirStmt {
    assign_var(
        "uVar1",
        HirExpr::Const(
            0x2000,
            NirType::Ptr(Box::new(NirType::Int {
                bits: 32,
                signed: false,
            })),
        ),
    )
}

fn store_through_alias() -> HirStmt {
    HirStmt::Assign {
        origin: Default::default(),
        lhs: HirLValue::Deref {
            ptr: Box::new(HirExpr::Var("uVar1".to_string())),
            ty: NirType::Int {
                bits: 32,
                signed: false,
            },
        },
        rhs: HirExpr::Var("param_1".to_string()),
    }
}

fn goto_if_param_1(label: &str) -> HirStmt {
    HirStmt::If {
        cond: HirExpr::Var("param_1".to_string()),
        then_body: vec![HirStmt::Goto(label.to_string())],
        else_body: Vec::new(),
        origin: Default::default(),
    }
}

fn render_after_global_recovery(mut hir: HirFunction) -> String {
    let options = preview_options_with_global("math_sink");
    crate::render::recover_global_symbol_accesses(&mut hir, &options);
    render_hir_function_with_global_decls(&hir, &options)
}

/// A goto reaches `L` while `uVar1` still holds `param_2`, so the store
/// after `L` cannot be renamed to the global that only the fall-through
/// path assigned.
#[test]
fn recover_global_symbol_accesses_forgets_aliases_at_a_label() {
    let rendered = render_after_global_recovery(global_alias_function(vec![
        assign_var("uVar1", HirExpr::Var("param_2".to_string())),
        goto_if_param_1("L"),
        point_at_global(),
        HirStmt::Label("L".to_string()),
        store_through_alias(),
    ]));

    assert!(rendered.contains("*uVar1 = param_1;"), "{rendered}");
    assert!(!rendered.contains("math_sink = param_1;"), "{rendered}");
}

/// The goto after the loop enters its body at `L` with `uVar1` holding
/// `param_2`, and the back edge carries that value to the store at the top
/// of the body, although the body never assigns `uVar1`.
#[test]
fn recover_global_symbol_accesses_forgets_aliases_in_a_loop_entered_by_goto() {
    let rendered = render_after_global_recovery(global_alias_function(vec![
        point_at_global(),
        HirStmt::While {
            cond: HirExpr::Var("param_1".to_string()),
            body: vec![
                store_through_alias(),
                HirStmt::Label("L".to_string()),
                assign_var(
                    "param_1",
                    HirExpr::Binary {
                        op: fission_midend_core::HirBinaryOp::Sub,
                        lhs: Box::new(HirExpr::Var("param_1".to_string())),
                        rhs: Box::new(HirExpr::Const(1, NirType::Unknown)),
                        ty: NirType::Unknown,
                    },
                ),
            ],
            origin: Default::default(),
        },
        assign_var("uVar1", HirExpr::Var("param_2".to_string())),
        HirStmt::Goto("L".to_string()),
    ]));

    assert!(rendered.contains("*uVar1 = param_1;"), "{rendered}");
    assert!(!rendered.contains("math_sink = param_1;"), "{rendered}");
}

/// Control: an alias made after the label holds on every path to the
/// store, so the store still names the global.
#[test]
fn recover_global_symbol_accesses_keeps_aliases_assigned_after_a_label() {
    let rendered = render_after_global_recovery(global_alias_function(vec![
        assign_var("uVar1", HirExpr::Var("param_2".to_string())),
        goto_if_param_1("L"),
        HirStmt::Label("L".to_string()),
        point_at_global(),
        store_through_alias(),
    ]));

    assert!(rendered.contains("math_sink = param_1;"), "{rendered}");
    assert!(!rendered.contains("*uVar1 = param_1;"), "{rendered}");
}

/// Two globals share a name: a 45-byte one at 0x2000 and an 8-byte one at
/// 0x2800, and the function stores 8 bytes to the second. Which size the
/// name stands for used to follow `HashMap` iteration order, so the store
/// printed as `shared = param_1;` on some runs and through a cast on
/// others. Every `HashMap` gets fresh random keys, so rebuilding the
/// options many times exposes an order dependence within one process.
#[test]
fn recover_global_symbol_accesses_picks_one_global_per_shared_name() {
    let renders = (0..64)
        .map(|_| {
            let mut options = preview_options_with_global("shared");
            options.global_names.insert(0x2800, "shared".to_string());
            options.global_sizes.insert(0x2000, 45);
            options.global_sizes.insert(0x2800, 8);
            let mut hir = HirFunction {
                name: "store_shared".to_string(),
                params: vec![NirBinding {
                    name: "param_1".to_string(),
                    ty: NirType::Int {
                        bits: 64,
                        signed: false,
                    },
                    surface_type_name: None,
                    origin: None,
                    initializer: None,
                }],
                return_type: NirType::Unknown,
                body: vec![HirStmt::Assign {
                    origin: Default::default(),
                    lhs: HirLValue::Deref {
                        ptr: Box::new(HirExpr::Const(
                            0x2800,
                            NirType::Ptr(Box::new(NirType::Int {
                                bits: 64,
                                signed: false,
                            })),
                        )),
                        ty: NirType::Int {
                            bits: 64,
                            signed: false,
                        },
                    },
                    rhs: HirExpr::Var("param_1".to_string()),
                }],
                ..HirFunction::default()
            };
            crate::render::recover_global_symbol_accesses(&mut hir, &options);
            render_hir_function_with_global_decls(&hir, &options)
        })
        .collect::<BTreeSet<_>>();

    assert_eq!(renders.len(), 1, "{renders:#?}");
    let rendered = renders.first().unwrap();
    assert!(rendered.contains("shared = param_1;"), "{rendered}");
}

#[test]
fn recover_global_symbol_accesses_does_not_rewrite_advancing_pointer_value() {
    let mut hir = HirFunction {
        name: "loop_global_alias".to_string(),
        int_param_offsets: Vec::new(),
        params: vec![],
        locals: vec![NirBinding {
            name: "ptr".to_string(),
            ty: NirType::Ptr(Box::new(NirType::Int {
                bits: 32,
                signed: false,
            })),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::Temp),
            initializer: None,
        }],
        return_type: NirType::Unknown,
        body: vec![
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("ptr".to_string()),
                rhs: HirExpr::Const(
                    0x2000,
                    NirType::Ptr(Box::new(NirType::Int {
                        bits: 32,
                        signed: false,
                    })),
                ),
            },
            HirStmt::While {
                origin: Default::default(),
                cond: HirExpr::Binary {
                    op: fission_midend_core::HirBinaryOp::Lt,
                    lhs: Box::new(HirExpr::Var("ptr".to_string())),
                    rhs: Box::new(HirExpr::Const(0x3000, NirType::Unknown)),
                    ty: NirType::Bool,
                },
                body: vec![
                    HirStmt::Expr(
                        HirExpr::Call {
                            origin: None,
                            target: "process".to_string(),
                            args: vec![HirExpr::Var("ptr".to_string())],
                            ty: NirType::Unknown,
                        },
                        Default::default(),
                    ),
                    HirStmt::Assign {
                        origin: Default::default(),
                        lhs: HirLValue::Var("ptr".to_string()),
                        rhs: HirExpr::Binary {
                            op: fission_midend_core::HirBinaryOp::Add,
                            lhs: Box::new(HirExpr::Var("ptr".to_string())),
                            rhs: Box::new(HirExpr::Const(4, NirType::Unknown)),
                            ty: NirType::Unknown,
                        },
                    },
                ],
            },
        ],
        ..HirFunction::default()
    };
    let options = preview_options_with_global("math_sink");

    crate::render::recover_global_symbol_accesses(&mut hir, &options);
    let rendered = render_hir_function_with_global_decls(&hir, &options);

    assert!(rendered.contains("process(ptr);"), "{rendered}");
    assert!(!rendered.contains("process(&math_sink);"), "{rendered}");
}

#[test]
fn render_hir_skips_non_identifier_global_names() {
    let hir = HirFunction {
        name: "string_user".to_string(),
        int_param_offsets: Vec::new(),
        return_type: NirType::Unknown,
        body: vec![HirStmt::Expr(
            HirExpr::Var("\"hello\"".to_string()),
            Default::default(),
        )],
        ..HirFunction::default()
    };
    let rendered =
        render_hir_function_with_global_decls(&hir, &preview_options_with_global("\"hello\""));

    assert!(!rendered.starts_with("undefined \"hello\";"), "{rendered}");
}

#[test]
fn render_hir_declares_referenced_aggregate_placeholder_types() {
    let hir = HirFunction {
        name: "aggregate_user".to_string(),
        int_param_offsets: Vec::new(),
        params: vec![NirBinding {
            name: "param_1".to_string(),
            ty: NirType::Ptr(Box::new(NirType::Aggregate {
                size: 16,
                fields: Vec::new(),
            })),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::ParamIndex(0)),
            initializer: None,
        }],
        return_type: NirType::Unknown,
        body: vec![HirStmt::Return(None, Default::default())],
        ..HirFunction::default()
    };
    let rendered =
        render_hir_function_with_global_decls(&hir, &preview_options_with_global("unused"));

    assert!(
        rendered.starts_with(
            "typedef unsigned __int128 undefined16 __attribute__((aligned(1), may_alias));\n\n"
        ),
        "{rendered}"
    );
    assert!(rendered.contains("undefined16 * param_1"), "{rendered}");
}

/// A field recovered below the aggregate's base carries a wrapped `u32`
/// offset. Sizing it must not overflow, whatever the typedef then holds.
#[test]
fn aggregate_typedef_with_a_wrapped_field_offset_does_not_overflow() {
    let mut fields = BTreeMap::new();
    fields.insert(
        0u32,
        (
            "a".to_string(),
            NirType::Int {
                bits: 32,
                signed: true,
            },
        ),
    );
    fields.insert(
        0xffff_fff8u32,
        (
            "below_base".to_string(),
            NirType::Int {
                bits: 64,
                signed: true,
            },
        ),
    );
    let typedef = render_aggregate_typedef(16, &fields);
    assert!(typedef.contains("int a;"), "{typedef}");
    assert!(typedef.contains("below_base@0xfffffff8"), "{typedef}");
    assert!(!typedef.contains("_pad_429"), "{typedef}");
}

#[test]
fn render_hir_emits_named_fields_for_recovered_aggregate() {
    use crate::midend::StructField;
    let hir = HirFunction {
        name: "pair_user".to_string(),
        int_param_offsets: Vec::new(),
        params: vec![NirBinding {
            name: "param_1".to_string(),
            ty: NirType::Ptr(Box::new(NirType::Int {
                bits: 32,
                signed: false,
            })),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::ParamIndex(0)),
            initializer: None,
        }],
        return_type: NirType::Int {
            bits: 32,
            signed: true,
        },
        body: vec![HirStmt::Return(
            Some(HirExpr::FieldAccess {
                base: Box::new(HirExpr::Index {
                    base: Box::new(HirExpr::Var("param_1".to_string())),
                    index: Box::new(HirExpr::Const(
                        0,
                        NirType::Int {
                            bits: 64,
                            signed: false,
                        },
                    )),
                    elem_ty: NirType::Aggregate {
                        size: 8,
                        fields: vec![StructField {
                            offset: 0,
                            name: "field_0".to_string(),
                            ty: NirType::Int {
                                bits: 32,
                                signed: false,
                            },
                        }],
                    },
                }),
                field_name: "field_0".to_string(),
                offset: 0,
                ty: NirType::Int {
                    bits: 32,
                    signed: false,
                },
            }),
            Default::default(),
        )],
        ..HirFunction::default()
    };
    let rendered =
        render_hir_function_with_global_decls(&hir, &preview_options_with_global("unused"));
    assert!(
        rendered.contains("uint field_0;"),
        "typedef must declare field_0:\n{rendered}"
    );
    assert!(rendered.contains("field_0"), "{rendered}");
    assert!(
        !rendered.contains("unsigned char bytes[8]"),
        "named-field aggregates should not use bytes-only placeholder:\n{rendered}"
    );
}

fn aggregate_test_binding(name: &str, ty: NirType, origin: NirBindingOrigin) -> NirBinding {
    NirBinding {
        name: name.to_string(),
        ty,
        surface_type_name: None,
        origin: Some(origin),
        initializer: None,
    }
}

fn fielded_aggregate(size: u32) -> NirType {
    use crate::midend::StructField;
    NirType::Aggregate {
        size,
        fields: vec![StructField {
            offset: 8,
            name: "field_8".to_string(),
            ty: NirType::Int {
                bits: 64,
                signed: false,
            },
        }],
    }
}

fn fieldless_aggregate(size: u32) -> NirType {
    NirType::Aggregate {
        size,
        fields: Vec::new(),
    }
}

/// Two references to one 24-byte object, one of which recovered no
/// fields, are one type in the declarations; they must be one spelling in
/// the code too, or `q = p` assigns between two pointer types.
#[test]
fn fieldless_reference_takes_the_recovered_struct_of_its_size() {
    let hir = HirFunction {
        name: "same_object".to_string(),
        params: vec![aggregate_test_binding(
            "p",
            NirType::Ptr(Box::new(fielded_aggregate(24))),
            NirBindingOrigin::ParamIndex(0),
        )],
        locals: vec![aggregate_test_binding(
            "q",
            NirType::Ptr(Box::new(fieldless_aggregate(24))),
            NirBindingOrigin::StackOffset(-8),
        )],
        return_type: NirType::Unknown,
        body: vec![
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("q".to_string()),
                rhs: HirExpr::Var("p".to_string()),
            },
            HirStmt::Return(None, Default::default()),
        ],
        ..HirFunction::default()
    };
    let rendered =
        render_hir_function_with_global_decls(&hir, &preview_options_with_global("unused"));

    assert!(
        rendered.starts_with(concat!(
            "struct s24 {\n",
            "    unsigned char _pad_0[8];\n",
            "    unsigned long long field_8;\n",
            "    unsigned char _pad_16[8];\n",
            "};\n"
        )),
        "{rendered}"
    );
    assert!(rendered.contains("struct s24 * p"), "{rendered}");
    assert!(rendered.contains("struct s24 * q"), "{rendered}");
    assert!(!rendered.contains("undefined24"), "{rendered}");
    assert!(!rendered.contains("fission_agg"), "{rendered}");
}

fn member(offset: u32, name: &str, bits: u32) -> crate::midend::StructField {
    crate::midend::StructField {
        offset,
        name: name.to_string(),
        ty: uint_ty(bits),
    }
}

/// Two 16-byte layouts of one function that disagree about offset 0:
/// a header (`len`, 32 bits) and a descriptor (`cap`, 64 bits).
fn conflicting_layout_function(descriptor_first: bool) -> HirFunction {
    let header = NirType::Aggregate {
        size: 16,
        fields: vec![member(0, "len", 32), member(8, "tag", 64)],
    };
    let descriptor = NirType::Aggregate {
        size: 16,
        fields: vec![member(0, "cap", 64), member(8, "tag", 64)],
    };
    let mut params = vec![
        ("header", header.clone(), "len", 32),
        ("descriptor", descriptor.clone(), "cap", 64),
    ];
    if descriptor_first {
        params.reverse();
    }
    let read = |param: &str, field: &str, bits: u32| HirExpr::Cast {
        ty: uint_ty(32),
        expr: Box::new(HirExpr::FieldAccess {
            base: Box::new(HirExpr::Var(param.to_string())),
            field_name: field.to_string(),
            offset: 0,
            ty: uint_ty(bits),
        }),
    };
    HirFunction {
        name: "sum_two_layouts".to_string(),
        params: params
            .iter()
            .enumerate()
            .map(|(index, (name, ty, _, _))| {
                aggregate_test_binding(
                    name,
                    NirType::Ptr(Box::new(ty.clone())),
                    NirBindingOrigin::ParamIndex(index),
                )
            })
            .collect(),
        return_type: uint_ty(32),
        body: vec![HirStmt::Return(
            Some(HirExpr::Binary {
                op: super::super::HirBinaryOp::Add,
                lhs: Box::new(read("header", "len", 32)),
                rhs: Box::new(read("descriptor", "cap", 64)),
                ty: uint_ty(32),
            }),
            Default::default(),
        )],
        ..HirFunction::default()
    }
}

/// #1502: aggregates are named by byte size, so two layouts of one size in
/// one function were merged into a single typedef that kept whichever
/// member the first parameter had at an offset and dropped the other, and
/// the body then referenced a member the typedef did not declare. Each
/// layout keeps its own definition, whatever order the parameters come in.
#[test]
fn conflicting_same_size_layouts_in_one_function_keep_their_members() {
    let mut typedefs = Vec::new();
    for descriptor_first in [false, true] {
        let rendered = render_hir_function_with_global_decls(
            &conflicting_layout_function(descriptor_first),
            &preview_options_with_global("unused"),
        );
        assert!(
            rendered.contains("uint field_0") || rendered.contains("uint len;"),
            "the header layout declares its 32-bit `len`: {rendered}"
        );
        assert!(
            rendered.contains("unsigned long long cap;"),
            "the descriptor layout declares its 64-bit `cap`: {rendered}"
        );
        assert_eq!(rendered.matches("uint len;").count(), 1, "{rendered}");
        assert_eq!(rendered.matches("long long cap;").count(), 1, "{rendered}");
        assert!(
            rendered.contains("struct s16_variant_2"),
            "the second layout is a type of its own: {rendered}"
        );
        // Each parameter has the type whose typedef declares the member
        // its body reads.
        let define = |tag: &str| {
            let start = rendered
                .find(&format!("{tag} {{"))
                .unwrap_or_else(|| panic!("no definition of {tag}: {rendered}"));
            rendered[start..].split("};").next().unwrap().to_string()
        };
        let header_type = if define("struct s16").contains("len;") {
            "struct s16"
        } else {
            "struct s16_variant_2"
        };
        let descriptor_type = if header_type == "struct s16" {
            "struct s16_variant_2"
        } else {
            "struct s16"
        };
        assert!(
            define(descriptor_type).contains("unsigned long long cap;"),
            "{rendered}"
        );
        assert!(
            rendered.contains(&format!("{header_type} * header")),
            "{rendered}"
        );
        assert!(
            rendered.contains(&format!("{descriptor_type} * descriptor")),
            "{rendered}"
        );
        assert!(rendered.contains("header->len"), "{rendered}");
        assert!(rendered.contains("descriptor->cap"), "{rendered}");
        if let Some(result) =
            c11_diagnostics("conflicting_layouts", &format!("{C_PRELUDE}{rendered}\n"))
        {
            assert!(result.is_ok(), "{}\n{rendered}", result.unwrap_err());
        }
        let end = rendered.find("sum_two_layouts").unwrap();
        typedefs.push(rendered[..end].to_string());
    }
    // The definitions do not depend on the order the parameters arrive in.
    assert_eq!(typedefs[0].lines().next(), typedefs[1].lines().next());
    assert_eq!(
        typedefs[0].lines().collect::<BTreeSet<_>>(),
        typedefs[1].lines().collect::<BTreeSet<_>>()
    );
}

/// Two pointers to a 16-byte object each recovered no members; the body
/// reads `count` through one and `flags` through the other, both at
/// offset 0. `params_swapped` reverses the parameter order and
/// `reads_swapped` the order of the two reads.
fn fieldless_conflicting_reads_function(params_swapped: bool, reads_swapped: bool) -> HirFunction {
    let mut names = vec!["p", "q"];
    if params_swapped {
        names.reverse();
    }
    let read = |param: &str| {
        let field = if param == "p" { "count" } else { "flags" };
        HirExpr::Cast {
            ty: uint_ty(32),
            expr: Box::new(HirExpr::FieldAccess {
                base: Box::new(HirExpr::Var(param.to_string())),
                field_name: field.to_string(),
                offset: 0,
                ty: uint_ty(32),
            }),
        }
    };
    let (first, second) = if reads_swapped {
        ("q", "p")
    } else {
        ("p", "q")
    };
    HirFunction {
        name: "read_two_fieldless".to_string(),
        params: names
            .iter()
            .enumerate()
            .map(|(index, name)| {
                aggregate_test_binding(
                    name,
                    NirType::Ptr(Box::new(fieldless_aggregate(16))),
                    NirBindingOrigin::ParamIndex(index),
                )
            })
            .collect(),
        return_type: uint_ty(32),
        body: vec![HirStmt::Return(
            Some(HirExpr::Binary {
                op: super::super::HirBinaryOp::Add,
                lhs: Box::new(read(first)),
                rhs: Box::new(read(second)),
                ty: uint_ty(32),
            }),
            Default::default(),
        )],
        ..HirFunction::default()
    }
}

/// #1502 (remaining item 1): references that recovered no members shared
/// one shape per size, and a member read through one took the offset for
/// the whole shape: the first read in statement order won and the other
/// member was read but never declared. Each reference is the layout its
/// own reads say; both members are declared, and the output does not
/// depend on the order of the parameters or of the reads.
#[test]
fn fieldless_references_reading_different_members_keep_them_in_any_order() {
    let mut shapes = BTreeSet::new();
    let mut undeclared = Vec::new();
    for params_swapped in [false, true] {
        for reads_swapped in [false, true] {
            let rendered = render_hir_function_with_global_decls(
                &fieldless_conflicting_reads_function(params_swapped, reads_swapped),
                &preview_options_with_global("unused"),
            );
            let define = |tag: &str| {
                let start = rendered
                    .find(&format!("{tag} {{"))
                    .unwrap_or_else(|| panic!("no definition of {tag}: {rendered}"));
                rendered[start..].split("};").next().unwrap().to_string()
            };
            // The type each parameter is declared with declares the member
            // its body reads.
            let mut placed = Vec::new();
            for (param, member) in [("p", "count"), ("q", "flags")] {
                let tag = ["struct s16_variant_2", "struct s16"]
                    .into_iter()
                    .find(|tag| rendered.contains(&format!("{tag} * {param}")))
                    .unwrap_or_else(|| panic!("no declaration of {param}: {rendered}"));
                if !define(tag).contains(&format!("uint {member};")) {
                    undeclared.push(format!(
                        "params_swapped={params_swapped} reads_swapped={reads_swapped}: \
                         {param}->{member} is read but {tag} does not declare it\n{rendered}"
                    ));
                }
                placed.push(format!("{param}: {tag}"));
            }
            assert!(!rendered.contains("undefined16"), "{rendered}");
            if let Some(result) =
                c11_diagnostics("fieldless_reads", &format!("{C_PRELUDE}{rendered}\n"))
            {
                if let Err(error) = result {
                    undeclared.push(format!(
                        "params_swapped={params_swapped} reads_swapped={reads_swapped}: \
                         {error}\n{rendered}"
                    ));
                }
            }
            // Which parameter gets which type is a function of the
            // members, not of the order.
            let end = rendered.find("read_two_fieldless").unwrap();
            let mut lines: Vec<String> = rendered[..end].lines().map(str::to_string).collect();
            lines.sort();
            lines.extend(placed);
            shapes.insert(lines);
        }
    }
    assert!(undeclared.is_empty(), "{}", undeclared.join("\n"));
    assert_eq!(shapes.len(), 1, "{shapes:#?}");
}

/// Field-less references that read different offsets do not disagree:
/// they stay one `struct s16` declaring both members, as before.
#[test]
fn fieldless_references_reading_different_offsets_stay_one_struct() {
    let mut hir = fieldless_conflicting_reads_function(false, false);
    // `q->flags` is read at offset 8 instead of 0.
    let HirStmt::Return(Some(HirExpr::Binary { rhs, .. }), _) = &mut hir.body[0] else {
        panic!("shape of the test function changed");
    };
    let HirExpr::Cast { expr, .. } = rhs.as_mut() else {
        panic!("shape of the test function changed");
    };
    let HirExpr::FieldAccess { offset, .. } = expr.as_mut() else {
        panic!("shape of the test function changed");
    };
    *offset = 8;
    let rendered =
        render_hir_function_with_global_decls(&hir, &preview_options_with_global("unused"));
    assert!(!rendered.contains("_variant_"), "{rendered}");
    assert!(rendered.contains("uint count;"), "{rendered}");
    assert!(rendered.contains("uint flags;"), "{rendered}");
    assert!(rendered.contains("struct s16 * p"), "{rendered}");
    assert!(rendered.contains("struct s16 * q"), "{rendered}");
}

/// Two members at one offset: the one that says more wins, whichever order
/// they are met in; ties fall to the name.
#[test]
fn the_member_kept_at_an_offset_says_most_and_does_not_depend_on_order() {
    let size_only = ("blob".to_string(), fieldless_aggregate(8));
    let narrow = ("a".to_string(), uint_ty(16));
    let wide = ("z".to_string(), uint_ty(64));
    let unknown = ("0".to_string(), NirType::Unknown);
    let candidates = [size_only, narrow, wide.clone(), unknown];
    for first in 0..candidates.len() {
        for second in 0..candidates.len() {
            let mut members = Members::new();
            for index in [first, second] {
                aggregate_typedefs::keep_preferred_member(
                    16,
                    &mut members,
                    0,
                    candidates[index].clone(),
                );
            }
            let mut flipped = Members::new();
            for index in [second, first] {
                aggregate_typedefs::keep_preferred_member(
                    16,
                    &mut flipped,
                    0,
                    candidates[index].clone(),
                );
            }
            assert_eq!(members, flipped, "{first} {second}");
        }
    }
    let mut members = Members::new();
    for candidate in &candidates {
        aggregate_typedefs::keep_preferred_member(16, &mut members, 0, candidate.clone());
    }
    assert_eq!(members[&0], wide, "the typed, wider member wins");
}

/// A field-less pointer that meets a variable which now has its own layout
/// (`p = (T *)r; q = (T *)r`, `r` read through nothing) is spelled as the
/// layout of the one it is assigned to, or cast to it: the output compiles
/// with `-Werror` (no incompatible pointer types).
#[test]
fn fieldless_pointer_meeting_two_split_layouts_compiles() {
    let fieldless = || NirType::Ptr(Box::new(fieldless_aggregate(16)));
    let read = |param: &str, field: &str| HirExpr::Cast {
        ty: uint_ty(32),
        expr: Box::new(HirExpr::FieldAccess {
            base: Box::new(HirExpr::Var(param.to_string())),
            field_name: field.to_string(),
            offset: 0,
            ty: uint_ty(32),
        }),
    };
    let assign = |target: &str| HirStmt::Assign {
        origin: Default::default(),
        lhs: HirLValue::Var(target.to_string()),
        rhs: HirExpr::Cast {
            ty: fieldless(),
            expr: Box::new(HirExpr::Var("r".to_string())),
        },
    };
    let hir = HirFunction {
        name: "meet".to_string(),
        params: vec![aggregate_test_binding(
            "r",
            fieldless(),
            NirBindingOrigin::ParamIndex(0),
        )],
        locals: vec![
            aggregate_test_binding("p", fieldless(), NirBindingOrigin::StackOffset(-8)),
            aggregate_test_binding("q", fieldless(), NirBindingOrigin::StackOffset(-16)),
        ],
        return_type: uint_ty(32),
        body: vec![
            assign("p"),
            assign("q"),
            HirStmt::Return(
                Some(HirExpr::Binary {
                    op: super::super::HirBinaryOp::Add,
                    lhs: Box::new(read("p", "count")),
                    rhs: Box::new(read("q", "flags")),
                    ty: uint_ty(32),
                }),
                Default::default(),
            ),
        ],
        ..HirFunction::default()
    };
    let rendered =
        render_hir_function_with_global_decls(&hir, &preview_options_with_global("unused"));
    assert!(rendered.contains("_variant_2"), "{rendered}");
    if let Some(result) =
        c11_diagnostics("fieldless_meets_split", &format!("{C_PRELUDE}{rendered}\n"))
    {
        assert!(result.is_ok(), "{}\n{rendered}", result.unwrap_err());
    }
}

/// Layouts that never disagree stay one definition, spelled as before.
#[test]
fn compatible_same_size_layouts_still_merge_into_one_struct() {
    let a = NirType::Aggregate {
        size: 16,
        fields: vec![member(0, "len", 32)],
    };
    let b = NirType::Aggregate {
        size: 16,
        fields: vec![member(8, "tag", 64)],
    };
    let hir = HirFunction {
        name: "merge".to_string(),
        params: vec![
            aggregate_test_binding(
                "a",
                NirType::Ptr(Box::new(a)),
                NirBindingOrigin::ParamIndex(0),
            ),
            aggregate_test_binding(
                "b",
                NirType::Ptr(Box::new(b)),
                NirBindingOrigin::ParamIndex(1),
            ),
        ],
        return_type: NirType::Unknown,
        body: vec![HirStmt::Return(None, Default::default())],
        ..HirFunction::default()
    };
    let rendered =
        render_hir_function_with_global_decls(&hir, &preview_options_with_global("unused"));
    assert!(!rendered.contains("_variant_"), "{rendered}");
    assert!(rendered.contains("uint len;"), "{rendered}");
    assert!(rendered.contains("unsigned long long tag;"), "{rendered}");
    assert_eq!(rendered.matches("struct s16 {").count(), 1, "{rendered}");
}

fn render_two_params(a: NirType, b: NirType) -> String {
    let hir = HirFunction {
        name: "two".to_string(),
        params: vec![
            aggregate_test_binding(
                "a",
                NirType::Ptr(Box::new(a)),
                NirBindingOrigin::ParamIndex(0),
            ),
            aggregate_test_binding(
                "b",
                NirType::Ptr(Box::new(b)),
                NirBindingOrigin::ParamIndex(1),
            ),
        ],
        return_type: NirType::Unknown,
        body: vec![HirStmt::Return(None, Default::default())],
        ..HirFunction::default()
    };
    render_hir_function_with_global_decls(&hir, &preview_options_with_global("unused"))
}

/// A member whose type was not recovered is the same member as one that
/// was: it refines the layout instead of splitting it, in either order.
#[test]
fn untyped_member_agrees_with_a_typed_one() {
    let typed = NirType::Aggregate {
        size: 16,
        fields: vec![member(0, "field_0", 32)],
    };
    let untyped = NirType::Aggregate {
        size: 16,
        fields: vec![crate::midend::StructField {
            offset: 0,
            name: "field_0".to_string(),
            ty: NirType::Unknown,
        }],
    };
    for (a, b) in [
        (typed.clone(), untyped.clone()),
        (untyped.clone(), typed.clone()),
    ] {
        let rendered = render_two_params(a, b);
        assert!(!rendered.contains("_variant_"), "{rendered}");
        assert!(rendered.contains("uint field_0;"), "{rendered}");
    }
}

/// A member that would contain its own struct is never emitted, so it
/// cannot make a layout conflict with another one.
#[test]
fn self_referential_member_does_not_split_a_layout() {
    let plain = NirType::Aggregate {
        size: 16,
        fields: vec![member(0, "field_0", 8)],
    };
    let selfish = NirType::Aggregate {
        size: 16,
        fields: vec![crate::midend::StructField {
            offset: 0,
            name: "field_0".to_string(),
            ty: fieldless_aggregate(16),
        }],
    };
    for (a, b) in [(plain.clone(), selfish.clone()), (selfish, plain)] {
        let rendered = render_two_params(a, b);
        assert!(!rendered.contains("_variant_"), "{rendered}");
        assert!(rendered.contains("uchar field_0;"), "{rendered}");
    }
}

fn agg(size: u32, fields: Vec<crate::midend::StructField>) -> NirType {
    NirType::Aggregate { size, fields }
}

fn field(offset: u32, name: &str, ty: NirType) -> crate::midend::StructField {
    crate::midend::StructField {
        offset,
        name: name.to_string(),
        ty,
    }
}

fn int_ty(bits: u32) -> NirType {
    NirType::Int { bits, signed: true }
}

/// `a` and `b` as parameters; the body reads `read_field` of `a`.
fn render_reading(a: NirType, b: NirType, read_field: Option<(&str, u32)>) -> String {
    let hir = HirFunction {
        name: "two".to_string(),
        params: vec![
            aggregate_test_binding(
                "a",
                NirType::Ptr(Box::new(a)),
                NirBindingOrigin::ParamIndex(0),
            ),
            aggregate_test_binding(
                "b",
                NirType::Ptr(Box::new(b)),
                NirBindingOrigin::ParamIndex(1),
            ),
        ],
        return_type: NirType::Unknown,
        body: vec![match read_field {
            Some((name, offset)) => HirStmt::Expr(
                HirExpr::FieldAccess {
                    base: Box::new(HirExpr::Var("a".to_string())),
                    field_name: name.to_string(),
                    offset,
                    ty: uint_ty(32),
                },
                Default::default(),
            ),
            None => HirStmt::Return(None, Default::default()),
        }],
        ..HirFunction::default()
    };
    render_hir_function_with_global_decls(&hir, &preview_options_with_global("unused"))
}

/// The text of the definition of `tag` (`struct s16`, ...).
fn definition_of(rendered: &str, tag: &str) -> String {
    let start = rendered
        .find(&format!("{tag} {{"))
        .unwrap_or_else(|| panic!("no definition of {tag}: {rendered}"));
    rendered[start..].split("\n};").next().unwrap().to_string()
}

/// The type of the parameter `name` in the printed signature.
fn param_type(rendered: &str, name: &str) -> String {
    let signature = rendered.lines().find(|l| l.contains(" two(")).unwrap();
    let before = signature.split(&format!(" * {name}")).next().unwrap();
    before.rsplit(['(', ',']).next().unwrap().trim().to_string()
}

/// The members a reference reads are the members its typedef declares:
/// a different name at one offset is two layouts, in either order.
#[test]
fn self_referential_member_does_not_hide_a_differently_named_member() {
    // Base: `abc` is a 16-byte member of the 16-byte struct (never
    // emitted: it would contain itself); the other layout has `bar`.
    let selfish = agg(16, vec![field(0, "abc", fieldless_aggregate(16))]);
    let bar = agg(16, vec![field(0, "bar", uint_ty(8))]);
    for (a, b) in [
        (selfish.clone(), bar.clone()),
        (bar.clone(), selfish.clone()),
    ] {
        let rendered = render_reading(a.clone(), b.clone(), None);
        let bar_param = if a == bar { "a" } else { "b" };
        let ty = param_type(&rendered, bar_param);
        assert!(
            definition_of(&rendered, &ty).contains("uchar bar;"),
            "the parameter reading `bar` has a type declaring it: {rendered}"
        );
    }
}

/// The same name with a member that cannot be emitted still agrees; this
/// only holds because of the self-referential rule (the sizes differ).
#[test]
fn self_referential_member_with_the_same_name_agrees() {
    let selfish = agg(16, vec![field(0, "head", fieldless_aggregate(16))]);
    let head = agg(16, vec![field(0, "head", uint_ty(8))]);
    for (a, b) in [(selfish.clone(), head.clone()), (head, selfish)] {
        let rendered = render_reading(a, b, None);
        assert!(!rendered.contains("_variant_"), "{rendered}");
        assert!(rendered.contains("uchar head;"), "{rendered}");
    }
}

/// What a read means in C depends on the declared type, so layouts that
/// differ in signedness or in float vs integer are different layouts.
#[test]
fn same_sized_members_of_different_meaning_are_different_layouts() {
    let signed = agg(8, vec![field(0, "x", int_ty(32))]);
    let unsigned = agg(8, vec![field(0, "x", uint_ty(32))]);
    let float = agg(8, vec![field(0, "x", NirType::Float { bits: 32 })]);
    for (a, b, signed_member, other_member) in [
        (
            signed.clone(),
            unsigned.clone(),
            "    int x;",
            "    uint x;",
        ),
        (
            unsigned.clone(),
            signed.clone(),
            "    int x;",
            "    uint x;",
        ),
        (
            float.clone(),
            unsigned.clone(),
            "    float x;",
            "    uint x;",
        ),
        (unsigned, float, "    float x;", "    uint x;"),
    ] {
        let rendered = render_reading(a, b, None);
        assert!(rendered.contains("_variant_2"), "{rendered}");
        assert_eq!(rendered.matches(signed_member).count(), 1, "{rendered}");
        assert_eq!(rendered.matches(other_member).count(), 1, "{rendered}");
    }
}

/// A nested aggregate is part of the member's meaning: two outer layouts
/// whose inner members differ are two layouts, each naming its own inner
/// type, and the output compiles.
#[test]
fn nested_aggregates_that_differ_split_the_outer_layout() {
    let inner_x = agg(8, vec![field(0, "x", uint_ty(32))]);
    let inner_y = agg(8, vec![field(0, "y", uint_ty(32))]);
    let outer_x = agg(16, vec![field(0, "inner", inner_x)]);
    let outer_y = agg(16, vec![field(0, "inner", inner_y)]);
    for (a, b) in [
        (outer_x.clone(), outer_y.clone()),
        (outer_y.clone(), outer_x.clone()),
    ] {
        let rendered = render_reading(a, b, None);
        let first = definition_of(&rendered, "struct s16");
        let second = definition_of(&rendered, "struct s16_variant_2");
        assert!(first.contains("struct s8 inner;"), "{rendered}");
        assert!(second.contains("struct s8_variant_2 inner;"), "{rendered}");
        // Each outer layout reaches its own inner members.
        let (x_outer, y_outer) = if first.contains("struct s8 inner;") {
            ("struct s16", "struct s16_variant_2")
        } else {
            ("struct s16_variant_2", "struct s16")
        };
        let types_end = rendered
            .find("unsigned long long two(")
            .unwrap_or(rendered.len());
        let probe = format!(
            "{C_PRELUDE}{}\nuint read_both({x_outer} *a, {y_outer} *b) {{ return a->inner.x + b->inner.y; }}\n",
            &rendered[..types_end]
        );
        if let Some(result) = c11_diagnostics("nested_layouts", &probe) {
            assert!(result.is_ok(), "{}\n{probe}", result.unwrap_err());
        }
    }
}

/// A size-only member is what a store wider than its members leaves
/// behind (a 16-byte zeroing over `uchar field_0` and what follows): it is
/// not evidence of a member of that extent, so it agrees with a typed
/// member of any extent, in either order, and the typed member is kept.
#[test]
fn size_only_member_is_not_evidence_of_an_extent() {
    let size_only = |bytes: u32| agg(32, vec![field(0, "field_0", fieldless_aggregate(bytes))]);
    let word = agg(32, vec![field(0, "field_0", uint_ty(32))]);
    for bytes in [4, 16] {
        for (a, b) in [
            (size_only(bytes), word.clone()),
            (word.clone(), size_only(bytes)),
        ] {
            let rendered = render_reading(a, b, None);
            assert!(!rendered.contains("_variant_"), "{rendered}");
            assert!(rendered.contains("uint field_0;"), "{rendered}");
            assert!(!rendered.contains("undefined16 field_0"), "{rendered}");
        }
    }
}

/// A placeholder name is the same member as a real one only while nothing
/// reads it by the placeholder.
#[test]
fn placeholder_name_that_is_read_stays_declared() {
    let placeholder = agg(8, vec![field(0, "field_0", uint_ty(32))]);
    let named = agg(8, vec![field(0, "len", uint_ty(32))]);
    for (a, b) in [
        (placeholder.clone(), named.clone()),
        (named.clone(), placeholder.clone()),
    ] {
        let unread = render_reading(a.clone(), b.clone(), None);
        assert!(!unread.contains("_variant_"), "{unread}");
        assert!(unread.contains("uint len;"), "{unread}");
    }
    // Read by its placeholder name through the placeholder layout, the
    // member has to stay declared: two layouts.
    let read = render_reading(placeholder.clone(), named.clone(), Some(("field_0", 0)));
    assert!(read.contains("_variant_2"), "{read}");
    assert!(read.contains("uint field_0;"), "{read}");
    assert!(read.contains("uint len;"), "{read}");
    // Read by the real name through the placeholder layout, that name is
    // the member's: one layout declaring it.
    let renamed = render_reading(placeholder, named, Some(("len", 0)));
    assert!(!renamed.contains("_variant_"), "{renamed}");
    assert!(renamed.contains("uint len;"), "{renamed}");
    assert!(!renamed.contains("field_0"), "{renamed}");
}

/// The variables and globals reported beside the code spell the types the
/// way the code does.
#[test]
fn reported_types_use_the_printed_variant_names() {
    let hir = conflicting_layout_function(false);
    let options = preview_options_with_global("unused");
    let code = render_hir_function_with_global_decls(&hir, &options);
    let variables = prepare_print(&hir, &options).with_aggregate_names(|names| {
        crate::render::recovered_variables_with_instruction_addresses(
            &hir,
            &HashMap::default(),
            names,
        )
    });
    for variable in &variables {
        assert!(
            code.contains(&format!("{} {}", variable.type_name, variable.name)),
            "{} {} is not declared in\n{code}",
            variable.type_name,
            variable.name
        );
    }
    assert!(
        variables.iter().any(|v| v.type_name.contains("_variant_2")),
        "{variables:?}"
    );
}

/// `params` as parameters of `two`, `locals` as locals; the body is the
/// statements.
fn render_function(
    params: Vec<(&str, NirType)>,
    locals: Vec<(&str, NirType)>,
    body: Vec<HirStmt>,
) -> String {
    render_function_returning(NirType::Unknown, params, locals, body)
}

fn render_function_returning(
    return_type: NirType,
    params: Vec<(&str, NirType)>,
    locals: Vec<(&str, NirType)>,
    body: Vec<HirStmt>,
) -> String {
    let binding = |(name, ty): (&str, NirType), origin| {
        aggregate_test_binding(name, NirType::Ptr(Box::new(ty)), origin)
    };
    let hir = HirFunction {
        name: "two".to_string(),
        params: params
            .into_iter()
            .enumerate()
            .map(|(i, p)| binding(p, NirBindingOrigin::ParamIndex(i)))
            .collect(),
        locals: locals
            .into_iter()
            .enumerate()
            .map(|(i, l)| binding(l, NirBindingOrigin::StackOffset(-8 * (i as i64 + 1))))
            .collect(),
        return_type,
        body,
        ..HirFunction::default()
    };
    render_hir_function_with_global_decls(&hir, &preview_options_with_global("unused"))
}

fn assign(lhs: &str, rhs: &str) -> HirStmt {
    HirStmt::Assign {
        origin: Default::default(),
        lhs: HirLValue::Var(lhs.to_string()),
        rhs: HirExpr::Var(rhs.to_string()),
    }
}

/// Two layouts of one size that really disagree (`len`/`cap` at 0) and a
/// third that only one of them declares `extra` for.
fn len_layout() -> NirType {
    agg(
        32,
        vec![
            field(0, "len", uint_ty(32)),
            field(8, "tag", uint_ty(64)),
            field(16, "z", uint_ty(64)),
        ],
    )
}

fn cap_layout() -> NirType {
    agg(
        32,
        vec![
            field(0, "cap", uint_ty(64)),
            field(8, "tag", uint_ty(64)),
            field(16, "extra", uint_ty(64)),
        ],
    )
}

/// Declares `extra`, and sorts after `len_layout` so that it is not the
/// layout a field-less reference would land on by default.
fn late_extra_layout() -> NirType {
    agg(
        32,
        vec![
            field(0, "zzz", uint_ty(64)),
            field(8, "tag", uint_ty(64)),
            field(16, "extra", uint_ty(64)),
        ],
    )
}

/// The type of `name` in the printed declarations (parameter or local).
fn declared_type(rendered: &str, name: &str) -> String {
    let needle = format!(" * {name}");
    let line = rendered
        .lines()
        .find(|l| l.contains(&needle))
        .unwrap_or_else(|| panic!("no declaration of {name}: {rendered}"));
    let before = line.split(&needle).next().unwrap();
    before
        .rsplit(['(', ',', ' '])
        .next()
        .map(|_| {
            let start = before.rfind("struct ").unwrap();
            before[start..].trim().to_string()
        })
        .unwrap()
}

/// References connected by value flow are one value, so one layout: a
/// local assigned from a parameter has the parameter's type even when the
/// layouts around them split.
#[test]
fn a_fieldless_local_takes_the_layout_of_the_value_it_flows_from() {
    let rendered = render_function(
        vec![("q", cap_layout()), ("r", len_layout())],
        vec![("p", fieldless_aggregate(32))],
        vec![assign("p", "r"), HirStmt::Return(None, Default::default())],
    );
    assert!(rendered.contains("_variant_2"), "{rendered}");
    assert_eq!(
        declared_type(&rendered, "p"),
        declared_type(&rendered, "r"),
        "{rendered}"
    );
    assert_ne!(
        declared_type(&rendered, "q"),
        declared_type(&rendered, "r"),
        "{rendered}"
    );
}

/// Two references that conflict as layouts but flow into one value (an
/// assignment, in either direction) are one layout: the split would make C
/// reject the assignment.
#[test]
fn layouts_joined_by_assignment_stay_one_layout() {
    for (lhs, rhs) in [("a", "b"), ("b", "a")] {
        let rendered = render_function(
            vec![("a", len_layout()), ("b", cap_layout())],
            vec![],
            vec![assign(lhs, rhs), HirStmt::Return(None, Default::default())],
        );
        assert!(!rendered.contains("_variant_"), "{rendered}");
        assert_eq!(
            declared_type(&rendered, "a"),
            declared_type(&rendered, "b"),
            "{rendered}"
        );
    }
}

/// A field-less reference's own member reads say which layout it is: the
/// member has to be declared by the type it ends up with.
#[test]
fn a_fieldless_reference_reading_a_member_gets_a_layout_declaring_it() {
    let read_extra = HirStmt::Expr(
        HirExpr::FieldAccess {
            base: Box::new(HirExpr::Var("p".to_string())),
            field_name: "extra".to_string(),
            offset: 16,
            ty: uint_ty(64),
        },
        Default::default(),
    );
    for params in [
        vec![
            ("p", fieldless_aggregate(32)),
            ("q", len_layout()),
            ("r", late_extra_layout()),
        ],
        vec![
            ("r", late_extra_layout()),
            ("q", len_layout()),
            ("p", fieldless_aggregate(32)),
        ],
    ] {
        let rendered = render_function(params, vec![], vec![read_extra.clone()]);
        let ty = declared_type(&rendered, "p");
        assert!(
            definition_of(&rendered, &ty).contains("extra;"),
            "p's type {ty} must declare `extra`: {rendered}"
        );
    }
}

/// A store wider than the members it overlaps (a 16-byte zeroing) is not a
/// layout of its own, so it agrees with the typed member at its offset and
/// the typed member is kept: bytes `4..16` of a 16-byte store over a `uint`
/// become padding. That is sound only while nothing is declared inside the
/// extent, which the next test pins from the other side.
#[test]
fn wide_store_over_a_typed_member_is_one_layout_while_its_extent_is_clear() {
    let typed = agg(
        32,
        vec![
            field(0, "field_0", uint_ty(32)),
            field(16, "field_10", uint_ty(64)),
        ],
    );
    let stores = agg(
        32,
        vec![
            field(0, "field_0", fieldless_aggregate(16)),
            field(16, "field_10", fieldless_aggregate(16)),
        ],
    );
    for params in [
        vec![("a", typed.clone()), ("b", stores.clone())],
        vec![("b", stores.clone()), ("a", typed.clone())],
    ] {
        let rendered = render_function(params, vec![], vec![]);
        assert!(!rendered.contains("_variant_"), "{rendered}");
        assert_eq!(
            declared_type(&rendered, "a"),
            declared_type(&rendered, "b"),
            "{rendered}"
        );
        assert!(rendered.contains("uint field_0;"), "{rendered}");
        assert!(!rendered.contains("undefined16 field_0"), "{rendered}");
        // The extent the store covered is padding, not another member.
        assert!(rendered.contains("_pad_4[12]"), "{rendered}");
    }
}

/// A member of either layout inside a store's extent would overlap it or
/// be typed away by it: unless value flow joins them, they are two layouts.
/// With the flow (the go `rbx = local_58` shape) they are one value and
/// stay one layout, so C accepts the assignment.
#[test]
fn wide_store_over_a_member_inside_its_extent_is_two_layouts_unless_assigned() {
    let typed = agg(
        48,
        vec![
            field(0, "field_0", uint_ty(8)),
            field(24, "field_18", uint_ty(64)),
        ],
    );
    let stores = agg(
        48,
        vec![
            field(0, "field_0", fieldless_aggregate(16)),
            field(16, "field_10", fieldless_aggregate(16)),
            field(32, "field_20", fieldless_aggregate(16)),
        ],
    );
    // `typed` declares offset 24, inside the store at 16..32.
    let split = render_function(
        vec![("local_58", typed.clone()), ("rbx", stores.clone())],
        vec![],
        vec![],
    );
    assert!(split.contains("_variant_"), "{split}");
    assert_ne!(
        declared_type(&split, "local_58"),
        declared_type(&split, "rbx"),
        "{split}"
    );
    let joined = render_function(
        vec![("local_58", typed), ("rbx", stores)],
        vec![],
        vec![assign("rbx", "local_58")],
    );
    assert!(!joined.contains("_variant_"), "{joined}");
    assert_eq!(
        declared_type(&joined, "local_58"),
        declared_type(&joined, "rbx"),
        "{joined}"
    );
    assert!(joined.contains("uchar field_0;"), "{joined}");
}

/// A pointer cast hands on the same value, so the layouts at its two ends
/// are one layout: `((struct cap *)a)->extra` reads `a`.
#[test]
fn a_pointer_cast_does_not_split_the_layout_of_its_operand() {
    let read_through_cast = HirStmt::Expr(
        HirExpr::FieldAccess {
            base: Box::new(HirExpr::Cast {
                ty: NirType::Ptr(Box::new(cap_layout())),
                expr: Box::new(HirExpr::Var("a".to_string())),
            }),
            field_name: "extra".to_string(),
            offset: 16,
            ty: uint_ty(64),
        },
        Default::default(),
    );
    let rendered = render_function(vec![("a", len_layout())], vec![], vec![read_through_cast]);
    assert!(!rendered.contains("_variant_"), "{rendered}");
}

/// A value carried through a variable of another type (`i = (T)a;
/// b = (U)i;`) is still one value: the layouts at its ends are one layout.
#[test]
fn a_carrier_variable_does_not_split_the_layouts_it_links() {
    let cast = |name: &str, ty: NirType| HirStmt::Assign {
        origin: Default::default(),
        lhs: HirLValue::Var(name.to_string()),
        rhs: HirExpr::Cast {
            ty,
            expr: Box::new(HirExpr::Var(
                if name == "i" { "a" } else { "i" }.to_string(),
            )),
        },
    };
    let rendered = render_function(
        vec![("a", len_layout()), ("b", cap_layout())],
        vec![("i", uint_ty(64))],
        vec![
            cast("i", uint_ty(64)),
            cast("b", NirType::Ptr(Box::new(cap_layout()))),
        ],
    );
    assert!(!rendered.contains("_variant_"), "{rendered}");
}

fn read_member(base: &str, name: &str, offset: u32, ty: NirType) -> HirStmt {
    HirStmt::Expr(
        HirExpr::FieldAccess {
            base: Box::new(HirExpr::Var(base.to_string())),
            field_name: name.to_string(),
            offset,
            ty,
        },
        Default::default(),
    )
}

fn call_with(target: &str, arg: &str) -> HirStmt {
    HirStmt::Expr(
        HirExpr::Call {
            origin: None,
            target: target.into(),
            args: vec![HirExpr::Var(arg.to_string())],
            ty: uint_ty(32),
        },
        Default::default(),
    )
}

fn write_member(base: &str, name: &str, offset: u32, ty: NirType) -> HirStmt {
    HirStmt::Assign {
        origin: Default::default(),
        lhs: HirLValue::FieldAccess {
            base: Box::new(HirExpr::Var(base.to_string())),
            field_name: name.to_string(),
            offset,
            ty,
        },
        rhs: HirExpr::Var("x".to_string()),
    }
}

/// A size-only member stored by name is a bit copy of its extent: it must
/// not take the type of a `double` member of the same extent, or the store
/// would print as an integer-to-double conversion (all four orders).
#[test]
fn a_named_size_only_store_does_not_become_a_float_conversion() {
    let stores = agg(16, vec![field(0, "field_0", fieldless_aggregate(8))]);
    let double = agg(
        16,
        vec![
            field(0, "field_0", NirType::Float { bits: 64 }),
            field(8, "m", uint_ty(32)),
        ],
    );
    for with_flow in [false, true] {
        for swap in [false, true] {
            let mut params = vec![("a", stores.clone()), ("c", double.clone())];
            if swap {
                params.reverse();
            }
            let mut body = vec![
                write_member("a", "field_0", 0, fieldless_aggregate(8)),
                read_member("c", "field_0", 0, NirType::Float { bits: 64 }),
            ];
            if with_flow {
                body.push(assign("c", "a"));
            }
            let rendered = render_function(params, vec![], body);
            let a = declared_type(&rendered, "a");
            let c = declared_type(&rendered, "c");
            assert_ne!(a, c, "flow={with_flow} swap={swap}\n{rendered}");
            assert!(
                !definition_of(&rendered, &a).contains("double"),
                "flow={with_flow} swap={swap}\n{rendered}"
            );
        }
    }
}

/// Where a value flows between layouts that stayed split, the two sides
/// are different struct pointer types: the assignment, the return and the
/// select arm each spell the conversion as a pointer cast to the
/// destination type.
#[test]
fn a_flow_between_split_layouts_is_cast_to_the_destination_type() {
    let reads = || {
        vec![
            read_member("a", "len", 0, uint_ty(32)),
            read_member("b", "cap", 0, uint_ty(64)),
        ]
    };
    let params = || vec![("a", len_layout()), ("b", cap_layout())];

    let mut body = reads();
    body.push(assign("b", "a"));
    let rendered = render_function(params(), vec![], body);
    let b = declared_type(&rendered, "b");
    assert_ne!(declared_type(&rendered, "a"), b, "{rendered}");
    assert!(rendered.contains(&format!("b = ({b} *)a;")), "{rendered}");

    let mut body = reads();
    body.push(HirStmt::Return(
        Some(HirExpr::Var("a".into())),
        Default::default(),
    ));
    let rendered =
        render_function_returning(NirType::Ptr(Box::new(cap_layout())), params(), vec![], body);
    let b = declared_type(&rendered, "b");
    assert!(
        rendered.contains(&format!("return ({b} *)a;")),
        "{rendered}"
    );

    let mut body = reads();
    body.push(assign_var(
        "b",
        HirExpr::Select {
            cond: Box::new(HirExpr::Var("x".into())),
            then_expr: Box::new(HirExpr::Var("b".into())),
            else_expr: Box::new(HirExpr::Var("a".into())),
            ty: NirType::Ptr(Box::new(cap_layout())),
        },
    ));
    let rendered = render_function(params(), vec![], body);
    let b = declared_type(&rendered, "b");
    assert!(rendered.contains(&format!("({b} *)a")), "{rendered}");
    assert!(!rendered.contains(&format!("({b} *)b")), "{rendered}");
}

/// The layouts are a function of the set of flows, not of the order the
/// statements come in (a three-way chain, both statement orders).
#[test]
fn layouts_do_not_depend_on_statement_order() {
    let neutral = agg(
        32,
        vec![
            field(0, "field_0", uint_ty(16)),
            field(8, "tag", uint_ty(64)),
        ],
    );
    for swap_params in [false, true] {
        let mut seen = Vec::new();
        for swap_stmts in [false, true] {
            let mut params = vec![
                ("a", len_layout()),
                ("b", neutral.clone()),
                ("c", cap_layout()),
            ];
            if swap_params {
                params.reverse();
            }
            let mut flows = vec![assign("b", "a"), assign("c", "b")];
            if swap_stmts {
                flows.reverse();
            }
            let mut body = vec![
                read_member("a", "len", 0, uint_ty(32)),
                read_member("c", "cap", 0, uint_ty(64)),
            ];
            body.extend(flows);
            let rendered = render_function(params, vec![], body);
            seen.push((
                declared_type(&rendered, "a"),
                declared_type(&rendered, "b"),
                declared_type(&rendered, "c"),
            ));
        }
        assert_eq!(seen[0], seen[1], "swap_params={swap_params}");
    }
}

/// The typedefs and the signature: everything before the body.
fn declarations(rendered: &str) -> &str {
    rendered.split("\n{\n").next().unwrap()
}

fn consume(arg: &str) -> HirStmt {
    HirStmt::Expr(
        HirExpr::Call {
            origin: None,
            target: "consume".into(),
            args: vec![HirExpr::Var(arg.to_string())],
            ty: uint_ty(32),
        },
        Default::default(),
    )
}

/// The edges built around a first node (the arguments of one callee, a
/// class of variables linked through an integer carrier) are a set too:
/// reversing the statements gives the same layouts.
#[test]
fn star_shaped_flows_do_not_depend_on_statement_order() {
    let neutral = agg(32, vec![field(8, "tag", uint_ty(64))]);
    let long = NirType::Int {
        bits: 64,
        signed: true,
    };
    let mut seen = Vec::new();
    for rev in [false, true] {
        let mut calls = vec![consume("a"), consume("b"), consume("c")];
        if rev {
            calls.reverse();
        }
        let mut body = vec![
            read_member("a", "len", 0, uint_ty(32)),
            read_member("c", "cap", 0, uint_ty(64)),
        ];
        body.extend(calls);
        let rendered = render_function(
            vec![
                ("a", len_layout()),
                ("b", neutral.clone()),
                ("c", cap_layout()),
            ],
            vec![],
            body,
        );
        seen.push(("calls", rendered));
    }
    assert_eq!(declarations(&seen[0].1), declarations(&seen[1].1));

    let carry = |lhs: &str, rhs: &str, ty: NirType| HirStmt::Assign {
        origin: Default::default(),
        lhs: HirLValue::Var(lhs.to_string()),
        rhs: HirExpr::Cast {
            ty,
            expr: Box::new(HirExpr::Var(rhs.to_string())),
        },
    };
    let mut outs = Vec::new();
    for rev in [false, true] {
        let mut stmts = vec![
            carry("p", "a", long.clone()),
            carry("p", "c", long.clone()),
            carry("b", "p", NirType::Ptr(Box::new(neutral.clone()))),
        ];
        if rev {
            stmts.reverse();
        }
        let mut body = vec![
            read_member("a", "len", 0, uint_ty(32)),
            read_member("c", "cap", 0, uint_ty(64)),
        ];
        body.extend(stmts);
        let param = |name: &str, ty: NirType, i| {
            aggregate_test_binding(
                name,
                NirType::Ptr(Box::new(ty)),
                NirBindingOrigin::ParamIndex(i),
            )
        };
        let hir = HirFunction {
            name: "two".to_string(),
            params: vec![
                param("a", len_layout(), 0),
                param("b", neutral.clone(), 1),
                param("c", cap_layout(), 2),
            ],
            locals: vec![aggregate_test_binding(
                "p",
                long.clone(),
                NirBindingOrigin::StackOffset(-8),
            )],
            return_type: NirType::Unknown,
            body,
            ..HirFunction::default()
        };
        outs.push(render_hir_function_with_global_decls(
            &hir,
            &preview_options_with_global("unused"),
        ));
    }
    assert_eq!(declarations(&outs[0]), declarations(&outs[1]));
}

/// Two split layouts also meet in a comparison, in a select whose own
/// type names no layout, and in a call of the function to itself: each is
/// cast to the type expected there (one cast, not a chain of them).
#[test]
fn split_layouts_meeting_anywhere_with_an_expected_type_are_cast() {
    let compare = HirStmt::Expr(
        HirExpr::Binary {
            op: fission_midend_core::HirBinaryOp::Eq,
            lhs: Box::new(HirExpr::Var("a".into())),
            rhs: Box::new(HirExpr::Var("c".into())),
            ty: NirType::Bool,
        },
        Default::default(),
    );
    let select = assign_var(
        "c",
        HirExpr::Select {
            cond: Box::new(HirExpr::Var("x".into())),
            then_expr: Box::new(HirExpr::Var("c".into())),
            else_expr: Box::new(HirExpr::Var("a".into())),
            ty: NirType::Unknown,
        },
    );
    let self_call = HirStmt::Expr(
        HirExpr::Call {
            origin: None,
            target: "two".into(),
            args: vec![HirExpr::Var("c".into()), HirExpr::Var("a".into())],
            ty: uint_ty(32),
        },
        Default::default(),
    );
    let rendered = render_function(
        vec![("a", len_layout()), ("c", cap_layout())],
        vec![],
        vec![
            read_member("a", "len", 0, uint_ty(32)),
            read_member("c", "cap", 0, uint_ty(64)),
            compare,
            select,
            self_call,
        ],
    );
    let (a, c) = (declared_type(&rendered, "a"), declared_type(&rendered, "c"));
    assert_ne!(a, c, "{rendered}");
    assert!(rendered.contains(&format!("a == ({a} *)c")), "{rendered}");
    assert!(rendered.contains(&format!("? c : ({c} *)a")), "{rendered}");
    assert!(
        rendered.contains(&format!("two(({a} *)c, ({c} *)a)")),
        "{rendered}"
    );
}

/// A cast already there is replaced, not wrapped.
#[test]
fn a_cast_to_a_third_layout_is_one_cast_to_the_destination() {
    let rendered = render_function(
        vec![
            ("a", len_layout()),
            ("c", cap_layout()),
            ("d", late_extra_layout()),
        ],
        vec![],
        vec![
            read_member("a", "len", 0, uint_ty(32)),
            read_member("c", "cap", 0, uint_ty(64)),
            read_member("d", "zzz", 0, uint_ty(64)),
            assign_var(
                "c",
                HirExpr::Cast {
                    ty: NirType::Ptr(Box::new(late_extra_layout())),
                    expr: Box::new(HirExpr::Var("a".into())),
                },
            ),
        ],
    );
    let c = declared_type(&rendered, "c");
    assert!(rendered.contains(&format!("c = ({c} *)a;")), "{rendered}");
}

/// A size-only member the body writes by name is a member of that extent:
/// it must not agree with a narrower typed member, or the 16-byte store
/// would print as a 4-byte one (in either parameter order).
#[test]
fn a_size_only_member_written_by_name_keeps_its_extent() {
    let typed = agg(32, vec![field(0, "field_0", uint_ty(32))]);
    let stores = agg(32, vec![field(0, "field_0", fieldless_aggregate(16))]);
    let store = HirStmt::Assign {
        origin: Default::default(),
        lhs: HirLValue::FieldAccess {
            base: Box::new(HirExpr::Var("b".to_string())),
            field_name: "field_0".to_string(),
            offset: 0,
            ty: fieldless_aggregate(16),
        },
        rhs: HirExpr::Var("x".to_string()),
    };
    for params in [
        vec![("a", typed.clone()), ("b", stores.clone())],
        vec![("b", stores.clone()), ("a", typed.clone())],
    ] {
        let rendered = render_function(params, vec![], vec![store.clone()]);
        let b_type = declared_type(&rendered, "b");
        assert!(
            definition_of(&rendered, &b_type).contains("undefined16 field_0"),
            "b's {b_type} must keep the 16-byte member: {rendered}"
        );
    }
}

/// Two layouts that really disagree about members the body reads stay two
/// layouts even when a call argument (`free(a); free(b)`) or a cast joins
/// them: merging would leave one of the members undeclared.
#[test]
fn conflicting_layouts_joined_by_a_call_or_cast_stay_split() {
    let rendered = render_function(
        vec![("a", len_layout()), ("b", cap_layout())],
        vec![],
        vec![
            read_member("a", "len", 0, uint_ty(32)),
            read_member("b", "cap", 0, uint_ty(64)),
            call_with("free", "a"),
            call_with("free", "b"),
        ],
    );
    assert!(rendered.contains("_variant_"), "{rendered}");
    assert!(rendered.contains("uint len;"), "{rendered}");
    assert!(rendered.contains("cap;"), "{rendered}");

    let through_cast = HirStmt::Expr(
        HirExpr::FieldAccess {
            base: Box::new(HirExpr::Cast {
                ty: NirType::Ptr(Box::new(cap_layout())),
                expr: Box::new(HirExpr::Var("a".to_string())),
            }),
            field_name: "cap".to_string(),
            offset: 0,
            ty: uint_ty(64),
        },
        Default::default(),
    );
    let rendered = render_function(
        vec![("a", len_layout())],
        vec![],
        vec![read_member("a", "len", 0, uint_ty(32)), through_cast],
    );
    assert!(rendered.contains("uint len;"), "{rendered}");
    assert!(rendered.contains("cap;"), "{rendered}");
}

/// When a flow joins two layouts that name one offset differently, the
/// member the body uses is the one declared, whichever layout was first.
#[test]
fn a_joined_layout_declares_the_member_the_body_uses() {
    for params in [
        vec![("a", len_layout()), ("b", cap_layout())],
        vec![("b", cap_layout()), ("a", len_layout())],
    ] {
        let rendered = render_function(
            params,
            vec![],
            vec![read_member("a", "len", 0, uint_ty(32)), assign("b", "a")],
        );
        assert!(!rendered.contains("_variant_"), "{rendered}");
        let ty = declared_type(&rendered, "a");
        assert!(
            definition_of(&rendered, &ty).contains("uint len;"),
            "{rendered}"
        );
    }
}

/// A placeholder read through a nested member (`a->inner.field_0`) is a
/// read of the inner layout's placeholder.
#[test]
fn placeholder_read_through_a_nested_member_stays_declared() {
    let inner_placeholder = agg(8, vec![field(0, "field_0", uint_ty(32))]);
    let inner_named = agg(8, vec![field(0, "len", uint_ty(32))]);
    let outer = |inner: NirType| agg(16, vec![field(0, "inner", inner)]);
    let read = HirStmt::Expr(
        HirExpr::FieldAccess {
            base: Box::new(HirExpr::FieldAccess {
                base: Box::new(HirExpr::Var("a".to_string())),
                field_name: "inner".to_string(),
                offset: 0,
                ty: inner_placeholder.clone(),
            }),
            field_name: "field_0".to_string(),
            offset: 0,
            ty: uint_ty(32),
        },
        Default::default(),
    );
    let rendered = render_function(
        vec![("a", outer(inner_placeholder)), ("b", outer(inner_named))],
        vec![],
        vec![read],
    );
    assert!(rendered.contains("uint field_0;"), "{rendered}");
    assert!(rendered.contains("uint len;"), "{rendered}");
    assert!(rendered.contains("struct s8_variant_2"), "{rendered}");
}

/// A table installed by an enclosing print never applies to a print that
/// has no conflict of its own.
#[test]
fn an_enclosing_variant_table_does_not_leak_into_another_print() {
    let layout = agg(8, vec![field(0, "len", uint_ty(32))]);
    let fields = match &layout {
        NirType::Aggregate { fields, .. } => fields.clone(),
        _ => unreachable!(),
    };
    let mut table = AggregateVariantTable::new();
    table.insert((8, aggregate_shape_key(&fields)), 1);
    let _outer = AggregateVariantScope::enter(table);
    let rendered = render_function(
        vec![("a", layout)],
        vec![],
        vec![HirStmt::Return(None, Default::default())],
    );
    assert!(!rendered.contains("_variant_"), "{rendered}");
    assert!(rendered.contains("struct s8 {"), "{rendered}");
}

/// A function that reads a global through one 32-byte layout and takes a
/// parameter of another that disagrees with it, and the options that name
/// the global.
fn global_read_through_a_layout_with_a_variant() -> (HirFunction, MlilPreviewOptions) {
    let mut options = preview_options_with_global("g_desc");
    options.global_sizes.insert(0x2000, 32);
    let hir = HirFunction {
        name: "two".to_string(),
        params: vec![aggregate_test_binding(
            "a",
            NirType::Ptr(Box::new(len_layout())),
            NirBindingOrigin::ParamIndex(0),
        )],
        return_type: NirType::Unknown,
        body: vec![HirStmt::Expr(
            HirExpr::Load {
                ptr: Box::new(HirExpr::AddressOfGlobal("g_desc".to_string())),
                ty: cap_layout(),
            },
            Default::default(),
        )],
        ..HirFunction::default()
    };
    (hir, options)
}

/// What the readers of one print are handed.
#[derive(Debug, PartialEq)]
struct PrintReadings {
    return_type: String,
    variables: Vec<crate::render::RecoveredVariable>,
    globals: Vec<PrintedGlobal>,
    code: (String, Vec<RecoveredLineMapping>),
}

/// The readings as the pipeline takes them: one preparation, read by each
/// reader in turn and then printed.
fn read_one_preparation(hir: &HirFunction, options: &MlilPreviewOptions) -> PrintReadings {
    let prepared = prepare_print(hir, options);
    let return_type =
        prepared.with_aggregate_names(|names| crate::render::recovered_return_type(hir, names));
    let variables = prepared.with_aggregate_names(|names| {
        crate::render::recovered_variables_with_instruction_addresses(
            hir,
            &HashMap::default(),
            names,
        )
    });
    let globals = prepared.with_aggregate_names(|names| prepared.globals(options, names));
    let code = render_prepared_print(prepared, options, None, PrintProfile::Hir, &HashMap::new());
    PrintReadings {
        return_type,
        variables,
        globals,
        code,
    }
}

/// The readings as they were taken before: every reader prepares the print
/// for itself, and the globals prepare theirs inside the names of another.
fn read_a_preparation_each(hir: &HirFunction, options: &MlilPreviewOptions) -> PrintReadings {
    let return_type = prepare_print(hir, options)
        .with_aggregate_names(|names| crate::render::recovered_return_type(hir, names));
    let variables = prepare_print(hir, options).with_aggregate_names(|names| {
        crate::render::recovered_variables_with_instruction_addresses(
            hir,
            &HashMap::default(),
            names,
        )
    });
    let code =
        render_hir_function_with_provenance(hir, options, None, PrintProfile::Hir, &HashMap::new());
    let globals = prepare_print(hir, options).with_aggregate_names(|names| {
        printed_globals_from_a_preparation_of_its_own(hir, options, names)
    });
    PrintReadings {
        return_type,
        variables,
        globals,
        code,
    }
}

/// One preparation of a print hands every reader what a preparation of its
/// own handed it: for prints with and without layouts that disagree, with
/// globals that adopt a layout and globals that have none to adopt, and for
/// a print that is a declaration alone.
#[test]
fn one_preparation_gives_every_reader_what_its_own_gave_it() {
    let int32 = NirType::Int {
        bits: 32,
        signed: true,
    };
    let unnamed = |name: &str| NirBinding {
        name: name.to_string(),
        ty: int32.clone(),
        surface_type_name: None,
        origin: Some(NirBindingOrigin::Temp),
        initializer: None,
    };
    let store = |name: &str| HirStmt::Assign {
        origin: Default::default(),
        lhs: HirLValue::Var(name.to_string()),
        rhs: HirExpr::Const(1, int32.clone()),
    };
    let address_named = HirFunction {
        name: "f".to_string(),
        locals: vec![unnamed("tmp_2000"), unnamed("DAT_2800")],
        body: vec![store("tmp_2000"), store("DAT_2800")],
        ..HirFunction::default()
    };
    let (variant_global, variant_global_options) = global_read_through_a_layout_with_a_variant();
    let declaration = HirFunction {
        has_unknown_arity_prototype: true,
        params: Vec::new(),
        ..variant_global.clone()
    };
    let plain = HirFunction {
        name: "plain".to_string(),
        params: vec![aggregate_test_binding(
            "n",
            uint_ty(32),
            NirBindingOrigin::ParamIndex(0),
        )],
        return_type: uint_ty(32),
        body: vec![HirStmt::Return(
            Some(HirExpr::Var("n".to_string())),
            Default::default(),
        )],
        ..HirFunction::default()
    };
    let cases = [
        (
            conflicting_layout_function(false),
            preview_options_with_global("unused"),
        ),
        (
            conflicting_layout_function(true),
            preview_options_with_global("unused"),
        ),
        (address_named, preview_options_with_global("unused")),
        (variant_global, variant_global_options.clone()),
        (declaration, variant_global_options),
        (plain, MlilPreviewOptions::default()),
    ];
    let (mut with_variants, mut with_globals, mut adopting, mut declarations) = (0, 0, 0, 0);
    let mut variant_names_reported = 0;
    for (hir, options) in &cases {
        let shared = read_one_preparation(hir, options);
        assert_eq!(
            shared,
            read_a_preparation_each(hir, options),
            "{}",
            hir.name
        );
        // Preparing is a function of the tree and the options: no table an
        // enclosing print installed reaches it.
        let prepared = prepare_print(hir, options);
        let inside = prepared.with_aggregate_names(|_| prepare_print(hir, options));
        assert_eq!(prepared, inside, "{}", hir.name);

        with_variants += usize::from(prepared.aggregate_typedefs.has_conflicting_layouts());
        with_globals += usize::from(!shared.globals.is_empty());
        adopting += usize::from(
            shared
                .globals
                .iter()
                .any(|global| prepared.decls.get(&global.name) != Some(&global.ty)),
        );
        declarations += usize::from(prepared.declaration_only);
        variant_names_reported += usize::from(
            shared
                .variables
                .iter()
                .any(|variable| variable.type_name.contains("_variant_")),
        );
    }
    assert!(
        with_variants >= 3
            && with_globals >= 2
            && adopting >= 1
            && declarations == 1
            && variant_names_reported >= 3,
        "{with_variants} prints with variants, {with_globals} with globals, {adopting} with a \
         global that adopts a layout, {declarations} declarations, {variant_names_reported} \
         that report a variant name"
    );
}

/// A global typed by a layout that has a variant in its function prints,
/// and reports, the variant's name.
#[test]
fn printed_global_type_name_is_the_printed_variant() {
    let (hir, options) = global_read_through_a_layout_with_a_variant();
    let code = render_hir_function_with_global_decls(&hir, &options);
    let prepared = prepare_print(&hir, &options);
    let globals = prepared.with_aggregate_names(|names| prepared.globals(&options, names));
    let global = globals
        .iter()
        .find(|g| g.name == "g_desc")
        .unwrap_or_else(|| panic!("no g_desc in {globals:?}\n{code}"));
    assert!(
        code.contains(&format!("{} g_desc;", global.type_name())),
        "{} g_desc is not declared in\n{code}",
        global.type_name()
    );
    // The field-less global joins the fullest layout, the plain name; the
    // layout the parameter took is the variant.
    assert_eq!(global.type_name(), "struct s32", "{code}");
    assert!(code.contains("struct s32_variant_2 * a"), "{code}");
}

/// A whole-object copy carries only its size. When that size is a struct
/// the function recovered, the copy's spelling is made the same type.
#[test]
fn copy_of_a_recovered_struct_size_aliases_the_struct() {
    let hir = HirFunction {
        name: "copies".to_string(),
        params: vec![
            aggregate_test_binding(
                "dst",
                NirType::Ptr(Box::new(fielded_aggregate(24))),
                NirBindingOrigin::ParamIndex(0),
            ),
            aggregate_test_binding(
                "src",
                NirType::Ptr(Box::new(fielded_aggregate(24))),
                NirBindingOrigin::ParamIndex(1),
            ),
        ],
        return_type: NirType::Unknown,
        body: vec![
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Deref {
                    ptr: Box::new(HirExpr::Var("dst".to_string())),
                    ty: fieldless_aggregate(24),
                },
                rhs: HirExpr::AggregateCopy {
                    src: Box::new(HirExpr::Var("src".to_string())),
                    size: 24,
                },
            },
            HirStmt::Return(None, Default::default()),
        ],
        ..HirFunction::default()
    };
    let rendered =
        render_hir_function_with_global_decls(&hir, &preview_options_with_global("unused"));

    let definition = rendered.find("struct s24 {").expect("struct definition");
    let alias = rendered
        .find("typedef struct s24 undefined24;\n")
        .expect("copy alias");
    assert!(definition < alias, "{rendered}");
    assert!(rendered.contains("*(undefined24 *)(src)"), "{rendered}");
    assert!(
        !rendered.contains("unsigned char bytes[24]"),
        "the copy is the recovered struct, not a second byte buffer:\n{rendered}"
    );
}

/// Only the size is known: the declaration says so and nothing more.
#[test]
fn size_only_aggregates_are_declared_as_undefined_bytes() {
    let hir = HirFunction {
        name: "frame_user".to_string(),
        locals: vec![
            aggregate_test_binding(
                "stack_frame",
                fieldless_aggregate(232),
                NirBindingOrigin::StackOffset(-232),
            ),
            aggregate_test_binding(
                "word",
                fieldless_aggregate(4),
                NirBindingOrigin::StackOffset(-240),
            ),
        ],
        return_type: NirType::Unknown,
        body: vec![HirStmt::Return(None, Default::default())],
        ..HirFunction::default()
    };
    let rendered =
        render_hir_function_with_global_decls(&hir, &preview_options_with_global("unused"));

    assert!(
        rendered
            .contains("typedef struct undefined232 { unsigned char bytes[232]; } undefined232;\n"),
        "{rendered}"
    );
    assert!(rendered.contains("undefined232 stack_frame;"), "{rendered}");
    // Four bytes is the prelude's `undefined4`: no second definition.
    assert!(
        !rendered.contains("typedef struct undefined4"),
        "{rendered}"
    );
    assert!(rendered.contains("undefined4 word;"), "{rendered}");
    assert!(!rendered.contains("struct s232"), "{rendered}");
}

#[test]
fn nested_fieldless_aggregate_uses_the_recovered_layout_for_its_size() {
    let nested = NirType::Aggregate {
        size: 4,
        fields: Vec::new(),
    };
    let recovered = NirType::Aggregate {
        size: 4,
        fields: vec![StructField {
            offset: 0,
            ty: NirType::Int {
                bits: 32,
                signed: false,
            },
            name: "value".into(),
        }],
    };
    let outer = NirType::Aggregate {
        size: 8,
        fields: vec![StructField {
            offset: 0,
            ty: nested,
            name: "inner".into(),
        }],
    };
    let hir = HirFunction {
        name: "nested_aggregate".into(),
        params: vec![aggregate_test_binding(
            "p",
            NirType::Ptr(Box::new(outer)),
            NirBindingOrigin::ParamIndex(0),
        )],
        locals: vec![aggregate_test_binding(
            "recovered",
            recovered,
            NirBindingOrigin::StackOffset(-4),
        )],
        return_type: NirType::Unknown,
        body: vec![HirStmt::Return(None, Default::default())],
        ..HirFunction::default()
    };

    let rendered =
        render_hir_function_with_global_decls(&hir, &preview_options_with_global("unused"));
    assert!(
        rendered.contains("struct s4 {\n    uint value;\n};"),
        "{rendered}"
    );
    assert!(rendered.contains("struct s4 inner;"), "{rendered}");
    assert!(!rendered.contains("undefined4 inner;"), "{rendered}");
}

fn field_read_through_cast(param_ty: NirType) -> String {
    let hir = HirFunction {
        name: "reads_field".to_string(),
        params: vec![aggregate_test_binding(
            "p",
            param_ty,
            NirBindingOrigin::ParamIndex(0),
        )],
        return_type: NirType::Int {
            bits: 64,
            signed: false,
        },
        body: vec![HirStmt::Return(
            Some(HirExpr::FieldAccess {
                base: Box::new(HirExpr::Cast {
                    ty: NirType::Ptr(Box::new(fielded_aggregate(24))),
                    expr: Box::new(HirExpr::Var("p".to_string())),
                }),
                field_name: "field_8".to_string(),
                offset: 8,
                ty: NirType::Int {
                    bits: 64,
                    signed: false,
                },
            }),
            Default::default(),
        )],
        ..HirFunction::default()
    };
    // The shipped surface: the HIR profile, which elides identity casts.
    render_hir_function_with_profile(
        &hir,
        &preview_options_with_global("unused"),
        PrintProfile::Hir,
    )
}

/// A field-less reference adopts the struct of its size, so the cast to
/// that struct becomes redundant and is elided; the bare name it leaves
/// needs no parentheses.
#[test]
fn elided_cast_to_the_declared_struct_leaves_a_bare_member_access() {
    let rendered = field_read_through_cast(NirType::Ptr(Box::new(fieldless_aggregate(24))));
    assert!(rendered.contains("struct s24 * p"), "{rendered}");
    assert!(rendered.contains("return p->field_8;"), "{rendered}");
    assert!(!rendered.contains("(p)->"), "{rendered}");
}

#[test]
fn cast_from_a_scalar_pointer_to_a_struct_keeps_its_parentheses() {
    let rendered = field_read_through_cast(NirType::Ptr(Box::new(NirType::Int {
        bits: 32,
        signed: false,
    })));
    assert!(rendered.contains("uint * p"), "{rendered}");
    assert!(
        rendered.contains("((struct s24 *)p)->field_8"),
        "{rendered}"
    );
}

#[test]
fn aggregate_type_names_say_what_was_recovered() {
    assert_eq!(aggregate_type_name(84, true), "struct s84");
    assert_eq!(aggregate_type_name(84, false), "undefined84");
    for name in ["struct s84", "s84", "undefined84", "struct  s8"] {
        assert!(is_aggregate_type_name(name), "{name}");
    }
    for name in [
        "s",
        "struct sx",
        "undefined",
        "Node",
        "size_t",
        "s16_variant_2",
    ] {
        assert!(!is_aggregate_type_name(name), "{name}");
    }
}

#[test]
fn render_hir_declares_opaque_pcodeop_stub_for_aggregate_return() {
    let hir = HirFunction {
        name: "userop_aggregate".to_string(),
        int_param_offsets: Vec::new(),
        locals: vec![NirBinding {
            name: "xVar30".to_string(),
            ty: NirType::Aggregate {
                size: 16,
                fields: Vec::new(),
            },
            surface_type_name: None,
            origin: Some(NirBindingOrigin::TempPreserved),
            initializer: None,
        }],
        return_type: NirType::Unknown,
        body: vec![HirStmt::Assign {
            origin: Default::default(),
            lhs: HirLValue::Var("xVar30".to_string()),
            rhs: HirExpr::Call {
                origin: None,
                target: "__pcodeop_294".to_string(),
                args: Vec::new(),
                ty: NirType::Aggregate {
                    size: 16,
                    fields: Vec::new(),
                },
            },
        }],
        ..HirFunction::default()
    };
    let rendered =
        render_hir_function_with_global_decls(&hir, &preview_options_with_global("unused"));

    assert!(
        rendered.starts_with(
            "typedef unsigned __int128 undefined16 __attribute__((aligned(1), may_alias));\n"
        ),
        "{rendered}"
    );
    assert!(
        rendered.contains("extern undefined16 __pcodeop_294(void);"),
        "{rendered}"
    );
    assert!(rendered.contains("xVar30 = __pcodeop_294();"), "{rendered}");
}

#[test]
fn global_symbol_recovery_handles_blocks_loops_and_switch_invalidation() {
    use crate::midend::HirSwitchCase;
    use crate::render::recover_global_symbol_accesses;

    let mut options = preview_options_with_global("g_val");
    options.global_sizes.insert(0x2000, 4);
    let u64_ty = NirType::Int {
        bits: 64,
        signed: false,
    };
    let u32_ty = NirType::Int {
        bits: 32,
        signed: false,
    };
    let ptr_u32 = NirType::Ptr(Box::new(u32_ty.clone()));
    let assign_global = |name: &str| HirStmt::Assign {
        origin: Default::default(),
        lhs: HirLValue::Var(name.into()),
        rhs: HirExpr::Const(0x2000, u64_ty.clone()),
    };
    let deref_store = |name: &str, val: i64| HirStmt::Assign {
        origin: Default::default(),
        lhs: HirLValue::Deref {
            ptr: Box::new(HirExpr::Var(name.into())),
            ty: u32_ty.clone(),
        },
        rhs: HirExpr::Const(val, u32_ty.clone()),
    };
    let mut hir = HirFunction {
        name: "f".into(),
        params: vec![NirBinding {
            name: "cond".into(),
            ty: u32_ty.clone(),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::ParamIndex(0)),
            initializer: None,
        }],
        locals: vec![
            NirBinding {
                name: "p_block".into(),
                ty: ptr_u32.clone(),
                surface_type_name: None,
                origin: Some(NirBindingOrigin::Temp),
                initializer: None,
            },
            NirBinding {
                name: "p_loop".into(),
                ty: ptr_u32.clone(),
                surface_type_name: None,
                origin: Some(NirBindingOrigin::Temp),
                initializer: None,
            },
            NirBinding {
                name: "p_sw".into(),
                ty: ptr_u32,
                surface_type_name: None,
                origin: Some(NirBindingOrigin::Temp),
                initializer: None,
            },
        ],
        body: vec![
            // Block alias propagates out to subsequent deref.
            HirStmt::Block(vec![assign_global("p_block")]),
            deref_store("p_block", 1),
            // Pre-loop alias invalidated because loop body reassigns p_loop.
            assign_global("p_loop"),
            HirStmt::While {
                origin: Default::default(),
                cond: HirExpr::Var("cond".into()),
                body: vec![
                    deref_store("p_loop", 2),
                    HirStmt::Assign {
                        origin: Default::default(),
                        lhs: HirLValue::Var("p_loop".into()),
                        rhs: HirExpr::Const(0x3000, u64_ty.clone()),
                    },
                ],
            },
            deref_store("p_loop", 3),
            // Pre-switch alias invalidated when a case reassigns p_sw.
            assign_global("p_sw"),
            HirStmt::Switch {
                origin: Default::default(),
                expr: HirExpr::Var("cond".into()),
                cases: vec![HirSwitchCase {
                    values: vec![0],
                    body: vec![
                        HirStmt::Assign {
                            origin: Default::default(),
                            lhs: HirLValue::Var("p_sw".into()),
                            rhs: HirExpr::Const(0x4000, u64_ty),
                        },
                        HirStmt::Break,
                    ],
                }],
                default: vec![],
            },
            deref_store("p_sw", 4),
        ],
        ..HirFunction::default()
    };
    recover_global_symbol_accesses(&mut hir, &options);
    assert!(matches!(
        &hir.body[1],
        HirStmt::Assign { lhs: HirLValue::Var(name), .. } if name == "g_val"
    ));
    if let HirStmt::While { body, .. } = &hir.body[3] {
        assert!(
            matches!(
                &body[0],
                HirStmt::Assign {
                    lhs: HirLValue::Deref { .. },
                    ..
                }
            ),
            "loop body deref must not use invalidated alias: {:?}",
            body[0]
        );
    } else {
        panic!("expected While");
    }
    assert!(matches!(
        &hir.body[4],
        HirStmt::Assign {
            lhs: HirLValue::Deref { .. },
            ..
        }
    ));
    assert!(matches!(
        &hir.body[7],
        HirStmt::Assign {
            lhs: HirLValue::Deref { .. },
            ..
        }
    ));
}

#[test]
fn aggregate_typedef_respects_natural_alignment_packing_and_tail_padding() {
    let u8_ty = NirType::Int {
        bits: 8,
        signed: false,
    };
    let u32_ty = NirType::Int {
        bits: 32,
        signed: false,
    };
    let void_ptr = NirType::Ptr(Box::new(NirType::Unknown));

    // Naturally aligned structs remain unpacked.
    let mut aligned = BTreeMap::new();
    aligned.insert(0, ("tag".to_string(), u8_ty.clone()));
    aligned.insert(4, ("val".to_string(), u32_ty.clone()));
    let (aligned_c, aligned_layout) = render_aggregate_typedef_with_layout(
        8,
        &aligned,
        TargetCLayout::for_pointer_size(8),
        &HashMap::new(),
        &mut HashSet::new(),
    );
    assert!(!aligned_c.contains("packed"), "{aligned_c}");
    assert!(aligned_c.contains("_pad_1[3]"), "{aligned_c}");
    assert_eq!(aligned_layout.layout, CTypeLayout { size: 8, align: 4 });

    let mut ptr_struct = BTreeMap::new();
    ptr_struct.insert(0, ("ptr".to_string(), void_ptr));
    ptr_struct.insert(8, ("len".to_string(), u32_ty.clone()));
    let (ptr_c, ptr_layout) = render_aggregate_typedef_with_layout(
        16,
        &ptr_struct,
        TargetCLayout::for_pointer_size(8),
        &HashMap::new(),
        &mut HashSet::new(),
    );
    assert!(!ptr_c.contains("packed"), "{ptr_c}");
    assert!(ptr_c.contains("_pad_12[4]"), "{ptr_c}");
    assert_eq!(ptr_layout.layout, CTypeLayout { size: 16, align: 8 });

    // Unaligned member (#1507 witness 1): packed so sizeof=5, offsetof(field_1)=1.
    let mut unaligned = BTreeMap::new();
    unaligned.insert(0, ("field_0".to_string(), u8_ty.clone()));
    unaligned.insert(1, ("field_1".to_string(), u32_ty.clone()));
    let (unaligned_c, unaligned_layout) = render_aggregate_typedef_with_layout(
        5,
        &unaligned,
        TargetCLayout::for_pointer_size(8),
        &HashMap::new(),
        &mut HashSet::new(),
    );
    assert!(
        unaligned_c.contains("struct __attribute__((packed)) s5"),
        "{unaligned_c}"
    );
    assert!(!unaligned_c.contains("_pad_"), "{unaligned_c}");
    assert_eq!(unaligned_layout.layout, CTypeLayout { size: 5, align: 1 });

    // Tail padding suppression: size=5 with uint@0, uchar@4 would be 8 if unpacked.
    let mut tail = BTreeMap::new();
    tail.insert(0, ("a".to_string(), u32_ty));
    tail.insert(4, ("b".to_string(), u8_ty));
    let (tail_c, tail_layout) = render_aggregate_typedef_with_layout(
        5,
        &tail,
        TargetCLayout::for_pointer_size(8),
        &HashMap::new(),
        &mut HashSet::new(),
    );
    assert!(tail_c.contains("__attribute__((packed))"), "{tail_c}");
    assert_eq!(tail_layout.layout, CTypeLayout { size: 5, align: 1 });
}

#[test]
fn aggregate_typedef_models_overlapping_fields_with_union_views() {
    let u32_ty = NirType::Int {
        bits: 32,
        signed: false,
    };

    // #1507 witness 2: uint@0 overlaps uint@2 inside size=8.
    let mut overlap = BTreeMap::new();
    overlap.insert(0, ("field_0".to_string(), u32_ty.clone()));
    overlap.insert(2, ("field_2".to_string(), u32_ty.clone()));
    let (overlap_c, overlap_layout) = render_aggregate_typedef_with_layout(
        8,
        &overlap,
        TargetCLayout::for_pointer_size(8),
        &HashMap::new(),
        &mut HashSet::new(),
    );
    assert!(overlap_c.contains("union {"), "{overlap_c}");
    assert!(
        overlap_c.contains("unsigned char _storage[8];"),
        "{overlap_c}"
    );
    assert!(
        overlap_c.contains("struct __attribute__((packed)) {"),
        "{overlap_c}"
    );
    assert_eq!(overlap_layout.layout, CTypeLayout { size: 8, align: 4 });

    // Odd-sized overlap (size=5): both views must stay packed so sizeof == 5.
    let mut odd_overlap = BTreeMap::new();
    odd_overlap.insert(0, ("a".to_string(), u32_ty.clone()));
    odd_overlap.insert(1, ("b".to_string(), u32_ty));
    let (odd_c, odd_layout) = render_aggregate_typedef_with_layout(
        5,
        &odd_overlap,
        TargetCLayout::for_pointer_size(8),
        &HashMap::new(),
        &mut HashSet::new(),
    );
    assert!(odd_c.contains("union {"), "{odd_c}");
    assert!(odd_c.contains("unsigned char _storage[5];"), "{odd_c}");
    assert_eq!(odd_layout.layout, CTypeLayout { size: 5, align: 1 });
}

#[test]
fn aggregate_typedef_collects_nested_and_respects_pointer_width() {
    use crate::midend::StructField;
    let u8_ty = NirType::Int {
        bits: 8,
        signed: false,
    };
    let u32_ty = NirType::Int {
        bits: 32,
        signed: false,
    };
    let void_ptr = NirType::Ptr(Box::new(NirType::Unknown));

    let inner_packed = NirType::Aggregate {
        size: 5,
        fields: vec![
            StructField {
                offset: 0,
                name: "tag".into(),
                ty: u8_ty.clone(),
            },
            StructField {
                offset: 1,
                name: "val".into(),
                ty: u32_ty.clone(),
            },
        ],
    };
    let inner_aligned = NirType::Aggregate {
        size: 8,
        fields: vec![
            StructField {
                offset: 0,
                name: "lo".into(),
                ty: u32_ty.clone(),
            },
            StructField {
                offset: 4,
                name: "hi".into(),
                ty: u32_ty.clone(),
            },
        ],
    };
    let outer = NirType::Aggregate {
        size: 16,
        fields: vec![
            StructField {
                offset: 1,
                name: "nested_packed".into(),
                ty: inner_packed,
            },
            StructField {
                offset: 8,
                name: "nested_aligned".into(),
                ty: inner_aligned,
            },
        ],
    };

    let hir = HirFunction {
        name: "uses_nested".into(),
        params: vec![NirBinding {
            name: "p".into(),
            ty: NirType::Ptr(Box::new(outer)),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::ParamIndex(0)),
            initializer: None,
        }],
        return_type: NirType::Unknown,
        body: vec![HirStmt::Return(None, Default::default())],
        ..Default::default()
    };
    let rendered = render_hir_function_with_global_decls(&hir, &MlilPreviewOptions::default());
    let pos5 = rendered
        .find("struct __attribute__((packed)) s5")
        .expect("nested struct s5 emitted");
    let pos8 = rendered
        .find("struct s8 {")
        .expect("nested struct s8 emitted");
    let pos16 = rendered
        .find("struct s16 {")
        .expect("outer struct s16 emitted");
    assert!(pos5 < pos8 && pos8 < pos16, "{rendered}");
    assert!(rendered.contains("struct s5 nested_packed;"), "{rendered}");
    assert!(rendered.contains("struct s8 nested_aligned;"), "{rendered}");

    // 32-bit vs 64-bit pointer width changes layout & overlap detection.
    let mut ptr_and_int = BTreeMap::new();
    ptr_and_int.insert(0, ("ptr".to_string(), void_ptr));
    ptr_and_int.insert(4, ("count".to_string(), u32_ty));
    let (c_32, layout_32) = render_aggregate_typedef_with_layout(
        8,
        &ptr_and_int,
        TargetCLayout::for_pointer_size(4),
        &HashMap::new(),
        &mut HashSet::new(),
    );
    assert!(!c_32.contains("union {"), "{c_32}");
    assert!(!c_32.contains("packed"), "{c_32}");
    assert_eq!(layout_32.layout, CTypeLayout { size: 8, align: 4 });

    let (c_64, layout_64) = render_aggregate_typedef_with_layout(
        8,
        &ptr_and_int,
        TargetCLayout::for_pointer_size(8),
        &HashMap::new(),
        &mut HashSet::new(),
    );
    assert!(c_64.contains("union {"), "{c_64}");
    assert_eq!(layout_64.layout, CTypeLayout { size: 8, align: 8 });
}

/// The output names no internal sentinel: a transfer through a pointer
/// prints as a call through it and declares nothing, a bare indirect
/// jump says it jumps, and the unrecovered-argument marker prints as
/// `UNRECOVERED_ARG`. The result is still valid C11.
#[test]
fn internal_sentinels_print_as_c_and_are_never_declared() {
    use fission_midend_core::labels::{INDIRECT_JUMP, OPAQUE_INDIRECT_CALL, UNRECOVERED_ARGUMENT};
    let u64_ty = NirType::Int {
        bits: 64,
        signed: false,
    };
    let call = |target: &str, args: Vec<HirExpr>| HirExpr::Call {
        origin: None,
        target: target.to_string(),
        args,
        ty: NirType::Unknown,
    };
    let pointer = |name: &str| HirExpr::Var(name.to_string());
    let hir = HirFunction {
        name: "caller".to_string(),
        params: vec![
            NirBinding {
                name: "fp".to_string(),
                ty: u64_ty.clone(),
                surface_type_name: None,
                origin: Some(NirBindingOrigin::ParamIndex(0)),
                initializer: None,
            },
            NirBinding {
                name: "target".to_string(),
                ty: u64_ty.clone(),
                surface_type_name: None,
                origin: Some(NirBindingOrigin::ParamIndex(1)),
                initializer: None,
            },
        ],
        return_type: u64_ty.clone(),
        body: vec![
            HirStmt::Expr(
                // No arguments: a call through a prototype-less pointer
                // with arguments is a separate -Wdeprecated-non-prototype
                // question, not this test's.
                call(OPAQUE_INDIRECT_CALL, vec![pointer("fp")]),
                Default::default(),
            ),
            HirStmt::Expr(
                call(
                    "take",
                    vec![HirExpr::Call {
                        origin: None,
                        target: UNRECOVERED_ARGUMENT.to_string(),
                        args: Vec::new(),
                        ty: u64_ty.clone(),
                    }],
                ),
                Default::default(),
            ),
            HirStmt::If {
                cond: pointer("fp"),
                then_body: vec![HirStmt::Expr(
                    call(INDIRECT_JUMP, vec![pointer("target")]),
                    Default::default(),
                )],
                else_body: Vec::new(),
                origin: Default::default(),
            },
            HirStmt::Return(
                Some(call(INDIRECT_JUMP, vec![pointer("target")])),
                Default::default(),
            ),
        ],
        ..HirFunction::default()
    };

    let rendered =
        render_hir_function_with_profile(&hir, &MlilPreviewOptions::default(), PrintProfile::Hir);

    assert!(!rendered.contains("__fission_"), "{rendered}");
    assert!(
        rendered.contains("((unsigned long long (*)())(fp))();"),
        "{rendered}"
    );
    assert!(
        rendered.contains("((unsigned long long (*)())(target))(); /* indirect jump */"),
        "{rendered}"
    );
    assert!(
        rendered.contains("return ((unsigned long long (*)())(target))();"),
        "{rendered}"
    );
    assert!(rendered.contains("take(UNRECOVERED_ARG())"), "{rendered}");
    assert!(rendered.contains("UNRECOVERED_ARG(void);"), "{rendered}");
    if let Some(result) = c11_diagnostics("sentinels", &format!("{C_PRELUDE}{rendered}")) {
        result.unwrap_or_else(|err| panic!("{err}\n{rendered}"));
    }
}

/// Compile `source` as C11 with the compiler the oracle test above uses.
/// `None` when no C compiler is installed.
fn c11_diagnostics(tag: &str, source: &str) -> Option<Result<(), String>> {
    std::process::Command::new("cc")
        .arg("--version")
        .output()
        .ok()
        .filter(|out| out.status.success())?;
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "fission_agg_{tag}_{}_{stamp}.c",
        std::process::id()
    ));
    std::fs::write(&path, source).expect("write C probe");
    let out = std::process::Command::new("cc")
        .args(["-std=c11", "-fsyntax-only", "-Wall", "-Wextra", "-Werror"])
        .arg(&path)
        .output()
        .expect("invoke cc");
    let _ = std::fs::remove_file(&path);
    Some(if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).into_owned())
    })
}

const C_PRELUDE: &str =
    "typedef unsigned char uchar;\ntypedef unsigned short ushort;\ntypedef unsigned int uint;\n";

fn render_for_test(size: u32, fields: Vec<(u32, &str, NirType)>, abi: TargetCLayout) -> String {
    let map: BTreeMap<u32, (String, NirType)> = fields
        .into_iter()
        .map(|(offset, name, ty)| (offset, (name.to_string(), ty)))
        .collect();
    render_aggregate_typedef_with_layout(size, &map, abi, &HashMap::new(), &mut HashSet::new()).0
}

fn uint_ty(bits: u32) -> NirType {
    NirType::Int {
        bits,
        signed: false,
    }
}

#[test]
fn overlap_union_views_do_not_redeclare_pad_members() {
    let abi = TargetCLayout::for_pointer_size(8);
    let cases = [
        // A uint at 2 and a uint at 4: both views start with a gap.
        render_for_test(8, vec![(2, "a", uint_ty(32)), (4, "b", uint_ty(32))], abi),
        // u64@0 + u32@4 + u16@6: the second and third views start with a gap.
        render_for_test(
            8,
            vec![
                (0, "a", uint_ty(64)),
                (4, "b", uint_ty(32)),
                (6, "c", uint_ty(16)),
            ],
            abi,
        ),
    ];
    for typedef in &cases {
        let mut names: Vec<&str> = typedef
            .lines()
            .map(str::trim)
            .filter(|line| !line.starts_with('}'))
            .filter_map(|line| line.strip_suffix(';'))
            .filter_map(|decl| decl.rsplit(' ').next())
            .map(|name| name.split('[').next().unwrap_or(name))
            .collect();
        let total = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), total, "duplicate member in:\n{typedef}");
        assert!(typedef.contains("_pad_1_0"), "{typedef}");
        if let Some(result) = c11_diagnostics(
            "pads",
            &format!("{C_PRELUDE}{typedef}\nint main(void) {{ return 0; }}\n"),
        ) {
            assert!(result.is_ok(), "{}\n{typedef}", result.unwrap_err());
        }
    }
}

#[test]
fn x87_extended_field_is_a_long_double_when_the_abi_has_one() {
    let ext = NirType::Float { bits: 80 };
    let typedef = render_for_test(
        16,
        vec![(0, "value", ext.clone())],
        TargetCLayout::for_pointer_size(8),
    );
    assert!(typedef.contains("long double value;"), "{typedef}");
    assert!(!typedef.contains("unsigned char value["), "{typedef}");
    if let Some(result) = c11_diagnostics(
        "ldouble",
        &format!("{typedef}\nlong double get(struct s16 *s) {{ return s->value; }}\n"),
    ) {
        assert!(result.is_ok(), "{}\n{typedef}", result.unwrap_err());
    }
    // i386: `long double` is 12 bytes.
    let typedef32 = render_for_test(
        12,
        vec![(0, "value", ext.clone())],
        TargetCLayout::for_pointer_size(4),
    );
    assert!(typedef32.contains("long double value;"), "{typedef32}");
    // A recovered extent too small for the ABI's `long double` stays bytes.
    let tight = render_for_test(
        10,
        vec![(0, "value", ext)],
        TargetCLayout::for_pointer_size(8),
    );
    assert!(tight.contains("unsigned char value[10];"), "{tight}");
}

#[test]
fn unknown_fields_of_any_width_keep_the_undefined_spelling() {
    let abi = TargetCLayout::for_pointer_size(8);
    for width in [3u32, 5, 6, 7, 12] {
        let typedef = render_for_test(width, vec![(0, "u", NirType::Unknown)], abi);
        assert!(
            typedef.contains(&format!("undefined{width} u;")),
            "{typedef}"
        );
        assert!(!typedef.contains("unsigned char u["), "{typedef}");
    }
}

/// Every `undefinedN` a member names has a definition in the output, and
/// a width shared by several aggregates or by an aggregate of that size is
/// defined once. Compiled with the CLI prelude's `undefined1..8`.
#[test]
fn undefined_members_of_odd_widths_are_defined_once_and_compile() {
    const PRELUDE: &str = "typedef unsigned char uchar;\ntypedef unsigned char undefined1;\ntypedef unsigned short undefined2;\ntypedef unsigned int undefined4;\ntypedef unsigned long long undefined8;\n";
    let abi = TargetCLayout::for_pointer_size(8);
    let unknown = |bytes: u32| -> BTreeMap<u32, (String, NirType)> {
        BTreeMap::from([
            (0, ("u".to_string(), NirType::Unknown)),
            (bytes, ("t".to_string(), uint_ty(8))),
        ])
    };
    let mut aggs = BTreeMap::new();
    // 3, 5, 6, 7 and >8 byte unknown members, each followed by a byte, so
    // the unknown member's width is its extent.
    for width in [3u32, 5, 6, 7, 12] {
        aggs.insert(
            width + 1,
            AggregateLayout {
                fields: unknown(width),
                copied: false,
            },
        );
    }
    // A size-only aggregate of a width a member also names.
    aggs.insert(
        12,
        AggregateLayout {
            fields: BTreeMap::new(),
            copied: false,
        },
    );
    let mut emitted = HashMap::new();
    let mut defined = HashSet::new();
    let mut out = String::new();
    for (size, layout) in &aggs {
        let (src, e) = render_aggregate_typedef_with_layout(
            *size,
            &layout.fields,
            abi,
            &emitted,
            &mut defined,
        );
        out.push_str(&src);
        emitted.insert((*size, 0), e);
    }
    for width in [3u32, 5, 6, 7, 12] {
        let def = format!("typedef struct undefined{width} {{");
        assert_eq!(out.matches(&def).count(), 1, "{out}");
        assert!(out.contains(&format!("undefined{width} u;")), "{out}");
    }
    if let Some(result) = c11_diagnostics(
        "undefined_widths",
        &format!("{PRELUDE}{out}\nint main(void) {{ return 0; }}\n"),
    ) {
        assert!(result.is_ok(), "{}\n{out}", result.unwrap_err());
    }
}

#[test]
fn storage_named_member_is_only_renamed_on_a_real_collision() {
    let abi = TargetCLayout::for_pointer_size(8);
    // No overlap, so no `_storage` view exists and the member keeps its name.
    let plain = render_for_test(4, vec![(0, "_storage", uint_ty(32))], abi);
    assert!(plain.contains("uint _storage;"), "{plain}");
    assert!(!plain.contains("_storage_"), "{plain}");
    if let Some(result) = c11_diagnostics(
        "storage",
        &format!("{C_PRELUDE}{plain}\nuint get(struct s4 *s) {{ return s->_storage; }}\n"),
    ) {
        assert!(result.is_ok(), "{}\n{plain}", result.unwrap_err());
    }
    // With an overlap the recovered member still keeps its spelling; the
    // size-pinning view is the one that moves.
    let overlap = render_for_test(
        8,
        vec![(0, "_storage", uint_ty(32)), (2, "b", uint_ty(32))],
        abi,
    );
    assert!(overlap.contains("uint _storage;"), "{overlap}");
    assert!(
        overlap.contains("unsigned char _storage_2[8];"),
        "{overlap}"
    );
    if let Some(result) = c11_diagnostics(
        "storage2",
        &format!("{C_PRELUDE}{overlap}\nuint get(struct s8 *s) {{ return s->_storage; }}\n"),
    ) {
        assert!(result.is_ok(), "{}\n{overlap}", result.unwrap_err());
    }
}

#[test]
fn emitted_aggregate_typedefs_pass_c11_compiler_sizeof_offsetof_and_stride_oracle() {
    let cc_ok = std::process::Command::new("cc")
        .arg("--version")
        .output()
        .is_ok_and(|out| out.status.success());
    if !cc_ok {
        return;
    }

    let u8_ty = NirType::Int {
        bits: 8,
        signed: false,
    };
    let u32_ty = NirType::Int {
        bits: 32,
        signed: false,
    };
    let void_ptr = NirType::Ptr(Box::new(NirType::Unknown));
    let host_ptr_bytes = u32::try_from(std::mem::size_of::<usize>()).unwrap();
    let host_abi = TargetCLayout::for_pointer_size(host_ptr_bytes);
    let mut known_layouts = HashMap::new();
    let mut defined = HashSet::new();

    // 1. Packed unaligned size=5 (#1507 witness 1)
    let mut f5 = BTreeMap::new();
    f5.insert(0, ("field_0".into(), u8_ty.clone()));
    f5.insert(1, ("field_1".into(), u32_ty.clone()));
    let (c_agg5, l5) =
        render_aggregate_typedef_with_layout(5, &f5, host_abi, &known_layouts, &mut defined);
    known_layouts.insert((5, 0), l5);

    // 2. Naturally aligned size=6
    let mut f6 = BTreeMap::new();
    f6.insert(0, ("a".into(), u8_ty.clone()));
    f6.insert(
        2,
        (
            "b".into(),
            NirType::Int {
                bits: 16,
                signed: false,
            },
        ),
    );
    f6.insert(5, ("c".into(), u8_ty.clone()));
    let (c_agg6, l6) =
        render_aggregate_typedef_with_layout(6, &f6, host_abi, &known_layouts, &mut defined);
    known_layouts.insert((6, 0), l6);

    // 3. Tail-padded size=9 (uint@0 + uchar@4 + size=9 -> packed)
    let mut f9 = BTreeMap::new();
    f9.insert(0, ("head".into(), u32_ty.clone()));
    f9.insert(4, ("flag".into(), u8_ty.clone()));
    let (c_agg9, l9) =
        render_aggregate_typedef_with_layout(9, &f9, host_abi, &known_layouts, &mut defined);
    known_layouts.insert((9, 0), l9);

    // 4. Overlapping size=8 (#1507 witness 2)
    let mut f8 = BTreeMap::new();
    f8.insert(0, ("field_0".into(), u32_ty.clone()));
    f8.insert(2, ("field_2".into(), u32_ty.clone()));
    let (c_agg8, l8) =
        render_aggregate_typedef_with_layout(8, &f8, host_abi, &known_layouts, &mut defined);
    known_layouts.insert((8, 0), l8);

    // 5. Odd-sized overlap size=7
    let mut f7 = BTreeMap::new();
    f7.insert(0, ("a".into(), u32_ty.clone()));
    f7.insert(1, ("b".into(), u32_ty.clone()));
    let (c_agg7, l7) =
        render_aggregate_typedef_with_layout(7, &f7, host_abi, &known_layouts, &mut defined);
    known_layouts.insert((7, 0), l7);

    // 6. Nested aggregate size=16 containing packed struct s5@1 + overlapping struct s8@8
    let mut f16 = BTreeMap::new();
    f16.insert(
        1,
        (
            "nested_5".into(),
            NirType::Aggregate {
                size: 5,
                fields: vec![
                    StructField {
                        offset: 0,
                        name: "field_0".into(),
                        ty: u8_ty.clone(),
                    },
                    StructField {
                        offset: 1,
                        name: "field_1".into(),
                        ty: u32_ty.clone(),
                    },
                ],
            },
        ),
    );
    f16.insert(
        8,
        (
            "nested_8".into(),
            NirType::Aggregate {
                size: 8,
                fields: vec![
                    StructField {
                        offset: 0,
                        name: "field_0".into(),
                        ty: u32_ty.clone(),
                    },
                    StructField {
                        offset: 2,
                        name: "field_2".into(),
                        ty: u32_ty.clone(),
                    },
                ],
            },
        ),
    );
    let (c_agg16, l16) =
        render_aggregate_typedef_with_layout(16, &f16, host_abi, &known_layouts, &mut defined);
    known_layouts.insert((16, 0), l16);

    // 7. Pointer-width layout matching host C ABI (size distinct from 5, 6, 7, 8, 9, 16)
    let ptr_agg_size = host_ptr_bytes + 16;
    let mut f_ptr = BTreeMap::new();
    f_ptr.insert(0, ("ptr".into(), void_ptr));
    f_ptr.insert(host_ptr_bytes, ("tag".into(), u32_ty));
    let (c_agg_ptr, _) = render_aggregate_typedef_with_layout(
        ptr_agg_size,
        &f_ptr,
        host_abi,
        &known_layouts,
        &mut defined,
    );

    let c_source = format!(
        "\
#include <stdint.h>
#include <stddef.h>
#include <string.h>
typedef unsigned char uchar;
typedef unsigned short ushort;
typedef unsigned int uint;
{c_agg5}
{c_agg6}
{c_agg9}
{c_agg8}
{c_agg7}
{c_agg16}
{c_agg_ptr}
_Static_assert(sizeof(struct s5) == 5, \"agg5 size\");
_Static_assert(offsetof(struct s5, field_0) == 0, \"agg5 f0\");
_Static_assert(offsetof(struct s5, field_1) == 1, \"agg5 f1\");
_Static_assert(sizeof(struct s6) == 6, \"agg6 size\");
_Static_assert(offsetof(struct s6, b) == 2, \"agg6 b\");
_Static_assert(offsetof(struct s6, c) == 5, \"agg6 c\");
_Static_assert(sizeof(struct s9) == 9, \"agg9 size\");
_Static_assert(offsetof(struct s9, head) == 0, \"agg9 head\");
_Static_assert(offsetof(struct s9, flag) == 4, \"agg9 flag\");
_Static_assert(sizeof(struct s8) == 8, \"agg8 size\");
_Static_assert(offsetof(struct s8, field_0) == 0, \"agg8 f0\");
_Static_assert(offsetof(struct s8, field_2) == 2, \"agg8 f2\");
_Static_assert(sizeof(struct s7) == 7, \"agg7 size\");
_Static_assert(offsetof(struct s7, a) == 0, \"agg7 a\");
_Static_assert(offsetof(struct s7, b) == 1, \"agg7 b\");
_Static_assert(sizeof(struct s16) == 16, \"agg16 size\");
_Static_assert(offsetof(struct s16, nested_5) == 1, \"agg16 n5\");
_Static_assert(offsetof(struct s16, nested_8) == 8, \"agg16 n8\");
_Static_assert(sizeof(struct s{ptr_agg_size}) == {ptr_agg_size}, \"ptr size\");
_Static_assert(offsetof(struct s{ptr_agg_size}, tag) == {host_ptr_bytes}, \"ptr tag\");

int main(void) {{
/* Array stride & sentinel-byte check on packed struct s5 */
unsigned char buf[16];
memset(buf, 0xAA, sizeof(buf));
struct s5 arr[2];
arr[0].field_0 = 0x11;
arr[0].field_1 = 0x22334455u;
arr[1].field_0 = 0x66;
arr[1].field_1 = 0x778899AAu;
memcpy(buf + 1, arr, sizeof(arr));
if (buf[0] != 0xAA || buf[1 + sizeof(arr)] != 0xAA) return 1;
if (buf[1] != 0x11 || buf[6] != 0x66) return 2;

/* Overlapping view byte-level coherence in struct s8 */
struct s8 ov;
memset(&ov, 0, sizeof(ov));
ov.field_0 = 0x44332211u;
ov.field_2 = 0x88776655u;
unsigned char raw[8];
memcpy(raw, &ov, sizeof(raw));
if (raw[0] != 0x11 || raw[1] != 0x22 || raw[2] != 0x55 || raw[3] != 0x66 || raw[4] != 0x77 || raw[5] != 0x88) {{
    return 3;
}}
return 0;
}}
"
    );

    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let pid = std::process::id();
    let tmp_dir = std::env::temp_dir();
    let c_path = tmp_dir.join(format!("fission_agg_oracle_{pid}_{stamp}.c"));
    let bin_path = tmp_dir.join(format!("fission_agg_oracle_{pid}_{stamp}.out"));
    std::fs::write(&c_path, &c_source).expect("write C probe");

    let compile = std::process::Command::new("cc")
        .args(["-std=c11", "-Wall", "-Wextra", "-Werror"])
        .arg(&c_path)
        .arg("-o")
        .arg(&bin_path)
        .output()
        .expect("invoke cc");
    let _ = std::fs::remove_file(&c_path);
    assert!(
        compile.status.success(),
        "C11 oracle failed to compile:\nstderr:\n{}\nsource:\n{}",
        String::from_utf8_lossy(&compile.stderr),
        c_source
    );

    let run = std::process::Command::new(&bin_path)
        .output()
        .expect("execute C probe");
    let _ = std::fs::remove_file(&bin_path);
    assert!(
        run.status.success(),
        "C11 oracle exited with {:?}: {}",
        run.status.code(),
        String::from_utf8_lossy(&run.stderr)
    );
}

#[test]
fn on_demand_global_decls_selects_highest_addressed_type_and_ignores_shadowed() {
    let mut options = MlilPreviewOptions::default();
    options.global_names.insert(0x1000, "bitbuf".into());
    options.global_names.insert(0x2000, "bitbuf".into());
    options.global_names.insert(0x3000, "caller".into());
    options.global_names.insert(0x4000, "unused_global".into());
    options.global_sizes.insert(0x1000, 2);
    options.global_sizes.insert(0x2000, 8);
    options.global_sizes.insert(0x3000, 4);
    options.global_sizes.insert(0x4000, 4);

    let hir = HirFunction {
        name: "caller".into(),
        locals: vec![NirBinding {
            name: "slot".into(),
            ty: NirType::Unknown,
            surface_type_name: None,
            origin: Some(NirBindingOrigin::Temp),
            initializer: Some(HirExpr::AddressOfGlobal("bitbuf".into())),
        }],
        body: vec![HirStmt::Assign {
            origin: Default::default(),
            lhs: HirLValue::Var("out".into()),
            rhs: HirExpr::Var("caller".into()),
        }],
        ..HirFunction::default()
    };

    let decls = collect_referenced_global_decls(&hir, &options);
    assert_eq!(decls.len(), 1);
    assert_eq!(
        decls.get("bitbuf"),
        Some(&NirType::Int {
            bits: 64,
            signed: false
        })
    );
}
