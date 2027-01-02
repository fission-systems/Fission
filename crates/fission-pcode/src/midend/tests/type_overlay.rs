//! Type database names may re-spell an access, never change it.
//!
//! Each rejected case compares the whole printed function against what the
//! plain type hints print.

use crate::midend::ir::{
    HirExpr, HirFunction, HirLValue, HirStmt, MlilPreviewOptions, NirBinding, NirPointerTypeAlias,
    NirStructFieldHint, NirStructTypeHint, NirType, NirTypeContext,
};
use crate::midend::type_hints::apply_declared_type_hints;
use crate::midend::type_overlay::apply_type_hints;
use crate::midend::{HashMap, HirBinaryOp};
use crate::render::{printed_hir_tree, render_final_surface};

const U8: NirType = NirType::Int {
    bits: 8,
    signed: false,
};
const U16: NirType = NirType::Int {
    bits: 16,
    signed: false,
};
const U32: NirType = NirType::Int {
    bits: 32,
    signed: false,
};
const U64: NirType = NirType::Int {
    bits: 64,
    signed: false,
};

fn pointer(pointee: NirType) -> NirType {
    NirType::Ptr(Box::new(pointee))
}

fn param(name: &str, surface: &str, ty: NirType) -> NirBinding {
    NirBinding {
        name: name.to_string(),
        ty,
        surface_type_name: Some(surface.to_string()),
        origin: None,
        initializer: None,
    }
}

fn function(params: Vec<NirBinding>, body: Vec<HirStmt>) -> HirFunction {
    HirFunction {
        name: "subject".to_string(),
        params,
        return_type: U64,
        is_64bit: true,
        body,
        ..Default::default()
    }
}

fn var(name: &str) -> HirExpr {
    HirExpr::Var(name.to_string())
}

fn at(name: &str, offset: i64) -> HirExpr {
    HirExpr::PtrOffset {
        base: Box::new(var(name)),
        offset,
    }
}

fn load(ptr: HirExpr, ty: NirType) -> HirExpr {
    HirExpr::Load {
        ptr: Box::new(ptr),
        ty,
    }
}

fn store(ptr: HirExpr, ty: NirType, value: i64) -> HirStmt {
    HirStmt::Assign {
        lhs: HirLValue::Deref {
            ptr: Box::new(ptr),
            ty: ty.clone(),
        },
        rhs: HirExpr::Const(value, ty),
        origin: Default::default(),
    }
}

fn call(target: &str, args: Vec<HirExpr>) -> HirStmt {
    HirStmt::Expr(
        HirExpr::Call {
            origin: None,
            target: target.to_string(),
            args,
            ty: U64,
        },
        Default::default(),
    )
}

fn returns(value: HirExpr) -> HirStmt {
    HirStmt::Return(Some(value), Default::default())
}

fn layout(name: &str, size: u32, fields: &[(&str, u32, u32)]) -> (String, NirStructTypeHint) {
    let fields = fields
        .iter()
        .map(|&(name, offset, size)| NirStructFieldHint {
            name: name.to_string(),
            type_name: String::new(),
            offset,
            size,
        })
        .collect();
    let hint = NirStructTypeHint {
        name: name.to_string(),
        size,
        fields,
        knowledge_id: None,
    };
    (name.to_string(), hint)
}

/// A context holding what the type database says, as the decompiler fills it:
/// `definitions` by name, and the struct each pointer typedef leads to.
fn database(
    definitions: &[(&str, &str)],
    pointers: &[(&str, &str)],
    layouts: Vec<(String, NirStructTypeHint)>,
) -> NirTypeContext {
    let mut context = NirTypeContext::default();
    context.struct_types.extend(layouts);
    for &(name, definition) in definitions {
        context
            .database_typedefs
            .definitions
            .insert(name.to_string(), definition.to_string());
    }
    for &(name, pointee) in pointers {
        context.database_typedefs.pointer_aliases.insert(
            name.to_string(),
            NirPointerTypeAlias {
                pointee_name: pointee.to_string(),
                pointer_depth: 1,
            },
        );
    }
    context
}

fn stream_context() -> NirTypeContext {
    database(
        &[
            ("z_streamp", "z_stream *"),
            ("z_stream", "struct z_stream_s"),
        ],
        &[("z_streamp", "z_stream_s")],
        vec![layout(
            "z_stream_s",
            112,
            &[
                ("next_in", 0, 8),
                ("avail_in", 8, 4),
                ("avail_out", 12, 4),
                ("total_in", 16, 8),
            ],
        )],
    )
}

fn options() -> MlilPreviewOptions {
    MlilPreviewOptions {
        is_64bit: true,
        pointer_size: 8,
        ..Default::default()
    }
}

/// What printing gives with the plain hints, and with the typedef hints gated.
fn print_both(source: &HirFunction, context: &NirTypeContext) -> (String, String) {
    print_both_with(source, context, options())
}

fn print_both_with(
    source: &HirFunction,
    context: &NirTypeContext,
    options: MlilPreviewOptions,
) -> (String, String) {
    let print = |hir: &HirFunction, options: &MlilPreviewOptions, context: &NirTypeContext| {
        let tree = printed_hir_tree(hir, options);
        let prepared = crate::render::prepare_print(&tree, options);
        render_final_surface(prepared, &tree, options, Some(context), &Default::default())
            .expect("print C")
            .0
    };
    let mut plain = source.clone();
    apply_declared_type_hints(&mut plain, context, &HashMap::default(), None, 8);
    let plain = print(&plain, &options, context);

    let mut hinted = source.clone();
    let (_, overlay) =
        apply_type_hints(&mut hinted, context, &options, &HashMap::default(), None, 8);
    let hinted = match &overlay {
        Some(overlay) => print(&hinted, &overlay.options, &overlay.context),
        None => print(&hinted, &options, context),
    };
    (plain, hinted)
}

fn assert_unchanged(source: &HirFunction, context: &NirTypeContext) -> String {
    let (plain, hinted) = print_both(source, context);
    assert_eq!(plain, hinted);
    plain
}

#[test]
fn exact_accesses_take_the_field_names() {
    let source = function(
        vec![param("strm", "z_streamp", pointer(U8))],
        vec![
            store(at("strm", 12), U32, 7),
            call("flush", vec![var("strm")]),
            returns(load(at("strm", 8), U32)),
        ],
    );
    let (plain, hinted) = print_both(&source, &stream_context());
    assert!(!plain.contains("strm->"), "{plain}");
    assert!(hinted.contains("strm->avail_out = 7"), "{hinted}");
    assert!(hinted.contains("strm->avail_in"), "{hinted}");
    assert!(hinted.contains("flush(strm)"), "{hinted}");
}

#[test]
fn byte_arithmetic_on_a_struct_pointer_is_not_rescaled() {
    // `strm + 96` is byte 96 of an integer-typed `strm`, and element 96 of a
    // struct pointer.
    let source = function(
        vec![param("strm", "z_streamp", U64)],
        vec![
            call(
                "inflate_table",
                vec![HirExpr::Binary {
                    op: HirBinaryOp::Add,
                    lhs: Box::new(var("strm")),
                    rhs: Box::new(HirExpr::Const(96, U64)),
                    ty: U64,
                }],
            ),
            returns(load(at("strm", 8), U32)),
        ],
    );
    let printed = assert_unchanged(&source, &stream_context());
    assert!(printed.contains("strm + 96"), "{printed}");
}

#[test]
fn a_database_typedef_does_not_widen_a_recovered_one() {
    // The program's `uInt` is 16 bits; the database's is 32.
    let source = function(
        vec![param("p", "uInt *", pointer(U16))],
        vec![returns(HirExpr::Index {
            base: Box::new(var("p")),
            index: Box::new(HirExpr::Const(3, U64)),
            elem_ty: U16,
        })],
    );
    let context = database(&[("uInt", "unsigned int")], &[], Vec::new());
    let printed = assert_unchanged(&source, &context);
    assert!(printed.contains("typedef ushort uInt;"), "{printed}");
}

#[test]
fn a_field_wider_than_the_access_is_not_named() {
    // Nothing names offset 12..16, so `avail_out` would be declared 8 bytes.
    let context = database(
        &[("z_streamp", "struct z_stream_s *")],
        &[("z_streamp", "z_stream_s")],
        vec![layout(
            "z_stream_s",
            112,
            &[("avail_out", 8, 4), ("total_in", 16, 8)],
        )],
    );
    let source = function(
        vec![param("strm", "z_streamp", pointer(U8))],
        vec![
            store(at("strm", 8), U32, 0),
            returns(HirExpr::Const(0, U64)),
        ],
    );
    let printed = assert_unchanged(&source, &context);
    assert!(!printed.contains("avail_out"), "{printed}");
}

#[test]
fn a_shared_typedef_reads_the_same_bytes_in_either_order() {
    let context = database(&[("ct_data", "struct ct_data_s")], &[], Vec::new());
    let wide = param("wide", "ct_data *", pointer(U16));
    let narrow = param("narrow", "ct_data *", pointer(U8));
    let body = vec![
        call("emit", vec![load(var("wide"), U16)]),
        returns(load(var("narrow"), U8)),
    ];
    for params in [
        vec![wide.clone(), narrow.clone()],
        vec![narrow.clone(), wide.clone()],
    ] {
        assert_unchanged(&function(params, body.clone()), &context);
    }
}

#[test]
fn a_member_is_named_only_on_a_type_that_has_it() {
    // One `deflate_state *` reads fields, another reads plain words through
    // the same name.
    let context = database(
        &[("deflate_state", "struct internal_state")],
        &[],
        vec![layout(
            "internal_state",
            16,
            &[("status", 0, 8), ("sym_next", 8, 8)],
        )],
    );
    let recovered = NirType::Ptr(Box::new(NirType::Aggregate {
        size: 16,
        fields: Vec::new(),
    }));
    let source = function(
        vec![
            param("s", "deflate_state *", recovered),
            param("words", "deflate_state *", pointer(U32)),
        ],
        vec![store(at("s", 8), U64, 0), returns(load(var("words"), U32))],
    );
    let printed = assert_unchanged(&source, &context);
    assert!(!printed.contains("sym_next"), "{printed}");
}

#[test]
fn a_byte_store_through_a_void_pointer_typedef_keeps_its_width() {
    let context = database(&[("voidp", "void *")], &[], Vec::new());
    let source = function(
        vec![param("p", "voidp", pointer(U8))],
        vec![store(var("p"), U8, 0), returns(HirExpr::Const(0, U64))],
    );
    let printed = assert_unchanged(&source, &context);
    assert!(!printed.contains("typedef void * voidp;"), "{printed}");
}

#[test]
fn a_cast_read_through_a_struct_pointer_keeps_its_cast() {
    // The printer may write `*(uint *)strm` as `*strm` once `strm` is declared
    // a pointer, which reads the whole struct.
    let source = function(
        vec![param("strm", "z_streamp", U64)],
        vec![returns(load(
            HirExpr::Cast {
                ty: pointer(U32),
                expr: Box::new(var("strm")),
            },
            U32,
        ))],
    );
    let printed = assert_unchanged(&source, &stream_context());
    assert!(printed.contains("(uint *)"), "{printed}");
}

#[test]
fn a_field_read_keeps_the_sign_the_address_local_gave_it() {
    let read_through = |signed| {
        let element = NirType::Int { bits: 32, signed };
        let mut source = function(
            vec![param("strm", "z_streamp", pointer(U8))],
            vec![returns(load(var("slot_8"), U32))],
        );
        source.locals.push(NirBinding {
            name: "slot_8".to_string(),
            ty: pointer(element),
            surface_type_name: None,
            origin: None,
            initializer: Some(at("strm", 8)),
        });
        print_both(&source, &stream_context())
    };
    // `*slot_8` is an `int` here, and the member is unsigned.
    let (plain, hinted) = read_through(true);
    assert_eq!(plain, hinted);
    let (_, hinted) = read_through(false);
    assert!(hinted.contains("return strm->avail_in;"), "{hinted}");
}

#[test]
fn a_subscript_through_a_struct_pointer_typedef_keeps_its_element() {
    // `file[20]` reads the word 80 bytes in. Declared a pointer to the
    // 24-byte struct, the same spelling would mean 480 bytes in.
    let context = database(
        &[("gzFile", "struct gzFile_s *")],
        &[("gzFile", "gzFile_s")],
        vec![layout("gzFile_s", 24, &[("have", 0, 4)])],
    );
    let source = function(
        vec![param("file", "gzFile", pointer(U32))],
        vec![
            HirStmt::Assign {
                lhs: HirLValue::Index {
                    base: Box::new(var("file")),
                    index: Box::new(HirExpr::Const(20, U32)),
                    elem_ty: U32,
                },
                rhs: HirExpr::Const(0, U32),
                origin: Default::default(),
            },
            returns(HirExpr::Const(0, U64)),
        ],
    );
    let printed = assert_unchanged(&source, &context);
    assert!(printed.contains("file[20] = 0"), "{printed}");
}

#[test]
fn one_unsafe_name_leaves_the_other_bindings_their_fields() {
    let mut context = stream_context();
    context
        .database_typedefs
        .definitions
        .insert("voidp".to_string(), "void *".to_string());
    let source = function(
        vec![
            param("strm", "z_streamp", pointer(U8)),
            param("p", "voidp", pointer(U8)),
        ],
        vec![store(var("p"), U8, 0), returns(load(at("strm", 8), U32))],
    );
    let (_, hinted) = print_both(&source, &context);
    assert!(hinted.contains("strm->avail_in"), "{hinted}");
    assert!(!hinted.contains("typedef void * voidp;"), "{hinted}");
}

/// The recovered layout `gzFile` leads to in the database.
fn gz_file_context() -> NirTypeContext {
    database(
        &[("gzFile", "struct gzFile_s *")],
        &[("gzFile", "gzFile_s")],
        vec![layout(
            "gzFile_s",
            24,
            &[("have", 0, 4), ("next", 8, 8), ("pos", 16, 8)],
        )],
    )
}

fn assign(name: &str, rhs: HirExpr) -> HirStmt {
    HirStmt::Assign {
        lhs: HirLValue::Var(name.to_string()),
        rhs,
        origin: Default::default(),
    }
}

#[test]
fn a_global_assigned_from_a_retyped_value_keeps_its_declaration() {
    // `L = L + 5` moves five bytes while `L` is an integer, and 120 once `L`
    // is a pointer to the 24-byte struct.
    let source = function(
        vec![param("file", "gzFile", U64)],
        vec![
            assign("L", var("file")),
            assign(
                "L",
                HirExpr::Binary {
                    op: HirBinaryOp::Add,
                    lhs: Box::new(var("L")),
                    rhs: Box::new(HirExpr::Const(5, U64)),
                    ty: U64,
                },
            ),
            returns(var("L")),
        ],
    );
    let mut options = options();
    options.global_names.insert(0x4000, "L".to_string());
    let (plain, hinted) = print_both_with(&source, &gz_file_context(), options);
    assert_eq!(plain, hinted);
    assert!(plain.contains("unsigned long long L;"), "{plain}");
}

#[test]
fn a_prototype_a_type_name_would_drop_is_kept() {
    // Declared `gzFile`, `rbx` leaves the inferred prototype unprintable, and
    // `e1(rbx, -1)` then passes a 32-bit -1.
    let walk = vec![
        call("e1", vec![var("rbx"), HirExpr::Const(-1, U64)]),
        assign("rbx", at("rbx", 24)),
    ];
    let mut source = function(
        vec![param("file", "gzFile", U64)],
        vec![
            assign(
                "rbx",
                HirExpr::Cast {
                    ty: pointer(U32),
                    expr: Box::new(var("file")),
                },
            ),
            HirStmt::DoWhile {
                body: walk,
                cond: HirExpr::Call {
                    origin: None,
                    target: "g1".to_string(),
                    args: Vec::new(),
                    ty: U64,
                },
                origin: Default::default(),
            },
            returns(HirExpr::Const(0, U64)),
        ],
    );
    source.locals.push(NirBinding {
        name: "rbx".to_string(),
        ty: pointer(U32),
        surface_type_name: None,
        origin: None,
        initializer: None,
    });
    let printed = assert_unchanged(&source, &gz_file_context());
    assert!(
        printed.contains("e1(unsigned int *, unsigned long long);"),
        "{printed}"
    );
}

#[test]
fn a_function_that_shares_a_unit_follows_no_typedef() {
    // The unit declares `gzFile` once, for functions this one's check never
    // sees.
    let source = function(
        vec![param("file", "gzFile", pointer(U64))],
        vec![
            store(at("file", 8), U64, 5),
            returns(HirExpr::Const(0, U64)),
        ],
    );
    let (_, alone) = print_both(&source, &gz_file_context());
    assert!(alone.contains("file->next = 5"), "{alone}");

    let shared = MlilPreviewOptions {
        shared_translation_unit: true,
        ..options()
    };
    let (plain, hinted) = print_both_with(&source, &gz_file_context(), shared);
    assert_eq!(plain, hinted);
}
