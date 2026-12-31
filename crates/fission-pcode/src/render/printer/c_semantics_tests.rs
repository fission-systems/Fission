//! The printed C computes what the IR operator means, whatever type the
//! variables were declared with.

use super::*;

fn int(bits: u32, signed: bool) -> NirType {
    NirType::Int { bits, signed }
}

fn var(name: &str) -> HirExpr {
    HirExpr::Var(name.into())
}

fn num(value: i64, ty: NirType) -> HirExpr {
    HirExpr::Const(value, ty)
}

fn bin(op: HirBinaryOp, lhs: HirExpr, rhs: HirExpr, ty: NirType) -> HirExpr {
    HirExpr::Binary {
        op,
        lhs: Box::new(lhs),
        rhs: Box::new(rhs),
        ty,
    }
}

fn assign(name: &str, rhs: HirExpr) -> HirStmt {
    HirStmt::Assign {
        origin: Default::default(),
        lhs: HirLValue::Var(name.into()),
        rhs,
    }
}

/// The printed text of one statement in a function declaring `locals`.
fn printed(locals: &[(&str, NirType)], stmt: HirStmt) -> String {
    printed_with(CTarget::default(), &[], locals, stmt)
}

/// [`printed`] where each local is also declared with the named C type.
fn printed_declared(locals: &[(&str, NirType, Option<&str>)], stmt: HirStmt) -> String {
    let bindings = locals
        .iter()
        .map(|(name, ty, surface)| NirBinding {
            name: (*name).into(),
            ty: ty.clone(),
            surface_type_name: surface.map(Into::into),
            origin: Some(NirBindingOrigin::TempPreserved),
            initializer: None,
        })
        .collect();
    printed_function(CTarget::default(), &[], bindings, stmt)
}

/// [`printed`], read by `target` with `globals` declared at file scope.
fn printed_with(
    target: CTarget,
    globals: &[(&str, NirType)],
    locals: &[(&str, NirType)],
    stmt: HirStmt,
) -> String {
    let bindings = locals
        .iter()
        .map(|(name, ty)| NirBinding {
            name: (*name).into(),
            ty: ty.clone(),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::TempPreserved),
            initializer: None,
        })
        .collect();
    printed_function(target, globals, bindings, stmt)
}

fn printed_function(
    target: CTarget,
    globals: &[(&str, NirType)],
    locals: Vec<NirBinding>,
    stmt: HirStmt,
) -> String {
    let function = HirFunction {
        name: "f".into(),
        return_type: int(32, false),
        locals,
        body: vec![stmt],
        ..HirFunction::default()
    };
    let mut ctx = PrintCtx::build(&function);
    ctx.sanitize_symbols = true;
    // HIR is the only output surface.
    ctx.profile = PrintProfile::Hir;
    ctx.target = target;
    ctx.global_decl_text = globals
        .iter()
        .map(|(name, ty)| ((*name).to_string(), print_type(ty)))
        .collect();
    let text = print_hir_function_impl(&function, ctx);
    text.lines()
        .map(str::trim)
        .find(|line| {
            line.starts_with("v = ")
                || line.starts_with("u = ")
                || line.starts_with("w = ")
                || line.starts_with("v ")
                || line.starts_with("v+")
                || line.starts_with("v-")
                || line.starts_with("p[")
                || line.starts_with("*pp = ")
                || line.starts_with("*(")
                || line.starts_with("((")
                || line.starts_with("return")
                || line.starts_with("switch")
        })
        .unwrap_or_else(|| panic!("no statement in:\n{text}"))
        .to_string()
}

/// C has no `integer - pointer`, whichever scope declares the pointer.
#[test]
fn a_file_scope_pointer_subtracted_from_an_integer_becomes_one() {
    let word = int(64, false);
    let pointer = NirType::Ptr(Box::new(int(8, true)));
    let difference = || bin(HirBinaryOp::Sub, var("w"), var("g"), word.clone());
    let print = |locals: &[(&str, NirType)]| {
        printed_with(
            CTarget::default(),
            &[("g", pointer.clone())],
            locals,
            assign("v", difference()),
        )
    };
    assert_eq!(
        print(&[("v", word.clone()), ("w", word.clone())]),
        "v = w - (unsigned long long)g;"
    );
    // The function's own `g` is the one the expression reads.
    assert_eq!(
        print(&[
            ("v", word.clone()),
            ("w", word.clone()),
            ("g", word.clone())
        ]),
        "v = w - g;"
    );
}

/// C takes a pointer in every other test, but not in a `switch`.
#[test]
fn a_switch_on_a_pointer_typed_variable_switches_on_an_integer() {
    let switch_on = |bits: u32, ty: NirType| {
        let target = CTarget {
            pointer_bits: Some(bits),
            ..CTarget::default()
        };
        let switch = HirStmt::Switch {
            origin: Default::default(),
            expr: var("p"),
            cases: vec![fission_midend_core::ir::HirSwitchCase {
                values: vec![1],
                body: vec![HirStmt::Return(None, Default::default())],
            }],
            default: vec![],
        };
        printed_with(target, &[], &[("p", ty)], switch)
    };
    let pointer = NirType::Ptr(Box::new(int(8, true)));
    assert_eq!(
        switch_on(64, pointer.clone()),
        "switch ((unsigned long long)p) {"
    );
    assert_eq!(switch_on(32, pointer), "switch ((unsigned int)p) {");
    assert_eq!(switch_on(64, int(32, true)), "switch (p) {");
}

#[test]
fn an_element_read_through_a_void_pointer_names_its_type() {
    let element = HirExpr::Index {
        base: Box::new(var("p")),
        index: Box::new(var("i")),
        elem_ty: int(32, false),
    };
    let locals = [
        ("p", NirType::Ptr(Box::new(NirType::Unknown))),
        ("i", int(64, false)),
        ("v", int(32, false)),
    ];
    assert_eq!(
        printed(&locals, assign("v", element)),
        "v = ((uint *)(p))[i];"
    );
}

#[test]
fn a_logical_shift_of_a_signed_variable_does_not_become_arithmetic() {
    let shift = bin(
        HirBinaryOp::Shr,
        var("v"),
        num(1, int(32, false)),
        int(32, false),
    );
    assert_eq!(
        printed(&[("v", int(32, true))], assign("v", shift)),
        "v = (unsigned int)v >> 1;"
    );
}

#[test]
fn an_arithmetic_shift_of_an_unsigned_variable_keeps_the_sign() {
    let shift = bin(
        HirBinaryOp::Sar,
        var("v"),
        num(1, int(32, false)),
        int(32, true),
    );
    assert_eq!(
        printed(&[("v", int(32, false))], assign("v", shift)),
        "v = (int)v >> 1;"
    );
}

#[test]
fn a_division_takes_the_signedness_of_the_operation() {
    let unsigned = bin(
        HirBinaryOp::Div,
        var("v"),
        num(7, int(32, false)),
        int(32, false),
    );
    assert_eq!(
        printed(&[("v", int(32, true))], assign("v", unsigned)),
        "v = (unsigned int)v / 7;"
    );
    let signed = bin(
        HirBinaryOp::Mod,
        var("v"),
        num(7, int(32, true)),
        int(32, true),
    );
    assert_eq!(
        printed(&[("v", int(32, false))], assign("v", signed)),
        "v = (int)v % 7;"
    );
}

#[test]
fn an_unsigned_comparison_of_a_signed_variable_stays_unsigned() {
    let less = bin(
        HirBinaryOp::Lt,
        var("v"),
        num(10, int(32, false)),
        NirType::Bool,
    );
    assert_eq!(
        printed(
            &[("v", int(32, true)), ("w", int(32, false))],
            assign("w", less)
        ),
        "w = (unsigned int)v < 10;"
    );
}

#[test]
fn a_32_bit_result_held_in_a_64_bit_variable_is_truncated() {
    let shift = bin(
        HirBinaryOp::Shl,
        var("v"),
        num(4, int(32, false)),
        int(32, false),
    );
    assert_eq!(
        printed(&[("v", int(64, true))], assign("v", shift)),
        "v = (uint)(v << 4);"
    );
}

#[test]
fn a_wrapped_sum_is_compared_at_its_own_width() {
    let sum = bin(
        HirBinaryOp::Add,
        var("v"),
        num(3, int(32, false)),
        int(32, false),
    );
    let zero = bin(HirBinaryOp::Eq, sum, num(0, int(32, false)), NirType::Bool);
    assert_eq!(
        printed(
            &[("v", int(64, true)), ("w", int(32, false))],
            assign("w", zero)
        ),
        "w = (uint)(v + 3) == 0;"
    );
}

#[test]
fn an_unsigned_sum_of_signed_variables_is_not_sign_extended_when_widened() {
    let sum = bin(HirBinaryOp::Add, var("a"), var("b"), int(32, false));
    assert_eq!(
        printed(
            &[
                ("a", int(32, true)),
                ("b", int(32, true)),
                ("w", int(64, false))
            ],
            assign("w", sum)
        ),
        "w = (uint)(a + b);"
    );
}

/// Negative control: where C already computes the operation, nothing is added
/// and the compound form stays.
#[test]
fn matching_types_are_printed_without_casts() {
    let shift = bin(
        HirBinaryOp::Shr,
        var("v"),
        num(1, int(32, false)),
        int(32, false),
    );
    assert_eq!(
        printed(&[("v", int(32, false))], assign("v", shift)),
        "v >>= 1;"
    );
    let division = bin(
        HirBinaryOp::Div,
        var("v"),
        num(7, int(32, true)),
        int(32, true),
    );
    assert_eq!(
        printed(&[("v", int(32, true))], assign("v", division)),
        "v /= 7;"
    );
    let sum = bin(
        HirBinaryOp::Add,
        var("v"),
        num(5, int(32, false)),
        int(32, false),
    );
    assert_eq!(
        printed(&[("v", int(32, true))], assign("v", sum)),
        "v += 5;"
    );
    let less = bin(
        HirBinaryOp::Lt,
        var("v"),
        num(10, int(32, false)),
        NirType::Bool,
    );
    assert_eq!(
        printed(
            &[("v", int(32, false)), ("w", int(32, false))],
            assign("w", less)
        ),
        "w = v < 10;"
    );
}

fn load_through(pointee_signed: bool, load_signed: bool) -> String {
    let load = HirExpr::Load {
        ptr: Box::new(var("p")),
        ty: int(32, load_signed),
    };
    printed(
        &[
            ("p", NirType::Ptr(Box::new(int(32, pointee_signed)))),
            ("w", int(64, false)),
        ],
        assign("w", load),
    )
}

/// A load has no signedness of its own: an unsigned one is the default, and a
/// pointer declared signed is where sign extension was recorded. A signed
/// load is deliberate.
#[test]
fn a_signed_load_overrides_the_declared_pointee_and_an_unsigned_one_does_not() {
    assert_eq!(load_through(false, true), "w = (int)*p;");
    assert_eq!(load_through(true, false), "w = *p;");
}

/// A cast past a register's width is no by-product of a register write: the
/// half of a pair loaded through a `long long *` once became `(unsigned
/// __int128)*p`, whose sign filled the other half.
#[test]
fn an_unsigned_load_fills_a_cast_wider_than_a_register_with_zeros() {
    let cast = |pointee_signed, load_signed, to: NirType| {
        let load = HirExpr::Load {
            ptr: Box::new(var("p")),
            ty: int(64, load_signed),
        };
        let value = HirExpr::Cast {
            ty: to.clone(),
            expr: Box::new(load),
        };
        let pointer = NirType::Ptr(Box::new(int(64, pointee_signed)));
        printed(&[("p", pointer), ("w", to)], assign("w", value))
    };
    let wide = |signed| int(128, signed);
    assert_eq!(
        cast(true, false, wide(false)),
        "w = (unsigned __int128)(unsigned long long)*p;"
    );
    assert_eq!(
        cast(false, false, wide(false)),
        "w = (unsigned __int128)*p;"
    );
    // A signed cast extends the sign, and so does a signed load.
    assert_eq!(cast(true, false, wide(true)), "w = (__int128)*p;");
    assert_eq!(cast(true, true, wide(false)), "w = (unsigned __int128)*p;");
}

/// Where C's result has bits the node does not, the node's own tag says how to
/// extend the truncated value, whatever the operands are.
#[test]
fn a_narrow_signed_sum_is_truncated_as_signed() {
    let sum = bin(HirBinaryOp::Add, var("a"), var("b"), int(8, true));
    assert_eq!(
        printed(
            &[
                ("a", int(8, true)),
                ("b", int(8, false)),
                ("w", int(64, true))
            ],
            assign("w", sum)
        ),
        "w = (signed char)(a + b);"
    );
}

/// Plain `char` is unsigned on some targets, so a signed byte that is widened
/// is read through `signed char` unless the target says `char` is signed.
#[test]
fn a_signed_byte_is_widened_through_signed_char_where_char_may_be_unsigned() {
    let locals = [("c", int(8, true)), ("w", int(64, true))];
    let x86 = CTarget {
        char_signed: Some(true),
        ..CTarget::default()
    };
    assert_eq!(
        printed_with(x86, &[], &locals, assign("w", var("c"))),
        "w = c;"
    );
    let arm = CTarget {
        char_signed: Some(false),
        ..CTarget::default()
    };
    assert_eq!(
        printed_with(arm, &[], &locals, assign("w", var("c"))),
        "w = (signed char)c;"
    );
}

#[test]
fn a_logical_shift_of_a_signed_global_does_not_become_arithmetic() {
    let shift = bin(
        HirBinaryOp::Shr,
        var("g_x"),
        num(1, int(32, false)),
        int(32, false),
    );
    assert_eq!(
        printed_with(
            CTarget::default(),
            &[("g_x", int(32, true))],
            &[("w", int(32, false))],
            assign("w", shift)
        ),
        "w = (unsigned int)g_x >> 1;"
    );
}

#[test]
fn a_shift_without_a_result_width_still_reads_its_operand_by_the_operator() {
    let shift = bin(
        HirBinaryOp::Shr,
        var("v"),
        num(1, int(32, false)),
        NirType::Bool,
    );
    assert_eq!(
        printed(
            &[("v", int(32, true)), ("w", int(32, false))],
            assign("w", shift)
        ),
        "w = (unsigned int)v >> 1;"
    );
}

#[test]
fn a_narrower_unsigned_operand_is_zero_extended_before_a_wider_operation() {
    let locals = [
        ("a", int(32, true)),
        ("b", int(32, true)),
        ("z", int(64, false)),
        ("w", int(64, false)),
    ];
    let low = || bin(HirBinaryOp::And, var("a"), var("b"), int(32, false));
    let less = bin(HirBinaryOp::Lt, low(), var("z"), NirType::Bool);
    assert_eq!(
        printed(&locals, assign("w", less)),
        "w = (uint)(a & b) < z;"
    );
    let quotient = bin(HirBinaryOp::Div, low(), var("z"), int(64, false));
    assert_eq!(
        printed(&locals, assign("w", quotient)),
        "w = (uint)(a & b) / z;"
    );
}

/// The store and the load of one element have to subscript it the same way.
#[test]
fn a_store_subscripts_the_element_the_load_reads() {
    let store = HirStmt::Assign {
        origin: Default::default(),
        lhs: HirLValue::Index {
            base: Box::new(var("p")),
            index: Box::new(bin(HirBinaryOp::And, var("i"), var("m"), int(32, false))),
            elem_ty: int(32, false),
        },
        rhs: var("x"),
    };
    assert_eq!(
        printed(
            &[
                ("p", NirType::Ptr(Box::new(int(32, false)))),
                ("i", int(64, false)),
                ("m", int(64, false)),
                ("x", int(32, false)),
            ],
            store
        ),
        "p[(uint)(i & m)] = x;"
    );
}

#[test]
fn a_left_shift_keeps_the_wrap_of_a_narrower_sum() {
    let sum = bin(HirBinaryOp::Add, var("a"), var("b"), int(32, false));
    let shift = bin(
        HirBinaryOp::Shl,
        sum,
        num(4, int(32, false)),
        int(64, false),
    );
    assert_eq!(
        printed(
            &[
                ("a", int(64, false)),
                ("b", int(64, false)),
                ("w", int(64, false))
            ],
            assign("w", shift)
        ),
        "w = (unsigned long long)(uint)(a + b) << 4;"
    );
}

/// `int` and `uint` arms meet in `uint`, which loses the sign of the first one
/// when the result is wider.
#[test]
fn a_selection_widens_when_c_would_meet_in_a_narrower_type() {
    let select = HirExpr::Select {
        cond: Box::new(var("c")),
        then_expr: Box::new(var("a")),
        else_expr: Box::new(var("b")),
        ty: int(64, true),
    };
    assert_eq!(
        printed(
            &[
                ("c", int(32, false)),
                ("a", int(32, true)),
                ("b", int(32, false)),
                ("w", int(64, true))
            ],
            assign("w", select)
        ),
        "w = c ? (long long)a : b;"
    );
}

/// Both operands hold the right values, but C converts one of them to an
/// unsigned type before it compares.
#[test]
fn a_comparison_does_not_let_c_meet_in_a_type_that_changes_a_value() {
    let shift = bin(
        HirBinaryOp::Shr,
        var("v"),
        num(1, int(32, false)),
        int(32, true),
    );
    let less = bin(HirBinaryOp::SLt, shift, var("y"), NirType::Bool);
    assert_eq!(
        printed(
            &[
                ("v", int(32, true)),
                ("y", int(32, true)),
                ("w", int(32, false))
            ],
            assign("w", less)
        ),
        "w = (int)((unsigned int)v >> 1) < y;"
    );
    let quotient = bin(HirBinaryOp::Div, var("a"), var("b"), int(64, true));
    let equal = bin(HirBinaryOp::Eq, quotient, var("u"), NirType::Bool);
    assert_eq!(
        printed(
            &[
                ("a", int(32, true)),
                ("b", int(32, true)),
                ("u", int(32, false)),
                ("w", int(32, false))
            ],
            assign("w", equal)
        ),
        "w = (long long)(a / b) == u;"
    );
}

/// Conversion to `_Bool` tests every bit, so nothing above the low byte may be
/// left uncomputed.
#[test]
fn a_bool_object_reads_the_whole_value() {
    let sum = bin(HirBinaryOp::Add, var("a"), var("b"), int(64, false));
    assert_eq!(
        printed(
            &[
                ("a", int(32, false)),
                ("b", int(32, false)),
                ("w", NirType::Bool)
            ],
            assign("w", sum)
        ),
        "w = (unsigned long long)a + b;"
    );
}

#[test]
fn a_value_declared_wider_than_it_is_keeps_its_own_width() {
    let negative = bin(
        HirBinaryOp::SLt,
        var("x"),
        num(0, int(32, true)),
        NirType::Bool,
    );
    assert_eq!(
        printed_declared(
            &[
                ("x", int(32, false), Some("long long")),
                ("w", int(32, false), None)
            ],
            assign("w", negative)
        ),
        "w = (int)x < 0;"
    );
}

#[test]
fn an_elided_cast_does_not_change_how_a_narrower_declaration_extends() {
    let cast = HirExpr::Cast {
        ty: int(64, false),
        expr: Box::new(var("n")),
    };
    assert_eq!(
        printed_declared(
            &[
                ("n", int(64, false), Some("int")),
                ("w", int(64, false), None)
            ],
            assign("w", cast)
        ),
        "w = n;"
    );
}

/// A mask that cannot be negative is the same value however it is extended.
#[test]
fn a_masked_value_needs_no_cast() {
    let mask = bin(
        HirBinaryOp::And,
        var("x"),
        num(255, int(32, false)),
        int(32, false),
    );
    assert_eq!(
        printed(
            &[("x", int(32, true)), ("w", int(64, false))],
            assign("w", mask)
        ),
        "w = x & 255;"
    );
}

#[test]
fn an_operand_with_stray_high_bits_is_converted_once() {
    let locals = [("x", int(32, true)), ("w", int(32, false))];
    let byte = bin(
        HirBinaryOp::Sub,
        var("x"),
        num(97, int(8, false)),
        int(8, true),
    );
    let above = bin(HirBinaryOp::Gt, byte, num(25, int(8, false)), NirType::Bool);
    assert_eq!(
        printed(&locals, assign("w", above)),
        "w = (unsigned char)(x - 97) > 25;"
    );
    let word = bin(
        HirBinaryOp::Sub,
        var("x"),
        num(48, int(32, true)),
        int(32, true),
    );
    let below = bin(
        HirBinaryOp::Lt,
        word,
        num(10, int(32, false)),
        NirType::Bool,
    );
    assert_eq!(
        printed(
            &[("x", int(64, true)), ("w", int(32, false))],
            assign("w", below)
        ),
        "w = (unsigned int)(x - 48) < 10;"
    );
}

/// DWARF names a `char` or `short` that the body holds in a 32-bit register.
/// The object supplies the low bits and C's extension of it supplies the rest,
/// so nothing is converted until a consumer reads more than the register.
#[test]
fn a_declaration_narrower_than_the_value_is_not_reconverted() {
    let x86 = CTarget {
        char_signed: Some(true),
        long_bits: Some(64),
        pointer_bits: Some(64),
    };
    let binding = |name: &str, ty: NirType, surface: Option<&str>| NirBinding {
        name: name.into(),
        ty,
        surface_type_name: surface.map(Into::into),
        origin: Some(NirBindingOrigin::TempPreserved),
        initializer: None,
    };
    let returned = |value: HirExpr| HirStmt::Return(Some(value), Default::default());
    let equal = bin(HirBinaryOp::Eq, var("v"), var("w"), NirType::Bool);
    let locals = vec![
        binding("v", int(32, false), Some("char")),
        binding("w", int(32, false), None),
    ];
    assert_eq!(
        printed_function(x86, &[], locals, returned(equal)),
        "return v == w;"
    );
    for surface in ["unsigned char", "unsigned short"] {
        let half = bin(
            HirBinaryOp::Sar,
            var("v"),
            num(1, int(32, false)),
            int(32, true),
        );
        let locals = vec![binding("v", int(32, true), Some(surface))];
        assert_eq!(
            printed_function(x86, &[], locals, returned(half)),
            "return v >> 1;",
            "{surface}"
        );
    }
    // Past the register the recovered signedness decides: the body holds 32
    // unsigned bits, and `char` alone would extend its sign to all 64.
    let locals = vec![
        binding("v", int(32, false), Some("char")),
        binding("w", int(64, false), None),
    ];
    assert_eq!(
        printed_function(x86, &[], locals, assign("w", var("v"))),
        "w = (uint)v;"
    );
}

fn returned(value: HirExpr) -> HirStmt {
    HirStmt::Return(Some(value), Default::default())
}

/// DWARF may declare a wider return than the body recovered. The HIR converts
/// to its own return type, so the value is computed at that width and then
/// extended by the declaration.
#[test]
fn a_return_declared_wider_than_the_body_computes_at_the_body_width() {
    let binding = |name: &str| NirBinding {
        name: name.into(),
        ty: int(32, false),
        surface_type_name: None,
        origin: Some(NirBindingOrigin::TempPreserved),
        initializer: None,
    };
    let function = HirFunction {
        name: "f".into(),
        return_type: int(32, true),
        surface_return_type_name: Some("unsigned long long".into()),
        locals: vec![binding("a"), binding("b")],
        body: vec![returned(bin(
            HirBinaryOp::Add,
            var("a"),
            var("b"),
            int(64, true),
        ))],
        ..HirFunction::default()
    };
    let mut ctx = PrintCtx::build(&function);
    ctx.profile = PrintProfile::Hir;
    let text = print_hir_function_impl(&function, ctx);
    assert!(text.contains("return a + b;"), "{text}");
}

#[test]
fn a_recovered_return_type_does_not_cut_wider_operands() {
    // Return type recovery said `uint`, the declaration says 64 bits, and the
    // operands are 64 bits wide: nothing truncates the sum.
    let text = |operand: HirExpr| {
        let binding = |name: &str| NirBinding {
            name: name.into(),
            ty: int(64, false),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::TempPreserved),
            initializer: None,
        };
        let function = HirFunction {
            name: "f".into(),
            return_type: int(32, false),
            surface_return_type_name: Some("unsigned long long".into()),
            locals: vec![binding("a"), binding("b")],
            body: vec![returned(bin(
                HirBinaryOp::Add,
                operand,
                var("b"),
                int(64, false),
            ))],
            ..HirFunction::default()
        };
        let mut ctx = PrintCtx::build(&function);
        ctx.profile = PrintProfile::Hir;
        print_hir_function_impl(&function, ctx)
    };
    let sum = text(var("a"));
    assert!(sum.contains("return a + b;"), "{sum}");
    // A constant or a load that needs 64 bits counts the same way.
    let constant = text(num(1 << 40, int(64, false)));
    assert!(!constant.contains("(uint)"), "{constant}");
}

/// `uchar + uchar` takes nine bits. Return type recovery said `uchar`, the
/// declaration says 64, and C cannot compute in 8 bits, so nothing is cut.
#[test]
fn a_recovered_return_type_narrower_than_int_cuts_nothing() {
    let binding = |name: &str| NirBinding {
        name: name.into(),
        ty: int(8, false),
        surface_type_name: None,
        origin: Some(NirBindingOrigin::TempPreserved),
        initializer: None,
    };
    let function = HirFunction {
        name: "f".into(),
        return_type: int(8, false),
        surface_return_type_name: Some("unsigned long long".into()),
        locals: vec![binding("a"), binding("b")],
        body: vec![returned(bin(
            HirBinaryOp::Add,
            var("a"),
            var("b"),
            int(32, true),
        ))],
        ..HirFunction::default()
    };
    let mut ctx = PrintCtx::build(&function);
    ctx.profile = PrintProfile::Hir;
    let text = print_hir_function_impl(&function, ctx);
    assert!(text.contains("return a + b;"), "{text}");
}

/// The HIR extends a value by its node's own signedness, whatever its operands
/// are declared as.
#[test]
fn a_signed_node_over_unsigned_operands_is_sign_extended() {
    let locals = [("v", int(32, false)), ("w", int(64, false))];
    // A logical shift by one or more clears the top bit; by zero it does not.
    for (op, by, expected) in [
        (HirBinaryOp::Add, 1, "w = (unsigned long long)(int)(v + 1);"),
        (
            HirBinaryOp::Shl,
            1,
            "w = (unsigned long long)(int)(v << 1);",
        ),
        (
            HirBinaryOp::Shr,
            0,
            "w = (unsigned long long)(int)(v >> 0);",
        ),
    ] {
        let node = bin(op, var("v"), num(by, int(32, false)), int(32, true));
        let cast = HirExpr::Cast {
            ty: int(64, false),
            expr: Box::new(node),
        };
        assert_eq!(printed(&locals, assign("w", cast)), expected);
    }
    let difference = bin(HirBinaryOp::Sub, var("v"), var("w"), int(32, true));
    let equal = bin(
        HirBinaryOp::Eq,
        difference,
        num(-1, int(64, true)),
        NirType::Bool,
    );
    assert_eq!(
        printed(
            &[("v", int(32, false)), ("w", int(32, false))],
            returned(equal)
        ),
        "return (int)(v - w) == -1;"
    );
}

#[test]
fn a_flag_takes_part_at_its_node_width() {
    let flag = bin(
        HirBinaryOp::Gt,
        num(1, NirType::Bool),
        num(0, NirType::Bool),
        int(64, false),
    );
    let remainder = bin(
        HirBinaryOp::Mod,
        flag,
        num(4_294_967_295, int(32, false)),
        int(64, true),
    );
    assert_eq!(
        printed(&[], returned(remainder)),
        "return (1 > 0) % 4294967295;"
    );
}

#[test]
fn a_right_shift_of_a_wider_operand_runs_at_the_operand_width() {
    let shift = bin(
        HirBinaryOp::Shr,
        num(0x7fff_ffff, int(64, true)),
        num(40, int(32, false)),
        int(8, false),
    );
    let text = printed(&[], returned(shift));
    assert!(text.contains("long)2147483647 >> 40"), "{text}");
}

/// C has no `int64_t` literal for the most negative value: the digits alone
/// are unsigned.
#[test]
fn the_minimum_signed_literal_stays_signed() {
    let less = bin(
        HirBinaryOp::SLt,
        var("v"),
        num(i64::MIN, int(64, true)),
        NirType::Bool,
    );
    assert_eq!(
        printed(&[("v", int(64, true))], returned(less)),
        "return v < (-9223372036854775807LL - 1);"
    );
}

/// An x86-64 `sub eax, ..` zero-extends, and the builder leaves a signed tag
/// on the node with no cast around it. Stored into the 64-bit register
/// variable, the value keeps the extension C gives its unsigned operands.
#[test]
fn an_implicit_widening_keeps_the_extension_of_the_operands() {
    let difference = bin(HirBinaryOp::Sub, var("v"), var("x"), int(32, true));
    assert_eq!(
        printed(
            &[
                ("v", int(32, false)),
                ("x", int(32, false)),
                ("w", int(64, true))
            ],
            assign("w", difference)
        ),
        "w = v - x;"
    );
}

/// `~` of a signed operand is extended by C exactly as the IR extends it, so
/// a mask wider than its literal needs no cast.
#[test]
fn a_complemented_literal_needs_no_wide_type() {
    let mask = HirExpr::Unary {
        op: HirUnaryOp::BitNot,
        expr: Box::new(num(4_294_967_295, int(128, false))),
        ty: int(128, false),
    };
    let kept = bin(HirBinaryOp::And, var("v"), mask, int(128, false));
    assert_eq!(
        printed(
            &[("v", int(128, false)), ("w", int(128, false))],
            assign("w", kept)
        ),
        "w = v & ~4294967295;"
    );
}

/// A variable keeps its cast: an argument of an unprototyped call would be
/// passed at the narrower type.
#[test]
fn a_complemented_variable_is_computed_at_the_node_width() {
    let mask = HirExpr::Unary {
        op: HirUnaryOp::BitNot,
        expr: Box::new(var("v")),
        ty: int(64, true),
    };
    assert_eq!(
        printed(
            &[("v", int(32, true)), ("w", int(64, true))],
            assign("w", mask)
        ),
        "w = ~(long long)v;"
    );
}

fn float32() -> NirType {
    NirType::Float { bits: 32 }
}

fn to_float(expr: HirExpr) -> HirExpr {
    HirExpr::Cast {
        ty: float32(),
        expr: Box::new(expr),
    }
}

/// The builder converts to floating point from a signed operand, so an
/// unsigned tag on the node below the conversion is only the default.
#[test]
fn a_conversion_to_float_does_not_add_an_unsigned_reading() {
    let negated = HirExpr::Unary {
        op: HirUnaryOp::Neg,
        expr: Box::new(var("v")),
        ty: int(32, false),
    };
    assert_eq!(
        printed(
            &[("v", int(32, true)), ("w", float32())],
            assign("w", to_float(negated))
        ),
        "w = (float)-v;"
    );
}

/// A signed tag still decides how the converted value is read.
#[test]
fn a_conversion_to_float_reads_a_signed_node_as_signed() {
    let sum = bin(HirBinaryOp::Add, var("v"), var("v"), int(32, true));
    assert_eq!(
        printed(
            &[("v", int(32, false)), ("w", float32())],
            assign("w", to_float(sum))
        ),
        "w = (float)(int)(v + v);"
    );
}

fn select(cond: HirExpr, then_expr: HirExpr, else_expr: HirExpr, ty: NirType) -> HirExpr {
    HirExpr::Select {
        cond: Box::new(cond),
        then_expr: Box::new(then_expr),
        else_expr: Box::new(else_expr),
        ty,
    }
}

/// `v < v2 ? v : v2` of two `uint`s under a signed tag.
fn signed_minimum() -> HirExpr {
    let less = bin(HirBinaryOp::Lt, var("v"), var("v2"), NirType::Bool);
    select(less, var("v"), var("v2"), int(32, true))
}

/// The builder leaves a signed tag on arms it dropped a zero extension of, as
/// it does on arithmetic.
#[test]
fn an_implicit_widening_keeps_the_extension_of_the_arms() {
    let sum = bin(
        HirBinaryOp::Add,
        signed_minimum(),
        num(1, int(32, false)),
        int(32, true),
    );
    assert_eq!(
        printed(
            &[
                ("v", int(32, false)),
                ("v2", int(32, false)),
                ("w", int(64, false))
            ],
            assign("w", sum)
        ),
        "w = (v < v2 ? v : v2) + 1;"
    );
}

#[test]
fn a_cast_of_a_signed_selection_sign_extends_it() {
    let cast = HirExpr::Cast {
        ty: int(64, true),
        expr: Box::new(signed_minimum()),
    };
    assert_eq!(
        printed(
            &[
                ("v", int(32, false)),
                ("v2", int(32, false)),
                ("w", int(64, true))
            ],
            assign("w", cast)
        ),
        "w = (long long)(int)(v < v2 ? v : v2);"
    );
}

/// C computes a 32-bit sum with a 64-bit term in 64 bits. Without a signed
/// operand, the widened result is cut as a 32-bit register write cuts it.
#[test]
fn an_implicit_widening_of_a_wide_computation_zero_extends() {
    let tripled = bin(
        HirBinaryOp::Mul,
        var("v"),
        num(3, int(32, true)),
        int(64, true),
    );
    let sum = bin(HirBinaryOp::Add, tripled, var("v2"), int(32, true));
    assert_eq!(
        printed(
            &[
                ("v", int(32, false)),
                ("v2", int(32, false)),
                ("w", int(64, false))
            ],
            assign("w", sum)
        ),
        "w = (uint)((long long)v * 3 + v2);"
    );
}

#[test]
fn a_reinterpretation_c_already_made_prints_no_cast() {
    // `(int)` over an unsigned-tagged sum: C converts it only when the sum is
    // unsigned there too.
    let reinterpreted = |lhs| HirExpr::Cast {
        ty: int(32, true),
        expr: Box::new(bin(HirBinaryOp::Add, lhs, var("b"), int(32, false))),
    };
    let locals = [
        ("v", int(64, true)),
        ("a", int(32, true)),
        ("b", int(32, true)),
    ];
    assert_eq!(
        printed(&locals, assign("v", reinterpreted(var("a")))),
        "v = a + b;"
    );
    let unsigned = HirExpr::Cast {
        ty: int(32, false),
        expr: Box::new(var("a")),
    };
    assert_eq!(
        printed(&locals, assign("v", reinterpreted(unsigned))),
        "v = (int)((uint)a + b);"
    );
}

fn ptr(pointee: NirType) -> NirType {
    NirType::Ptr(Box::new(pointee))
}

fn int_ptr() -> NirType {
    ptr(int(32, true))
}

fn load(address: HirExpr, ty: NirType) -> HirExpr {
    HirExpr::Load {
        ptr: Box::new(address),
        ty,
    }
}

fn index(base: HirExpr, subscript: HirExpr, elem_ty: NirType) -> HirExpr {
    HirExpr::Index {
        base: Box::new(base),
        index: Box::new(subscript),
        elem_ty,
    }
}

fn cast(ty: NirType, expr: HirExpr) -> HirExpr {
    HirExpr::Cast {
        ty,
        expr: Box::new(expr),
    }
}

/// An integer node counts bytes, where C counts elements of the type the
/// pointer is declared with.
#[test]
fn an_integer_sum_with_a_pointer_is_computed_in_bytes() {
    let locals = [("p", int_ptr()), ("n", int(64, false)), ("w", int_ptr())];
    let sum = |op, lhs: &str, rhs: &str, ty| assign("w", bin(op, var(lhs), var(rhs), ty));
    assert_eq!(
        printed(&locals, sum(HirBinaryOp::Add, "p", "n", int(64, false))),
        "w = (int *)((uint8_t *)p + n);"
    );
    assert_eq!(
        printed(&locals, sum(HirBinaryOp::Add, "n", "p", int(64, false))),
        "w = (int *)(n + (uint8_t *)p);"
    );
    assert_eq!(
        printed(&locals, sum(HirBinaryOp::Sub, "p", "n", int(64, false))),
        "w = (int *)((uint8_t *)p - n);"
    );
    // A load names its own pointer type: the address is converted once.
    let stepped = bin(HirBinaryOp::Add, var("p"), var("n"), int(64, false));
    let locals = [
        ("p", int_ptr()),
        ("n", int(64, false)),
        ("u", int(64, true)),
    ];
    assert_eq!(
        printed(&locals, assign("u", load(stepped, int(64, true)))),
        "u = *(long long *)((uint8_t *)p + n);"
    );
}

/// Negative control: a pointer node counts elements, and a byte pointer steps
/// by one byte either way, so C's own arithmetic stays.
#[test]
fn element_and_byte_pointer_sums_keep_the_c_arithmetic() {
    let locals = [("p", int_ptr()), ("n", int(64, false)), ("w", int_ptr())];
    assert_eq!(
        printed(
            &locals,
            assign("w", bin(HirBinaryOp::Add, var("p"), var("n"), int_ptr()))
        ),
        "w = p + n;"
    );
    for pointee in [int(8, true), int(8, false), NirType::Unknown] {
        let locals = [
            ("p", ptr(pointee.clone())),
            ("n", int(64, false)),
            ("w", ptr(pointee.clone())),
        ];
        assert_eq!(
            printed(
                &locals,
                assign(
                    "w",
                    bin(HirBinaryOp::Add, var("p"), var("n"), int(64, false))
                )
            ),
            "w = p + n;",
            "{pointee:?}"
        );
    }
}

/// A pointer node whose pointee is one byte or unknown counts bytes: it was
/// typed while its pointer still was a byte pointer, and a later pass may
/// declare the variable `int *`.
#[test]
fn a_byte_pointer_node_over_a_wider_pointer_is_computed_in_bytes() {
    for pointee in [int(8, true), int(8, false), NirType::Unknown] {
        let locals = [
            ("p", int_ptr()),
            ("n", int(64, false)),
            ("u", int(64, false)),
            ("w", int_ptr()),
        ];
        let step = |op, lhs: &str, rhs: &str| bin(op, var(lhs), var(rhs), ptr(pointee.clone()));
        assert_eq!(
            printed(&locals, assign("w", step(HirBinaryOp::Add, "p", "n"))),
            "w = (int *)((uint8_t *)p + n);",
            "{pointee:?}"
        );
        assert_eq!(
            printed(&locals, assign("w", step(HirBinaryOp::Add, "n", "p"))),
            "w = (int *)(n + (uint8_t *)p);",
            "{pointee:?}"
        );
        assert_eq!(
            printed(&locals, assign("w", step(HirBinaryOp::Sub, "p", "n"))),
            "w = (int *)((uint8_t *)p - n);",
            "{pointee:?}"
        );
        // A bit operator reads the address as an integer: the step inside the
        // parentheses still counts bytes.
        let masked = bin(
            HirBinaryOp::And,
            step(HirBinaryOp::Add, "p", "n"),
            num(-8, int(64, false)),
            int(64, false),
        );
        let text = printed(&locals, assign("u", masked));
        assert!(text.contains("(uint8_t *)p + n"), "{pointee:?}: {text}");
    }
}

#[test]
fn a_chain_of_integer_sums_converts_back_once() {
    let locals = [
        ("p", int_ptr()),
        ("n", int(64, false)),
        ("m", int(64, false)),
        ("w", int_ptr()),
    ];
    let sum = bin(HirBinaryOp::Add, var("p"), var("n"), int(64, false));
    let chain = bin(HirBinaryOp::Sub, sum, var("m"), int(64, false));
    assert_eq!(
        printed(&locals, assign("w", chain)),
        "w = (int *)((uint8_t *)p + n - m);"
    );
}

/// `*pp` and `pp[i]` of a `T **` read a `T *`, whatever integer type the load
/// has.
#[test]
fn a_pointer_read_through_a_double_pointer_is_a_pointer() {
    let locals = [
        ("pp", ptr(int_ptr())),
        ("n", int(64, false)),
        ("c", int(32, false)),
        ("w", int_ptr()),
        ("u", int(64, false)),
    ];
    let deref = || load(var("pp"), int(64, false));
    let element = |i| index(var("pp"), i, int(64, false));
    let add = |lhs| bin(HirBinaryOp::Add, lhs, var("n"), int(64, false));
    assert_eq!(
        printed(&locals, assign("w", add(deref()))),
        "w = (int *)((uint8_t *)*pp + n);"
    );
    assert_eq!(
        printed(&locals, assign("w", add(element(var("n"))))),
        "w = (int *)((uint8_t *)pp[n] + n);"
    );
    // C refuses a pointer as an operand of `&` altogether.
    let masked = bin(HirBinaryOp::And, deref(), var("n"), int(64, false));
    assert_eq!(
        printed(&locals, assign("u", masked)),
        "u = (unsigned long long)*pp & n;"
    );
    let chosen = select(
        var("c"),
        element(num(1, int(32, false))),
        deref(),
        int(64, false),
    );
    assert_eq!(
        printed(&locals, assign("w", add(chosen))),
        "w = (int *)((uint8_t *)(c ? pp[1] : *pp) + n);"
    );
    // A subscript has to be an integer.
    let subscripted = index(var("w"), element(var("n")), int(32, true));
    assert_eq!(
        printed(&locals, assign("u", subscripted)),
        "u = w[(unsigned long long)pp[n]];"
    );
}

#[test]
fn a_pointer_difference_is_the_byte_difference() {
    let difference = || bin(HirBinaryOp::Sub, var("p"), var("q"), int(64, false));
    // Received by an integer, it stays one.
    let locals = [("p", int_ptr()), ("q", int_ptr()), ("w", int(64, true))];
    assert_eq!(
        printed(&locals, assign("w", difference())),
        "w = (uint8_t *)p - (uint8_t *)q;"
    );
    assert_eq!(
        printed(&locals, assign("w", cast(int(64, true), difference()))),
        "w = (long long)((uint8_t *)(p) - (uint8_t *)(q));"
    );
    let doubled = bin(
        HirBinaryOp::Mul,
        difference(),
        num(2, int(64, false)),
        int(64, false),
    );
    assert_eq!(
        printed(&locals, assign("w", doubled)),
        "w = (unsigned long long)((uint8_t *)p - (uint8_t *)q) * 2;"
    );
    // Elsewhere it keeps the pointer type the text had.
    let locals = [("p", int_ptr()), ("q", int_ptr()), ("w", int_ptr())];
    assert_eq!(
        printed(&locals, assign("w", difference())),
        "w = (int *)((uint8_t *)p - (uint8_t *)q);"
    );
}

/// An integer object takes the address, where C refuses to convert the pointer
/// a byte result is otherwise converted back to.
#[test]
fn an_integer_object_takes_the_address_of_a_byte_result() {
    let locals = [
        ("p", int_ptr()),
        ("pp", ptr(int_ptr())),
        ("n", int(64, false)),
        ("w", int(64, false)),
    ];
    let sum = |lhs| bin(HirBinaryOp::Add, lhs, var("n"), int(64, false));
    assert_eq!(
        printed(&locals, assign("w", sum(var("p")))),
        "w = (unsigned long long)((uint8_t *)p + n);"
    );
    assert_eq!(
        printed(&locals, assign("w", sum(load(var("pp"), int(64, false))))),
        "w = (unsigned long long)((uint8_t *)*pp + n);"
    );
    let returned = HirStmt::Return(Some(sum(var("p"))), Default::default());
    assert_eq!(
        printed(&locals, returned),
        "return (unsigned long long)((uint8_t *)p + n);"
    );
    // A store keeps the pointer: its integer type does not say what the target
    // is declared as.
    let store = HirStmt::Assign {
        origin: Default::default(),
        lhs: HirLValue::Deref {
            ptr: Box::new(var("pp")),
            ty: int(64, false),
        },
        rhs: sum(var("p")),
    };
    assert_eq!(printed(&locals, store), "*pp = (int *)((uint8_t *)p + n);");
    // A store that casts its address does name the target's type.
    let cast_store = HirStmt::Assign {
        origin: Default::default(),
        lhs: HirLValue::Deref {
            ptr: Box::new(bin(
                HirBinaryOp::Add,
                var("n"),
                num(8, int(64, false)),
                int(64, false),
            )),
            ty: int(64, true),
        },
        rhs: sum(var("p")),
    };
    assert_eq!(
        printed(&locals, cast_store),
        "*(long long *)(n + 8) = (unsigned long long)((uint8_t *)p + n);"
    );
}

/// C leaves it to the compiler how a pointer widens past its own size, so the
/// node's sign has to say: clang zero-extends a negative byte result.
#[test]
fn a_byte_result_widens_with_the_sign_of_its_node() {
    let locals = [
        ("p", int_ptr()),
        ("n", int(64, false)),
        ("w", int(64, true)),
    ];
    for (signed, text) in [
        (true, "w = (__int128)(long long)((uint8_t *)p - n);"),
        (
            false,
            "w = (__int128)(unsigned long long)((uint8_t *)p - n);",
        ),
    ] {
        let difference = bin(HirBinaryOp::Sub, var("p"), var("n"), int(64, signed));
        assert_eq!(
            printed(&locals, assign("w", cast(int(128, true), difference))),
            text
        );
    }
}

/// C subtracts only pointers to the same type, so both sides are cast.
#[test]
fn a_difference_with_a_byte_pointer_casts_both_sides() {
    let difference = bin(HirBinaryOp::Sub, var("p"), var("c"), int(64, false));
    let locals = [
        ("p", int_ptr()),
        ("c", ptr(int(8, true))),
        ("w", int(64, true)),
    ];
    assert_eq!(
        printed(&locals, assign("w", difference)),
        "w = (uint8_t *)p - (uint8_t *)c;"
    );
}

/// `&x` is stepped by bytes when the other side turns out to be a pointer too.
#[test]
fn an_address_added_to_a_loaded_pointer_is_a_byte_sum() {
    let sum = bin(
        HirBinaryOp::Add,
        HirExpr::AddressOfLocal("x".into()),
        load(var("pp"), int(64, false)),
        int(64, false),
    );
    let locals = [
        ("x", int(32, true)),
        ("pp", ptr(int_ptr())),
        ("w", int_ptr()),
    ];
    assert_eq!(
        printed(&locals, assign("w", sum)),
        "w = (uint8_t *)&x + (unsigned long long)*pp;"
    );
}

#[test]
fn a_signed_operator_reads_a_pointer_as_a_signed_integer() {
    let zero = || num(0, int(64, true));
    let locals = [("p", int_ptr()), ("w", int(64, true))];
    let less = bin(HirBinaryOp::SLt, var("p"), zero(), NirType::Bool);
    assert_eq!(printed(&locals, assign("w", less)), "w = (long long)p < 0;");
    for (op, text) in [
        (HirBinaryOp::Sar, "w = (long long)p >> 4;"),
        (HirBinaryOp::Div, "w = (long long)p / 4;"),
        (HirBinaryOp::Mod, "w = (long long)p % 4;"),
        (HirBinaryOp::Shr, "w = (unsigned long long)p >> 4;"),
    ] {
        let value = bin(op, var("p"), num(4, int(64, true)), int(64, true));
        assert_eq!(printed(&locals, assign("w", value)), text, "{op:?}");
    }
    // A debug name alone makes the object a pointer.
    let less = bin(HirBinaryOp::SLt, var("p"), zero(), NirType::Bool);
    assert_eq!(
        printed_declared(
            &[
                ("p", int(64, false), Some("int *")),
                ("w", int(64, true), None)
            ],
            assign("w", less)
        ),
        "w = (long long)p < 0;"
    );
    let x86 = CTarget {
        char_signed: Some(true),
        long_bits: Some(32),
        pointer_bits: Some(32),
    };
    let less = bin(
        HirBinaryOp::SLt,
        var("p"),
        num(0, int(32, true)),
        NirType::Bool,
    );
    assert_eq!(
        printed_with(
            x86,
            &[],
            &[("p", int_ptr()), ("w", int(32, true))],
            assign("w", less)
        ),
        "w = (int)(unsigned long long)p < 0;"
    );
}

/// Debug information declares the pointer; the tree still holds integers.
#[test]
fn a_debug_pointer_declaration_is_stepped_in_bytes() {
    let inner = bin(
        HirBinaryOp::Add,
        num(16, int(64, false)),
        var("p"),
        int(64, false),
    );
    let sum = bin(HirBinaryOp::Add, inner, var("n"), int(64, false));
    assert_eq!(
        printed_declared(
            &[
                ("p", int(64, false), Some("int *")),
                ("n", int(64, false), None)
            ],
            returned(sum)
        ),
        "return (unsigned long long)(16 + (uint8_t *)p + n);"
    );
    let negated = HirExpr::Unary {
        op: HirUnaryOp::Neg,
        expr: Box::new(var("p")),
        ty: int(64, false),
    };
    assert_eq!(
        printed_declared(
            &[
                ("p", int(64, false), Some("int *")),
                ("w", int(64, false), None)
            ],
            assign("w", negated)
        ),
        "w = -(unsigned long long)p;"
    );
}

/// The address of an object is stepped by bytes already.
#[test]
fn an_address_of_an_object_keeps_its_spelling() {
    let locals = [
        ("x", int(32, true)),
        ("n", int(64, false)),
        ("w", int_ptr()),
    ];
    for (address, text) in [
        (HirExpr::AddressOfLocal("x".into()), "(uint8_t *)&x"),
        (HirExpr::AddressOfGlobal("g".into()), "(uint8_t *)&g"),
    ] {
        let sum = bin(HirBinaryOp::Add, address, var("n"), int(64, false));
        let chain = bin(HirBinaryOp::Add, sum, var("n"), int(64, false));
        assert_eq!(
            printed(&locals, assign("w", chain)),
            format!("w = (int *)({text} + n + n);")
        );
    }
}

#[test]
fn other_pointer_spellings_are_stepped_in_bytes() {
    let add = |lhs| bin(HirBinaryOp::Add, lhs, var("n"), int(64, false));
    let locals = [("n", int(64, false)), ("w", int_ptr())];
    let call = HirExpr::Call {
        origin: None,
        target: "g".into(),
        args: vec![],
        ty: int_ptr(),
    };
    assert_eq!(
        printed(&locals, assign("w", add(call))),
        "w = (int *)((uint8_t *)g() + n);"
    );
    let casted = cast(int_ptr(), var("n"));
    assert_eq!(
        printed(&locals, assign("w", add(casted))),
        "w = (int *)((uint8_t *)(int *)n + n);"
    );
    let wide = HirExpr::AddressOfGlobal("u\"ab\"".into());
    assert_eq!(
        printed(&locals, assign("w", add(wide))),
        "w = (const ushort *)((uint8_t *)u\"ab\" + n);"
    );
    assert_eq!(
        printed_with(
            CTarget::default(),
            &[("g", int_ptr())],
            &locals,
            assign("w", add(var("g")))
        ),
        "w = (int *)((uint8_t *)g + n);"
    );
    assert_eq!(
        printed_declared(
            &[
                ("a", int(32, true), Some("int [4]")),
                ("n", int(64, false), None),
                ("w", int_ptr(), None)
            ],
            assign("w", add(var("a")))
        ),
        "w = (int *)((uint8_t *)a + n);"
    );
}

/// `v += n` on a pointer counts elements, so it cannot stand for a byte step.
#[test]
fn a_byte_step_of_a_pointer_is_not_printed_as_a_compound_assignment() {
    let step = |by: HirExpr, ty| assign("v", bin(HirBinaryOp::Add, var("v"), by, ty));
    let locals = [("v", int_ptr()), ("n", int(64, false))];
    assert_eq!(
        printed(&locals, step(var("n"), int(64, false))),
        "v = (int *)((uint8_t *)v + n);"
    );
    assert_eq!(
        printed(&locals, step(num(1, int(64, false)), int(64, false))),
        "v = (int *)((uint8_t *)v + 1);"
    );
    assert_eq!(printed(&locals, step(var("n"), int_ptr())), "v += n;");
    assert_eq!(
        printed(
            &[("v", ptr(int(8, true))), ("n", int(64, false))],
            step(var("n"), int(64, false))
        ),
        "v += n;"
    );
    let shifted = bin(
        HirBinaryOp::Sar,
        var("v"),
        num(4, int(32, false)),
        int(64, true),
    );
    assert_eq!(
        printed(&locals, assign("v", shifted)),
        "v = (int *)((long long)v >> 4);"
    );
}

#[test]
fn a_declaration_initializer_steps_in_bytes() {
    let binding = |name: &str, ty: NirType, initializer| NirBinding {
        name: name.into(),
        ty,
        surface_type_name: None,
        origin: Some(NirBindingOrigin::TempPreserved),
        initializer,
    };
    let function = HirFunction {
        name: "f".into(),
        return_type: int(32, false),
        locals: vec![
            binding("p", int_ptr(), None),
            binding(
                "w",
                int_ptr(),
                Some(bin(
                    HirBinaryOp::Add,
                    var("p"),
                    num(8, int(64, false)),
                    int(64, false),
                )),
            ),
        ],
        ..HirFunction::default()
    };
    let mut ctx = PrintCtx::build(&function);
    ctx.profile = PrintProfile::Hir;
    let text = print_hir_function_impl(&function, ctx);
    assert!(
        text.contains("int * w = (int *)((uint8_t *)p + 8);"),
        "{text}"
    );
}

/// The printer without declarations knows the pointers the nodes spell.
#[test]
fn the_context_free_printer_steps_in_bytes_and_reads_signs() {
    let pointer = || cast(int_ptr(), var("x"));
    let sum = bin(HirBinaryOp::Add, pointer(), var("n"), int(64, false));
    assert_eq!(print_expr(&sum), "(int *)((uint8_t *)(int *)x + n)");
    let zero = num(0, int(64, true));
    let less = bin(HirBinaryOp::SLt, pointer(), zero, NirType::Bool);
    assert_eq!(print_expr(&less), "(long long)(int *)x < 0");
    let shift = bin(
        HirBinaryOp::Sar,
        pointer(),
        num(4, int(32, false)),
        int(64, true),
    );
    assert_eq!(print_expr(&shift), "(long long)(int *)x >> 4");
    // A second pointer is an integer too, or C refuses the byte sum.
    let call = HirExpr::Call {
        origin: None,
        target: "g".into(),
        args: vec![],
        ty: int_ptr(),
    };
    let difference = bin(HirBinaryOp::Sub, pointer(), call, int(64, false));
    assert_eq!(
        print_expr(&difference),
        "(int *)((uint8_t *)(int *)x - (unsigned long long)g())"
    );
}

/// C computes an integer minus a pointer unsigned once the pointer is an
/// integer, so a signed operator above the difference still has to cast it.
/// `pp[n]` is a pointer only by the declaration of `pp`.
#[test]
fn an_integer_minus_a_pointer_is_unsigned_to_the_operators_above_it() {
    let locals = [
        ("a", int(64, true)),
        ("p", int_ptr()),
        ("pp", ptr(int_ptr())),
        ("n", int(64, false)),
        ("w", int(64, true)),
    ];
    let element = || index(var("pp"), var("n"), int(64, false));
    for (pointer, spelled) in [(element(), "pp[n]"), (var("p"), "p")] {
        let difference = || bin(HirBinaryOp::Sub, var("a"), pointer.clone(), int(64, true));
        let text = format!("a - (unsigned long long){spelled}");
        assert_eq!(
            printed(&locals, assign("w", difference())),
            format!("w = {text};")
        );
        for (op, expected) in [
            (HirBinaryOp::Sar, format!("w = (long long)({text}) >> 7;")),
            (HirBinaryOp::Div, format!("w = (long long)({text}) / 7;")),
            (HirBinaryOp::Mod, format!("w = (long long)({text}) % 7;")),
        ] {
            let value = bin(op, difference(), num(7, int(64, true)), int(64, true));
            assert_eq!(printed(&locals, assign("w", value)), expected, "{op:?}");
        }
        let less = bin(
            HirBinaryOp::SLt,
            difference(),
            num(0, int(64, true)),
            NirType::Bool,
        );
        assert_eq!(
            printed(&locals, assign("w", less)),
            format!("w = (long long)({text}) < 0;")
        );
        assert_eq!(
            printed(&locals, assign("w", cast(int(128, true), difference()))),
            format!("w = (__int128)(long long)({text});")
        );
    }
}

/// On a 32-bit target the pointer is still spelled as a 64-bit integer, so the
/// difference is cut back to the node's width before it is shifted.
#[test]
fn an_integer_minus_a_pointer_wraps_at_the_width_of_a_32_bit_node() {
    let x86 = CTarget {
        char_signed: Some(true),
        long_bits: Some(32),
        pointer_bits: Some(32),
    };
    let locals = [("v", int(32, true)), ("p", int_ptr()), ("w", int(32, true))];
    let difference = bin(HirBinaryOp::Sub, var("v"), var("p"), int(32, true));
    let shifted = bin(
        HirBinaryOp::Sar,
        difference,
        num(4, int(32, false)),
        int(32, true),
    );
    assert_eq!(
        printed_with(x86, &[], &locals, assign("w", shifted)),
        "w = (int)(v - (unsigned long long)p) >> 4;"
    );
}

/// A node narrower than a pointer holds only its own low bits, though C
/// computes it as a full pointer.
#[test]
fn a_narrow_node_over_a_pointer_is_cut_to_its_width() {
    let locals = [
        ("c", ptr(int(8, true))),
        ("s", int(32, true)),
        ("pp", ptr(int_ptr())),
        ("w", int(64, false)),
    ];
    let sum = || bin(HirBinaryOp::Add, var("c"), var("s"), int(32, true));
    let zero = || num(0, int(32, true));
    for (op, rhs, node, expected) in [
        (
            HirBinaryOp::Shr,
            num(4, int(32, false)),
            int(32, false),
            "w = (unsigned int)(unsigned long long)(c + s) >> 4;",
        ),
        (
            HirBinaryOp::Sar,
            num(31, int(32, false)),
            int(32, true),
            "w = (int)(long long)(c + s) >> 31;",
        ),
        (
            HirBinaryOp::Div,
            num(4, int(32, true)),
            int(32, true),
            "w = (int)(long long)(c + s) / 4;",
        ),
        (
            HirBinaryOp::SLt,
            zero(),
            NirType::Bool,
            "w = (int)(long long)(c + s) < 0;",
        ),
    ] {
        let value = bin(op, sum(), rhs, node);
        assert_eq!(printed(&locals, assign("w", value)), expected, "{op:?}");
    }
    // The same over a pointer that is stepped through `uint8_t *`.
    let loaded = load(var("pp"), int(64, false));
    let stepped = bin(HirBinaryOp::Add, loaded, var("s"), int(32, true));
    let less = bin(HirBinaryOp::SLt, stepped, zero(), NirType::Bool);
    assert_eq!(
        printed(&locals, assign("w", less)),
        "w = (int)(long long)((uint8_t *)*pp + s) < 0;"
    );
}

/// The same where `+` or `-` reads the narrow node's pointer as its integer
/// side.
#[test]
fn a_narrow_node_is_cut_where_it_is_the_integer_side_of_a_sum() {
    let locals = [
        ("c", ptr(int(8, true))),
        ("s", int(32, true)),
        ("p", int_ptr()),
        ("a", int(64, false)),
        ("u", int(64, false)),
        ("w", int_ptr()),
    ];
    let narrow = || bin(HirBinaryOp::Add, var("c"), var("s"), int(32, false));
    let sum = bin(HirBinaryOp::Add, var("p"), narrow(), int(64, false));
    assert_eq!(
        printed(&locals, assign("w", sum)),
        "w = (int *)((uint8_t *)p + (uint)(unsigned long long)(c + s));"
    );
    let difference = bin(HirBinaryOp::Sub, var("a"), narrow(), int(64, false));
    assert_eq!(
        printed(&locals, assign("u", difference)),
        "u = a - (uint)(unsigned long long)(c + s);"
    );
    // A byte pointer keeps C's own sum, with the integer side cut the same way.
    let locals = [
        ("c", ptr(int(8, true))),
        ("s", int(32, true)),
        ("v", ptr(int(8, true))),
        ("b", ptr(int(8, true))),
    ];
    let sum = bin(HirBinaryOp::Add, var("b"), narrow(), int(64, false));
    assert_eq!(
        printed(&locals, assign("v", sum)),
        "v = b + (uint)(unsigned long long)(c + s);"
    );
}

/// `.` and `->` bind tighter than the cast a byte result is converted back
/// with.
#[test]
fn a_member_of_a_byte_result_applies_to_the_whole_expression() {
    let sum = || bin(HirBinaryOp::Add, var("p"), var("n"), int(64, false));
    let locals = [
        ("p", int_ptr()),
        ("n", int(64, false)),
        ("w", int(32, true)),
    ];
    let field = HirExpr::FieldAccess {
        base: Box::new(sum()),
        field_name: "field_4".into(),
        offset: 4,
        ty: int(32, true),
    };
    assert_eq!(
        printed(&locals, assign("w", field)),
        "w = ((int *)((uint8_t *)p + n)).field_4;"
    );
    let store = HirStmt::Assign {
        origin: Default::default(),
        lhs: HirLValue::FieldAccess {
            base: Box::new(sum()),
            field_name: "field_4".into(),
            offset: 4,
            ty: int(32, true),
        },
        rhs: num(1, int(32, true)),
    };
    assert_eq!(
        printed(&locals, store),
        "((int *)((uint8_t *)p + n)).field_4 = 1;"
    );
}

/// A sum with a pointer on both sides of every level is printed once per
/// operand: printing an operand again would double the work at each level.
#[test]
fn the_context_free_printer_prints_each_operand_once() {
    let pointer = |name| cast(int_ptr(), var(name));
    let chain = (0..40).fold(pointer("x"), |sum, _| {
        bin(HirBinaryOp::Add, sum, pointer("y"), int(64, false))
    });
    assert_eq!(print_expr(&chain).matches("(uint8_t *)").count(), 40);
}

/// Arms of different pointer types give `?:` the type `void *`.
#[test]
fn a_choice_between_unlike_pointers_converts_back_to_void() {
    let chosen = select(var("c"), var("p"), var("q"), int(64, false));
    let sum = bin(HirBinaryOp::Add, chosen, var("n"), int(64, false));
    let locals = [
        ("c", int(32, false)),
        ("p", int_ptr()),
        ("q", ptr(int(16, true))),
        ("n", int(64, false)),
        ("w", int_ptr()),
    ];
    assert_eq!(
        printed(&locals, assign("w", sum)),
        "w = (int *)((void *)((uint8_t *)(c ? p : q) + n));"
    );
}

/// The element of a global array of pointers is a pointer.
#[test]
fn an_element_of_a_global_pointer_array_is_stepped_in_bytes() {
    let element = index(
        HirExpr::AddressOfGlobal("g".into()),
        var("n"),
        int(64, false),
    );
    let sum = bin(HirBinaryOp::Add, element, var("n"), int(64, false));
    assert_eq!(
        printed_with(
            CTarget::default(),
            &[("g", ptr(int_ptr()))],
            &[("n", int(64, false)), ("w", int_ptr())],
            assign("w", sum)
        ),
        "w = (int *)((uint8_t *)g[n] + n);"
    );
}

/// A returned or negated byte result is converted once, and a byte difference
/// is a signed integer to the shift above it.
#[test]
fn a_byte_result_is_converted_once_by_what_reads_it() {
    let difference = |signed| bin(HirBinaryOp::Sub, var("p"), var("q"), int(64, signed));
    let locals = [("p", int_ptr()), ("q", int_ptr()), ("w", int(64, false))];
    assert_eq!(
        printed(&locals, returned(difference(true))),
        "return (uint8_t *)p - (uint8_t *)q;"
    );
    let shifted = bin(
        HirBinaryOp::Shr,
        difference(false),
        num(4, int(32, false)),
        int(64, false),
    );
    assert_eq!(
        printed(&locals, assign("w", shifted)),
        "w = (unsigned long long)((uint8_t *)p - (uint8_t *)q) >> 4;"
    );
    // A difference that stays an integer is read by its signed C type.
    let element = index(var("pp"), var("n"), int(64, false));
    let below = bin(
        HirBinaryOp::Lt,
        bin(HirBinaryOp::Sub, var("p"), element, int(64, false)),
        num(5, int(64, false)),
        NirType::Bool,
    );
    assert_eq!(
        printed(
            &[
                ("p", int_ptr()),
                ("pp", ptr(int_ptr())),
                ("n", int(64, false)),
                ("w", int(64, false))
            ],
            assign("w", below)
        ),
        "w = (unsigned long long)((uint8_t *)p - (uint8_t *)pp[n]) < 5;"
    );
    let sum = bin(HirBinaryOp::Add, var("p"), var("w"), int(64, false));
    let negated = HirExpr::Unary {
        op: HirUnaryOp::Neg,
        expr: Box::new(sum),
        ty: int(64, false),
    };
    assert_eq!(
        printed(&locals, assign("w", negated)),
        "w = -(unsigned long long)((uint8_t *)p + w);"
    );
}

/// The printer without declarations divides a pointer as the node's sign says.
#[test]
fn the_context_free_printer_divides_a_pointer_signed() {
    let pointer = cast(int_ptr(), var("x"));
    let quotient = bin(
        HirBinaryOp::Div,
        pointer,
        num(4, int(64, true)),
        int(64, true),
    );
    assert_eq!(print_expr(&quotient), "(long long)(int *)x / 4");
}

/// The same without declarations.
#[test]
fn the_context_free_printer_parenthesizes_a_byte_result_before_a_member() {
    let pointer = cast(int_ptr(), var("x"));
    let sum = bin(HirBinaryOp::Add, pointer, var("n"), int(64, false));
    let field = HirExpr::FieldAccess {
        base: Box::new(sum.clone()),
        field_name: "field_4".into(),
        offset: 4,
        ty: int(32, true),
    };
    assert_eq!(
        print_expr(&field),
        "((int *)((uint8_t *)(int *)x + n)).field_4"
    );
    let store = HirStmt::Assign {
        origin: Default::default(),
        lhs: HirLValue::FieldAccess {
            base: Box::new(sum),
            field_name: "field_4".into(),
            offset: 4,
            ty: int(32, true),
        },
        rhs: num(1, int(32, true)),
    };
    assert_eq!(
        print_stmt(&store),
        "((int *)((uint8_t *)(int *)x + n)).field_4 = 1;"
    );
}
