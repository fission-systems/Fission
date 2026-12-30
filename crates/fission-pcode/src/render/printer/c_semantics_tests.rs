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
                || line.starts_with("w = ")
                || line.starts_with("v ")
                || line.starts_with("v+")
                || line.starts_with("v-")
                || line.starts_with("p[")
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
        "v = ((unsigned int *)(p))[i];"
    );
}

/// A callee's parameter type can declare a word whose arithmetic counts bytes.
/// C counts it in what the declaration points at.
#[test]
fn a_word_declared_as_a_pointer_still_counts_bytes() {
    let word = int(64, false);
    let offset = |op, base| bin(op, var(base), num(4, word.clone()), word.clone());
    let print = |declared, v_declared, value| {
        let locals = [
            ("p", word.clone(), Some(declared)),
            ("v", word.clone(), v_declared),
        ];
        printed_declared(&locals, assign("v", value))
    };
    for wide in ["int *", "timespec *", "char **"] {
        let stored = print(wide, None, offset(HirBinaryOp::Add, "p"));
        assert_eq!(stored, "v = (unsigned long long)p + 4;", "{wide}");
        let below = print(wide, None, offset(HirBinaryOp::Sub, "p"));
        assert_eq!(below, "v = (unsigned long long)p - 4;", "{wide}");
        // The integer goes back into a pointer only through a cast.
        let copied = print(wide, Some(wide), offset(HirBinaryOp::Add, "p"));
        let expected = format!("v = ({wide})((unsigned long long)p + 4);");
        assert_eq!(copied, expected);
        let stepped = print(wide, Some(wide), offset(HirBinaryOp::Add, "v"));
        let expected = format!("v = ({wide})((unsigned long long)v + 4);");
        assert_eq!(stepped, expected);
    }
    // C steps these by bytes as well.
    for narrow in ["char *", "void *"] {
        let stored = print(narrow, None, offset(HirBinaryOp::Add, "p"));
        assert_eq!(stored, "v = p + 4;", "{narrow}");
        let stepped = print(narrow, Some(narrow), offset(HirBinaryOp::Add, "v"));
        assert_eq!(stepped, "v += 4;", "{narrow}");
    }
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
