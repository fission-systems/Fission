//! HIR `Shr` and `Lt`/`Le`/`Gt`/`Ge` are unsigned whatever the operand types
//! say; the C print has to say so where C would read an operand as signed.

use super::*;

fn int(bits: u32, signed: bool) -> NirType {
    NirType::Int { bits, signed }
}

fn i64_ty() -> NirType {
    int(64, true)
}

fn u64_ty() -> NirType {
    int(64, false)
}

fn var(name: &str) -> HirExpr {
    HirExpr::Var(name.into())
}

fn num(value: i64) -> HirExpr {
    HirExpr::Const(value, int(32, false))
}

fn bin(op: HirBinaryOp, lhs: HirExpr, rhs: HirExpr, ty: NirType) -> HirExpr {
    HirExpr::Binary {
        op,
        lhs: Box::new(lhs),
        rhs: Box::new(rhs),
        ty,
    }
}

fn shr(lhs: HirExpr, rhs: HirExpr) -> HirExpr {
    bin(HirBinaryOp::Shr, lhs, rhs, u64_ty())
}

fn cast(ty: NirType, expr: HirExpr) -> HirExpr {
    HirExpr::Cast {
        ty,
        expr: Box::new(expr),
    }
}

/// `a`, `b`: `long long`; `x`, `y`: `int`; `u`, `w`: `unsigned long long`;
/// `p`: `long long *`; `d`: `double`.
fn function() -> HirFunction {
    let mut function = HirFunction {
        name: "f".into(),
        return_type: i64_ty(),
        is_64bit: true,
        ..Default::default()
    };
    for (name, ty) in [
        ("a", i64_ty()),
        ("b", i64_ty()),
        ("x", int(32, true)),
        ("y", int(32, true)),
        ("u", u64_ty()),
        ("w", u64_ty()),
        ("p", NirType::Ptr(Box::new(i64_ty()))),
        ("d", NirType::Float { bits: 64 }),
    ] {
        function.params.push(NirBinding {
            name: name.into(),
            ty,
            surface_type_name: None,
            origin: Some(NirBindingOrigin::ParamIndex(function.params.len())),
            initializer: None,
        });
    }
    function
}

fn print(expr: &HirExpr) -> String {
    let function = function();
    let ctx = PrintCtx::build_with_profile(&function, PrintProfile::Hir);
    print_expr_with_ctx(expr, &ctx)
}

fn print_statement(stmt: &HirStmt) -> String {
    let function = function();
    let ctx = PrintCtx::build_with_profile(&function, PrintProfile::Hir);
    print_stmt_ctx(stmt, &ctx)
}

fn assign(name: &str, rhs: HirExpr) -> HirStmt {
    HirStmt::Assign {
        lhs: HirLValue::Var(name.into()),
        rhs,
        origin: Default::default(),
    }
}

#[test]
fn a_logical_shift_of_a_signed_value_reads_it_unsigned() {
    let sum = bin(HirBinaryOp::Add, var("a"), var("b"), i64_ty());
    assert_eq!(print(&shr(sum, num(4))), "(unsigned long long)(a + b) >> 4");
    assert_eq!(print(&shr(var("x"), num(3))), "(uint)x >> 3");
    // A signed cast of the same width is replaced, not wrapped.
    assert_eq!(
        print(&shr(cast(int(32, true), var("y")), num(4))),
        "(uint)y >> 4"
    );
    // `*p` reads at the type `p` points to.
    let load = HirExpr::Load {
        ptr: Box::new(var("p")),
        ty: u64_ty(),
    };
    assert_eq!(print(&shr(load, num(3))), "(unsigned long long)*p >> 3");

    // Controls: already unsigned, never negative, or arithmetic.
    assert_eq!(print(&shr(var("u"), num(4))), "u >> 4");
    let masked = bin(HirBinaryOp::And, var("a"), num(255), i64_ty());
    assert_eq!(print(&shr(masked, num(4))), "(a & 255) >> 4");
    assert_eq!(
        print(&shr(cast(int(8, false), var("x")), num(2))),
        "(uchar)x >> 2"
    );
    let sar = bin(HirBinaryOp::Sar, var("a"), num(4), i64_ty());
    assert_eq!(print(&sar), "a >> 4");
}

#[test]
fn a_viewed_shift_keeps_the_type_the_surrounding_operator_reads() {
    let shifted = shr(var("a"), num(4));
    // `unsigned + long long` would be unsigned all the way up.
    assert_eq!(
        print(&bin(HirBinaryOp::Add, shifted.clone(), var("b"), i64_ty())),
        "(long long)((unsigned long long)a >> 4) + b"
    );
    // Beside an unsigned operand the type is unsigned either way.
    assert_eq!(
        print(&bin(HirBinaryOp::Add, shifted.clone(), var("u"), u64_ty())),
        "((unsigned long long)a >> 4) + u"
    );
    // A shift by a nonzero constant is not negative, so equality cannot tell.
    assert_eq!(
        print(&bin(HirBinaryOp::Eq, shifted, num(0), NirType::Bool)),
        "(unsigned long long)a >> 4 == 0"
    );
}

#[test]
fn bits_a_logical_and_an_arithmetic_shift_agree_on_need_no_view() {
    let high = shr(var("a"), num(32));
    assert_eq!(
        print(&cast(int(32, false), high.clone())),
        "(uint)(a >> 32)"
    );
    let byte = shr(var("a"), num(8));
    assert_eq!(
        print(&bin(HirBinaryOp::And, byte.clone(), num(255), i64_ty())),
        "a >> 8 & 255"
    );
    // One bit more than the operand has left does reach the shifted-in bits.
    assert_eq!(
        print(&cast(int(32, false), shr(var("a"), num(33)))),
        "(uint)((unsigned long long)a >> 33)"
    );
    assert_eq!(
        print_statement(&assign("x", shr(var("a"), num(32)))),
        "x = a >> 32;"
    );
    assert_eq!(
        print_statement(&assign("b", high)),
        "b = (unsigned long long)a >> 32;"
    );
}

#[test]
fn a_compound_logical_shift_of_a_signed_variable_is_spelled_out() {
    assert_eq!(
        print_statement(&assign("a", shr(var("a"), num(1)))),
        "a = (unsigned long long)a >> 1;"
    );
    assert_eq!(
        print_statement(&assign("u", shr(var("u"), num(1)))),
        "u >>= 1;"
    );
}

#[test]
fn a_compound_division_survives_the_stated_operand_view() {
    let div = |name: &str| {
        bin(
            HirBinaryOp::Div,
            cast(u64_ty(), var(name)),
            HirExpr::Const(7, u64_ty()),
            u64_ty(),
        )
    };
    assert_eq!(print_statement(&assign("u", div("u"))), "u /= 7;");
    assert_eq!(
        print_statement(&assign("a", div("a"))),
        "a = (unsigned long long)a / 7;"
    );
}

#[test]
fn an_unsigned_comparison_of_signed_values_reads_them_unsigned() {
    let cmp = |op, lhs, rhs| bin(op, lhs, rhs, NirType::Bool);
    assert_eq!(
        print(&cmp(HirBinaryOp::Lt, var("a"), var("b"))),
        "(unsigned long long)a < (unsigned long long)b"
    );
    assert_eq!(
        print(&cmp(HirBinaryOp::Le, var("x"), num(5))),
        "(uint)x <= 5"
    );
    assert_eq!(
        print(&cmp(HirBinaryOp::Gt, var("x"), var("y"))),
        "(uint)x > (uint)y"
    );

    // Controls: the signed comparison, an operand C already converts to
    // unsigned, and `FLOAT_LESS`, which shares the operator.
    assert_eq!(print(&cmp(HirBinaryOp::SLt, var("a"), var("b"))), "a < b");
    assert_eq!(print(&cmp(HirBinaryOp::Lt, var("a"), var("u"))), "a < u");
    assert_eq!(print(&cmp(HirBinaryOp::Lt, var("u"), var("w"))), "u < w");
    let zero = HirExpr::Const(0, NirType::Float { bits: 64 });
    assert_eq!(print(&cmp(HirBinaryOp::Lt, var("d"), zero)), "d < 0.0");
}

#[test]
fn the_declared_spelling_says_whether_an_operand_needs_a_view() {
    let mut function = function();
    // `size_t n` over a signed recovered type is unsigned in C already.
    function.params[0].surface_type_name = Some("size_t".into());
    let ctx = PrintCtx::build_with_profile(&function, PrintProfile::Hir);
    assert_eq!(print_expr_with_ctx(&shr(var("a"), num(4)), &ctx), "a >> 4");
    assert_eq!(
        print_expr_with_ctx(&shr(var("b"), num(4)), &ctx),
        "(unsigned long long)b >> 4"
    );
}

#[test]
fn the_context_free_printer_views_what_the_expression_itself_says_is_signed() {
    let signed = cast(int(32, true), var("v"));
    assert_eq!(print_expr(&shr(signed.clone(), num(4))), "(uint)v >> 4");
    assert_eq!(
        print_expr(&bin(HirBinaryOp::Lt, signed, num(9), NirType::Bool)),
        "(uint)v < 9"
    );
    // A bare name has no declaration to read.
    assert_eq!(print_expr(&shr(var("v"), num(4))), "v >> 4");
}
