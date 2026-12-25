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
/// `p`: `long long *`; `d`: `double`; `n`: `uint`; `c`: `uchar`.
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
        ("n", int(32, false)),
        ("c", int(8, false)),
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

/// `params[index]` of [`function`] declared as `spelled`.
fn print_declared(declarations: &[(&str, &str)], expr: &HirExpr) -> String {
    let mut function = function();
    for (name, spelled) in declarations {
        let binding = function
            .params
            .iter_mut()
            .find(|binding| binding.name == *name)
            .expect("a parameter of the test function");
        binding.surface_type_name = Some((*spelled).into());
    }
    let ctx = PrintCtx::build_with_profile(&function, PrintProfile::Hir);
    print_expr_with_ctx(expr, &ctx)
}

#[test]
fn a_widening_conversion_states_the_extension_the_tree_gives_the_operand() {
    let u128_ty = int(128, false);
    let i128_ty = int(128, true);
    // The node says `a | 1` is unsigned; C types it `long long`.
    let computed = bin(HirBinaryOp::Or, var("a"), num(1), u64_ty());
    assert_eq!(
        print(&cast(u128_ty.clone(), computed)),
        "(unsigned __int128)(unsigned long long)(a | 1)"
    );
    // A declaration that spells the other signedness than the recovered one,
    // bare and under a cast to the recovered type.
    for operand in [var("u"), cast(u64_ty(), var("u"))] {
        assert_eq!(
            print_declared(&[("u", "long long")], &cast(u128_ty.clone(), operand)),
            "(unsigned __int128)(unsigned long long)u"
        );
    }
    assert_eq!(
        print_declared(&[("u", "long long")], &cast(u64_ty(), var("u"))),
        "(unsigned long long)u"
    );
    // The mirror case: a sign extension of a value declared unsigned.
    assert_eq!(
        print_declared(
            &[("a", "unsigned long long")],
            &cast(i128_ty.clone(), var("a"))
        ),
        "(__int128)(long long)a"
    );

    // Controls: C extends these as the tree does.
    assert_eq!(
        print(&cast(u128_ty.clone(), var("u"))),
        "(unsigned __int128)u"
    );
    assert_eq!(print(&cast(i128_ty, var("a"))), "(__int128)a");
    assert_eq!(
        print(&cast(u128_ty.clone(), var("a"))),
        "(unsigned __int128)a",
        "the tree sign-extends a signed operand"
    );
    let masked = bin(HirBinaryOp::And, var("a"), num(255), u64_ty());
    assert_eq!(
        print(&cast(u128_ty.clone(), masked)),
        "(unsigned __int128)(a & 255)"
    );
    let shifted = shr(var("a"), num(4));
    assert_eq!(
        print(&cast(u128_ty, shifted)),
        "(unsigned __int128)((unsigned long long)a >> 4)",
        "the viewed shift already reads unsigned"
    );
}

#[test]
fn a_constant_beside_an_unsigned_operand_is_spelled_unsigned() {
    let sign32 = || HirExpr::Const(0x8000_0000, int(32, false));
    let cmp = |op, lhs, rhs| bin(op, lhs, rhs, NirType::Bool);
    // `-2147483648` is a `long long`: `n == -2147483648` is never true.
    assert_eq!(
        print(&cmp(HirBinaryOp::Eq, var("n"), sign32())),
        "n == 0x80000000U"
    );
    assert_eq!(
        print(&cmp(HirBinaryOp::Lt, var("n"), sign32())),
        "n < 0x80000000U"
    );
    // A wider operand: the negative spelling would set bits 32 to 63 too.
    assert_eq!(
        print(&bin(HirBinaryOp::And, var("u"), sign32(), u64_ty())),
        "u & 0x80000000U"
    );
    assert_eq!(
        print(&cmp(
            HirBinaryOp::Eq,
            var("c"),
            HirExpr::Const(128, int(8, false))
        )),
        "c == 128"
    );
    assert_eq!(
        print_statement(&assign(
            "n",
            bin(HirBinaryOp::Div, var("n"), sign32(), int(32, false))
        )),
        "n /= 0x80000000U;"
    );
    // Widened, the constant keeps its value too.
    assert_eq!(
        print(&cast(u64_ty(), sign32())),
        "(unsigned long long)0x80000000U"
    );
    assert_eq!(
        print(&cast(i64_ty(), HirExpr::Const(-4, int(32, false)))),
        "(long long)0xfffffffcU"
    );
    assert_eq!(
        print(&cast(
            int(128, false),
            cast(u64_ty(), HirExpr::Const(-1, u64_ty()))
        )),
        "(unsigned __int128)0xffffffffffffffffULL"
    );

    // Controls: beside a signed operand the negative spelling is the faithful
    // one, and a conversion back to the constant's width reads either.
    assert_eq!(
        print(&cmp(HirBinaryOp::Eq, var("x"), sign32())),
        "x == -2147483648"
    );
    assert_eq!(
        print(&bin(
            HirBinaryOp::Add,
            var("n"),
            HirExpr::Const(-4, int(32, false)),
            int(32, false)
        )),
        "n + -4"
    );
}

#[test]
fn the_most_negative_64_bit_constant_has_a_64_bit_spelling() {
    let min = |ty: NirType| HirExpr::Const(i64::MIN, ty);
    let cmp = |op, lhs, rhs| bin(op, lhs, rhs, NirType::Bool);
    // `-9223372036854775808` is `__int128` to gcc and unsigned to clang.
    assert_eq!(print(&min(i64_ty())), "(-9223372036854775807LL - 1)");
    // An unsigned one stays signed to C unless the operator needs its bits
    // unsigned.
    assert_eq!(print(&min(u64_ty())), "-9223372036854775808");
    for name in ["u", "a"] {
        assert_eq!(
            print(&cmp(HirBinaryOp::Eq, var(name), min(u64_ty()))),
            format!("{name} == 0x8000000000000000ULL")
        );
    }
    assert_eq!(
        print(&cmp(HirBinaryOp::Lt, var("u"), min(u64_ty()))),
        "u < 0x8000000000000000ULL"
    );
    assert_eq!(
        print(&bin(HirBinaryOp::Div, var("u"), min(u64_ty()), u64_ty())),
        "u / 0x8000000000000000ULL"
    );
    assert_eq!(
        print(&shr(min(u64_ty()), num(4))),
        "(unsigned long long)-9223372036854775808 >> 4"
    );
}

/// A saturating or indefinite float-to-int conversion selects the constant with
/// a mask or a flag, and the tree reads the result as signed with no cast. The
/// unsigned spelling would make the whole expression unsigned: `(double)` of a
/// negative result, or `/ 10`, then computes another value.
#[test]
fn a_constant_selected_by_a_flag_keeps_the_expression_signed() {
    // x86-64 `cvttsd2si`: `v & mask | INT64_MIN & ~mask`.
    let indefinite = bin(
        HirBinaryOp::And,
        HirExpr::Const(i64::MIN, u64_ty()),
        HirExpr::Unary {
            op: HirUnaryOp::BitNot,
            expr: Box::new(var("b")),
            ty: i64_ty(),
        },
        i64_ty(),
    );
    assert_eq!(print(&indefinite), "-9223372036854775808 & ~b");
    // AArch64 `fcvtzs`: `(uchar)flag * INT32_MIN`. `c` is promoted to `int`.
    let sign32 = || HirExpr::Const(0x8000_0000, int(32, false));
    for op in [HirBinaryOp::Mul, HirBinaryOp::And, HirBinaryOp::Or] {
        assert!(
            print(&bin(op, var("c"), sign32(), int(32, false))).ends_with(" -2147483648"),
            "{op:?}"
        );
    }
    // Beside a `uint` the negative spelling has the right low 32 bits and keeps
    // a signed parent signed.
    assert_eq!(
        print(&bin(HirBinaryOp::Mul, var("n"), sign32(), int(32, false))),
        "n * -2147483648"
    );
    // `INT2FLOAT` is signed: the constant keeps its negative value.
    assert_eq!(
        print(&cast(NirType::Float { bits: 64 }, sign32())),
        "(double)-2147483648"
    );
}

#[test]
fn a_signed_cast_of_a_float_stays_under_an_unsigned_view() {
    // `(uint)d` of a negative `double` is not `(uint)(int)d`.
    assert_eq!(
        print(&shr(cast(int(32, true), var("d")), num(4))),
        "(uint)(int)d >> 4"
    );
}

#[test]
fn a_viewed_shift_is_cast_back_under_a_unary_operator_and_a_select_arm() {
    let shifted = || shr(var("a"), num(4));
    let unary = |op| HirExpr::Unary {
        op,
        expr: Box::new(shifted()),
        ty: i64_ty(),
    };
    assert_eq!(
        print(&unary(HirUnaryOp::Neg)),
        "-(long long)((unsigned long long)a >> 4)"
    );
    assert_eq!(
        print(&unary(HirUnaryOp::BitNot)),
        "~(long long)((unsigned long long)a >> 4)"
    );
    let select = |other: &str| HirExpr::Select {
        cond: Box::new(var("x")),
        then_expr: Box::new(shifted()),
        else_expr: Box::new(var(other)),
        ty: i64_ty(),
    };
    assert_eq!(
        print(&select("b")),
        "x ? (long long)((unsigned long long)a >> 4) : b"
    );
    // Beside an unsigned arm the result is unsigned either way.
    assert_eq!(print(&select("u")), "x ? (unsigned long long)a >> 4 : u");
}

/// A signed destination states a sign extension (`cqo`, one-operand `imul`),
/// so a constant typed unsigned keeps the spelling C extends by its sign, and
/// a 128-bit literal shifted says its width.
#[test]
fn a_constant_widened_into_a_signed_type_keeps_its_sign() {
    let i128_ty = int(128, true);
    let widened = |value: i64| cast(i128_ty.clone(), HirExpr::Const(value, u64_ty()));
    assert_eq!(print(&widened(-1)), "(__int128)-1");
    assert_eq!(
        print(&widened(-6640827866535438581)),
        "(__int128)-6640827866535438581"
    );
    assert_eq!(
        print(&widened(i64::MIN)),
        "(__int128)(-9223372036854775807LL - 1)"
    );
    let high = bin(
        HirBinaryOp::Sar,
        HirExpr::Const(-1, i128_ty.clone()),
        num(64),
        i128_ty,
    );
    assert_eq!(print(&high), "(__int128)-1 >> 64");
}

/// A `float` read through an `int *` names a `float *`, so what the view sees
/// is a `float`: the signed cast is a conversion of its own and stays.
/// `(uint)((float *)(x))[0]` of a negative element is not the converted bits.
#[test]
fn a_signed_cast_of_a_float_read_through_an_integer_pointer_stays_under_an_unsigned_view() {
    let mut function = function();
    function
        .params
        .iter_mut()
        .find(|binding| binding.name == "x")
        .expect("a parameter of the test function")
        .ty = NirType::Ptr(Box::new(int(32, true)));
    let ctx = PrintCtx::build_with_profile(&function, PrintProfile::Hir);
    let element = HirExpr::Index {
        base: Box::new(var("x")),
        index: Box::new(num(1)),
        elem_ty: NirType::Float { bits: 32 },
    };
    assert_eq!(
        print_expr_with_ctx(&shr(cast(int(32, true), element), num(4)), &ctx),
        "(uint)(int)((float *)(x))[1] >> 4"
    );
}
