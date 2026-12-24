//! Float constants, with Go and Rust checked side by side.

use super::super::{HirExpr, HirFunction, HirStmt, HirUnaryOp, MlilPreviewOptions, NirType};
use super::{OutputLanguage, render_final_surface_of_tree};
use std::collections::HashMap;

fn int(bits: u32, signed: bool) -> NirType {
    NirType::Int { bits, signed }
}

/// `fn f() -> float{bits} { return <expr> }`, printed in `language`.
fn float_return_in(language: OutputLanguage, bits: u32, value: HirExpr) -> String {
    let function = HirFunction {
        name: "f".into(),
        return_type: NirType::Float { bits },
        body: vec![HirStmt::Return(Some(value), Default::default())],
        ..Default::default()
    };
    let options = MlilPreviewOptions {
        output_language: language,
        ..Default::default()
    };
    render_final_surface_of_tree(&function, &options, None, &HashMap::new())
        .expect("printable")
        .0
}

fn float_const(bits: u32, raw: u64) -> HirExpr {
    HirExpr::Const(raw as i64, NirType::Float { bits })
}

fn float_neg(bits: u32, inner: HirExpr) -> HirExpr {
    HirExpr::Unary {
        op: HirUnaryOp::Neg,
        expr: Box::new(inner),
        ty: NirType::Float { bits },
    }
}

/// The HIR carries a float constant as its IEEE bits; Go and Rust print the
/// value those bits mean, as a literal of that language.
#[test]
fn float_constants_print_their_ieee_value_in_go_and_rust() {
    // (width, bits, Go text, Rust text)
    let cases: &[(u32, u64, &str, &str)] = &[
        (32, 0x3f80_0000, "return 1.0\n", "1.0_f32"),
        (32, 0x3dcc_cccd, "return 0.1\n", "0.1_f32"),
        (32, 0xc0a0_0000, "return -5.0\n", "-5.0_f32"),
        (
            32,
            0x8000_0000,
            "math.Float32frombits(0x80000000)",
            "-0.0_f32",
        ),
        (32, 0x7f80_0000, "float32(math.Inf(1))", "f32::INFINITY"),
        (
            32,
            0xff80_0000,
            "float32(math.Inf(-1))",
            "f32::NEG_INFINITY",
        ),
        (
            32,
            0x7fc0_0001,
            "math.Float32frombits(0x7fc00001)",
            "f32::from_bits(0x7fc00001)",
        ),
        (64, 0x3ff8_0000_0000_0000, "return 1.5\n", "1.5_f64"),
        (64, 0x3fb9_9999_9999_999a, "return 0.1\n", "0.1_f64"),
        (64, 0xc000_0000_0000_0000, "return -2.0\n", "-2.0_f64"),
        (64, 0x4415_af1d_78b5_8c40, "return 1e20\n", "1e20_f64"),
        (
            64,
            0x8000_0000_0000_0000,
            "math.Float64frombits(0x8000000000000000)",
            "-0.0_f64",
        ),
        (
            64,
            0x7ff0_0000_0000_0000,
            "return math.Inf(1)\n",
            "f64::INFINITY",
        ),
        (
            64,
            0xfff0_0000_0000_0000,
            "return math.Inf(-1)\n",
            "f64::NEG_INFINITY",
        ),
        (
            64,
            0x7ff8_0000_0000_0001,
            "math.Float64frombits(0x7ff8000000000001)",
            "f64::from_bits(0x7ff8000000000001)",
        ),
    ];
    for &(bits, raw, go_text, rust_text) in cases {
        let go = float_return_in(OutputLanguage::Go, bits, float_const(bits, raw));
        assert!(go.contains(go_text), "{bits} {raw:#x}: {go}");
        let rust = float_return_in(OutputLanguage::Rust, bits, float_const(bits, raw));
        assert!(rust.contains(rust_text), "{bits} {raw:#x}: {rust}");
        // Never the bit pattern as an integer.
        let as_int = (raw as i64).to_string();
        assert!(
            !go.contains(&as_int) && !rust.contains(&as_int),
            "{go}\n{rust}"
        );
    }
}

/// A negative float literal is not an operand by itself: negating it keeps
/// the sign it had. Go folds the negation (a Go constant has no `-0`).
#[test]
fn a_negative_float_literal_is_parenthesized_or_folded_when_negated() {
    let go = float_return_in(
        OutputLanguage::Go,
        64,
        float_neg(64, float_const(64, 0xc000_0000_0000_0000)),
    );
    assert!(go.contains("return 2.0\n"), "{go}");
    let go = float_return_in(OutputLanguage::Go, 32, float_neg(32, float_const(32, 0)));
    assert!(go.contains("math.Float32frombits(0x80000000)"), "{go}");
    let rust = float_return_in(
        OutputLanguage::Rust,
        64,
        float_neg(64, float_const(64, 0xc000_0000_0000_0000)),
    );
    assert!(rust.contains("-(-2.0_f64)"), "{rust}");
}

/// An integer constant cast to a float is the integer's value, not bits.
#[test]
fn an_integer_constant_cast_to_float_keeps_its_value() {
    let cast = |bits: u32, value: i64, ty: NirType| HirExpr::Cast {
        ty: NirType::Float { bits },
        expr: Box::new(HirExpr::Const(value, ty)),
    };
    let go = float_return_in(OutputLanguage::Go, 64, cast(64, 5, int(32, true)));
    assert!(go.contains("return 5.0\n"), "{go}");
    let rust = float_return_in(OutputLanguage::Rust, 32, cast(32, -3, int(32, true)));
    assert!(rust.contains("-3.0_f32"), "{rust}");
    // An unsigned 64-bit constant with its top bit set is not negative.
    let go = float_return_in(OutputLanguage::Go, 64, cast(64, -1, int(64, false)));
    assert!(go.contains("return 1.8446744073709552e19\n"), "{go}");
}

/// Go rejects a constant float-to-integer conversion that truncates or
/// overflows, so the print folds it as C converts, or converts at run time.
/// Its header asks for `import "math"` exactly when the body uses it.
#[test]
fn go_folds_float_constant_conversions_and_imports_math_only_when_used() {
    let to_int = |bits: u32, raw: u64| HirExpr::Cast {
        ty: int(32, true),
        expr: Box::new(float_const(bits, raw)),
    };
    let int_return = |value: HirExpr| {
        let function = HirFunction {
            name: "f".into(),
            return_type: int(32, true),
            body: vec![HirStmt::Return(Some(value), Default::default())],
            ..Default::default()
        };
        let options = MlilPreviewOptions {
            output_language: OutputLanguage::Go,
            ..Default::default()
        };
        render_final_surface_of_tree(&function, &options, None, &HashMap::new())
            .expect("printable")
            .0
    };
    // -2.5 truncates to -2.
    let go = int_return(to_int(64, 0xc004_0000_0000_0000));
    assert!(go.contains("return -2\n"), "{go}");
    // -0.0 is spelled with `math.`, but its conversion folds to 0.
    let go = int_return(to_int(32, 0x8000_0000));
    assert!(go.contains("return 0\n"), "{go}");
    assert!(go.contains("needs import \"unsafe\"."), "{go}");
    // 1e20 does not fit an int32: converted at run time, from the bits.
    let go = int_return(to_int(64, 0x4415_af1d_78b5_8c40));
    assert!(
        go.contains("return int32(math.Float64frombits(0x4415af1d78b58c40))"),
        "{go}"
    );
    assert!(
        go.contains("needs imports \"math\" and \"unsafe\"."),
        "{go}"
    );
    let go = float_return_in(
        OutputLanguage::Go,
        64,
        float_const(64, 0x3ff0_0000_0000_0000),
    );
    assert!(go.contains("needs import \"unsafe\"."), "{go}");
}
