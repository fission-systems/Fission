//! The static rules, one case per rule: each ill-typed spec must be
//! rejected with a diagnostic at an exact span, and each well-typed one
//! accepted.

use super::*;
use crate::fsl_m0::syntax::{Diagnostic, Span};

const PRELUDE: &str = "isa t endian little;\nregister R: bits<16> @ 0;\nalias L = R[7:0];\nregister F: bits<1> @ 0x10;\n";

/// The span of the `nth` occurrence of `needle` in `items`, as a position
/// in `PRELUDE` followed by `items`.
fn span_of(items: &str, needle: &str, nth: usize) -> Span {
    let mut from = 0;
    for _ in 0..nth {
        from = items[from..].find(needle).expect("needle present") + from + 1;
    }
    let start = PRELUDE.len() + items[from..].find(needle).expect("needle present") + from;
    Span {
        start,
        end: start + needle.len(),
    }
}

/// `(rule, items after the prelude, text the span covers, occurrence, message fragment)`.
type Case = (
    &'static str,
    &'static str,
    &'static str,
    usize,
    &'static str,
);

const REJECTED: &[Case] = &[
    (
        "assignment width",
        "op A(x: in bits<8>) { R := x; }",
        "R := x;",
        0,
        "assigning a 8-bit value to the 16-bit `R`",
    ),
    (
        "undeclared name",
        "op A() { R := Q; }",
        "Q",
        0,
        "`Q` is not declared",
    ),
    (
        "assigning an `in` operand",
        "op A(x: in bits<8>) { x := 1; }",
        "x",
        1,
        "`x` is an `in` operand",
    ),
    (
        "reading `out` before writing it",
        "op A(x: out bits<8>) { L := x; x := 1; }",
        "x",
        1,
        "read before it is assigned",
    ),
    (
        "`out` never written",
        "op A(x: out bits<8>) { }",
        "x",
        0,
        "`out` operand `x` is never assigned",
    ),
    (
        "literal too wide",
        "op A() { L := 0x100; }",
        "0x100",
        0,
        "0x100 does not fit in 8 bits",
    ),
    (
        "literal with no width",
        "op A() { let t = 5; }",
        "5",
        0,
        "needs a width",
    ),
    (
        "two unsized literals",
        "op A() { F := 1 == 1; }",
        "1",
        0,
        "needs a width",
    ),
    (
        "extract out of range",
        "op A() { F := R[16:16]; }",
        "R[16:16]",
        0,
        "`[16:16]` is not within a 16-bit value",
    ),
    (
        "narrowing zext",
        "op A() { L := zext<4>(R); }",
        "zext<4>(R)",
        0,
        "cannot zero-extend a 16-bit value to 4 bits",
    ),
    (
        "zext narrowing by one bit",
        "op A() { L := trunc<8>(zext<15>(R)); }",
        "zext<15>(R)",
        0,
        "cannot zero-extend a 16-bit value to 15 bits",
    ),
    (
        "widening trunc",
        "op A() { R := trunc<32>(L); }",
        "trunc<32>(L)",
        0,
        "cannot truncate a 8-bit value to 32 bits",
    ),
    (
        "`let` shadowing storage",
        "op A() { let R = L; }",
        "R",
        0,
        "does not shadow",
    ),
    (
        "`let` shadowing a `let`",
        "op A() { let tmp = L; let tmp = L; }",
        "tmp",
        1,
        "does not shadow",
    ),
    (
        "assigning a `let`",
        "op A() { let tmp = L; tmp := L; }",
        "tmp",
        1,
        "is a `let`",
    ),
    (
        "duplicate register",
        "register R: bits<8> @ 2;",
        "R",
        0,
        "already declared",
    ),
    (
        "operand hiding storage",
        "op A(L: in bits<8>) { }",
        "L",
        0,
        "would hide storage",
    ),
    (
        "instance-only error",
        "op A<W: 8|16>(x: in bits<W>) { L := x[15:8]; }",
        "x[15:8]",
        0,
        "(W = 8)",
    ),
    (
        "width outside the parameter's set",
        "op A<W: 8|16>(x: in bits<W>) { L := zext<W>(x); }",
        "L := zext<W>(x);",
        0,
        "assigning a 16-bit value to the 8-bit `L` (W = 16)",
    ),
    (
        "unsupported statement",
        "op A() { if F { } }",
        "if",
        0,
        "`if` is not supported in the M0 fragment",
    ),
    (
        "alias outside its register",
        "alias H = R[16:8];",
        "alias H = R[16:8];",
        0,
        "is not a slice of the 16-bit register `R`",
    ),
    (
        "zero_extend alias not at bit 0",
        "alias H = R[15:8] zero_extend;",
        "alias H = R[15:8] zero_extend;",
        0,
        "must start at bit 0",
    ),
    (
        "concatenation too wide",
        "op A() { let t = R ++ R ++ R ++ R ++ R; }",
        "R ++ R ++ R ++ R ++ R",
        0,
        "80 bits is wider than 64",
    ),
    (
        "chained comparison",
        "op A() { F := L == L == L; }",
        "==",
        1,
        "comparisons do not chain",
    ),
    (
        "mixed widths",
        "op A() { R := R + L; }",
        "R + L",
        0,
        "operands are 16 and 8 bits wide",
    ),
    (
        "fault condition not one bit",
        "op A() { fault \"x\" if L; }",
        "fault \"x\" if L;",
        0,
        "a fault condition is 1 bit, not 8",
    ),
    (
        "ambiguous encodings",
        "op A() { } op B() { } encoding 0x01 => A(); encoding 0x01 => B();",
        "encoding 0x01 => B();",
        0,
        "ambiguous",
    ),
    (
        "encoding prefixing another",
        "op A() { } op B() { } encoding 0x01 => A(); encoding 0x01 0x02 => B();",
        "encoding 0x01 0x02 => B();",
        0,
        "ambiguous",
    ),
    (
        "immediate into an output",
        "op S(x: out bits<8>) { x := 1; } encoding 0x02 v:8 => S(v);",
        "v",
        1,
        "an immediate cannot be the `out` operand",
    ),
    (
        "field width and operand width",
        "op S(x: in bits<16>) { R := x; } encoding 0x02 v:8 => S(v);",
        "v",
        1,
        "field `v` is 8 bits, operand `x` is 16",
    ),
    (
        "encoding arity",
        "op S(x: in bits<16>) { R := x; } encoding 0x02 => S();",
        "encoding 0x02 => S();",
        0,
        "takes 1 operands, the encoding gives 0",
    ),
    (
        "listed width twice",
        "op A<W: 8|8>(x: in bits<W>) { }",
        "8",
        1,
        "listed twice",
    ),
];

fn diagnostics(source: &str) -> Vec<Diagnostic> {
    match load(source) {
        Ok(_) => Vec::new(),
        Err(d) => d,
    }
}

#[test]
fn every_rule_rejects_its_case_at_the_right_place() {
    for (rule, items, needle, nth, message) in REJECTED {
        let source = format!("{PRELUDE}{items}\n");
        let found = diagnostics(&source);
        let expected = span_of(items, needle, *nth);
        assert!(
            found
                .iter()
                .any(|d| d.span == expected && d.message.contains(message)),
            "{rule}: expected `{message}` at {expected:?} (`{needle}`), got {found:#?}"
        );
    }
    eprintln!(
        "typing: {} rejected cases, each at its exact span",
        REJECTED.len()
    );
}

#[test]
fn diagnostics_are_deterministic_and_ordered() {
    let source = format!(
        "{PRELUDE}op A(x: in bits<8>) {{ R := x; x := 1; L := Q; }}\nop B() {{ let t = 5; }}\n"
    );
    let first = diagnostics(&source);
    assert!(first.len() >= 4, "{first:#?}");
    for _ in 0..5 {
        assert_eq!(diagnostics(&source), first);
    }
    let mut sorted = first.clone();
    sorted.sort();
    assert_eq!(first, sorted);
}

#[test]
fn well_typed_specs_check_and_instantiate_every_width() {
    let x86 = isa(X86_ALU);
    for op in &x86.ops {
        let widths: Vec<_> = op.instances.keys().copied().collect();
        assert_eq!(
            widths,
            vec![Some(8), Some(16), Some(32), Some(64)],
            "{}",
            op.name
        );
    }
    let t8 = isa(T8);
    assert_eq!(t8.ops.len(), 10);
    assert_eq!(t8.encodings.len(), 16);
    // An unsized literal takes its counterpart's width at every instance.
    let source =
        format!("{PRELUDE}op A<W: 8|16>(x: inout bits<W>) {{ x := x + 1; F := x == 0xff; }}\n");
    let checked = isa(&source);
    assert_eq!(checked.ops[0].instances.len(), 2);
    // ...and must fit it at every instance.
    let source = format!("{PRELUDE}op A<W: 8|16>(x: inout bits<W>) {{ F := x == 0x1ff; }}\n");
    let found = diagnostics(&source);
    assert_eq!(found.len(), 1, "{found:#?}");
    assert!(found[0].message.contains("(W = 8)"));
}

#[test]
fn syntax_errors_point_at_the_token() {
    for (items, needle, message) in [
        ("register Q: bits<8> 4;", "4", "expected `@`"),
        ("op A() { R := ; }", ";", "expected an expression"),
        ("op A() { R = L; }", "=", "expected `:=`"),
        (
            "register Q: bits<8> @ 0x1_0000_0000_0000_0000;",
            "0x1_0000_0000_0000_0000",
            "not a 64-bit number",
        ),
        ("op A() { R := L $ L; }", "$", "unexpected character"),
    ] {
        let source = format!("{PRELUDE}{items}\n");
        let found = diagnostics(&source);
        let expected = span_of(items, needle, 0);
        assert_eq!(found.len(), 1, "{items}: {found:#?}");
        assert_eq!(found[0].span, expected, "{items}: {found:#?}");
        assert!(found[0].message.contains(message), "{items}: {found:#?}");
    }
}

/// What the projection refuses, and that it refuses rather than guesses.
#[test]
fn the_projection_refuses_what_p_code_cannot_say() {
    use crate::fsl_m0::lower::Refusal;
    let source = format!(
        "{PRELUDE}register Q: bits<4> @ 0x20;\nalias M = R[11:4];\n\
         op ODD() {{ Q := 3; }}\n\
         op UNALIGNED() {{ M := 1; }}\n\
         op NIBBLE() {{ let t = R[3:0]; L := zext<8>(t); }}\n\
         op SIGNEDBIT() {{ F := F <s F; }}\n\
         op SHIFTBIT() {{ F := F << 1; }}\n\
         op CARRYBIT() {{ F := carry(F, F); }}\n\
         op FINE() {{ F := F + F; F := (zext<8>(F) ++ zext<8>(F)) == R; }}\n"
    );
    let isa = super::isa(&source);
    let expect = [
        ("ODD", Some(Refusal::Width { width: 4 })),
        (
            "UNALIGNED",
            Some(Refusal::UnalignedAlias {
                name: "M".to_string(),
            }),
        ),
        ("NIBBLE", Some(Refusal::Width { width: 4 })),
        (
            "SIGNEDBIT",
            Some(Refusal::OneBit {
                what: "a signed comparison",
            }),
        ),
        ("SHIFTBIT", Some(Refusal::OneBit { what: "a shift" })),
        (
            "CARRYBIT",
            Some(Refusal::OneBit {
                what: "an overflow test",
            }),
        ),
        ("FINE", None),
    ];
    for (name, refusal) in expect {
        let op = isa.op(name).expect("declared");
        let result = lower::lower(&isa, op, None, &[], 0x1000, LowerConfig::default());
        assert_eq!(result.as_ref().err(), refusal.as_ref(), "{name}");
        // Whatever is refused still has a meaning: the evaluator runs it.
        let mut machine = Machine::new(&isa);
        machine.registers[0] = 0x1234;
        assert_eq!(
            eval::execute(&isa, op, None, &[], &mut machine),
            Ok(Outcome::Completed)
        );
    }
}
