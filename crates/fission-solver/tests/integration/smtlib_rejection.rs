//! What `smtlib::parse_script` does with a script outside its fragment.
//!
//! `smtlib/read.rs` states the contract in one sentence: "Unsupported operators
//! and sorts are explicit errors." No test pinned it through `parse_script`. The round-trip test
//! (`tests/integration/smtlib_round_trip.rs`) only feeds the reader text the
//! printer wrote, and the compatibility fixtures are scripts it accepts. The
//! in-module tests in `read.rs` cover some rejections; this table pins the
//! message and offset of each one through the public `parse_script`.
//!
//! A reader that rejected everything would pass a table of malformed scripts,
//! so the table is paired with scripts that must parse *and* solve: the reader
//! has to separate the two.
//!
//! Each rejection also has to say what it rejected and where: the error carries
//! a byte offset, and these tests pin both the exact message and the offset of
//! the construct it rejected.

use fission_solver::smtlib::parse_script;
use fission_solver::{SatResult, Solver};

/// Scripts the reader must reject, with the exact diagnostic and the byte
/// offset it must point at. Exact messages, not fragments: a one-letter
/// fragment such as `y` would match `undeclared symbol` for any name.
const REJECTED: &[(&str, &str, &str, usize)] = &[
    ("unclosed (", "(assert (= x #x01)", "unclosed '('", 0),
    ("unbalanced )", "(assert (= x #x01)))", "unbalanced ')'", 19),
    (
        "unknown command",
        "(frobnicate a b)\n",
        "unsupported command frobnicate",
        0,
    ),
    ("bare atom", "x\n", "expected a command", 0),
    (
        "garbage bytes",
        "\u{0}\u{1}not s-expression \u{fffd}\n",
        "expected a command",
        0,
    ),
    (
        "unknown operator",
        "(declare-fun x () (_ BitVec 8))\n(assert (= (bvfoo x) x))\n",
        "unsupported operation bvfoo",
        43,
    ),
    (
        "undeclared symbol",
        "(assert (= x #x01))\n",
        "undeclared symbol x",
        11,
    ),
    (
        "declared twice",
        "(declare-fun x () (_ BitVec 8))\n(declare-fun x () (_ BitVec 8))\n(assert (= x #x01))\n",
        "x is declared twice",
        50,
    ),
    (
        "assertion is not one bit",
        "(declare-fun x () (_ BitVec 2))\n(assert x)\n",
        "an assertion must be Bool",
        40,
    ),
    (
        "width zero",
        "(declare-fun x () (_ BitVec 0))\n",
        "a BitVec width must be between 1 and 2^32-1",
        28,
    ),
    (
        "literal out of range",
        "(declare-fun x () (_ BitVec 8))\n(assert (= x (_ bv256 8)))\n",
        "bitvector literal does not fit in 8 bits",
        45,
    ),
    (
        "define-fun body names an undeclared symbol",
        "(define-fun f ((x (_ BitVec 8))) (_ BitVec 8) (bvadd x y))\n",
        "undeclared symbol y",
        55,
    ),
    (
        "recursive define-fun",
        "(define-fun f ((x (_ BitVec 8))) (_ BitVec 8) (f x))\n",
        "unsupported operation f",
        46,
    ),
    (
        "unsupported command",
        "(declare-fun x () (_ BitVec 8))\n(assert (= x #x01))\n(check-sat-assuming ())\n",
        "unsupported command check-sat-assuming",
        52,
    ),
];

/// Scripts the reader must accept, with a fragment of the offending construct
/// the positive control should not be able to fake: a reader that rejected
/// everything would fail here.
const ACCEPTED: &[(&str, &str, usize, usize, usize)] = &[
    // name, script, declarations, assertions, check-sats
    (
        "minimal QF_BV script",
        "(set-logic QF_BV)\n(declare-fun x () (_ BitVec 8))\n(assert (= x #x2a))\n(check-sat)\n",
        1,
        1,
        1,
    ),
    (
        "ite on values",
        "(declare-fun c () (_ BitVec 1))\n(declare-fun a () (_ BitVec 8))\n(declare-fun b () (_ BitVec 8))\n(assert (= (ite (= c #b1) a b) #x00))\n",
        3,
        1,
        0,
    ),
];

#[test]
fn scripts_outside_the_fragment_are_rejected_by_name_and_offset() {
    for (name, text, expected, offset) in REJECTED {
        let error = match parse_script(text) {
            Ok(script) => panic!(
                "{name}: a script outside the fragment must be rejected, got {} assertions",
                script.assertions.len()
            ),
            Err(error) => error,
        };
        assert_eq!(error.message, *expected, "{name}: diagnostic");
        // The offset is where the rejected construct starts; an error that
        // lost its position (offset 0 for everything) fails the rows above 0.
        assert_eq!(
            error.offset,
            *offset,
            "{name}: offset points at {:?}",
            text.get(error.offset..)
                .map(|rest| rest.chars().take(16).collect::<String>())
        );
    }
}

#[test]
fn scripts_inside_the_fragment_still_parse_and_solve() {
    for (name, text, declarations, assertions, checks) in ACCEPTED {
        let script = match parse_script(text) {
            Ok(script) => script,
            Err(error) => panic!("{name}: must parse, got {error}"),
        };
        assert_eq!(script.declarations.len(), *declarations, "{name}");
        assert_eq!(script.assertions.len(), *assertions, "{name}");
        assert_eq!(script.check_sats, *checks, "{name}");
    }

    // The first script is a pinned equation over one variable: it has exactly
    // one model, so the parse is checked against the answer and not just
    // against its own shape.
    let script = parse_script(ACCEPTED[0].1).expect("parses");
    let x = &script.declarations["x"];
    match x {
        fission_solver::SymExpr::Var { .. } => {}
        other => panic!("a declaration must read as a variable, got {other:?}"),
    }
    let mut solver = Solver::new();
    // Registering is what makes the model query possible: the solver reads a
    // value for a node it was given, not for one it only saw inside an
    // assertion.
    let id = solver.register_node(x.clone());
    for assertion in &script.assertions {
        solver.assert(assertion.clone());
    }
    assert_eq!(solver.check_sat().unwrap(), SatResult::Sat);
    assert_eq!(solver.get_value(id), Some(0x2a));
}

/// An empty script is a script with no commands, not a syntax error: SMT-LIB
/// allows it, and a caller that concatenates an empty recording must not get a
/// diagnostic out of it.
#[test]
fn an_empty_script_is_valid_and_empty() {
    for text in ["", "   \n\n  ", "; only a comment\n"] {
        let script = parse_script(text).unwrap_or_else(|error| panic!("{text:?}: {error}"));
        assert_eq!(script.assertions.len(), 0);
        assert_eq!(script.declarations.len(), 0);
        assert_eq!(script.check_sats, 0);
    }
}
