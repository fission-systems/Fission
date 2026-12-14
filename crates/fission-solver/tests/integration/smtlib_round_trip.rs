//! `smtlib::parse_script` is the inverse of `smtlib::script`.
//!
//! Random formulas over every construct the printer emits -- unsigned
//! operations on operands of different widths (the printer's
//! `zero_extend`), signed operations and shifts, comparisons, `ite` on
//! values and on arrays, `extract`, `concat`, `select` over `store` chains,
//! and the `Neq` encoding -- are printed, read back and printed again. The
//! second printout must be the first with the variables renamed, and this
//! solver must give the read-back formula the verdict it gives the original.

use fission_solver::smtlib::{self, parse_script};
use fission_solver::{SatResult, Solver, SymExpr};

/// xorshift64*: deterministic, so a failing seed reproduces.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

const WIDTHS: [u32; 6] = [1, 4, 8, 13, 32, 64];

struct Vars {
    scalars: Vec<SymExpr>,
    memory: SymExpr,
}

impl Vars {
    fn new() -> Self {
        Self {
            scalars: WIDTHS
                .iter()
                .flat_map(|&w| [SymExpr::new_var("a", w), SymExpr::new_var("b", w)])
                .collect(),
            memory: SymExpr::new_array_var("m", 8, 8),
        }
    }

    fn of_width(&self, rng: &mut Rng, width: u32) -> SymExpr {
        let candidates: Vec<_> = self
            .scalars
            .iter()
            .filter(|v| v.get_bit_width() == width)
            .collect();
        if candidates.is_empty() {
            return SymExpr::new_const(rng.next(), width);
        }
        candidates[rng.below(candidates.len() as u64) as usize].clone()
    }
}

fn narrower(rng: &mut Rng, width: u32) -> u32 {
    1 + rng.below(u64::from(width)) as u32
}

fn term(rng: &mut Rng, vars: &Vars, width: u32, depth: u32) -> SymExpr {
    if depth == 0 || rng.below(5) == 0 {
        return if rng.below(3) == 0 {
            SymExpr::new_const(rng.next(), width)
        } else {
            vars.of_width(rng, width)
        };
    }
    let b = |e: SymExpr| Box::new(e);
    let same = |rng: &mut Rng| b(term(rng, vars, width, depth - 1));
    match rng.below(20) {
        // Unsigned: the second operand may be narrower.
        0..=5 => {
            let left = same(rng);
            let right_width = if rng.below(2) == 0 {
                width
            } else {
                narrower(rng, width)
            };
            let right = b(term(rng, vars, right_width, depth - 1));
            // Either side may be the narrower one.
            let (left, right) = if rng.below(2) == 0 {
                (left, right)
            } else {
                (right, left)
            };
            match rng.below(8) {
                0 => SymExpr::Add(left, right),
                1 => SymExpr::Sub(left, right),
                2 => SymExpr::Mul(left, right),
                3 => SymExpr::Udiv(left, right),
                4 => SymExpr::Urem(left, right),
                5 => SymExpr::And(left, right),
                6 => SymExpr::Or(left, right),
                _ => SymExpr::Xor(left, right),
            }
        }
        6..=8 => match rng.below(6) {
            0 => SymExpr::Sdiv(same(rng), same(rng)),
            1 => SymExpr::Srem(same(rng), same(rng)),
            2 => SymExpr::Smod(same(rng), same(rng)),
            3 => SymExpr::Shl(same(rng), same(rng)),
            4 => SymExpr::Lshr(same(rng), same(rng)),
            _ => SymExpr::Ashr(same(rng), same(rng)),
        },
        9..=10 => SymExpr::Ite {
            cond: b(condition(rng, vars, depth - 1)),
            t: same(rng),
            f: if rng.below(3) == 0 {
                {
                    let w = narrower(rng, width);
                    b(term(rng, vars, w, depth - 1))
                }
            } else {
                same(rng)
            },
        },
        11..=12 if width < 64 => {
            let source = width + narrower(rng, 64 - width);
            let lsb = rng.below(u64::from(source - width + 1)) as u32;
            SymExpr::Extract {
                expr: b(term(rng, vars, source, depth - 1)),
                lsb,
                size: width,
            }
        }
        13..=14 if width > 1 => {
            let high = narrower(rng, width - 1);
            SymExpr::Concat(
                b(term(rng, vars, high, depth - 1)),
                b(term(rng, vars, width - high, depth - 1)),
            )
        }
        15..=16 if width == 8 => SymExpr::ArraySelect {
            array: b(array(rng, vars, depth - 1)),
            index: same(rng),
        },
        17 if width == 1 => condition(rng, vars, depth - 1),
        _ => vars.of_width(rng, width),
    }
}

fn array(rng: &mut Rng, vars: &Vars, depth: u32) -> SymExpr {
    if depth == 0 || rng.below(3) == 0 {
        return vars.memory.clone();
    }
    if rng.below(4) == 0 {
        return SymExpr::Ite {
            cond: Box::new(condition(rng, vars, depth - 1)),
            t: Box::new(array(rng, vars, depth - 1)),
            f: Box::new(array(rng, vars, depth - 1)),
        };
    }
    SymExpr::ArrayStore {
        array: Box::new(array(rng, vars, depth - 1)),
        index: Box::new(term(rng, vars, 8, depth - 1)),
        value: Box::new(term(rng, vars, 8, depth - 1)),
    }
}

fn condition(rng: &mut Rng, vars: &Vars, depth: u32) -> SymExpr {
    let width = WIDTHS[rng.below(WIDTHS.len() as u64) as usize];
    let left = Box::new(term(rng, vars, width, depth));
    let signed = rng.below(3) == 0;
    let right_width = if signed || rng.below(2) == 0 {
        width
    } else {
        narrower(rng, width)
    };
    let right = Box::new(term(rng, vars, right_width, depth));
    let (left, right) = if !signed && rng.below(2) == 0 {
        (right, left)
    } else {
        (left, right)
    };
    if signed {
        return match rng.below(3) {
            0 => SymExpr::Slt(left, right),
            1 => SymExpr::Sle(left, right),
            _ => SymExpr::Sgt(left, right),
        };
    }
    match rng.below(4) {
        0 => SymExpr::Eq(left, right),
        1 => SymExpr::Neq(left, right),
        2 => SymExpr::Ult(left, right),
        _ => SymExpr::Ule(left, right),
    }
}

/// Each `v<digits>` symbol renamed to `s<n>` by its first use in the
/// assertions, and the declarations sorted: two printouts of one formula
/// over different variables then compare equal.
fn canonical(script: &str) -> String {
    let (declarations, body): (Vec<&str>, Vec<&str>) = script
        .lines()
        .partition(|line| line.starts_with("(declare-const"));
    let mut names = std::collections::HashMap::new();
    let mut rename = |text: &str| {
        let mut out = String::new();
        let bytes = text.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            let at_symbol = bytes[i] == b'v'
                && (i == 0 || matches!(bytes[i - 1], b' ' | b'('))
                && bytes.get(i + 1).is_some_and(u8::is_ascii_digit);
            if at_symbol {
                let start = i;
                i += 1;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                let next = names.len();
                let n = *names.entry(text[start..i].to_string()).or_insert(next);
                out.push_str(&format!("s{n}"));
            } else {
                out.push(bytes[i] as char);
                i += 1;
            }
        }
        out
    };
    let body: Vec<String> = body.iter().map(|line| rename(line)).collect();
    let mut declarations: Vec<String> = declarations.iter().map(|line| rename(line)).collect();
    declarations.sort();
    format!("{}\n{}", declarations.join("\n"), body.join("\n"))
}

fn verdict(assertions: &[SymExpr]) -> SatResult {
    let mut solver = Solver::new();
    solver.set_conflict_budget(Some(500));
    for assertion in assertions {
        solver.assert(assertion.clone());
    }
    solver.check_sat().expect("check_sat")
}

#[test]
fn printing_what_was_read_reproduces_the_script() {
    let cases: u64 = std::env::var("FISSION_ROUND_TRIP_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(400);
    let mut rng = Rng(0x005E_ED0F_5C41_7E57);
    let vars = Vars::new();
    let (mut printed, mut decided) = (0, 0);
    for case in 0..cases {
        let assertions: Vec<SymExpr> = (0..1 + rng.below(3))
            .map(|_| {
                let depth = 1 + rng.below(4) as u32;
                condition(&mut rng, &vars, depth)
            })
            .collect();
        let Ok(first) = smtlib::script(&assertions) else {
            continue;
        };
        printed += 1;
        let read = parse_script(&first).unwrap_or_else(|err| panic!("case {case}: {err}\n{first}"));
        assert_eq!(read.check_sats, 1, "case {case}");
        assert_eq!(read.assertions.len(), assertions.len(), "case {case}");
        let second = smtlib::script(&read.assertions)
            .unwrap_or_else(|err| panic!("case {case}: reprint: {err}\n{first}"));
        assert_eq!(
            canonical(&first),
            canonical(&second),
            "case {case}: the reprint differs\n{first}\n{second}"
        );

        // Only the cheap ones: the verdict is a second check, not the point.
        if first.len() < 600 {
            let original = verdict(&assertions);
            assert_eq!(original, verdict(&read.assertions), "case {case}\n{first}");
            decided += usize::from(original != SatResult::Unknown);
        }
    }
    // The generator must mostly produce printable formulas, or this test
    // checks nothing.
    assert!(
        printed * 10 >= cases * 9,
        "only {printed} of {cases} printed"
    );
    assert!(decided > 0);
    eprintln!("round trip: {printed} of {cases} printed, {decided} decided both ways");
}

/// A script the printer could not have written but that is in the fragment:
/// both operands zero-extended, a `#x` literal, a Bool `ite`, `true`.
#[test]
fn scripts_from_elsewhere_in_the_fragment_read_with_their_meaning() {
    let script = parse_script(
        "(set-logic QF_BV)\n\
         (declare-fun a () (_ BitVec 4))\n\
         (declare-fun b () (_ BitVec 4))\n\
         ; both operands widened: the sum must not wrap at 4 bits\n\
         (assert (= (bvadd ((_ zero_extend 4) a) ((_ zero_extend 4) b)) #x1e))\n\
         (assert (ite (= a #xf) true (= #b1 #b0)))\n\
         (check-sat)\n",
    )
    .expect("reads");
    assert_eq!(verdict(&script.assertions), SatResult::Sat);
    // a = b = 15 is the only model: 15 + 15 = 30 = 0x1e in eight bits.
    let mut solver = Solver::new();
    for assertion in &script.assertions {
        solver.assert(assertion.clone());
    }
    let b = &script.declarations["b"];
    assert!(solver.is_true(&SymExpr::new_eq(b.clone(), SymExpr::new_const(15, 4))));
}
