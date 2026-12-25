//! Running what FCS emits, for tests.
//!
//! The judge here is a run, not the checker: an interpreter of the emitted
//! statements that knows C's `switch` and `goto` takes the same decisions as a
//! walk over the original graph, and both must visit the same blocks in the
//! same order.

use fission_midend_structuring::fcs::cfg::{Cfg, Term, bits};
use fission_midend_structuring::fcs::emit::{CaseTable, Stmt, Tables};

pub type St = Stmt<usize, usize>;

/// Block `b` has body `b` and terminator `b`. A `switch` goes to its `i`-th
/// target for the value `i`, to the last one by default.
pub fn tables(cfg: &Cfg) -> Tables<usize, usize> {
    let cases = |b| match cfg.term(b) {
        Term::Switch(set) => {
            let values: Vec<(i64, usize)> = (0..).zip(bits(set)).collect();
            let default = values.last().map(|&(_, to)| to);
            Some(CaseTable::new(values, default))
        }
        _ => None,
    };
    Tables {
        bodies: (0..cfg.n()).collect(),
        terms: (0..cfg.n()).map(Some).collect(),
        cases: (0..cfg.n()).map(cases).collect(),
    }
}

// ---- running both sides ---------------------------------------------------

/// Which way a decision goes: any function of the block and of how often it
/// was asked before, the same one on both sides.
#[derive(Clone)]
pub struct Choices {
    seed: u64,
    asked: Vec<u64>,
}

impl Choices {
    pub fn new(seed: u64, n: usize) -> Choices {
        Choices {
            seed,
            asked: vec![0; n],
        }
    }

    fn choose(&mut self, b: usize, ways: usize) -> usize {
        self.asked[b] += 1;
        let mut x = self.seed ^ (b as u64 * 0x9E37_79B9) ^ (self.asked[b] << 40);
        x = (x ^ (x >> 31)).wrapping_mul(0x94D0_49BB_1331_11EB);
        x = (x ^ (x >> 29)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        ((x ^ (x >> 32)) % ways as u64) as usize
    }
}

/// A run is cut off after this many blocks.
const STEPS: usize = 60;

/// The blocks the graph visits from `cfg.entries()[entry]`.
pub fn walked(cfg: &Cfg, entry: usize, mut choices: Choices) -> Vec<usize> {
    let mut b = cfg.entries()[entry];
    let mut trace = vec![b];
    while trace.len() < STEPS {
        let ways = cfg.term(b).targets();
        b = match ways.len() {
            0 => break,
            1 => ways[0],
            n => ways[choices.choose(b, n)],
        };
        trace.push(b);
    }
    trace
}

/// How a statement list was left.
#[derive(Debug, PartialEq)]
enum Left {
    End,
    Goto(usize),
    /// By `return`, or the run is long enough.
    Over,
}

struct Machine<'a> {
    cfg: &'a Cfg,
    choices: Choices,
    trace: Vec<usize>,
}

impl Machine<'_> {
    /// Run a list from its start.
    fn list(&mut self, list: &[St]) -> Left {
        self.list_from(list, 0)
    }

    /// Run a list from position `at`, following a `goto` to a label in it.
    fn list_from(&mut self, list: &[St], mut at: usize) -> Left {
        while let Some(stmt) = list.get(at) {
            at += 1;
            match self.stmt(stmt) {
                Left::End => {}
                Left::Goto(l) => match label_in(list, l) {
                    Some(label) => at = label,
                    None => return Left::Goto(l),
                },
                Left::Over => return Left::Over,
            }
        }
        Left::End
    }

    fn stmt(&mut self, stmt: &St) -> Left {
        match stmt {
            Stmt::Label(_) => Left::End,
            Stmt::Body(_) if self.trace.len() == STEPS => Left::Over,
            Stmt::Body(b) => {
                self.trace.push(*b);
                Left::End
            }
            Stmt::Goto(l) => Left::Goto(*l),
            Stmt::Return(_) => Left::Over,
            Stmt::If {
                cond,
                negated,
                then_,
                else_,
            } => match (self.choices.choose(*cond, 2) == 0) != *negated {
                true => self.list(then_),
                false => self.list(else_),
            },
            Stmt::Switch { selector, cases } => {
                let ways = self.cfg.term(*selector).targets().len();
                let value = self.choices.choose(*selector, ways) as i64;
                let listed = cases.iter().find(|c| c.values.contains(&value));
                let case = listed.or_else(|| cases.iter().find(|c| c.is_default));
                case.map_or(Left::End, |case| self.list(&case.body))
            }
        }
    }
}

fn label_in(list: &[St], block: usize) -> Option<usize> {
    list.iter().position(|s| *s == Stmt::Label(block))
}

/// The blocks `stmts` visit from `cfg.entries()[entry]`: from the first
/// statement for entry 0, from the entry's label for a later one.
pub fn ran(cfg: &Cfg, stmts: &[St], entry: usize, choices: Choices) -> Vec<usize> {
    let mut machine = Machine {
        cfg,
        choices,
        trace: Vec::new(),
    };
    let start = match entry {
        0 => 0,
        later => label_in(stmts, cfg.entries()[later]).expect("a later entry has a label"),
    };
    let left = machine.list_from(stmts, start);
    assert_eq!(left, Left::Over, "a run ends in a return: {stmts:?}");
    machine.trace
}

/// Whether every tried run of `stmts`, `runs` from each entry, is the graph's.
pub fn follows(cfg: &Cfg, stmts: &[St], runs: u64) -> bool {
    (0..cfg.entries().len()).all(|entry| {
        (0..runs).all(|seed| {
            let choices = Choices::new(seed * 0x1234_5677, cfg.n());
            ran(cfg, stmts, entry, choices.clone()) == walked(cfg, entry, choices)
        })
    })
}

// ---- reading the output ---------------------------------------------------

/// The statements as one line, for a test to state a shape.
pub fn shape(stmts: &[St]) -> String {
    let one = |s: &St| match s {
        Stmt::Label(b) => format!("L{b}:"),
        Stmt::Body(b) => format!("{b}"),
        Stmt::Goto(b) => format!("goto {b}"),
        Stmt::Return(_) => "return".into(),
        Stmt::If {
            negated,
            then_,
            else_,
            ..
        } => {
            let not = if *negated { "!" } else { "" };
            match else_.is_empty() {
                true => format!("if{not}({})", shape(then_)),
                false => format!("if{not}({} | {})", shape(then_), shape(else_)),
            }
        }
        Stmt::Switch { cases, .. } => {
            let arms: Vec<String> = cases.iter().map(|c| shape(&c.body)).collect();
            format!("switch({})", arms.join(" | "))
        }
    };
    stmts.iter().map(one).collect::<Vec<_>>().join(" ")
}
