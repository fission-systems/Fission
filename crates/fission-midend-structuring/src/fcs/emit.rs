//! Materialization: a certificate becomes statements (RFC §7).
//!
//! Generic over the opaque host-lowered pieces so the planner and checker can
//! be tested without a host: `B` is a block body, `T` a lowered terminator
//! (the snapshot condition of a `Cond`, the value of a `Ret`). FCS adds only
//! `Label`, `Goto`, `If`, and `Return` around them and never re-lowers either.

use std::collections::BTreeSet;

use super::cert::{Arm, Edge, Exit, Region};
use super::cfg::{Cfg, Term};

/// The body table of decision Q4: the host-lowered `(body, terminator)` per
/// block index, captured once before materialization. `terms[b]` is `Some`
/// for `Cond` (the condition) and `Ret` (the return) blocks.
#[derive(Clone, Debug)]
pub struct Tables<B, T> {
    pub bodies: Vec<B>,
    pub terms: Vec<Option<T>>,
}

/// An emitted statement. Labels are named after the block they precede.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Stmt<B, T> {
    Label(usize),
    Body(B),
    If {
        cond: T,
        negated: bool,
        then_: Vec<Stmt<B, T>>,
        else_: Vec<Stmt<B, T>>,
    },
    Goto(usize),
    Return(T),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EmitError {
    /// The certificate names an edge the CFG does not have.
    BadEdge(Edge),
    /// A block's terminator does not fit its role in the certificate.
    BadBlock(usize),
    /// The table has no terminator for a `Cond` or `Ret` block.
    MissingTerm(usize),
}

fn goto_edge(a: &Arm) -> Option<Edge> {
    match a {
        Arm::Transfer(Exit::Goto(e)) => Some(*e),
        _ => None,
    }
}

fn nested_arm(a: &Arm) -> Option<&Region> {
    match a {
        Arm::Nested(r) => Some(r),
        _ => None,
    }
}

fn note_target(cfg: &Cfg, e: Edge, out: &mut BTreeSet<usize>) -> Result<(), EmitError> {
    out.insert(cfg.edge_target(e).ok_or(EmitError::BadEdge(e))?);
    Ok(())
}

fn goto_targets(cfg: &Cfg, r: &Region, out: &mut BTreeSet<usize>) -> Result<(), EmitError> {
    match r {
        Region::Basic {
            exit: Exit::Goto(e),
            ..
        } => note_target(cfg, *e, out),
        Region::Basic { .. } | Region::Return(_) => Ok(()),
        Region::Conditional { t, f, .. } => {
            // In arm order: a nested arm's own targets come before the next arm.
            for a in [t, f] {
                if let Some(e) = goto_edge(a) {
                    note_target(cfg, e, out)?;
                }
                if let Some(n) = nested_arm(a) {
                    goto_targets(cfg, n, out)?;
                }
            }
            Ok(())
        }
        Region::Sequence(a, b) => {
            goto_targets(cfg, a, out)?;
            goto_targets(cfg, b, out)
        }
    }
}

/// Turn a certificate into statements. Polarity is derived: a
/// `Transfer(Fallthrough)` arm is the omitted one (the test is negated when
/// the omitted arm is the true arm); otherwise the original order is kept.
pub fn materialize<B: Clone, T: Clone>(
    cfg: &Cfg,
    cert: &Region,
    tables: &Tables<B, T>,
) -> Result<Vec<Stmt<B, T>>, EmitError> {
    let mut labels = BTreeSet::new();
    goto_targets(cfg, cert, &mut labels)?;
    let mut out = Vec::new();
    let emitter = Emitter {
        cfg,
        labels: &labels,
        tables,
    };
    emitter.region(cert, &mut out)?;
    Ok(out)
}

fn head<B: Clone, T: Clone>(
    b: usize,
    labels: &BTreeSet<usize>,
    tables: &Tables<B, T>,
    out: &mut Vec<Stmt<B, T>>,
) {
    if labels.contains(&b) {
        out.push(Stmt::Label(b));
    }
    out.push(Stmt::Body(tables.bodies[b].clone()));
}

/// What materialization reads while it walks the certificate.
struct Emitter<'a, B, T> {
    cfg: &'a Cfg,
    labels: &'a BTreeSet<usize>,
    tables: &'a Tables<B, T>,
}

impl<B: Clone, T: Clone> Emitter<'_, B, T> {
    /// The label (if some `goto` targets `b`) and the body of block `b`.
    fn head(&self, b: usize, out: &mut Vec<Stmt<B, T>>) {
        head(b, self.labels, self.tables, out);
    }

    fn term_of(&self, b: usize) -> Result<T, EmitError> {
        self.tables.terms[b]
            .clone()
            .ok_or(EmitError::MissingTerm(b))
    }

    fn goto(&self, e: Edge) -> Result<Stmt<B, T>, EmitError> {
        Ok(Stmt::Goto(
            self.cfg.edge_target(e).ok_or(EmitError::BadEdge(e))?,
        ))
    }

    fn basic(&self, block: usize, exit: &Exit, out: &mut Vec<Stmt<B, T>>) -> Result<(), EmitError> {
        if !matches!(self.cfg.term(block), Term::Br(_)) {
            return Err(EmitError::BadBlock(block));
        }
        self.head(block, out);
        if let Exit::Goto(e) = exit {
            out.push(self.goto(*e)?);
        }
        Ok(())
    }

    fn ret(&self, b: usize, out: &mut Vec<Stmt<B, T>>) -> Result<(), EmitError> {
        if !matches!(self.cfg.term(b), Term::Ret) {
            return Err(EmitError::BadBlock(b));
        }
        self.head(b, out);
        out.push(Stmt::Return(self.term_of(b)?));
        Ok(())
    }

    /// The statements of one non-omitted arm.
    fn arm(&self, a: &Arm) -> Result<Vec<Stmt<B, T>>, EmitError> {
        let mut v = Vec::new();
        match a {
            Arm::Nested(r) => self.region(r, &mut v)?,
            Arm::Transfer(Exit::Goto(e)) => v.push(self.goto(*e)?),
            Arm::Transfer(Exit::Fallthrough(_)) => {}
        }
        Ok(v)
    }

    fn conditional(
        &self,
        block: usize,
        (t, f): (&Arm, &Arm),
        out: &mut Vec<Stmt<B, T>>,
    ) -> Result<(), EmitError> {
        if !matches!(self.cfg.term(block), Term::Cond(..)) {
            return Err(EmitError::BadBlock(block));
        }
        self.head(block, out);
        let cond = self.term_of(block)?;
        let omitted = |a: &Arm| matches!(a, Arm::Transfer(Exit::Fallthrough(_)));
        // The omitted arm is the one the test falls past; the test is negated
        // when that is the true arm.
        let (negated, then_arm, else_arm) = match (omitted(t), omitted(f)) {
            (true, false) => (true, f, None),
            (false, true) => (false, t, None),
            (false, false) => (false, t, Some(f)),
            (true, true) => return Err(EmitError::BadBlock(block)),
        };
        out.push(Stmt::If {
            cond,
            negated,
            then_: self.arm(then_arm)?,
            else_: match else_arm {
                Some(a) => self.arm(a)?,
                None => Vec::new(),
            },
        });
        Ok(())
    }

    fn region(&self, r: &Region, out: &mut Vec<Stmt<B, T>>) -> Result<(), EmitError> {
        match r {
            Region::Basic { block, exit } => self.basic(*block, exit, out),
            Region::Return(b) => self.ret(*b, out),
            Region::Conditional { block, t, f } => self.conditional(*block, (t, f), out),
            Region::Sequence(a, b) => {
                self.region(a, out)?;
                self.region(b, out)
            }
        }
    }
}
