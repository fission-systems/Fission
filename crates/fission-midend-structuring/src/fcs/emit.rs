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

fn goto_targets(cfg: &Cfg, r: &Region, out: &mut BTreeSet<usize>) -> Result<(), EmitError> {
    let target = |e: Edge, out: &mut BTreeSet<usize>| -> Result<(), EmitError> {
        out.insert(cfg.edge_target(e).ok_or(EmitError::BadEdge(e))?);
        Ok(())
    };
    match r {
        Region::Basic { exit, .. } => {
            if let Exit::Goto(e) = exit {
                target(*e, out)?;
            }
        }
        Region::Return(_) => {}
        Region::Conditional { t, f, .. } => {
            for a in [t, f] {
                match a {
                    Arm::Nested(r) => goto_targets(cfg, r, out)?,
                    Arm::Transfer(Exit::Goto(e)) => target(*e, out)?,
                    Arm::Transfer(Exit::Fallthrough(_)) => {}
                }
            }
        }
        Region::Sequence(a, b) => {
            goto_targets(cfg, a, out)?;
            goto_targets(cfg, b, out)?;
        }
    }
    Ok(())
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
    emit(cfg, cert, &labels, tables, &mut out)?;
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

fn emit<B: Clone, T: Clone>(
    cfg: &Cfg,
    r: &Region,
    labels: &BTreeSet<usize>,
    tables: &Tables<B, T>,
    out: &mut Vec<Stmt<B, T>>,
) -> Result<(), EmitError> {
    match r {
        Region::Basic { block, exit } => {
            if !matches!(cfg.term(*block), Term::Br(_)) {
                return Err(EmitError::BadBlock(*block));
            }
            head(*block, labels, tables, out);
            if let Exit::Goto(e) = exit {
                out.push(Stmt::Goto(
                    cfg.edge_target(*e).ok_or(EmitError::BadEdge(*e))?,
                ));
            }
        }
        Region::Return(b) => {
            if !matches!(cfg.term(*b), Term::Ret) {
                return Err(EmitError::BadBlock(*b));
            }
            head(*b, labels, tables, out);
            let t = tables.terms[*b].clone().ok_or(EmitError::MissingTerm(*b))?;
            out.push(Stmt::Return(t));
        }
        Region::Conditional { block, t, f } => {
            if !matches!(cfg.term(*block), Term::Cond(..)) {
                return Err(EmitError::BadBlock(*block));
            }
            head(*block, labels, tables, out);
            let cond = tables.terms[*block]
                .clone()
                .ok_or(EmitError::MissingTerm(*block))?;
            let arm = |a: &Arm| -> Result<Vec<Stmt<B, T>>, EmitError> {
                let mut v = Vec::new();
                match a {
                    Arm::Nested(r) => emit(cfg, r, labels, tables, &mut v)?,
                    Arm::Transfer(Exit::Goto(e)) => v.push(Stmt::Goto(
                        cfg.edge_target(*e).ok_or(EmitError::BadEdge(*e))?,
                    )),
                    Arm::Transfer(Exit::Fallthrough(_)) => {}
                }
                Ok(v)
            };
            let t_omitted = matches!(t, Arm::Transfer(Exit::Fallthrough(_)));
            let f_omitted = matches!(f, Arm::Transfer(Exit::Fallthrough(_)));
            let stmt = if t_omitted && !f_omitted {
                Stmt::If {
                    cond,
                    negated: true,
                    then_: arm(f)?,
                    else_: Vec::new(),
                }
            } else if f_omitted && !t_omitted {
                Stmt::If {
                    cond,
                    negated: false,
                    then_: arm(t)?,
                    else_: Vec::new(),
                }
            } else if !t_omitted && !f_omitted {
                Stmt::If {
                    cond,
                    negated: false,
                    then_: arm(t)?,
                    else_: arm(f)?,
                }
            } else {
                return Err(EmitError::BadBlock(*block));
            };
            out.push(stmt);
        }
        Region::Sequence(a, b) => {
            emit(cfg, a, labels, tables, out)?;
            emit(cfg, b, labels, tables, out)?;
        }
    }
    Ok(())
}
