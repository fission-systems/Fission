//! The local checker (RFC §7). Shares no code with the planner, the rules or
//! the materializer: it re-derives a block-tagged program from the
//! certificate and the body table, requires the emitted statements to equal
//! it, and rebuilds the CFG from the tagged program's textual flow.
//!
//! Provenance is the certificate's block index (decision Q4). The checker
//! never recovers a block from an emitted statement, so two blocks with
//! identical bodies cannot alias.
//!
//! It proves that the output realizes exactly the CFG's edges over unchanged
//! bodies. It does not prove that lowering was right (that is `verify`'s job).

use super::cert::{Arm, Edge, Exit, Region};
use super::cfg::{Cfg, Term};
use super::emit::{Stmt, Tables};

/// The clause of RFC §7 that rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Clause {
    Own,
    Edge,
    Pol,
    Eval,
    Scope,
    Cont,
    Prov,
    /// The certificate does not even name a well-formed program.
    Malformed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckError {
    pub clause: Clause,
    pub detail: String,
}

fn err<X>(clause: Clause, detail: impl Into<String>) -> Result<X, CheckError> {
    Err(CheckError {
        clause,
        detail: detail.into(),
    })
}

// ---- the block-tagged program -------------------------------------------

struct Item {
    b: usize,
    label: bool,
    term: Tail,
}

enum Tail {
    Fall,
    Goto(usize),
    Ret,
    If {
        negated: bool,
        then_: Vec<Item>,
        else_: Vec<Item>,
    },
}

fn scan_targets(cfg: &Cfg, r: &Region, set: &mut u64) -> Result<(), CheckError> {
    let mut one = |e: Edge| -> Result<(), CheckError> {
        match cfg.edge_target(e) {
            Some(t) => {
                *set |= 1 << t;
                Ok(())
            }
            None => err(Clause::Malformed, format!("edge {e:?} is not in the CFG")),
        }
    };
    match r {
        Region::Basic { exit, .. } => {
            if let Exit::Goto(e) = exit {
                one(*e)?;
            }
        }
        Region::Return(_) => {}
        Region::Conditional { t, f, .. } => {
            for a in [t, f] {
                match a {
                    Arm::Nested(_) | Arm::Transfer(Exit::Fallthrough(_)) => {}
                    Arm::Transfer(Exit::Goto(e)) => one(*e)?,
                }
            }
            for a in [t, f] {
                if let Arm::Nested(n) = a {
                    scan_targets(cfg, n, set)?;
                }
            }
        }
        Region::Sequence(a, b) => {
            scan_targets(cfg, a, set)?;
            scan_targets(cfg, b, set)?;
        }
    }
    Ok(())
}

fn expand(cfg: &Cfg, r: &Region, targeted: u64) -> Result<Vec<Item>, CheckError> {
    let label = |b: usize| targeted & (1 << b) != 0;
    match r {
        Region::Basic { block, exit } => {
            let Term::Br(_) = cfg.term(*block) else {
                return err(Clause::Malformed, format!("block {block} is not a Br"));
            };
            let e0 = Edge {
                src: *block,
                slot: 0,
            };
            let term = match exit {
                Exit::Fallthrough(e) if *e == e0 => Tail::Fall,
                Exit::Goto(e) if *e == e0 => Tail::Goto(cfg.edge_target(*e).unwrap()),
                _ => {
                    return err(
                        Clause::Edge,
                        format!("exit of block {block} names {exit:?}"),
                    );
                }
            };
            Ok(vec![Item {
                b: *block,
                label: label(*block),
                term,
            }])
        }
        Region::Return(b) => {
            let Term::Ret = cfg.term(*b) else {
                return err(Clause::Malformed, format!("block {b} is not a Ret"));
            };
            Ok(vec![Item {
                b: *b,
                label: label(*b),
                term: Tail::Ret,
            }])
        }
        Region::Conditional { block, t, f } => {
            let Term::Cond(..) = cfg.term(*block) else {
                return err(Clause::Malformed, format!("block {block} is not a Cond"));
            };
            let mut arms: Vec<Option<Vec<Item>>> = Vec::new(); // None = omitted
            for (a, slot) in [(t, 0u8), (f, 1u8)] {
                let edge = Edge { src: *block, slot };
                let want = cfg.edge_target(edge).unwrap();
                match a {
                    Arm::Nested(n) => {
                        if n.entry() != want {
                            return err(
                                Clause::Pol,
                                format!(
                                    "arm for slot {slot} of block {block} starts at {} not {want}",
                                    n.entry()
                                ),
                            );
                        }
                        arms.push(Some(expand(cfg, n, targeted)?));
                    }
                    Arm::Transfer(Exit::Fallthrough(e)) => {
                        if *e != edge {
                            return err(
                                Clause::Pol,
                                format!("fallthrough names {e:?}, arm is {edge:?}"),
                            );
                        }
                        arms.push(None);
                    }
                    Arm::Transfer(Exit::Goto(e)) => {
                        if *e != edge {
                            return err(Clause::Pol, format!("goto names {e:?}, arm is {edge:?}"));
                        }
                        // The goto becomes a one-statement list: a pseudo item.
                        arms.push(Some(vec![Item {
                            b: usize::MAX,
                            label: false,
                            term: Tail::Goto(want),
                        }]));
                    }
                }
            }
            let mut it = arms.into_iter();
            let (at, af) = (it.next().unwrap(), it.next().unwrap());
            let (negated, then_, else_) = match (at, af) {
                (None, Some(x)) => (true, x, Vec::new()),
                (Some(x), None) => (false, x, Vec::new()),
                (Some(x), Some(y)) => (false, x, y),
                (None, None) => return err(Clause::Malformed, "both arms omitted"),
            };
            Ok(vec![Item {
                b: *block,
                label: label(*block),
                term: Tail::If {
                    negated,
                    then_,
                    else_,
                },
            }])
        }
        Region::Sequence(a, b) => {
            let mut v = expand(cfg, a, targeted)?;
            v.extend(expand(cfg, b, targeted)?);
            Ok(v)
        }
    }
}

// ---- comparison with the emitted statements -----------------------------

fn compare<B: PartialEq, T: PartialEq>(
    items: &[Item],
    tables: &Tables<B, T>,
    got: &[Stmt<B, T>],
) -> Result<(), CheckError> {
    let mut pos = 0;
    let mut next = |want: &str| -> Result<&Stmt<B, T>, CheckError> {
        let s = got.get(pos);
        pos += 1;
        match s {
            Some(s) => Ok(s),
            None => err(Clause::Own, format!("emitted statements end before {want}")),
        }
    };
    for item in items {
        if item.b == usize::MAX {
            // A goto arm.
            let Tail::Goto(l) = item.term else {
                unreachable!()
            };
            match next("a goto")? {
                Stmt::Goto(x) if *x == l => {}
                _ => return err(Clause::Edge, format!("expected goto {l}")),
            }
            continue;
        }
        if item.label {
            match next("a label")? {
                Stmt::Label(x) if *x == item.b => {}
                _ => return err(Clause::Scope, format!("expected label {}", item.b)),
            }
        }
        match next("a body")? {
            Stmt::Body(x) if *x == tables.bodies[item.b] => {}
            _ => {
                return err(
                    Clause::Own,
                    format!("body of block {} differs or is misplaced", item.b),
                );
            }
        }
        match &item.term {
            Tail::Fall => {}
            Tail::Goto(l) => match next("a goto")? {
                Stmt::Goto(x) if x == l => {}
                _ => return err(Clause::Edge, format!("expected goto {l}")),
            },
            Tail::Ret => match (next("a return")?, &tables.terms[item.b]) {
                (Stmt::Return(x), Some(w)) if x == w => {}
                _ => return err(Clause::Own, format!("return of block {} differs", item.b)),
            },
            Tail::If {
                negated,
                then_,
                else_,
            } => {
                let s = next("an if")?;
                let Stmt::If {
                    cond,
                    negated: n2,
                    then_: t2,
                    else_: e2,
                } = s
                else {
                    return err(
                        Clause::Eval,
                        format!("block {} has no test after its body", item.b),
                    );
                };
                if tables.terms[item.b].as_ref() != Some(cond) {
                    return err(
                        Clause::Pol,
                        format!("test of block {} is not the host's condition", item.b),
                    );
                }
                if n2 != negated {
                    return err(Clause::Pol, format!("polarity of block {}", item.b));
                }
                compare(then_, tables, t2)?;
                compare(else_, tables, e2)?;
            }
        }
    }
    if pos != got.len() {
        return err(
            Clause::Own,
            "emitted statements continue past the certificate",
        );
    }
    Ok(())
}

// ---- C-edge / C-cont: rebuild the CFG from textual flow ------------------

fn first(list: &[Item], after: Option<usize>) -> Option<usize> {
    match list.first() {
        Some(i) if i.b == usize::MAX => match i.term {
            Tail::Goto(l) => Some(l),
            _ => None,
        },
        Some(i) => Some(i.b),
        None => after,
    }
}

struct Realized {
    edge: Edge,
    to: Option<usize>,
    fall: bool,
    in_if: bool,
}

fn flow(list: &[Item], after: Option<usize>, out: &mut Vec<Realized>) {
    for (i, item) in list.iter().enumerate() {
        if item.b == usize::MAX {
            continue;
        }
        let rest = first(&list[i + 1..], after);
        match &item.term {
            Tail::Fall => out.push(Realized {
                edge: Edge {
                    src: item.b,
                    slot: 0,
                },
                to: rest,
                fall: true,
                in_if: false,
            }),
            Tail::Goto(l) => out.push(Realized {
                edge: Edge {
                    src: item.b,
                    slot: 0,
                },
                to: Some(*l),
                fall: false,
                in_if: false,
            }),
            Tail::Ret => {}
            Tail::If {
                negated,
                then_,
                else_,
            } => {
                let (ts, es) = if *negated { (1, 0) } else { (0, 1) };
                out.push(Realized {
                    edge: Edge {
                        src: item.b,
                        slot: ts,
                    },
                    to: first(then_, rest),
                    fall: false,
                    in_if: true,
                });
                out.push(Realized {
                    edge: Edge {
                        src: item.b,
                        slot: es,
                    },
                    to: first(else_, rest),
                    fall: false,
                    in_if: true,
                });
                flow(then_, rest, out);
                flow(else_, rest, out);
            }
        }
    }
}

// ---- C-own and C-scope ---------------------------------------------------

fn count(list: &[Item], seen: &mut Vec<usize>) {
    for item in list {
        if item.b == usize::MAX {
            continue;
        }
        seen.push(item.b);
        if let Tail::If { then_, else_, .. } = &item.term {
            count(then_, seen);
            count(else_, seen);
        }
    }
}

fn scope(list: &[Item], visible: &mut Vec<u64>) -> Result<(), CheckError> {
    let here = list
        .iter()
        .filter(|i| i.b != usize::MAX && i.label)
        .fold(0u64, |m, i| m | (1 << i.b));
    visible.push(here);
    for item in list {
        match &item.term {
            Tail::Goto(l) => {
                if !visible.iter().any(|m| m & (1 << l) != 0) {
                    return err(
                        Clause::Scope,
                        format!("goto {l} has no label in an enclosing or equal list"),
                    );
                }
            }
            Tail::If { then_, else_, .. } => {
                scope(then_, visible)?;
                scope(else_, visible)?;
            }
            _ => {}
        }
    }
    visible.pop();
    Ok(())
}

/// Accept iff the emitted statements are exactly the certificate's program
/// over the table's bodies, and that program realizes exactly the CFG.
pub fn check<B: PartialEq, T: PartialEq>(
    cfg: &Cfg,
    tables: &Tables<B, T>,
    cert: &Region,
    emitted: &[Stmt<B, T>],
) -> Result<(), CheckError> {
    if tables.bodies.len() != cfg.n() || tables.terms.len() != cfg.n() {
        return err(Clause::Prov, "the body table does not cover every block");
    }
    let mut targeted = 0u64;
    scan_targets(cfg, cert, &mut targeted)?;
    let items = expand(cfg, cert, targeted)?;
    // C-own / C-prov / C-pol / C-eval: the text is the expansion.
    compare(&items, tables, emitted)?;
    // C-own: every block exactly once.
    let mut seen = Vec::new();
    count(&items, &mut seen);
    seen.sort_unstable();
    let want: Vec<usize> = (0..cfg.n()).collect();
    if seen != want {
        return err(Clause::Own, format!("blocks emitted: {seen:?}"));
    }
    // The function is entered at its first statement; that must be block 0
    // (CLOSE: entry(H) = v0). Found by the mutation campaign: without this the
    // edge check alone accepts a program that starts in the wrong block.
    if first(&items, None) != Some(0) {
        return err(
            Clause::Edge,
            format!(
                "the program starts at block {:?}, not the entry block 0",
                first(&items, None)
            ),
        );
    }
    // C-edge / C-cont: the realized edges are the CFG's edges.
    let mut realized = Vec::new();
    flow(&items, None, &mut realized);
    if realized.len() != cfg.all_edges().len() {
        return err(
            Clause::Edge,
            "the number of realized edges differs from the CFG",
        );
    }
    for r in &realized {
        let want = cfg.edge_target(r.edge);
        if want.is_none() || r.to != want {
            if r.fall && r.to.is_none() {
                return err(
                    Clause::Cont,
                    format!("block {} falls off the end", r.edge.src),
                );
            }
            if r.fall {
                return err(
                    Clause::Cont,
                    format!(
                        "block {} falls into {:?}, wants {:?}",
                        r.edge.src, r.to, want
                    ),
                );
            }
            // Polarity if the sibling edge would have matched.
            if r.in_if {
                let sib = Edge {
                    src: r.edge.src,
                    slot: 1 - r.edge.slot,
                };
                if cfg.edge_target(sib) == r.to {
                    return err(
                        Clause::Pol,
                        format!("edge {:?} realized as its sibling", r.edge),
                    );
                }
            }
            return err(
                Clause::Edge,
                format!("edge {:?} goes to {:?}, wants {:?}", r.edge, r.to, want),
            );
        }
    }
    // C-scope.
    scope(&items, &mut Vec::new())?;
    Ok(())
}
