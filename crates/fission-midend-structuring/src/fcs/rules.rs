//! The frontier contract algebra (RFC §4): candidates with an interface and
//! the inference rules BASIC / RET / COND / SEQ / CLOSE.
//!
//! The rules are the *definition* of the derivation space. Both the
//! exhaustive [`super::oracle`] and the [`super::chart`] call them; neither
//! adds applicability conditions of its own. Side conditions depend only on
//! interfaces, never on costs (Lemma M(a)).

use std::rc::Rc;

use super::cert::{Arm, Cost, Edge, Exit, Region};
use super::cfg::{Cfg, Term, edges};

/// Label scope policy (RFC §4.3). `E` is the P0 policy. `F` (function-wide
/// labels) exists only so the Oracle can measure whether it would ever help
/// (RFC §9.2 item 4); it is not materializable and not used by the chart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    E,
    F,
}

/// Everything a rule needs besides its premises.
#[derive(Clone, Copy)]
pub struct Ctx<'a> {
    pub cfg: &'a Cfg,
    pub h_max: u32,
    pub scope: Scope,
}

/// A candidate: an expression plus its interface and cost (RFC §4.1).
#[derive(Clone, Debug)]
pub struct Cand {
    pub own: u64,
    pub entry: usize,
    pub top: u64,
    /// The block that must be textually next; `None` is `⊥`.
    pub cont: Option<usize>,
    /// Pending explicit gotos, as an edge set.
    pub ext: u128,
    pub cost: Cost,
    pub expr: Rc<Region>,
}

/// The chart key: candidates with different keys are never compared by cost.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Key {
    pub own: u64,
    pub entry: usize,
    pub top: u64,
    pub cont: Option<usize>,
    pub ext: u128,
}

impl Cand {
    pub fn key(&self) -> Key {
        Key {
            own: self.own,
            entry: self.entry,
            top: self.top,
            cont: self.cont,
            ext: self.ext,
        }
    }

    /// CLOSE: a closed derivation is the only kind that may be emitted.
    pub fn is_closed(&self, cfg: &Cfg) -> bool {
        self.own == cfg.all() && self.entry == 0 && self.cont.is_none() && self.ext == 0
    }
}

/// How a `Conditional` arm is filled when forming COND.
#[derive(Clone, Copy)]
pub enum ArmIn<'a> {
    Nested(&'a Cand),
    Fall,
    Goto,
}

fn bit(b: usize) -> u64 {
    1 << b
}

/// BASIC-FALL, BASIC-GOTO and RET for a block that is not a `Cond`.
pub fn leaves(ctx: &Ctx, b: usize) -> Vec<Cand> {
    let edge = Edge { src: b, slot: 0 };
    match ctx.cfg.term(b) {
        Term::Br(v) => vec![
            Cand {
                own: bit(b),
                entry: b,
                top: bit(b),
                cont: Some(v),
                ext: 0,
                cost: Cost {
                    g: 0,
                    d: 0,
                    a: 1,
                    h: 0,
                },
                expr: Rc::new(Region::Basic {
                    block: b,
                    exit: Exit::Fallthrough(edge),
                }),
            },
            Cand {
                own: bit(b),
                entry: b,
                top: bit(b),
                cont: None,
                ext: edge.bit(),
                cost: Cost {
                    g: 1,
                    d: 0,
                    a: 2,
                    h: 0,
                },
                expr: Rc::new(Region::Basic {
                    block: b,
                    exit: Exit::Goto(edge),
                }),
            },
        ],
        Term::Ret => vec![Cand {
            own: bit(b),
            entry: b,
            top: bit(b),
            cont: None,
            ext: 0,
            cost: Cost {
                g: 0,
                d: 0,
                a: 1,
                h: 0,
            },
            expr: Rc::new(Region::Return(b)),
        }],
        Term::Cond(..) => vec![],
    }
}

/// The set-level side conditions of COND (C2, C3 and the E-scope corollary
/// C3'). Independent of costs and of the arms' interfaces beyond their owned
/// sets, so callers may test them before enumerating arm candidates.
pub fn cond_sets_ok(ctx: &Ctx, b: usize, own_t: u64, own_f: u64) -> bool {
    let Term::Cond(st, sf) = ctx.cfg.term(b) else {
        return false;
    };
    if own_t & own_f != 0 || (own_t | own_f) & bit(b) != 0 {
        return false;
    }
    if ctx.scope == Scope::E {
        // C3: no edge between the arms; C3': b's other edge may not enter a
        // sibling's nested list either (E forbids jumping into it).
        if ctx.cfg.succ_of(own_t) & own_f != 0 || ctx.cfg.succ_of(own_f) & own_t != 0 {
            return false;
        }
        if bit(st) & own_f != 0 || bit(sf) & own_t != 0 {
            return false;
        }
    }
    true
}

/// COND (RFC §4.2).
pub fn cond(ctx: &Ctx, b: usize, at: ArmIn, af: ArmIn) -> Option<Cand> {
    let Term::Cond(st, sf) = ctx.cfg.term(b) else {
        return None;
    };
    let et = Edge { src: b, slot: 0 };
    let ef = Edge { src: b, slot: 1 };
    // C5 (stated for the checker).
    if matches!((at, af), (ArmIn::Fall, ArmIn::Fall)) {
        return None;
    }
    let own_of = |a: &ArmIn| match a {
        ArmIn::Nested(h) => h.own,
        _ => 0,
    };
    let (own_t, own_f) = (own_of(&at), own_of(&af));
    // C1: a nested arm is entered at the edge's target.
    if let ArmIn::Nested(h) = at {
        if h.entry != st {
            return None;
        }
    }
    if let ArmIn::Nested(h) = af {
        if h.entry != sf {
            return None;
        }
    }
    if !cond_sets_ok(ctx, b, own_t, own_f) {
        return None;
    }
    // C4: every normal-flow edge leaving the result targets one block.
    let mut cont: Option<usize> = None;
    let add = |t: usize, cont: &mut Option<usize>| -> bool {
        match *cont {
            None => {
                *cont = Some(t);
                true
            }
            Some(x) => x == t,
        }
    };
    for (arm, s) in [(&at, st), (&af, sf)] {
        let ok = match arm {
            ArmIn::Nested(h) => match h.cont {
                Some(k) => add(k, &mut cont),
                None => true,
            },
            ArmIn::Fall => add(s, &mut cont),
            ArmIn::Goto => true,
        };
        if !ok {
            return None;
        }
    }
    let own = bit(b) | own_t | own_f;
    // I3.
    if let Some(k) = cont {
        if own & bit(k) != 0 {
            return None;
        }
    }
    let top = match ctx.scope {
        Scope::E => bit(b),
        Scope::F => own,
    };
    // C6 / I2: every edge entering the result from outside targets an offered block.
    for v in super::cfg::bits(own & !top) {
        if ctx.cfg.pred(v) & !own != 0 {
            return None;
        }
    }
    let mut ext = 0u128;
    let mut goto_arms = 0u32;
    let mut cost = Cost::default();
    cost.a = 2;
    for (arm, e, depth_own) in [(&at, et, own_t), (&af, ef, own_f)] {
        match arm {
            ArmIn::Nested(h) => {
                ext |= h.ext;
                cost.g += h.cost.g;
                cost.d += h.cost.d + depth_own.count_ones();
                cost.a += h.cost.a;
                cost.h = cost.h.max(1 + h.cost.h);
            }
            ArmIn::Fall => {}
            ArmIn::Goto => {
                ext |= e.bit();
                goto_arms += 1;
            }
        }
    }
    cost.g += goto_arms;
    cost.a += goto_arms;
    cost.h = cost.h.max(1);
    if cost.h > ctx.h_max {
        return None;
    }
    // C7 (found by the P0-B invariant test): under E a pending goto whose
    // target lies inside the result can never be resolved, because SEQ only
    // resolves edges across operands, so no closed derivation contains it.
    // Rejecting it removes dead candidates and no closed derivation.
    if ctx.scope == Scope::E {
        for e in edges(ext) {
            if let Some(t) = ctx.cfg.edge_target(e) {
                if own & bit(t) != 0 {
                    return None;
                }
            }
        }
    }
    // Under F every label of the function is visible, so a pending edge
    // whose target lies inside the result resolves here.
    if ctx.scope == Scope::F {
        for e in edges(ext) {
            if let Some(t) = ctx.cfg.edge_target(e) {
                if own & bit(t) != 0 {
                    ext &= !e.bit();
                }
            }
        }
    }
    let arm_of = |a: &ArmIn, e: Edge| match a {
        ArmIn::Nested(h) => Arm::Nested(Rc::clone(&h.expr)),
        ArmIn::Fall => Arm::Transfer(Exit::Fallthrough(e)),
        ArmIn::Goto => Arm::Transfer(Exit::Goto(e)),
    };
    Some(Cand {
        own,
        entry: b,
        top,
        cont,
        ext,
        cost,
        expr: Rc::new(Region::Conditional {
            block: b,
            t: arm_of(&at, et),
            f: arm_of(&af, ef),
        }),
    })
}

/// SEQ (RFC §4.2).
pub fn seq(ctx: &Ctx, h1: &Cand, h2: &Cand) -> Option<Cand> {
    if h1.own & h2.own != 0 {
        return None;
    }
    // Q1: normal flow of H1 enters H2's first block.
    if let Some(k) = h1.cont {
        if k != h2.entry {
            return None;
        }
    }
    // Q3 (I3 for the result).
    if let Some(k) = h2.cont {
        if h1.own & bit(k) != 0 {
            return None;
        }
    }
    // Q2: gotos into the other operand must land on an offered label.
    let mut res1 = 0u128;
    for e in edges(h1.ext) {
        let t = ctx.cfg.edge_target(e)?;
        if h2.own & bit(t) != 0 {
            if h2.top & bit(t) == 0 {
                return None;
            }
            res1 |= e.bit();
        }
    }
    let mut res2 = 0u128;
    for e in edges(h2.ext) {
        let t = ctx.cfg.edge_target(e)?;
        if h1.own & bit(t) != 0 {
            if h1.top & bit(t) == 0 {
                return None;
            }
            res2 |= e.bit();
        }
    }
    Some(Cand {
        own: h1.own | h2.own,
        entry: h1.entry,
        top: h1.top | h2.top,
        cont: h2.cont,
        ext: (h1.ext & !res1) | (h2.ext & !res2),
        cost: h1.cost.add(&h2.cost),
        expr: Rc::new(Region::Sequence(Rc::clone(&h1.expr), Rc::clone(&h2.expr))),
    })
}

/// The all-goto (seed) derivation of Lemma R, or `None` when `h_max` is too
/// small for a `Cond` block (A8).
pub fn seed(ctx: &Ctx) -> Option<Cand> {
    let n = ctx.cfg.n();
    let leaf = |b: usize| -> Option<Cand> {
        match ctx.cfg.term(b) {
            Term::Br(_) => leaves(ctx, b).into_iter().find(|c| c.cont.is_none()),
            Term::Ret => leaves(ctx, b).into_iter().next(),
            Term::Cond(..) => cond(ctx, b, ArmIn::Goto, ArmIn::Goto),
        }
    };
    let mut acc = leaf(0)?;
    for b in 1..n {
        let next = leaf(b)?;
        acc = seq(ctx, &acc, &next)?;
    }
    Some(acc)
}
