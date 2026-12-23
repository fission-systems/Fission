//! The frontier contract algebra (RFC §4): candidates with an interface and
//! the inference rules BASIC / RET / COND / SWITCH / SEQ / CLOSE.
//!
//! The rules are the *definition* of the derivation space. Both the
//! exhaustive [`super::oracle`] and the [`super::chart`] call them; neither
//! adds applicability conditions of its own. Side conditions depend only on
//! interfaces, never on costs (Lemma M(a)).

use std::rc::Rc;

use super::cert::{Arm, Cost, Edge, Exit, Region};
use super::cfg::{Cfg, Term, bits};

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

/// How an arm is filled when forming COND or SWITCH.
#[derive(Clone, Copy)]
pub enum ArmIn<'a> {
    Nested(&'a Cand),
    Fall,
    Goto,
}

fn bit(b: usize) -> u64 {
    1 << b
}

/// BASIC-FALL, BASIC-GOTO and RET for a block that decides nothing.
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
                ext: ctx.cfg.edge_bit(edge),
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
        Term::Cond(..) | Term::Switch(_) => vec![],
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
    ctx.scope != Scope::E || e_scope_arms_ok(ctx, (st, sf), own_t, own_f)
}

/// C3: no edge between the arms; C3': `b`'s other edge may not enter a
/// sibling's nested list either (E forbids jumping into it).
fn e_scope_arms_ok(ctx: &Ctx, (st, sf): (usize, usize), own_t: u64, own_f: u64) -> bool {
    ctx.cfg.succ_of(own_t) & own_f == 0
        && ctx.cfg.succ_of(own_f) & own_t == 0
        && bit(st) & own_f == 0
        && bit(sf) & own_t == 0
}

fn nested_own(a: &ArmIn) -> u64 {
    match a {
        ArmIn::Nested(h) => h.own,
        _ => 0,
    }
}

/// C1: a nested arm is entered at the edge's target.
fn arms_enter_at_targets(at: &ArmIn, af: &ArmIn, st: usize, sf: usize) -> bool {
    let enters = |a: &ArmIn, target: usize| match a {
        ArmIn::Nested(h) => h.entry == target,
        _ => true,
    };
    enters(at, st) && enters(af, sf)
}

/// The block normal flow offers after one arm, if any: a nested arm's own
/// `cont`, the edge target for a fallthrough, nothing for a goto.
fn offered_cont(arm: &ArmIn, target: usize) -> Option<usize> {
    match arm {
        ArmIn::Nested(h) => h.cont,
        ArmIn::Fall => Some(target),
        ArmIn::Goto => None,
    }
}

/// C4: every normal-flow edge leaving the result targets one block. The outer
/// `None` is a violation; the inner one is `⊥`.
fn merged_cont<'a>(
    arms: impl IntoIterator<Item = (&'a ArmIn<'a>, usize)>,
) -> Option<Option<usize>> {
    arms.into_iter()
        .filter_map(|(arm, s)| offered_cont(arm, s))
        .try_fold(None, |acc, k| match acc {
            Some(x) if x != k => None,
            _ => Some(Some(k)),
        })
}

/// C6 / I2: every edge entering the result from outside targets an offered
/// block.
fn entering_edges_target_offered(ctx: &Ctx, own: u64, top: u64) -> bool {
    super::cfg::bits(own & !top).all(|v| ctx.cfg.pred(v) & !own == 0)
}

/// The pending explicit gotos and the cost of a COND or SWITCH over these arms.
fn arms_cost_and_ext<'a>(
    ctx: &Ctx,
    arms: impl IntoIterator<Item = (&'a ArmIn<'a>, Edge)>,
) -> (Cost, u128) {
    let mut ext = 0u128;
    let mut goto_arms = 0u32;
    let mut cost = Cost {
        a: 2,
        ..Cost::default()
    };
    for (arm, e) in arms {
        match arm {
            ArmIn::Nested(h) => {
                ext |= h.ext;
                cost.g += h.cost.g;
                cost.d += h.cost.d + h.own.count_ones();
                cost.a += h.cost.a;
                cost.h = cost.h.max(1 + h.cost.h);
            }
            ArmIn::Fall => {}
            ArmIn::Goto => {
                ext |= ctx.cfg.edge_bit(e);
                goto_arms += 1;
            }
        }
    }
    cost.g += goto_arms;
    cost.a += goto_arms;
    cost.h = cost.h.max(1);
    (cost, ext)
}

/// The pending edges of `ext` whose target lies inside `own`.
fn edges_landing_inside<'a>(
    ctx: &'a Ctx<'_>,
    ext: u128,
    own: u64,
) -> impl Iterator<Item = Edge> + 'a {
    (ctx.cfg.edges_in(ext))
        .filter(move |&e| ctx.cfg.edge_target(e).is_some_and(|t| own & bit(t) != 0))
}

/// The scope-dependent treatment of pending gotos that land inside the
/// result: `None` rejects the candidate, otherwise the remaining pending set.
///
/// C7 (found by the P0-B invariant test): under E a pending goto whose
/// target lies inside the result can never be resolved, because SEQ only
/// resolves edges across operands, so no closed derivation contains it.
/// Rejecting it removes dead candidates and no closed derivation. Under F
/// every label of the function is visible, so such an edge resolves here.
fn settle_pending(ctx: &Ctx, own: u64, ext: u128) -> Option<u128> {
    let mut inside = edges_landing_inside(ctx, ext, own).peekable();
    match ctx.scope {
        Scope::E if inside.peek().is_some() => None,
        Scope::E => Some(ext),
        Scope::F => Some(inside.fold(ext, |left, e| left & !ctx.cfg.edge_bit(e))),
    }
}

fn arm_region(a: &ArmIn, e: Edge) -> Arm {
    match a {
        ArmIn::Nested(h) => Arm::Nested(Rc::clone(&h.expr)),
        ArmIn::Fall => Arm::Transfer(Exit::Fallthrough(e)),
        ArmIn::Goto => Arm::Transfer(Exit::Goto(e)),
    }
}

/// C5, C1, C2, C3 (stated for the checker): the arm choice is admissible
/// before any interface is computed.
fn arms_admissible(
    ctx: &Ctx,
    b: usize,
    (at, af): (&ArmIn, &ArmIn),
    (st, sf): (usize, usize),
) -> bool {
    !matches!((at, af), (ArmIn::Fall, ArmIn::Fall))
        && arms_enter_at_targets(at, af, st, sf)
        && cond_sets_ok(ctx, b, nested_own(at), nested_own(af))
}

/// I3 and C6 / I2 for the result `own` offering `top`, leaving by `cont`.
fn result_interface_ok(ctx: &Ctx, own: u64, top: u64, cont: Option<usize>) -> bool {
    !cont.is_some_and(|k| own & bit(k) != 0) && entering_edges_target_offered(ctx, own, top)
}

/// COND (RFC §4.2).
pub fn cond(ctx: &Ctx, b: usize, at: ArmIn, af: ArmIn) -> Option<Cand> {
    let Term::Cond(st, sf) = ctx.cfg.term(b) else {
        return None;
    };
    if !arms_admissible(ctx, b, (&at, &af), (st, sf)) {
        return None;
    }
    let cont = merged_cont([(&at, st), (&af, sf)])?;
    let own = bit(b) | nested_own(&at) | nested_own(&af);
    let top = match ctx.scope {
        Scope::E => bit(b),
        Scope::F => own,
    };
    if !result_interface_ok(ctx, own, top, cont) {
        return None;
    }
    let edges2 = [Edge { src: b, slot: 0 }, Edge { src: b, slot: 1 }];
    let (cost, ext) = arms_cost_and_ext(ctx, [(&at, edges2[0]), (&af, edges2[1])]);
    if cost.h > ctx.h_max {
        return None;
    }
    let ext = settle_pending(ctx, own, ext)?;
    Some(Cand {
        own,
        entry: b,
        top,
        cont,
        ext,
        cost,
        expr: Rc::new(Region::Conditional {
            block: b,
            t: arm_region(&at, edges2[0]),
            f: arm_region(&af, edges2[1]),
        }),
    })
}

/// The blocks of `rest` that each target of `b`'s `switch` leads to within
/// `rest`: its arm, or nothing for a target outside. `None` when `rest` is not
/// such arms, or two of them meet.
///
/// An arm is entered at its target only, so it holds exactly the blocks reached
/// from there; there is one way to divide `rest`, not one per subset.
pub fn switch_sets(ctx: &Ctx, b: usize, rest: u64) -> Option<Vec<(usize, u64)>> {
    let Term::Switch(targets) = ctx.cfg.term(b) else {
        return None;
    };
    let mut held = 0u64;
    let mut sets = Vec::new();
    for target in bits(targets) {
        let set = reached_within(ctx.cfg, target, rest);
        if held & set != 0 {
            return None;
        }
        held |= set;
        sets.push((target, set));
    }
    (held == rest).then_some(sets)
}

fn reached_within(cfg: &Cfg, start: usize, within: u64) -> u64 {
    let mut seen = bit(start) & within;
    loop {
        let next = seen | (cfg.succ_of(seen) & within);
        if next == seen {
            return seen;
        }
        seen = next;
    }
}

/// An arm that enters its target and does not name it when the target is what
/// follows the `switch`: jumping there says the same with a `goto` more.
fn no_goto_to_what_follows(cont: Option<usize>, arms: &[ArmIn], targets: &[usize]) -> bool {
    let mut each = arms.iter().zip(targets);
    !each.any(|(arm, &target)| matches!(arm, ArmIn::Goto) && Some(target) == cont)
}

/// C1, C2 and C3 for a `switch`: every nested arm is the set its target has.
fn switch_arms_admissible(ctx: &Ctx, b: usize, own: u64, arms: &[ArmIn]) -> bool {
    let Some(sets) = switch_sets(ctx, b, own & !bit(b)) else {
        return false;
    };
    sets.len() == arms.len()
        && (sets.iter().zip(arms)).all(|(&(target, set), arm)| match arm {
            ArmIn::Nested(h) => h.entry == target && h.own == set,
            ArmIn::Fall | ArmIn::Goto => set == 0,
        })
}

/// SWITCH: one arm per distinct target, in slot order. The side conditions are
/// those of COND, for any number of arms. A `case` never runs into the next: an
/// arm that ends where another begins gets there by `goto`.
pub fn switch(ctx: &Ctx, b: usize, arms: &[ArmIn]) -> Option<Cand> {
    let targets = ctx.cfg.term(b).targets();
    let own = arms.iter().fold(bit(b), |own, arm| own | nested_own(arm));
    if !switch_arms_admissible(ctx, b, own, arms) {
        return None;
    }
    let cont = merged_cont(arms.iter().zip(targets.iter().copied()))?;
    let top = match ctx.scope {
        Scope::E => bit(b),
        Scope::F => own,
    };
    if !result_interface_ok(ctx, own, top, cont) || !no_goto_to_what_follows(cont, arms, &targets) {
        return None;
    }
    let edges = ctx.cfg.edges_of(b);
    let (cost, ext) = arms_cost_and_ext(ctx, arms.iter().zip(edges.iter().copied()));
    if cost.h > ctx.h_max {
        return None;
    }
    let ext = settle_pending(ctx, own, ext)?;
    let arms = arms.iter().zip(edges).map(|(arm, e)| arm_region(arm, e));
    Some(Cand {
        own,
        entry: b,
        top,
        cont,
        ext,
        cost,
        expr: Rc::new(Region::Switch {
            block: b,
            arms: arms.collect(),
        }),
    })
}

/// Q2 for one operand: the edges of `from` that land in `into` must land on
/// an offered label. `None` is a violation; otherwise the resolved edges.
fn resolve_across(ctx: &Ctx, from: &Cand, into: &Cand) -> Option<u128> {
    let mut resolved = 0u128;
    for e in ctx.cfg.edges_in(from.ext) {
        let t = ctx.cfg.edge_target(e)?;
        if into.own & bit(t) != 0 {
            if into.top & bit(t) == 0 {
                return None;
            }
            resolved |= ctx.cfg.edge_bit(e);
        }
    }
    Some(resolved)
}

/// SEQ (RFC §4.2).
pub fn seq(ctx: &Ctx, h1: &Cand, h2: &Cand) -> Option<Cand> {
    if h1.own & h2.own != 0 {
        return None;
    }
    // Q1: normal flow of H1 enters H2's first block.
    if h1.cont.is_some_and(|k| k != h2.entry) {
        return None;
    }
    // Q3 (I3 for the result).
    if h2.cont.is_some_and(|k| h1.own & bit(k) != 0) {
        return None;
    }
    // Q2: gotos into the other operand must land on an offered label.
    let res1 = resolve_across(ctx, h1, h2)?;
    let res2 = resolve_across(ctx, h2, h1)?;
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
/// small for a block that decides (A8).
pub fn seed(ctx: &Ctx) -> Option<Cand> {
    let n = ctx.cfg.n();
    let leaf = |b: usize| -> Option<Cand> {
        match ctx.cfg.term(b) {
            Term::Br(_) => leaves(ctx, b).into_iter().find(|c| c.cont.is_none()),
            Term::Ret => leaves(ctx, b).into_iter().next(),
            Term::Cond(..) => cond(ctx, b, ArmIn::Goto, ArmIn::Goto),
            Term::Switch(targets) => {
                switch(ctx, b, &vec![ArmIn::Goto; targets.count_ones() as usize])
            }
        }
    };
    let mut acc = leaf(0)?;
    for b in 1..n {
        let next = leaf(b)?;
        acc = seq(ctx, &acc, &next)?;
    }
    Some(acc)
}
