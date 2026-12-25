//! The Exhaustive Oracle (RFC §5.2): plain enumeration of every derivation of
//! the grammar for the whole function. No memo table, no pruning, no code
//! shared with [`super::chart`] other than the inference rules themselves
//! (which define the derivation space).
//!
//! Derivations are streamed to a visitor, so memory is the recursion depth,
//! not the number of derivations. The only reduction applied during the walk
//! is the cost-free, set-level side condition [`cond_sets_ok`], which the
//! COND rule re-checks anyway.

use std::cmp::Ordering;

use super::bitset::{BitCfg, bits, proper_submasks, submasks};
use super::cert::{Cost, pareto};
use super::cfg::{Cfg, Decline, Term};
use super::rules::{ArmIn, Cand, Ctx, Scope, cond, cond_sets_ok, leaves, seq, switch, switch_sets};

/// COND: every test block, every ordered split of the rest into arms.
fn walk_cond(ctx: &Ctx, r: u64, f: &mut dyn FnMut(&Cand)) {
    for b in bits(r) {
        let Term::Cond(st, sf) = ctx.cfg.term(b) else {
            continue;
        };
        let rest = r & !(1 << b);
        for rt in submasks(rest) {
            let rf = rest ^ rt;
            if !cond_sets_ok(ctx, b, rt, rf) {
                continue;
            }
            walk_arm(ctx, rt, st, &mut |at| {
                walk_arm(ctx, rf, sf, &mut |af| {
                    if let Some(c) = cond(ctx, b, at, af) {
                        f(&c);
                    }
                })
            });
        }
    }
}

/// An arm the walk has settled on, for as long as the later arms are chosen.
#[derive(Clone)]
enum Settled {
    Nested(Cand),
    Fall,
    Goto,
}

impl Settled {
    fn of(arm: &ArmIn) -> Settled {
        match arm {
            ArmIn::Nested(c) => Settled::Nested((*c).clone()),
            ArmIn::Fall => Settled::Fall,
            ArmIn::Goto => Settled::Goto,
        }
    }

    fn as_arm(&self) -> ArmIn<'_> {
        match self {
            Settled::Nested(c) => ArmIn::Nested(c),
            Settled::Fall => ArmIn::Fall,
            Settled::Goto => ArmIn::Goto,
        }
    }
}

/// Every choice for the arms `sets`, one after the other.
fn walk_arms(
    ctx: &Ctx,
    sets: &[(usize, u64)],
    chosen: &mut Vec<Settled>,
    g: &mut dyn FnMut(&[Settled]),
) {
    let Some((&(target, set), rest)) = sets.split_first() else {
        return g(chosen);
    };
    walk_arm(ctx, set, target, &mut |arm| {
        chosen.push(Settled::of(&arm));
        walk_arms(ctx, rest, chosen, g);
        chosen.pop();
    });
}

/// SWITCH: every dispatching block, every choice for each of its arms.
fn walk_switch(ctx: &Ctx, r: u64, f: &mut dyn FnMut(&Cand)) {
    for b in bits(r) {
        let Some(sets) = switch_sets(ctx, b, r & !(1 << b)) else {
            continue;
        };
        walk_arms(ctx, &sets, &mut Vec::new(), &mut |chosen| {
            let arms: Vec<ArmIn> = chosen.iter().map(Settled::as_arm).collect();
            if let Some(c) = switch(ctx, b, &arms) {
                f(&c);
            }
        });
    }
}

/// SEQ: every ordered split into two non-empty parts.
fn walk_seq(ctx: &Ctx, r: u64, f: &mut dyn FnMut(&Cand)) {
    for r1 in proper_submasks(r) {
        let r2 = r ^ r1;
        walk(ctx, r1, &mut |c1| {
            walk(ctx, r2, &mut |c2| {
                if let Some(c) = seq(ctx, c1, c2) {
                    f(&c);
                }
            })
        });
    }
}

/// Visit every candidate whose owned set is exactly `r`.
pub fn walk(ctx: &Ctx, r: u64, f: &mut dyn FnMut(&Cand)) {
    walk_cond(ctx, r, f);
    walk_switch(ctx, r, f);
    if r.count_ones() == 1 {
        for c in leaves(ctx, r.trailing_zeros() as usize) {
            f(&c);
        }
    } else {
        walk_seq(ctx, r, f);
    }
}

fn walk_arm(ctx: &Ctx, r: u64, entry: usize, g: &mut dyn FnMut(ArmIn<'_>)) {
    if r == 0 {
        g(ArmIn::Fall);
        g(ArmIn::Goto);
    } else {
        walk(ctx, r, &mut |c| {
            if c.entry == entry {
                g(ArmIn::Nested(c));
            }
        });
    }
}

/// What the Oracle reports for a function.
#[derive(Clone, Debug)]
pub struct OracleResult {
    /// Closed derivations enumerated.
    pub closed: u64,
    /// Every derivation enumerated, closed or not, with `own = V`.
    pub total: u64,
    /// The optimum by `(G, D, A, h)` then canonical string; `None` if no
    /// closed derivation exists.
    pub best: Option<(Cost, String)>,
    /// The non-dominated closed cost vectors over `[G, D, A, h]`.
    pub frontier: Vec<Cost>,
}

fn cost_key(x: &Cost) -> (u32, u32, u32, u32) {
    (x.g, x.d, x.a, x.h)
}

/// Whether `c` is better than the incumbent by cost, then canonical string.
fn beats_best(c: &Cand, best: &Option<(Cost, String)>) -> bool {
    let Some((bc, bs)) = best else {
        return true;
    };
    match cost_key(&c.cost).cmp(&cost_key(bc)) {
        Ordering::Less => true,
        Ordering::Equal => c.expr.canon() < *bs,
        Ordering::Greater => false,
    }
}

/// Enumerate every closed derivation of `cfg` with height at most `h_max`.
/// `Err(Decline::Cyclic)` unless `cfg.is_loop_free()`: the rules have no loop.
pub fn oracle(cfg: &Cfg, h_max: u32, scope: Scope) -> Result<OracleResult, Decline> {
    if !cfg.is_loop_free() {
        return Err(Decline::Cyclic);
    }
    if h_max == 0 && (0..cfg.n()).any(|b| cfg.term(b).is_decision()) {
        return Err(Decline::HeightCapZero);
    }
    let cfg = &BitCfg::new(cfg)?;
    let ctx = Ctx { cfg, h_max, scope };
    let mut closed = 0u64;
    let mut total = 0u64;
    let mut best: Option<(Cost, String)> = None;
    let mut costs: Vec<Cost> = Vec::new();
    walk(&ctx, cfg.all(), &mut |c| {
        total += 1;
        if !c.is_closed(cfg) {
            return;
        }
        closed += 1;
        costs.push(c.cost);
        if beats_best(c, &best) {
            best = Some((c.cost, c.expr.canon()));
        }
    });
    costs.sort_by_key(cost_key);
    costs.dedup();
    Ok(OracleResult {
        closed,
        total,
        best,
        frontier: pareto(costs),
    })
}
