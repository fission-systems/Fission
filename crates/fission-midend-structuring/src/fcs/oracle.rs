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

use super::cert::{Cost, pareto};
use super::cfg::{Cfg, Decline, Term, bits};
use super::rules::{ArmIn, Cand, Ctx, Scope, cond, cond_sets_ok, leaves, seq};

/// Visit every candidate whose owned set is exactly `r`.
pub fn walk(ctx: &Ctx, r: u64, f: &mut dyn FnMut(&Cand)) {
    // COND: every test block, every ordered split of the rest into arms.
    for b in bits(r) {
        let Term::Cond(st, sf) = ctx.cfg.term(b) else {
            continue;
        };
        let rest = r & !(1 << b);
        let mut rt = rest;
        loop {
            let rf = rest ^ rt;
            if cond_sets_ok(ctx, b, rt, rf) {
                walk_arm(ctx, rt, st, &mut |at| {
                    walk_arm(ctx, rf, sf, &mut |af| {
                        if let Some(c) = cond(ctx, b, at, af) {
                            f(&c);
                        }
                    })
                });
            }
            if rt == 0 {
                break;
            }
            rt = (rt - 1) & rest;
        }
    }
    if r.count_ones() == 1 {
        let b = r.trailing_zeros() as usize;
        for c in leaves(ctx, b) {
            f(&c);
        }
        return;
    }
    // SEQ: every ordered split into two non-empty parts.
    let mut r1 = (r - 1) & r;
    while r1 != 0 {
        let r2 = r ^ r1;
        walk(ctx, r1, &mut |c1| {
            walk(ctx, r2, &mut |c2| {
                if let Some(c) = seq(ctx, c1, c2) {
                    f(&c);
                }
            })
        });
        r1 = (r1 - 1) & r;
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

/// Enumerate every closed derivation of `cfg` with height at most `h_max`.
pub fn oracle(cfg: &Cfg, h_max: u32, scope: Scope) -> Result<OracleResult, Decline> {
    if h_max == 0 && (0..cfg.n()).any(|b| matches!(cfg.term(b), Term::Cond(..))) {
        return Err(Decline::HeightCapZero);
    }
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
        let better = match &best {
            None => true,
            Some((bc, bs)) => {
                let key = |x: &Cost| (x.g, x.d, x.a, x.h);
                match key(&c.cost).cmp(&key(bc)) {
                    Ordering::Less => true,
                    Ordering::Equal => c.expr.canon() < *bs,
                    Ordering::Greater => false,
                }
            }
        };
        if better {
            best = Some((c.cost, c.expr.canon()));
        }
    });
    costs.sort_by_key(|c| (c.g, c.d, c.a, c.h));
    costs.dedup();
    Ok(OracleResult {
        closed,
        total,
        best,
        frontier: pareto(costs),
    })
}
