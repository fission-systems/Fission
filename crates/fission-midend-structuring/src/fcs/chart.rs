//! The region chart (RFC §5): memoized by `(owned set, key)` with only safe
//! prunings, in Exact, Restricted and Bounded modes.

use std::cmp::Ordering;
use std::collections::HashSet;
use std::rc::Rc;

use super::cert::{Cost, Region, pareto};
use super::cfg::{Cfg, Decline, Term, bits};
use super::rules::{ArmIn, Cand, Ctx, Scope, cond, cond_sets_ok, leaves, seed, seq};

/// Largest `n` the dense table supports (`2^n` owned sets).
pub const MAX_CHART_N: usize = 20;

/// Which owned sets a Restricted or Bounded chart may form (RFC §5.2). The
/// seed derivation is injected outside the family either way.
#[derive(Clone, Debug)]
pub enum Family {
    /// Every owned set (Exact mode).
    All,
    /// Contiguous intervals of one block order.
    Intervals(Vec<usize>),
}

#[derive(Clone, Debug)]
pub enum Mode {
    /// Same derivation space as the Oracle, safe prunings only.
    Exact,
    /// A policy-generated family; optimal only inside it (and the seed).
    Restricted(Family),
    /// Restricted family plus a deterministic work budget (rule applications).
    Bounded(Family, u64),
}

#[derive(Clone, Debug)]
pub struct Config {
    pub mode: Mode,
    /// Height cap; `None` means `n` (a derivation cannot be taller).
    pub h_max: Option<u32>,
    /// Incumbent bound S3: preserves the optimum, not the frontier.
    pub s3: bool,
    /// A7: the largest `n` this run accepts.
    pub max_n: usize,
    /// Budget for Exact mode; exhausting it is `Inconclusive`, never a result.
    pub exact_budget: Option<u64>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            mode: Mode::Exact,
            h_max: None,
            s3: true,
            max_n: 12,
            exact_budget: None,
        }
    }
}

/// What a result is, so it cannot be read as more than it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Label {
    Exact,
    Restricted,
    Bounded,
}

#[derive(Clone, Debug)]
pub struct Plan {
    pub cert: Rc<Region>,
    pub cost: Cost,
    pub label: Label,
    /// The chosen derivation is the all-goto seed of Lemma R.
    pub chose_seed: bool,
    /// Non-dominated closed cost vectors the chart formed. With S3 on this is
    /// not the full frontier (RFC §5.4).
    pub frontier: Vec<Cost>,
    /// Rule applications attempted by FCS's own counter.
    pub work: u64,
}

#[derive(Clone, Debug)]
pub enum Outcome {
    Declined(Decline),
    /// The budget ran out in Exact mode: no output.
    Inconclusive {
        work: u64,
    },
    Closed(Plan),
}

/// Total order `(G, D, A, h, certificate)`; the last key makes it deterministic.
fn better(a: &Cand, b: &Cand) -> Ordering {
    let k = |c: &Cand| (c.cost.g, c.cost.d, c.cost.a, c.cost.h);
    k(a).cmp(&k(b))
        .then_with(|| a.expr.canon().cmp(&b.expr.canon()))
}

/// Same `(entry, cont, ext)`, offers at least `y`'s labels, and costs no more.
fn weakly_dominates(x: &Cand, y: &Cand) -> bool {
    x.entry == y.entry
        && x.cont == y.cont
        && x.ext == y.ext
        && x.top & y.top == y.top
        && x.cost.le(&y.cost)
}

/// S1 and S2 within one owned set. Deterministic: the list is sorted first and
/// of two mutually dominating candidates the later one is dropped.
fn prune(mut list: Vec<Cand>) -> Vec<Cand> {
    list.sort_by(|a, b| better(a, b).then_with(|| a.key().cmp(&b.key())));
    let keep: Vec<bool> = (0..list.len())
        .map(|i| {
            !(0..list.len()).any(|j| {
                j != i
                    && weakly_dominates(&list[j], &list[i])
                    && (!weakly_dominates(&list[i], &list[j]) || j < i)
            })
        })
        .collect();
    list.into_iter()
        .zip(keep)
        .filter_map(|(c, k)| k.then_some(c))
        .collect()
}

struct Work {
    used: u64,
    budget: Option<u64>,
}

impl Work {
    /// Count one rule application; `false` once the budget is spent.
    fn tick(&mut self) -> bool {
        self.used += 1;
        self.budget.map_or(true, |b| self.used <= b)
    }
}

fn family_masks(f: &Family, n: usize) -> Option<HashSet<u64>> {
    match f {
        Family::All => None,
        Family::Intervals(order) => {
            let mut set = HashSet::new();
            for i in 0..order.len() {
                let mut m = 0u64;
                for &b in &order[i..] {
                    m |= 1 << b;
                    set.insert(m);
                }
            }
            let _ = n;
            Some(set)
        }
    }
}

/// Plan `cfg` under `config`.
pub fn plan(cfg: &Cfg, config: &Config) -> Outcome {
    let n = cfg.n();
    if n > config.max_n.min(MAX_CHART_N) {
        return Outcome::Declined(Decline::TooLargeForMode {
            n,
            max: config.max_n.min(MAX_CHART_N),
        });
    }
    let h_max = config.h_max.unwrap_or(n as u32);
    if h_max == 0 && (0..n).any(|b| matches!(cfg.term(b), Term::Cond(..))) {
        return Outcome::Declined(Decline::HeightCapZero);
    }
    let ctx = Ctx {
        cfg,
        h_max,
        scope: Scope::E,
    };
    let (family, budget, label) = match &config.mode {
        Mode::Exact => (Family::All, config.exact_budget, Label::Exact),
        Mode::Restricted(f) => (f.clone(), None, Label::Restricted),
        Mode::Bounded(f, b) => (f.clone(), Some(*b), Label::Bounded),
    };
    let members = family_masks(&family, n);
    let in_family = |r: u64| members.as_ref().map_or(true, |m| m.contains(&r));
    let seed_cand = seed(&ctx);
    let incumbent = seed_cand.as_ref().map(|c| c.cost.lex());
    let mut work = Work { used: 0, budget };
    let all = cfg.all();
    let mut table: Vec<Vec<Cand>> = vec![Vec::new(); 1usize << n];
    let mut exhausted = false;

    'sets: for r in 1..=all {
        if !in_family(r) {
            continue;
        }
        let mut formed: Vec<Cand> = Vec::new();
        // Leaves.
        if r.count_ones() == 1 {
            formed.extend(leaves(&ctx, r.trailing_zeros() as usize));
        }
        // COND.
        for b in bits(r) {
            let Term::Cond(st, sf) = cfg.term(b) else {
                continue;
            };
            let rest = r & !(1 << b);
            let mut rt = rest;
            loop {
                let rf = rest ^ rt;
                let usable = (rt == 0 || in_family(rt)) && (rf == 0 || in_family(rf));
                if usable && cond_sets_ok(&ctx, b, rt, rf) {
                    let arms = |rs: u64, entry: usize| -> Vec<ArmChoice> {
                        if rs == 0 {
                            vec![ArmChoice::Fall, ArmChoice::Goto]
                        } else {
                            table[rs as usize]
                                .iter()
                                .enumerate()
                                .filter(|(_, c)| c.entry == entry)
                                .map(|(i, _)| ArmChoice::Nested(i))
                                .collect()
                        }
                    };
                    let (ats, afs) = (arms(rt, st), arms(rf, sf));
                    for at in &ats {
                        for af in &afs {
                            if !work.tick() {
                                exhausted = true;
                                break 'sets;
                            }
                            let a = at.resolve(&table[rt as usize]);
                            let f = af.resolve(&table[rf as usize]);
                            if let Some(c) = cond(&ctx, b, a, f) {
                                formed.push(c);
                            }
                        }
                    }
                }
                if rt == 0 {
                    break;
                }
                rt = (rt - 1) & rest;
            }
        }
        // SEQ.
        if r.count_ones() >= 2 {
            let mut r1 = (r - 1) & r;
            while r1 != 0 {
                let r2 = r ^ r1;
                if in_family(r1) && in_family(r2) {
                    for c1 in &table[r1 as usize] {
                        for c2 in &table[r2 as usize] {
                            if !work.tick() {
                                exhausted = true;
                                break 'sets;
                            }
                            if let Some(c) = seq(&ctx, c1, c2) {
                                formed.push(c);
                            }
                        }
                    }
                }
                r1 = (r1 - 1) & r;
            }
        }
        // S3: drop what already costs lexicographically more than the incumbent.
        if config.s3 {
            if let Some(inc) = incumbent {
                formed.retain(|c| c.cost.lex() <= inc);
            }
        }
        table[r as usize] = prune(formed);
    }

    if exhausted && matches!(label, Label::Exact) {
        return Outcome::Inconclusive { work: work.used };
    }
    // The result: best closed candidate of the chart, against the seed when
    // the family does not promise optimality over every derivation.
    let mut closed: Vec<Cand> = if exhausted {
        Vec::new()
    } else {
        table[all as usize]
            .iter()
            .filter(|c| c.is_closed(cfg))
            .cloned()
            .collect()
    };
    let frontier = pareto(closed.iter().map(|c| c.cost));
    let mut chose_seed = false;
    if !matches!(label, Label::Exact) {
        if let Some(s) = seed_cand {
            closed.push(s);
        }
    }
    closed.sort_by(better);
    let Some(best) = closed.into_iter().next() else {
        return Outcome::Inconclusive { work: work.used };
    };
    if !matches!(label, Label::Exact) {
        chose_seed = seed(&ctx).is_some_and(|s| s.expr == best.expr);
    }
    Outcome::Closed(Plan {
        cert: best.expr,
        cost: best.cost,
        label,
        chose_seed,
        frontier,
        work: work.used,
    })
}

enum ArmChoice {
    Fall,
    Goto,
    Nested(usize),
}

impl ArmChoice {
    fn resolve<'a>(&self, list: &'a [Cand]) -> ArmIn<'a> {
        match self {
            ArmChoice::Fall => ArmIn::Fall,
            ArmChoice::Goto => ArmIn::Goto,
            ArmChoice::Nested(i) => ArmIn::Nested(&list[*i]),
        }
    }
}
