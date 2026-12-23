//! The region chart (RFC §5): memoized by `(owned set, key)` with only safe
//! prunings, in Exact, Restricted and Bounded modes.

use std::collections::{BTreeSet, HashSet};
use std::rc::Rc;

use super::cert::{Cost, Region, pareto};
use super::cfg::{Cfg, Decline, Term, bits, proper_submasks, submasks};
use super::rules::{
    ArmIn, Cand, Ctx, Scope, cond, cond_sets_ok, leaves, seed, seq, switch, switch_sets,
};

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

/// Total order `(G, D, A, h, certificate)`; the last part makes it
/// deterministic. Writing a certificate out is most of what sorting costs, so
/// sort with a cached key.
fn rank(c: &Cand) -> ((u32, u32, u32, u32), String) {
    let cost = (c.cost.g, c.cost.d, c.cost.a, c.cost.h);
    (cost, c.expr.canon())
}

/// Same `(entry, cont, ext)`, offers at least `y`'s labels, and costs no more,
/// now or inside a `switch`.
fn weakly_dominates(x: &Cand, y: &Cand) -> bool {
    x.entry == y.entry
        && x.cont == y.cont
        && x.ext == y.ext
        && x.top & y.top == y.top
        && x.breaks <= y.breaks
        && x.cost.le(&y.cost)
}

/// S1 and S2 within one owned set. Deterministic: the list is sorted first and
/// of two mutually dominating candidates the later one is dropped.
fn prune(mut list: Vec<Cand>) -> Vec<Cand> {
    list.sort_by_cached_key(|c| (rank(c), c.key()));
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

fn family_masks(f: &Family) -> Option<HashSet<u64>> {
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
            Some(set)
        }
    }
}

/// Every pair of one element of `xs` and one of `ys`, `xs` outermost.
fn product<'a, X, Y>(xs: &'a [X], ys: &'a [Y]) -> impl Iterator<Item = (&'a X, &'a Y)> {
    xs.iter().flat_map(move |x| ys.iter().map(move |y| (x, y)))
}

/// COND's test block, its successors, and how the rest is split into arms.
#[derive(Clone, Copy)]
struct CondSplit {
    block: usize,
    succs: (usize, usize),
    owned: (u64, u64),
}

/// The work budget ran out.
struct Exhausted;

/// One arm: an index into the arm's owned-set list, or a transfer.
#[derive(Clone, Copy)]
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

/// The arms of a SWITCH chosen so far. What a further arm adds to the cost and
/// to the pending gotos does not depend on them, so of two with the same
/// pending gotos the one that costs no more is enough.
#[derive(Clone)]
struct SomeArms {
    ext: u128,
    cost: Cost,
    chosen: Vec<ArmChoice>,
}

impl SomeArms {
    fn weakly_dominates(&self, other: &SomeArms) -> bool {
        self.ext == other.ext && self.cost.le(&other.cost)
    }
}

/// Add `next` unless something kept already does as well.
fn keep_undominated(kept: &mut Vec<SomeArms>, next: SomeArms) {
    if !kept.iter().any(|k| k.weakly_dominates(&next)) {
        kept.retain(|k| !next.weakly_dominates(k));
        kept.push(next);
    }
}

/// The dense table over owned sets, with the family and the work counter.
struct Chart<'a> {
    ctx: Ctx<'a>,
    members: Option<HashSet<u64>>,
    work: Work,
    table: Vec<Vec<Cand>>,
}

impl Chart<'_> {
    fn in_family(&self, r: u64) -> bool {
        self.members.as_ref().is_none_or(|m| m.contains(&r))
    }

    /// The arm candidates for owned set `rs`: a transfer for the empty set, the
    /// table entries entered at `entry` otherwise.
    fn arm_choices(&self, rs: u64, entry: usize) -> Vec<ArmChoice> {
        if rs == 0 {
            return vec![ArmChoice::Fall, ArmChoice::Goto];
        }
        self.table[rs as usize]
            .iter()
            .enumerate()
            .filter(|(_, c)| c.entry == entry)
            .map(|(i, _)| ArmChoice::Nested(i))
            .collect()
    }

    /// COND over the split `owned = (rt, rf)` of `block`'s arms.
    fn cond_split(&mut self, split: CondSplit, formed: &mut Vec<Cand>) -> Result<(), Exhausted> {
        let CondSplit {
            block: b,
            succs: (st, sf),
            owned: (rt, rf),
        } = split;
        let usable = (rt == 0 || self.in_family(rt)) && (rf == 0 || self.in_family(rf));
        if !usable || !cond_sets_ok(&self.ctx, b, rt, rf) {
            return Ok(());
        }
        let (ats, afs) = (self.arm_choices(rt, st), self.arm_choices(rf, sf));
        for (at, af) in product(&ats, &afs) {
            if !self.work.tick() {
                return Err(Exhausted);
            }
            let a = at.resolve(&self.table[rt as usize]);
            let f = af.resolve(&self.table[rf as usize]);
            formed.extend(cond(&self.ctx, b, a, f));
        }
        Ok(())
    }

    fn cond_candidates(&mut self, r: u64, formed: &mut Vec<Cand>) -> Result<(), Exhausted> {
        for b in bits(r) {
            let Term::Cond(st, sf) = self.ctx.cfg.term(b) else {
                continue;
            };
            let rest = r & !(1 << b);
            for rt in submasks(rest) {
                let split = CondSplit {
                    block: b,
                    succs: (st, sf),
                    owned: (rt, rest ^ rt),
                };
                self.cond_split(split, formed)?;
            }
        }
        Ok(())
    }

    /// How the arm `(target, set)` can be filled when `cont` follows the
    /// `switch`, each with the gotos it leaves pending and its cost.
    fn switch_arm(&self, cont: Option<usize>, (target, set): (usize, u64)) -> Vec<SomeArms> {
        let one = |choice, ext, cost| SomeArms {
            ext,
            cost,
            chosen: vec![choice],
        };
        if set == 0 {
            // The edge itself is counted by the rule: every way to fill the
            // other arms has it alike.
            let choice = match cont == Some(target) {
                true => ArmChoice::Fall,
                false => ArmChoice::Goto,
            };
            return vec![one(choice, 0, Cost::default())];
        }
        let list = self.table[set as usize].iter().enumerate();
        let fits = |c: &Cand| c.entry == target && (c.cont.is_none() || c.cont == cont);
        list.filter(|(_, c)| fits(c))
            .map(|(i, c)| {
                let mut cost = c.cost;
                cost.g += c.breaks;
                one(ArmChoice::Nested(i), c.ext, cost)
            })
            .collect()
    }

    /// The best ways to fill every arm in `sets` when `cont` follows.
    fn switch_arms(
        &mut self,
        cont: Option<usize>,
        sets: &[(usize, u64)],
    ) -> Result<Vec<SomeArms>, Exhausted> {
        let mut kept = vec![SomeArms {
            ext: 0,
            cost: Cost::default(),
            chosen: Vec::new(),
        }];
        for &set in sets {
            let choices = self.switch_arm(cont, set);
            let mut next = Vec::new();
            for (so_far, arm) in product(&kept, &choices) {
                if !self.work.tick() {
                    return Err(Exhausted);
                }
                let mut chosen = so_far.chosen.clone();
                chosen.extend(&arm.chosen);
                let joined = SomeArms {
                    ext: so_far.ext | arm.ext,
                    cost: so_far.cost.add(&arm.cost),
                    chosen,
                };
                keep_undominated(&mut next, joined);
            }
            kept = next;
        }
        Ok(kept)
    }

    /// Every block that can follow a `switch` with these arms, and "none".
    fn switch_conts(&self, sets: &[(usize, u64)]) -> BTreeSet<Option<usize>> {
        let mut conts = BTreeSet::from([None]);
        for &(target, set) in sets {
            match set {
                0 => drop(conts.insert(Some(target))),
                _ => conts.extend(self.table[set as usize].iter().map(|c| c.cont)),
            }
        }
        conts
    }

    fn switch_candidates(&mut self, r: u64, formed: &mut Vec<Cand>) -> Result<(), Exhausted> {
        for b in bits(r) {
            let Some(sets) = switch_sets(&self.ctx, b, r & !(1 << b)) else {
                continue;
            };
            if !sets.iter().all(|&(_, set)| set == 0 || self.in_family(set)) {
                continue;
            }
            for cont in self.switch_conts(&sets) {
                let kept = self.switch_arms(cont, &sets)?;
                formed.extend(kept.iter().filter_map(|arms| {
                    let filled = arms.chosen.iter().zip(&sets);
                    let filled = filled.map(|(c, &(_, set))| c.resolve(&self.table[set as usize]));
                    let made = switch(&self.ctx, b, &filled.collect::<Vec<_>>())?;
                    (made.cont == cont).then_some(made)
                }));
            }
        }
        Ok(())
    }

    fn seq_candidates(&mut self, r: u64, formed: &mut Vec<Cand>) -> Result<(), Exhausted> {
        let splits: Vec<u64> = proper_submasks(r)
            .filter(|&r1| self.in_family(r1) && self.in_family(r ^ r1))
            .collect();
        for r1 in splits {
            let (left, right) = (&self.table[r1 as usize], &self.table[(r ^ r1) as usize]);
            for (c1, c2) in product(left, right) {
                if !self.work.tick() {
                    return Err(Exhausted);
                }
                formed.extend(seq(&self.ctx, c1, c2));
            }
        }
        Ok(())
    }

    /// Every candidate derivable for owned set `r` from smaller sets.
    fn form(&mut self, r: u64) -> Result<Vec<Cand>, Exhausted> {
        let mut formed: Vec<Cand> = Vec::new();
        if r.count_ones() == 1 {
            formed.extend(leaves(&self.ctx, r.trailing_zeros() as usize));
        }
        self.cond_candidates(r, &mut formed)?;
        self.switch_candidates(r, &mut formed)?;
        if r.count_ones() >= 2 {
            self.seq_candidates(r, &mut formed)?;
        }
        Ok(formed)
    }

    /// Fill the table in increasing owned-set order. S3 drops what already
    /// costs lexicographically more than the incumbent.
    fn fill(&mut self, incumbent: Option<(u32, u32, u32)>) -> Result<(), Exhausted> {
        for r in 1..=self.ctx.cfg.all() {
            if !self.in_family(r) {
                continue;
            }
            let mut formed = self.form(r)?;
            if let Some(inc) = incumbent {
                formed.retain(|c| c.cost.lex() <= inc);
            }
            self.table[r as usize] = prune(formed);
        }
        Ok(())
    }
}

/// A7 and A8: the height cap to use, or why the function is declined.
fn admit(cfg: &Cfg, config: &Config) -> Result<u32, Decline> {
    let n = cfg.n();
    let max = config.max_n.min(MAX_CHART_N);
    if n > max {
        return Err(Decline::TooLargeForMode { n, max });
    }
    let h_max = config.h_max.unwrap_or(n as u32);
    if h_max == 0 && (0..n).any(|b| cfg.term(b).is_decision()) {
        return Err(Decline::HeightCapZero);
    }
    Ok(h_max)
}

fn mode_parts(config: &Config) -> (Family, Option<u64>, Label) {
    match &config.mode {
        Mode::Exact => (Family::All, config.exact_budget, Label::Exact),
        Mode::Restricted(f) => (f.clone(), None, Label::Restricted),
        Mode::Bounded(f, b) => (f.clone(), Some(*b), Label::Bounded),
    }
}

/// Plan `cfg` under `config`.
pub fn plan(cfg: &Cfg, config: &Config) -> Outcome {
    let h_max = match admit(cfg, config) {
        Ok(h) => h,
        Err(d) => return Outcome::Declined(d),
    };
    let ctx = Ctx {
        cfg,
        h_max,
        scope: Scope::E,
    };
    let (family, budget, label) = mode_parts(config);
    let seed_cand = seed(&ctx);
    let incumbent = seed_cand
        .as_ref()
        .map(|c| c.cost.lex())
        .filter(|_| config.s3);
    let mut chart = Chart {
        ctx,
        members: family_masks(&family),
        work: Work { used: 0, budget },
        table: vec![Vec::new(); 1usize << cfg.n()],
    };
    let exhausted = chart.fill(incumbent).is_err();
    if exhausted && label == Label::Exact {
        return Outcome::Inconclusive {
            work: chart.work.used,
        };
    }
    finish(&chart, exhausted, label, seed_cand)
}

/// The best closed candidate of the chart, against the seed when the family
/// does not promise optimality over every derivation.
fn finish(chart: &Chart, exhausted: bool, label: Label, seed_cand: Option<Cand>) -> Outcome {
    let cfg = chart.ctx.cfg;
    let work = chart.work.used;
    let mut closed: Vec<Cand> = if exhausted {
        Vec::new()
    } else {
        chart.table[cfg.all() as usize]
            .iter()
            .filter(|c| c.is_closed(cfg))
            .cloned()
            .collect()
    };
    let frontier = pareto(closed.iter().map(|c| c.cost));
    let seed_expr = seed_cand.as_ref().map(|s| Rc::clone(&s.expr));
    if label != Label::Exact {
        closed.extend(seed_cand);
    }
    let Some(best) = closed.into_iter().min_by_key(rank) else {
        return Outcome::Inconclusive { work };
    };
    let chose_seed = label != Label::Exact && seed_expr.is_some_and(|e| e == best.expr);
    Outcome::Closed(Plan {
        cert: best.expr,
        cost: best.cost,
        label,
        chose_seed,
        frontier,
        work,
    })
}
