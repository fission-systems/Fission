//! The region chart (RFC §5): memoized by `(owned set, key)` with only safe
//! prunings, in Exact, Restricted and Bounded modes.

use std::collections::{BTreeSet, HashSet};
use std::rc::Rc;

use super::bitset::{BitCfg, bits, proper_submasks, submasks};
use super::bound;
use super::cert::{Cost, Region, pareto};
use super::cfg::{Cfg, Decline, Term};
use super::rules::{
    ArmIn, Cand, Ctx, Scope, cond_region, cond_sets_ok, cond_shape, leaves, seed, seq_region,
    seq_shape, switch_region, switch_sets, switch_shape,
};
use super::survivors::{Survivors, rank};

/// Largest `n` the dense table supports (`2^n` owned sets).
pub const MAX_CHART_N: usize = 20;

/// Which owned sets a Restricted or Bounded chart may form (RFC §5.2). The
/// seed derivation is injected outside the family either way.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Family {
    /// Every owned set (Exact mode).
    All,
    /// Contiguous intervals of one block order.
    Intervals(Vec<usize>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Same derivation space as the Oracle, safe prunings only.
    Exact,
    /// A policy-generated family; optimal only inside it (and the seed).
    Restricted(Family),
    /// Restricted family plus a deterministic work budget (rule applications).
    Bounded(Family, u64),
}

#[derive(Clone, Debug, PartialEq, Eq)]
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
    /// The budget ran out in Exact mode, or was certain to: no output. `work`
    /// is one more than the budget either way.
    Inconclusive {
        work: u64,
    },
    Closed(Plan),
}

struct Work {
    used: u64,
    budget: Option<u64>,
}

impl Work {
    /// Count `n` rule applications. The one that exceeds the budget is the last
    /// one counted.
    fn spend(&mut self, n: usize) -> Result<(), Exhausted> {
        let used = self.used.saturating_add(n as u64);
        match self.budget {
            Some(budget) if used > budget => {
                self.used = budget.saturating_add(1);
                Err(Exhausted)
            }
            _ => {
                self.used = used;
                Ok(())
            }
        }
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

/// The owned sets the true arm of a test can have when the arms own `rest` and
/// the test goes to `st` or `sf`. An arm that owns blocks owns its target, and
/// the other arm may not (C1, C3'), so any other set has no candidate.
fn true_arm_sets(rest: u64, st: usize, sf: usize) -> impl Iterator<Item = u64> {
    let (t, f) = (rest & (1 << st), rest & (1 << sf));
    let (always, maybe) = match (t != 0, f != 0) {
        (true, true) => (t, rest & !t & !f),
        (true, false) => (rest, 0),
        (false, _) => (0, 0),
    };
    let owned = t != 0 || f != 0 || rest == 0;
    let sets = owned.then(|| submasks(maybe).map(move |set| set | always));
    sets.into_iter().flatten()
}

/// How an arm that goes to `entry` can be filled: a transfer when it owns
/// nothing, the candidates of its owned set entered there otherwise.
fn arm_inputs(list: &[Cand], set: u64, entry: usize) -> Vec<ArmIn<'_>> {
    if set == 0 {
        return vec![ArmIn::Fall, ArmIn::Goto];
    }
    let entered = list.iter().filter(|c| c.entry == entry);
    entered.map(ArmIn::Nested).collect()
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
    /// The length of each list in `table`. Most are empty, and this is what a
    /// walk over all splits of a set reads.
    sizes: Vec<u32>,
}

impl Chart<'_> {
    fn in_family(&self, r: u64) -> bool {
        self.members.as_ref().is_none_or(|m| m.contains(&r))
    }

    /// Whether an arm can own `set`: nothing, or what has a candidate.
    fn fillable(&self, set: u64) -> bool {
        set == 0 || self.sizes[set as usize] != 0
    }

    fn cond_candidates(&mut self, r: u64, out: &mut Survivors) -> Result<(), Exhausted> {
        for b in bits(r) {
            let Term::Cond(st, sf) = self.ctx.cfg.term(b) else {
                continue;
            };
            let rest = r & !(1 << b);
            for rt in true_arm_sets(rest, st, sf) {
                let rf = rest ^ rt;
                if !(self.fillable(rt) && self.fillable(rf) && cond_sets_ok(&self.ctx, b, rt, rf)) {
                    continue;
                }
                let ats = arm_inputs(&self.table[rt as usize], rt, st);
                let afs = arm_inputs(&self.table[rf as usize], rf, sf);
                self.work.spend(ats.len() * afs.len())?;
                for (at, af) in product(&ats, &afs) {
                    if let Some(shape) = cond_shape(&self.ctx, b, at, af) {
                        out.offer(shape, || cond_region(b, at, af));
                    }
                }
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
            .map(|(i, c)| one(ArmChoice::Nested(i), c.ext, c.cost))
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
            self.work.spend(kept.len() * choices.len())?;
            for (so_far, arm) in product(&kept, &choices) {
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

    fn switch_candidates(&mut self, r: u64, out: &mut Survivors) -> Result<(), Exhausted> {
        for b in bits(r) {
            let Some(sets) = switch_sets(&self.ctx, b, r & !(1 << b)) else {
                continue;
            };
            if !sets.iter().all(|&(_, set)| set == 0 || self.in_family(set)) {
                continue;
            }
            for cont in self.switch_conts(&sets) {
                for arms in self.switch_arms(cont, &sets)? {
                    let filled = arms.chosen.iter().zip(&sets);
                    let filled = filled.map(|(c, &(_, set))| c.resolve(&self.table[set as usize]));
                    let filled: Vec<ArmIn> = filled.collect();
                    match switch_shape(&self.ctx, b, &filled) {
                        Some(shape) if shape.cont == cont => {
                            out.offer(shape, || switch_region(&self.ctx, b, &filled));
                        }
                        _ => {}
                    }
                }
            }
        }
        Ok(())
    }

    fn seq_candidates(&mut self, r: u64, out: &mut Survivors) -> Result<(), Exhausted> {
        let size = |set: u64| self.sizes[set as usize] as usize;
        let splits = proper_submasks(r).map(|r1| (r1, r ^ r1));
        let splits: Vec<(u64, u64)> = splits
            .filter(|&(r1, r2)| size(r1) != 0 && size(r2) != 0)
            .collect();
        let pairs = splits.iter().map(|&(r1, r2)| size(r1) * size(r2)).sum();
        self.work.spend(pairs)?;
        for (r1, r2) in splits {
            let (left, right) = (&self.table[r1 as usize], &self.table[r2 as usize]);
            let entering = (self.ctx.cfg.edges_into(r1), self.ctx.cfg.edges_into(r2));
            for (c1, c2) in product(left, right) {
                if let Some(shape) = seq_shape(&self.ctx, c1, c2, entering) {
                    out.offer(shape, || seq_region(c1, c2));
                }
            }
        }
        Ok(())
    }

    /// Offer every candidate derivable for owned set `r` from smaller sets.
    fn form(&mut self, r: u64, out: &mut Survivors) -> Result<(), Exhausted> {
        if r.count_ones() == 1 {
            for leaf in leaves(&self.ctx, r.trailing_zeros() as usize) {
                out.offer(leaf.shape(), || Region::clone(&leaf.expr));
            }
        }
        self.cond_candidates(r, out)?;
        self.switch_candidates(r, out)?;
        if r.count_ones() >= 2 {
            self.seq_candidates(r, out)?;
        }
        Ok(())
    }

    /// Fill the table in increasing owned-set order. S3 drops what already
    /// costs lexicographically more than the incumbent.
    fn fill(&mut self, incumbent: Option<(u32, u32, u32)>) -> Result<(), Exhausted> {
        #[cfg(test)]
        reference_tests::FILLED.with(|filled| filled.set(filled.get() + 1));
        let mut survivors = Survivors::within(incumbent);
        for r in 1..=self.ctx.cfg.all() {
            if !self.in_family(r) {
                continue;
            }
            self.form(r, &mut survivors)?;
            let kept = survivors.take_sorted();
            self.sizes[r as usize] = kept.len() as u32;
            self.table[r as usize] = kept;
        }
        Ok(())
    }
}

/// A7 and A8: the height cap to use, or why the function is declined.
fn admit(cfg: &Cfg, config: &Config) -> Result<u32, Decline> {
    if !cfg.is_loop_free() {
        return Err(Decline::Cyclic);
    }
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
    let cfg = match BitCfg::new(cfg) {
        Ok(cfg) => cfg,
        Err(d) => return Outcome::Declined(d),
    };
    let ctx = Ctx {
        cfg: &cfg,
        h_max,
        scope: Scope::E,
    };
    let (family, budget, label) = mode_parts(config);
    let seed_cand = seed(&ctx);
    let incumbent = seed_cand
        .as_ref()
        .map(|c| c.cost.lex())
        .filter(|_| config.s3);
    if let (Label::Exact, Some(budget)) = (label, budget)
        && bound::exceeds(&cfg, budget)
    {
        return Outcome::Inconclusive {
            work: budget.saturating_add(1),
        };
    }
    let mut chart = Chart {
        ctx,
        members: family_masks(&family),
        work: Work { used: 0, budget },
        table: vec![Vec::new(); 1usize << cfg.n()],
        sizes: vec![0; 1usize << cfg.n()],
    };
    let exhausted = chart.fill(incumbent).is_err();
    if exhausted && label == Label::Exact {
        return Outcome::Inconclusive {
            work: chart.work.used,
        };
    }
    finish(&chart, exhausted, label, seed_cand)
}

/// The plan made last, for a caller that plans one function twice: to look at
/// the result, then to commit it. It holds one plan and lives as long as that
/// caller lets it, so nothing passes between functions or threads.
#[derive(Debug, Default)]
pub struct LastPlan {
    last: Option<(Cfg, Config, Outcome)>,
    planned: usize,
}

impl LastPlan {
    /// What [`plan`] gives, without planning when the last graph and
    /// configuration were the same.
    pub fn plan(&mut self, cfg: &Cfg, config: &Config) -> Outcome {
        match &self.last {
            Some((c, with, outcome)) if c == cfg && with == config => outcome.clone(),
            _ => {
                let outcome = plan(cfg, config);
                self.planned += 1;
                self.last = Some((cfg.clone(), config.clone(), outcome.clone()));
                outcome
            }
        }
    }

    /// How many times a plan was made rather than reused.
    pub fn planned(&self) -> usize {
        self.planned
    }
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
    let Some(best) = closed.into_iter().min_by(rank) else {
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

#[cfg(test)]
#[path = "chart_reference_tests.rs"]
mod reference_tests;
