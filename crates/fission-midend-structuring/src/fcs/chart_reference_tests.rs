//! The chart against the plain one it replaced: form every candidate of an
//! owned set, sort them all by their written certificates, then compare every
//! pair. Same candidates in the same order, same work, for every owned set.

use std::cell::Cell;
use std::rc::Rc;

use super::super::cert::{After, Arm, Edge, Exit, LoopForm, Region};
use super::super::rules::{cond, seq, switch};
use super::*;

thread_local! {
    /// Charts this thread began to fill.
    pub(super) static FILLED: Cell<usize> = const { Cell::new(0) };
}

struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }
}

fn reference_dominates(x: &Cand, y: &Cand) -> bool {
    x.entry == y.entry
        && x.cont == y.cont
        && x.ext == y.ext
        && x.top & y.top == y.top
        && x.cost.le(&y.cost)
}

fn reference_prune(mut list: Vec<Cand>) -> Vec<Cand> {
    list.sort_by_cached_key(|c| {
        let cost = (c.cost.g, c.cost.d, c.cost.a, c.cost.h);
        (cost, c.expr.canon(), c.key())
    });
    let dropped = |i: usize| {
        (0..list.len()).any(|j| {
            j != i
                && reference_dominates(&list[j], &list[i])
                && (!reference_dominates(&list[i], &list[j]) || j < i)
        })
    };
    let kept = (0..list.len()).filter(|&i| !dropped(i));
    kept.map(|i| list[i].clone()).collect()
}

/// Every candidate of `r` by trying every split and every pair of one.
fn reference_form(chart: &mut Chart, r: u64) -> Result<Vec<Cand>, Exhausted> {
    let ctx = chart.ctx;
    let mut formed = Vec::new();
    if r.count_ones() == 1 {
        formed.extend(leaves(&ctx, r.trailing_zeros() as usize));
    }
    for b in bits(r) {
        let Term::Cond(st, sf) = ctx.cfg.term(b) else {
            continue;
        };
        let rest = r & !(1 << b);
        for rt in submasks(rest) {
            let rf = rest ^ rt;
            if !cond_sets_ok(&ctx, b, rt, rf) {
                continue;
            }
            let ats = arm_inputs(&chart.table[rt as usize], rt, st);
            let afs = arm_inputs(&chart.table[rf as usize], rf, sf);
            for (at, af) in product(&ats, &afs) {
                chart.work.spend(1)?;
                formed.extend(cond(&ctx, b, *at, *af));
            }
        }
    }
    for b in bits(r) {
        let Some(sets) = switch_sets(&ctx, b, r & !(1 << b)) else {
            continue;
        };
        if !sets
            .iter()
            .all(|&(_, set)| set == 0 || chart.in_family(set))
        {
            continue;
        }
        for cont in chart.switch_conts(&sets) {
            for arms in chart.switch_arms(cont, &sets)? {
                let filled = arms.chosen.iter().zip(&sets);
                let filled = filled.map(|(c, &(_, set))| c.resolve(&chart.table[set as usize]));
                let made = switch(&ctx, b, &filled.collect::<Vec<_>>());
                formed.extend(made.filter(|c| c.cont == cont));
            }
        }
    }
    for r1 in proper_submasks(r) {
        let (left, right) = (&chart.table[r1 as usize], &chart.table[(r ^ r1) as usize]);
        for (c1, c2) in product(left, right) {
            chart.work.spend(1)?;
            formed.extend(seq(&ctx, c1, c2));
        }
    }
    Ok(formed)
}

fn reference_fill(chart: &mut Chart, limit: Option<(u32, u32, u32)>) -> Result<(), Exhausted> {
    for r in 1..=chart.ctx.cfg.all() {
        if chart.in_family(r) {
            let mut formed = reference_form(chart, r)?;
            formed.retain(|c| limit.is_none_or(|limit| c.cost.lex() <= limit));
            chart.table[r as usize] = reference_prune(formed);
        }
    }
    Ok(())
}

fn written(list: &[Cand]) -> Vec<(super::super::rules::Shape, String)> {
    list.iter().map(|c| (c.shape(), c.expr.canon())).collect()
}

fn random_cfg(rng: &mut Rng, n: usize) -> Cfg {
    loop {
        let mut term = |b: usize| {
            let later = n - 1 - b;
            let mut target = || b + 1 + rng.below(later);
            let (x, y, z) = match later {
                0 => return Term::Ret,
                _ => (target(), target(), target()),
            };
            match rng.below(10) {
                0 => Term::Ret,
                1..=3 => Term::Br(x),
                4 => Term::switch([x, y, z]),
                _ => Term::Cond(x, y),
            }
        };
        if let Ok(cfg) = Cfg::new((0..n).map(&mut term).collect()) {
            return cfg;
        }
    }
}

/// Fill both charts and compare every owned set; whether the budget ran out,
/// and how many sets kept more than one candidate.
fn compare(cfg: &Cfg, s3: bool, budget: Option<u64>, family: &Family) -> (bool, usize) {
    let sets = BitCfg::new(cfg).expect("a small graph");
    let ctx = Ctx {
        cfg: &sets,
        h_max: cfg.n() as u32,
        scope: Scope::E,
    };
    let new = || Chart {
        ctx,
        members: family_masks(family),
        work: Work { used: 0, budget },
        table: vec![Vec::new(); 1 << cfg.n()],
        sizes: vec![0; 1 << cfg.n()],
    };
    let limit = seed(&ctx).map(|c| c.cost.lex()).filter(|_| s3);
    let (mut fast, mut plain) = (new(), new());
    let ended = (fast.fill(limit).is_err(), {
        reference_fill(&mut plain, limit).is_err()
    });
    assert_eq!(ended.0, ended.1, "{cfg:?}");
    assert_eq!(fast.work.used, plain.work.used, "{cfg:?}");
    for (r, (x, y)) in fast.table.iter().zip(&plain.table).enumerate() {
        assert_eq!(written(x), written(y), "owned set {r:#b} of {cfg:?}");
    }
    let several = plain.table.iter().filter(|list| list.len() > 1).count();
    (ended.0, several)
}

#[test]
fn the_chart_keeps_what_the_plain_chart_keeps_in_its_order() {
    let mut rng = Rng(0x2545_F491_4F6C_DD1D);
    let (mut exhausted, mut several) = (0, 0);
    for n in 2..=8 {
        for i in 0..24 {
            let cfg = random_cfg(&mut rng, n);
            let family = match i % 4 {
                0 => Family::Intervals(cfg.rpo()),
                _ => Family::All,
            };
            let budget = [None, Some(30_000), Some(1 + rng.below(3_000) as u64)][i % 3];
            // Without S3 or a budget the plain chart is too slow past 6 blocks.
            let s3 = n > 6 || i % 2 == 0;
            let budget = budget.or((n > 6).then_some(30_000));
            let (out, more) = compare(&cfg, s3, budget, &family);
            exhausted += usize::from(out);
            several += more;
        }
    }
    assert!(exhausted >= 5, "{exhausted} budgets ran out");
    assert!(several >= 500, "{several} sets kept several candidates");
}

/// The chart of `cfg` with nothing cut short.
fn filled<'a>(cfg: &'a BitCfg<'a>, s3: bool) -> Chart<'a> {
    let ctx = Ctx {
        cfg,
        h_max: cfg.n() as u32,
        scope: Scope::E,
    };
    let limit = seed(&ctx).map(|c| c.cost.lex()).filter(|_| s3);
    let mut chart = Chart {
        ctx,
        members: None,
        work: Work {
            used: 0,
            budget: None,
        },
        table: vec![Vec::new(); 1 << cfg.n()],
        sizes: vec![0; 1 << cfg.n()],
    };
    assert!(chart.fill(limit).is_ok());
    chart
}

/// Every owned set keeps the candidates `bound` counts on, so a graph it gives
/// up on is one whose chart does not finish, and a budget that is just enough
/// still is.
#[test]
fn a_plan_is_given_up_exactly_when_the_full_chart_exceeds_the_budget() {
    let mut rng = Rng(0x6A09_E667_F3BC_C909);
    let (mut early, mut late) = (0, 0);
    for n in 1..=7 {
        for i in 0..30 {
            let cfg = random_cfg(&mut rng, n);
            // Without S3 the chart is too slow past 6 blocks.
            let s3 = n > 6 || i % 2 == 0;
            let sets = BitCfg::new(&cfg).expect("a small graph");
            let chart = filled(&sets, s3);
            for r in 1..=sets.all() {
                let (kept, fewest) = (chart.sizes[r as usize], bound::fewest_candidates(&sets, r));
                assert!(u64::from(kept) >= fewest, "{r:#b} of {cfg:?}: {kept}");
                assert!(r.count_ones() > 1 || u64::from(kept) == fewest, "{cfg:?}");
            }
            let spent = chart.work.used;
            let below = [1, spent / 4, spent / 2, spent * 9 / 10, spent.max(1) - 1];
            for budget in below.into_iter().chain([spent, spent + 1]) {
                let config = Config {
                    s3,
                    exact_budget: Some(budget),
                    ..Config::default()
                };
                let work = match plan(&cfg, &config) {
                    Outcome::Inconclusive { work } => work,
                    Outcome::Closed(plan) => plan.work,
                    Outcome::Declined(why) => panic!("{why:?}: {cfg:?}"),
                };
                assert_eq!(work, spent.min(budget + 1), "budget {budget}, {cfg:?}");
                if budget < spent {
                    match bound::exceeds(&sets, budget) {
                        true => early += 1,
                        false => late += 1,
                    }
                }
            }
        }
    }
    assert!(early >= 300 && late >= 50, "{early} early, {late} late");
}

/// `k` blocks of a set of `n` keep at least `k` candidates, so the pairs number
/// at least `n (n - 1) 3^(n - 2)`: 590,490 for 10 blocks.
#[test]
fn no_chart_is_begun_for_ten_or_more_blocks_on_a_small_budget() {
    const BUDGET: u64 = 200_000;
    let mut rng = Rng(0xBB67_AE85_84CA_A73B);
    let config = Config {
        exact_budget: Some(BUDGET),
        ..Config::default()
    };
    let begun = FILLED.with(Cell::get);
    for n in 10..=12 {
        for _ in 0..10 {
            let cfg = random_cfg(&mut rng, n);
            let Outcome::Inconclusive { work } = plan(&cfg, &config) else {
                panic!("{cfg:?} was planned");
            };
            assert_eq!(work, BUDGET + 1);
        }
    }
    assert_eq!(FILLED.with(Cell::get), begun);
    // The counter counts: a small graph is planned.
    let small = random_cfg(&mut rng, 3);
    assert!(matches!(plan(&small, &config), Outcome::Closed(_)));
    assert_eq!(FILLED.with(Cell::get), begun + 1);
}

/// Certificates no rule would derive are fine here: only their order counts.
fn random_region(rng: &mut Rng, depth: usize) -> Region {
    // Few numbers, so that ties are common, and some that begin others.
    let block = [1, 2, 5, 12, 25, 50, 63][rng.below(7)];
    let edge = |rng: &mut Rng| Edge {
        src: [block, 1, 12][rng.below(3)],
        slot: [0, 1, 2, 3, 12, 23][rng.below(6)],
    };
    let jump = |rng: &mut Rng| match rng.below(5) {
        0 => Exit::Break(edge(rng)),
        1 => Exit::Continue(edge(rng)),
        2 => Exit::Leave(edge(rng)),
        _ => Exit::Goto(edge(rng)),
    };
    let arm = |rng: &mut Rng| match rng.below(4) {
        0 => Arm::Transfer(Exit::Fallthrough(edge(rng))),
        1 => Arm::Transfer(jump(rng)),
        _ => Arm::Nested(Rc::new(random_region(rng, depth.saturating_sub(1)))),
    };
    match rng.below(if depth == 0 { 3 } else { 8 }) {
        0 => Region::Return(block),
        1 => Region::Basic {
            block,
            exit: jump(rng),
        },
        2 => Region::Basic {
            block,
            exit: Exit::Fallthrough(edge(rng)),
        },
        3 => Region::Conditional {
            block,
            t: arm(rng),
            f: arm(rng),
        },
        4 => Region::Switch {
            block,
            arms: (0..2 + rng.below(2)).map(|_| arm(rng)).collect(),
        },
        5 => Region::Loop {
            form: random_form(rng),
            body: Rc::new(random_region(rng, depth - 1)),
            after: random_after(rng),
        },
        _ => Region::Sequence(
            (0..2 + rng.below(3))
                .map(|_| Rc::new(random_region(rng, depth - 1)))
                .collect(),
        ),
    }
}

fn random_form(rng: &mut Rng) -> LoopForm {
    [LoopForm::Forever, LoopForm::While, LoopForm::DoWhile][rng.below(3)]
}

fn random_after(rng: &mut Rng) -> After {
    match rng.below(7) {
        0 => After::Flow,
        1 => After::Break,
        2 => After::Continue,
        3 => After::Leave([1, 12, 2][rng.below(3)]),
        // Some of these numbers begin others.
        _ => After::Goto([1, 12, 2][rng.below(3)]),
    }
}

/// `region` with one leaf, arm or loop changed, so that a long prefix is shared.
fn vary(rng: &mut Rng, region: &Region) -> Region {
    let nested = |rng: &mut Rng, arm: &Arm| match arm {
        Arm::Nested(r) => Arm::Nested(Rc::new(vary(rng, r))),
        // The same edge, taken in another way.
        Arm::Transfer(
            Exit::Fallthrough(e)
            | Exit::Goto(e)
            | Exit::Break(e)
            | Exit::Continue(e)
            | Exit::Leave(e),
        ) => match rng.below(6) {
            0 => Arm::Transfer(Exit::Fallthrough(*e)),
            1 => Arm::Transfer(Exit::Goto(*e)),
            2 => Arm::Transfer(Exit::Break(*e)),
            3 => Arm::Transfer(Exit::Continue(*e)),
            4 => Arm::Transfer(Exit::Leave(*e)),
            _ => Arm::Nested(Rc::new(random_region(rng, 0))),
        },
    };
    match region {
        Region::Sequence(items) => {
            let mut items = items.clone();
            if items.len() > 2 && rng.below(3) == 0 {
                items.pop();
            } else {
                let at = rng.below(items.len());
                items[at] = Rc::new(vary(rng, &items[at]));
            }
            Region::Sequence(items)
        }
        Region::Conditional { block, t, f } => Region::Conditional {
            block: *block,
            t: t.clone(),
            f: nested(rng, f),
        },
        Region::Switch { block, arms } => {
            let mut arms = arms.clone();
            match rng.below(3) {
                0 => drop(arms.pop()),
                _ => arms[0] = nested(rng, &arms[0]),
            }
            Region::Switch {
                block: *block,
                arms,
            }
        }
        Region::Loop { form, body, after } => {
            let (mut form, mut body, mut after) = (*form, Rc::clone(body), *after);
            match rng.below(4) {
                0 => form = random_form(rng),
                1 => body = Rc::new(vary(rng, &body)),
                _ => after = random_after(rng),
            }
            Region::Loop { form, body, after }
        }
        _ => random_region(rng, 0),
    }
}

#[test]
fn certificates_compare_as_their_strings_do() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let (mut equal, mut begins) = (0, 0);
    for _ in 0..60_000 {
        let depth = rng.below(4);
        let x = random_region(&mut rng, depth);
        let y = match rng.below(3) {
            0 => random_region(&mut rng, depth),
            _ => vary(&mut rng, &x),
        };
        let (sx, sy) = (x.canon(), y.canon());
        assert_eq!(x.cmp_canon(&y), sx.cmp(&sy), "{sx} and {sy}");
        assert_eq!(y.cmp_canon(&x), sy.cmp(&sx), "{sy} and {sx}");
        equal += usize::from(sx == sy);
        begins += usize::from(sx != sy && (sx.starts_with(&sy) || sy.starts_with(&sx)));
    }
    assert!(equal >= 500, "{equal} pairs were equal");
    assert!(begins >= 100, "in {begins} pairs one began the other");
}

/// Interfaces and costs from a small range, so that every way two candidates
/// can relate is common, whatever order they are offered in.
#[test]
fn pruning_as_candidates_come_equals_sorting_and_comparing_all_pairs() {
    let mut rng = Rng(0xD1B5_4A32_D192_ED03);
    let mut dropped = 0;
    for _ in 0..4_000 {
        let limit = (rng.below(2) == 0).then_some((1, 1, 1));
        let count = 1 + rng.below(24);
        let list: Vec<Cand> = (0..count)
            .map(|_| Cand {
                own: 7,
                entry: rng.below(2),
                top: 1 + rng.below(7) as u64,
                cont: [None, Some(3)][rng.below(2)],
                ext: rng.below(2) as u128,
                cost: Cost {
                    g: rng.below(2) as u32,
                    d: rng.below(2) as u32,
                    a: rng.below(3) as u32,
                    h: rng.below(2) as u32,
                },
                expr: Rc::new(random_region(&mut rng, 1)),
            })
            .collect();
        let mut survivors = Survivors::within(limit);
        for c in &list {
            survivors.offer(c.shape(), || Region::clone(&c.expr));
        }
        let mut allowed = list.clone();
        allowed.retain(|c| limit.is_none_or(|limit| c.cost.lex() <= limit));
        let expected = reference_prune(allowed);
        dropped += count - expected.len();
        assert_eq!(written(&survivors.take_sorted()), written(&expected));
        assert!(survivors.take_sorted().is_empty());
    }
    assert!(dropped >= 5_000, "{dropped} candidates were dropped");
}
