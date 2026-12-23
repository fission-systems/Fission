//! From planned regions to one certificate for the function.
//!
//! Each region of the tree is planned by itself, the innermost first
//! ([`super::chart::plan`]). Its certificate names the nodes and the slots of
//! its own graph. This module writes the same derivation down in the blocks
//! and the slots of the function, with every loop in place of the node that
//! stood for it, and says of each jump which one it is: the `break` or the
//! `continue` of the innermost loop, or a `goto`.

use std::rc::Rc;

use super::cert::{After, Arm, Cost, Edge, Exit, Region};
use super::cfg::{Cfg, Decline, Sink, Term, Way, bits};
use super::chart::{Config, Family, Mode, Outcome, Plan, plan};
use super::partition::{Node, Part, partition};

/// Plan a whole function, loops and all.
///
/// The result is the best of each region (within its mode), not of the whole.
/// Its cost is the sum over the regions, and its frontier that of the
/// outermost one. All regions draw on one budget.
pub fn structure(cfg: &Cfg, config: &Config) -> Outcome {
    match partition(cfg, config.max_n) {
        Ok(tree) => structure_parts(cfg, &tree, config),
        Err(why) => Outcome::Declined(why),
    }
}

/// The same for a region tree that is there already.
pub fn structure_parts(cfg: &Cfg, tree: &Part, config: &Config) -> Outcome {
    let mut regions = Regions {
        cfg,
        config,
        work: 0,
        inner: Cost::default(),
    };
    match regions.plan(tree) {
        Ok(planned) => Outcome::Closed(Plan {
            cert: planned.cert,
            cost: planned.plan.cost.add(&regions.inner),
            work: regions.work,
            ..planned.plan
        }),
        Err(Stop::Declined(why)) => Outcome::Declined(why),
        Err(Stop::OutOfBudget) => Outcome::Inconclusive { work: regions.work },
    }
}

/// Why there is no plan.
enum Stop {
    Declined(Decline),
    OutOfBudget,
}

/// A region's plan, and its certificate in the blocks of the function.
struct Planned {
    plan: Plan,
    cert: Rc<Region>,
}

struct Regions<'a> {
    cfg: &'a Cfg,
    config: &'a Config,
    work: u64,
    /// The cost of the regions that are loops.
    inner: Cost,
}

impl Regions<'_> {
    /// The configuration for a region of this graph with what is left of the
    /// budget. A family of block sets is given for one graph; the regions of a
    /// tree get the intervals of their own.
    fn config_for(&self, part: &Part) -> Config {
        let has_loops = self.cfg.n() != part.cfg.n();
        let family = |given: &Family| match (has_loops, given) {
            (true, Family::Intervals(order)) if !order.is_empty() => {
                Family::Intervals(part.cfg.rpo())
            }
            _ => given.clone(),
        };
        let left = |budget: u64| budget.saturating_sub(self.work);
        Config {
            mode: match &self.config.mode {
                Mode::Exact => Mode::Exact,
                Mode::Restricted(given) => Mode::Restricted(family(given)),
                Mode::Bounded(given, budget) => Mode::Bounded(family(given), left(*budget)),
            },
            exact_budget: self.config.exact_budget.map(left),
            ..self.config.clone()
        }
    }

    fn plan(&mut self, part: &Part) -> Result<Planned, Stop> {
        let mut loops = Vec::with_capacity(part.nodes.len());
        for node in &part.nodes {
            loops.push(match node {
                Node::Block(_) => None,
                Node::Loop { body, .. } => {
                    let planned = self.plan(body)?;
                    self.inner = self.inner.add(&planned.plan.cost);
                    Some(planned.cert)
                }
            });
        }
        let plan = match plan(&part.cfg, &self.config_for(part)) {
            Outcome::Closed(plan) => plan,
            Outcome::Declined(why) => return Err(Stop::Declined(why)),
            Outcome::Inconclusive { work } => {
                self.work += work;
                return Err(Stop::OutOfBudget);
            }
        };
        self.work += plan.work;
        let writer = Writer {
            cfg: self.cfg,
            part,
            loops,
        };
        let cert = writer.region(&plan.cert, false);
        Ok(Planned { plan, cert })
    }
}

/// Writes the certificate of one region in the blocks of the function.
struct Writer<'a> {
    cfg: &'a Cfg,
    part: &'a Part,
    /// The certificate of each node that is a loop.
    loops: Vec<Option<Rc<Region>>>,
}

impl Writer<'_> {
    /// The block a local edge leads to.
    fn target(&self, e: Edge) -> usize {
        let target = self.part.cfg.edge_target(e);
        self.part.block_at(target.expect("an edge of the region"))
    }

    /// The function's edge for a local edge out of a block.
    fn edge(&self, e: Edge) -> Edge {
        let edge = self.cfg.edge_to(self.part.block_at(e.src), self.target(e));
        edge.expect("an edge of the function")
    }

    /// The exit of a block. A `break` inside a `switch` would leave that, so
    /// there it is a `goto`.
    fn exit(&self, exit: &Exit, in_switch: bool) -> Exit {
        match *exit {
            Exit::Goto(e) => match self.part.cfg.way(e) {
                Way::To(Sink::Continue) => Exit::Continue(self.edge(e)),
                Way::To(Sink::Break) if !in_switch => Exit::Break(self.edge(e)),
                _ => Exit::Goto(self.edge(e)),
            },
            Exit::Fallthrough(e) | Exit::Break(e) | Exit::Continue(e) => {
                Exit::Fallthrough(self.edge(e))
            }
        }
    }

    /// Where control goes behind a loop.
    fn after(&self, exit: &Exit, in_switch: bool) -> After {
        match *exit {
            Exit::Goto(e) => match self.part.cfg.way(e) {
                Way::To(Sink::Continue) => After::Continue,
                Way::To(Sink::Break) if !in_switch => After::Break,
                _ => After::Goto(self.target(e)),
            },
            _ => After::Flow,
        }
    }

    fn arm(&self, arm: &Arm, in_switch: bool) -> Arm {
        match arm {
            Arm::Nested(nested) => Arm::Nested(self.region(nested, in_switch)),
            Arm::Transfer(exit) => Arm::Transfer(self.exit(exit, in_switch)),
        }
    }

    /// The arms of a `switch` in the order of the function's slots.
    fn arms(&self, node: usize, arms: &[Arm]) -> Vec<Arm> {
        let Term::Switch(targets) = self.part.cfg.term(node) else {
            return Vec::new();
        };
        let blocks = bits(targets).map(|to| self.part.block_at(to));
        let mut placed: Vec<(usize, Arm)> = blocks
            .zip(arms.iter().map(|arm| self.arm(arm, true)))
            .collect();
        placed.sort_by_key(|(block, _)| *block);
        placed.into_iter().map(|(_, arm)| arm).collect()
    }

    fn region(&self, region: &Region, in_switch: bool) -> Rc<Region> {
        let the_loop = |node: usize| self.loops[node].clone();
        let block = |node: usize| self.part.block_at(node);
        Rc::new(match region {
            Region::Basic { block: node, exit } => match the_loop(*node) {
                Some(body) => Region::Loop {
                    body,
                    after: self.after(exit, in_switch),
                },
                None => Region::Basic {
                    block: block(*node),
                    exit: self.exit(exit, in_switch),
                },
            },
            Region::Return(node) => match the_loop(*node) {
                Some(body) => Region::Loop {
                    body,
                    after: After::Flow,
                },
                None => Region::Return(block(*node)),
            },
            Region::Conditional { block: node, t, f } => Region::Conditional {
                block: block(*node),
                t: self.arm(t, in_switch),
                f: self.arm(f, in_switch),
            },
            Region::Switch { block: node, arms } => Region::Switch {
                block: block(*node),
                arms: self.arms(*node, arms),
            },
            Region::Sequence(a, b) => {
                Region::Sequence(self.region(a, in_switch), self.region(b, in_switch))
            }
            // Loops are nodes in a region's own certificate.
            Region::Loop { body, after } => Region::Loop {
                body: self.region(body, false),
                after: *after,
            },
        })
    }
}
