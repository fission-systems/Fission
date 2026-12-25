//! The certificate that structures nothing: every edge is a `goto`.
//!
//! It exists for every admitted graph, loops and several entries included, so
//! it is what any planner's result can be compared with.

use std::rc::Rc;

use super::cert::{Arm, Edge, Exit, Region};
use super::cfg::{Cfg, Term};

fn goto(edge: Edge) -> Arm {
    Arm::Transfer(Exit::Goto(edge))
}

/// Block `b` alone, with a `goto` for each of its edges.
fn alone(cfg: &Cfg, b: usize) -> Rc<Region> {
    let edge = |slot| Edge { src: b, slot };
    Rc::new(match cfg.term(b) {
        Term::Br(_) => Region::Basic {
            block: b,
            exit: Exit::Goto(edge(0)),
        },
        Term::Cond(..) => Region::Conditional {
            block: b,
            t: goto(edge(0)),
            f: goto(edge(1)),
        },
        Term::Switch(_) => Region::Switch {
            block: b,
            arms: cfg.edges_of(b).into_iter().map(goto).collect(),
        },
        Term::Ret => Region::Return(b),
    })
}

/// Every block once and every edge a `goto`, one region per entry of `cfg`. A
/// later entry's region is that block alone; the first region holds all other
/// blocks in index order, in one flat list.
pub fn all_gotos(cfg: &Cfg) -> Vec<Rc<Region>> {
    let later = &cfg.entries()[1..];
    let mut is_later = vec![false; cfg.n()];
    later.iter().for_each(|&b| is_later[b] = true);
    let others = (0..cfg.n()).filter(|&b| !is_later[b]);
    let mut items: Vec<Rc<Region>> = others.map(|b| alone(cfg, b)).collect();
    let first = match items.len() {
        1 => items.remove(0),
        _ => Rc::new(Region::Sequence(items)),
    };
    let rest = later.iter().map(|&b| alone(cfg, b));
    std::iter::once(first).chain(rest).collect()
}
