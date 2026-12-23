//! Constructor-directed cases: one encoding per SLEIGH constructor.
//!
//! Random byte strings reach a constructor with probability 2^-(its
//! constrained bits), so the random cases leave most of each frontend
//! unexercised (`coverage.rs` measures it). `DirectedSearch` writes each
//! constructor's own pattern over bytes that already reach its table and
//! keeps what decodes to it. The result depends only on the frontend and
//! `SEARCH_SEED`, not on the run's seed or case counts, so the pull-request
//! run and the nightly run share every directed case; the case id carries the
//! bytes (`k:<hex>#<state>`), so a reproducer needs no search.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use fission_sleigh::runtime::{ConstructorKey, ConstructorTracer, DirectedSearch};

use crate::fission::FissionMachine;
use crate::rng::Rng;
use crate::{DEFAULT_RANDOM, DEFAULT_SEED, Target};

const SEARCH_SEED: u64 = 0xD1EC_7ED0_5EED_0001;
/// Candidates per constructor and pass.
const ATTEMPTS: usize = 192;
const ROUNDS: usize = 4;

/// Constructor -> an encoding that selects it (every constructor the search
/// reached, whether or not the harness can compare it).
pub struct Directed {
    pub found: BTreeMap<ConstructorKey, Vec<u8>>,
    /// Constructors no decision-tree leaf selects.
    pub unselectable: BTreeSet<ConstructorKey>,
    pub decodes: u64,
    pub seconds: f64,
}

pub fn directed(target: &Target, machine: &FissionMachine) -> &'static Directed {
    static X86_64: OnceLock<Directed> = OnceLock::new();
    static AARCH64: OnceLock<Directed> = OnceLock::new();
    let cell = match target.isa.name {
        "x86_64" => &X86_64,
        _ => &AARCH64,
    };
    cell.get_or_init(|| search(target, machine))
}

fn search(target: &Target, machine: &FissionMachine) -> Directed {
    let start = std::time::Instant::now();
    let sleigh = &machine.emu.sleigh;
    let mut s = DirectedSearch::new(
        sleigh,
        crate::coverage::LIFT_ONLY_PC,
        target.directed_len,
        SEARCH_SEED,
    )
    .expect("compiled frontend");
    // Seeds: what the curated and the pull-request random cases reach.
    for c in (target.curated)() {
        s.add(&c.bytes);
    }
    let isa = target.isa.name;
    for i in 0..DEFAULT_RANDOM {
        let mut rng = Rng::for_case(DEFAULT_SEED, &format!("{isa}:r:{i}"), 0);
        s.add(&(target.random_insn)(&mut rng));
    }
    let mut prefix = |next: &mut dyn FnMut() -> u64| (target.directed_prefix)(next);
    s.search(&mut prefix, ATTEMPTS, ROUNDS);
    if let Some(late) = target.directed_late_prefix {
        s.search(&mut |next| late(next), ATTEMPTS, ROUNDS);
    }
    Directed {
        found: s.found().clone(),
        unselectable: s.unselectable(),
        decodes: s.decodes(),
        seconds: start.elapsed().as_secs_f64(),
    }
}

/// The directed encodings the harness can compare (they lift and no skip
/// rule excludes them), deduplicated, in constructor order.
pub fn comparable(target: &Target, machine: &FissionMachine) -> Vec<Vec<u8>> {
    let d = directed(target, machine);
    let tracer = ConstructorTracer::new(&machine.emu.sleigh).expect("tracer");
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for bytes in d.found.values() {
        if !seen.insert(bytes.clone()) {
            continue;
        }
        if let Some((_, None)) = crate::coverage::lift_only_case(target, machine, &tracer, bytes) {
            out.push(bytes.clone());
        }
    }
    out
}
