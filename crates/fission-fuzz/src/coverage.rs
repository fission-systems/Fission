//! Edge coverage, from the emulator's per-block hook.
//!
//! The emulator calls [`fission_emulator::Observer::on_block`] on entry to
//! every decoded translation block once an observer asks for blocks
//! ([`fission_emulator::ObserveMask::block`]); that decision is made per
//! block when it is decoded, so a run without this observer pays nothing.
//! An edge is the pair (previous block, this block), hashed AFL-style into a
//! fixed map: `map[(h(cur) ^ prev) & mask]`, `prev = h(cur) >> 1`. The shift
//! keeps `A -> B` and `B -> A` apart, and `A -> A` off index 0.
//!
//! A translation block is at most eight instructions and also ends where a
//! branch does, so a block boundary is not always a CFG edge; it is always a
//! deterministic function of the path, which is what feedback needs.
//!
//! Hit counts are bucketed (1, 2, 3, 4-7, 8-15, 16-31, 32-127, 128+) so a
//! loop that runs one more time is not new coverage but a loop that runs an
//! order of magnitude more is.

use fission_emulator::{ObserveMask, Observer};

/// How many block entries the trail keeps, for a crash's PC trace.
pub const TRAIL_LEN: usize = 64;

/// Map a block entry PC to a well-spread 64-bit value.
#[inline]
fn mix(pc: u64) -> u64 {
    let mut z = pc.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// AFL's hit-count classes, as one bit each.
#[inline]
pub fn bucket(count: u8) -> u8 {
    match count {
        0 => 0,
        1 => 1,
        2 => 2,
        3 => 4,
        4..=7 => 8,
        8..=15 => 16,
        16..=31 => 32,
        32..=127 => 64,
        128..=255 => 128,
    }
}

/// The per-run edge map, registered with the emulator as an observer.
pub struct EdgeObserver {
    map: Vec<u8>,
    /// Indices that went from zero to non-zero this run, so classifying and
    /// clearing costs what the run touched, not the size of the map.
    touched: Vec<u32>,
    mask: u64,
    prev: u64,
    trail: [u64; TRAIL_LEN],
    trail_pos: usize,
    /// Blocks entered this run.
    pub blocks: u64,
}

impl EdgeObserver {
    pub fn new(map_size_log2: u32) -> Self {
        let size = 1usize << map_size_log2;
        Self {
            map: vec![0; size],
            touched: Vec::new(),
            mask: (size - 1) as u64,
            prev: 0,
            trail: [0; TRAIL_LEN],
            trail_pos: 0,
            blocks: 0,
        }
    }

    pub fn map_size(&self) -> usize {
        self.map.len()
    }

    /// Start a run: forget the previous one's edges and trail.
    pub fn reset(&mut self) {
        for &idx in &self.touched {
            self.map[idx as usize] = 0;
        }
        self.touched.clear();
        self.prev = 0;
        self.trail_pos = 0;
        self.blocks = 0;
    }

    /// The run's edges as `(index, bucket bit)`, in first-hit order.
    pub fn edges(&self) -> impl Iterator<Item = (u32, u8)> + '_ {
        self.touched
            .iter()
            .map(|&idx| (idx, bucket(self.map[idx as usize])))
    }

    /// The last [`TRAIL_LEN`] block entry PCs, oldest first.
    pub fn trail(&self) -> Vec<u64> {
        let n = self.trail_pos.min(TRAIL_LEN);
        let start = self.trail_pos - n;
        (start..self.trail_pos)
            .map(|i| self.trail[i % TRAIL_LEN])
            .collect()
    }
}

impl Observer for EdgeObserver {
    fn interest(&self) -> ObserveMask {
        ObserveMask::block()
    }

    #[inline]
    fn on_block(&mut self, pc: u64) {
        let cur = mix(pc);
        let idx = ((cur ^ self.prev) & self.mask) as usize;
        let slot = &mut self.map[idx];
        if *slot == 0 {
            self.touched.push(idx as u32);
        }
        *slot = slot.saturating_add(1);
        self.prev = cur >> 1;
        self.trail[self.trail_pos % TRAIL_LEN] = pc;
        self.trail_pos += 1;
        self.blocks += 1;
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    fn as_any_mut(&mut self) -> Option<&mut dyn std::any::Any> {
        Some(self)
    }
}

/// Every bucket bit any run has reached, per map index.
pub struct GlobalCoverage {
    seen: Vec<u8>,
    edges: usize,
}

/// What a run added to [`GlobalCoverage`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Novelty {
    /// Map indices no earlier run reached.
    pub new_edges: usize,
    /// Indices reached before, in a hit-count class not seen there.
    pub new_buckets: usize,
}

impl Novelty {
    pub fn is_new(&self) -> bool {
        self.new_edges > 0 || self.new_buckets > 0
    }
}

impl GlobalCoverage {
    pub fn new(map_size: usize) -> Self {
        Self {
            seen: vec![0; map_size],
            edges: 0,
        }
    }

    /// Distinct map indices reached so far.
    pub fn edges(&self) -> usize {
        self.edges
    }

    /// Fold one run's edges in and say what was new.
    pub fn merge(&mut self, run: &EdgeObserver) -> Novelty {
        let mut novelty = Novelty::default();
        for (idx, bit) in run.edges() {
            let seen = &mut self.seen[idx as usize];
            if *seen == 0 {
                novelty.new_edges += 1;
                self.edges += 1;
            } else if *seen & bit == 0 {
                novelty.new_buckets += 1;
            }
            *seen |= bit;
        }
        novelty
    }
}

/// One comparison a run made: its width and both operands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Cmp {
    pub size: u32,
    pub a: u64,
    pub b: u64,
}

/// Most distinct comparisons one recorded run keeps.
pub const CMPLOG_CAP: usize = 512;

/// Records the operands of integer comparisons while `active`
/// ([`fission_emulator::ObserveMask::cmp`]). Registered only when cmp-log is
/// on; idle otherwise, at the cost of one call per comparison op.
pub struct CmpLogObserver {
    pub active: bool,
    seen: std::collections::BTreeSet<Cmp>,
}

impl CmpLogObserver {
    pub fn new() -> Self {
        Self {
            active: false,
            seen: std::collections::BTreeSet::new(),
        }
    }

    /// The comparisons recorded since the last call, in a fixed order.
    pub fn take(&mut self) -> Vec<Cmp> {
        std::mem::take(&mut self.seen).into_iter().collect()
    }
}

impl Default for CmpLogObserver {
    fn default() -> Self {
        Self::new()
    }
}

impl Observer for CmpLogObserver {
    fn interest(&self) -> ObserveMask {
        ObserveMask::cmp()
    }

    fn on_cmp(&mut self, _pc: u64, size: u32, a: u64, b: u64) {
        if self.active && a != b && self.seen.len() < CMPLOG_CAP {
            self.seen.insert(Cmp { size, a, b });
        }
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    fn as_any_mut(&mut self) -> Option<&mut dyn std::any::Any> {
        Some(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(obs: &mut EdgeObserver, pcs: &[u64]) {
        obs.reset();
        for &pc in pcs {
            obs.on_block(pc);
        }
    }

    #[test]
    fn edges_depend_on_order_and_hit_counts_are_bucketed() {
        let mut obs = EdgeObserver::new(16);
        let mut global = GlobalCoverage::new(obs.map_size());
        run(&mut obs, &[0x1000, 0x2000]);
        assert_eq!(global.merge(&obs).new_edges, 2);
        run(&mut obs, &[0x1000, 0x2000]);
        assert!(!global.merge(&obs).is_new(), "the same path is not new");
        run(&mut obs, &[0x2000, 0x1000]);
        assert!(global.merge(&obs).new_edges > 0, "reversed order is new");
        // One more trip round a loop: 2 -> 3 is a new class, 5 -> 6 is not.
        run(&mut obs, &[0x1000, 0x3000, 0x3000]);
        global.merge(&obs);
        run(&mut obs, &[0x1000, 0x3000, 0x3000, 0x3000]);
        assert_eq!(global.merge(&obs).new_buckets, 1);
        run(
            &mut obs,
            &[0x1000; 1]
                .iter()
                .chain(&[0x3000; 6])
                .copied()
                .collect::<Vec<_>>(),
        );
        global.merge(&obs);
        run(
            &mut obs,
            &[0x1000; 1]
                .iter()
                .chain(&[0x3000; 7])
                .copied()
                .collect::<Vec<_>>(),
        );
        assert!(!global.merge(&obs).is_new());
    }

    #[test]
    fn the_trail_keeps_the_last_blocks_in_order() {
        let mut obs = EdgeObserver::new(8);
        let pcs: Vec<u64> = (0..100).collect();
        run(&mut obs, &pcs);
        let trail = obs.trail();
        assert_eq!(trail.len(), TRAIL_LEN);
        assert_eq!(trail.first(), Some(&(100 - TRAIL_LEN as u64)));
        assert_eq!(trail.last(), Some(&99));
    }
}
