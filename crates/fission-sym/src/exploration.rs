use crate::state::SimState;
use std::collections::HashMap;

/// An exploration technique for the Simulation Manager.
/// Techniques can reorder, stash, or filter states after every step.
pub trait ExplorationTechnique: Send + Sync {
    /// Called when the technique is added to the manager.
    fn setup(&mut self, _stashes: &mut HashMap<String, Vec<SimState>>) {}

    /// Optional hook with emulator access to register breakpoints, watchpoints, etc.
    fn setup_emulator(&mut self, _emu: &mut fission_emulator::core::Emulator) {}

    /// Called right after the standard step loop.
    /// Can move states between stashes.
    fn step(&mut self, stashes: &mut HashMap<String, Vec<SimState>>);

    /// Returns true if the exploration goal is achieved.
    fn is_complete(&self, _stashes: &HashMap<String, Vec<SimState>>) -> bool {
        false
    }
}

/// Depth-First Search exploration technique.
/// Keeps only 1 state in the `active` stash at a time, moving the rest to `deferred`.
/// When `active` is empty, it pops one state from `deferred`.
pub struct DFS;

impl ExplorationTechnique for DFS {
    fn step(&mut self, stashes: &mut HashMap<String, Vec<SimState>>) {
        // Keep only 1 state in active, move rest to deferred
        if let Some(active) = stashes.get_mut("active") {
            if active.len() > 1 {
                let rest = active.split_off(1);
                stashes
                    .entry("deferred".to_string())
                    .or_default()
                    .extend(rest);
            }
        }

        // If active is empty, pop from deferred
        if stashes.get("active").map(|a| a.is_empty()).unwrap_or(true) {
            if let Some(deferred) = stashes.get_mut("deferred") {
                if let Some(state) = deferred.pop() {
                    stashes.entry("active".to_string()).or_default().push(state);
                }
            }
        }
    }
}

/// Directed Search (Target / Avoid).
/// Moves any state hitting the `target` address to the `found` stash.
/// Moves any state hitting any `avoid` address to the `avoid` stash.
pub struct DirectedSearch {
    pub target: u64,
    pub avoid: Vec<u64>,
}

impl DirectedSearch {
    pub fn new(target: u64, avoid: Vec<u64>) -> Self {
        Self { target, avoid }
    }
}

impl ExplorationTechnique for DirectedSearch {
    fn setup(&mut self, stashes: &mut HashMap<String, Vec<SimState>>) {
        let active = stashes.remove("active").unwrap_or_default();
        let mut found = Vec::new();
        let mut avoided = Vec::new();
        let mut next_active = Vec::new();

        for state in active {
            if state.pc == self.target {
                tracing::info!("DirectedSearch: Found target at setup 0x{:X}", self.target);
                found.push(state);
            } else if self.avoid.contains(&state.pc) {
                tracing::info!("DirectedSearch: Avoiding state at setup 0x{:X}", state.pc);
                avoided.push(state);
            } else {
                next_active.push(state);
            }
        }

        stashes
            .entry("found".to_string())
            .or_default()
            .extend(found);
        stashes
            .entry("avoid".to_string())
            .or_default()
            .extend(avoided);
        stashes.insert("active".to_string(), next_active);
    }

    fn setup_emulator(&mut self, emu: &mut fission_emulator::core::Emulator) {
        emu.set_breakpoint(self.target);
        for &addr in &self.avoid {
            emu.set_breakpoint(addr);
        }
    }

    fn step(&mut self, stashes: &mut HashMap<String, Vec<SimState>>) {
        let active = stashes.remove("active").unwrap_or_default();
        let deadended = stashes.remove("deadended").unwrap_or_default();
        let mut found = Vec::new();
        let mut avoided = Vec::new();
        let mut next_active = Vec::new();
        let mut next_deadended = Vec::new();

        for state in active {
            if state.pc == self.target {
                tracing::info!("DirectedSearch: Found target at 0x{:X}", self.target);
                found.push(state);
            } else if self.avoid.contains(&state.pc) {
                tracing::info!("DirectedSearch: Avoiding state at 0x{:X}", state.pc);
                avoided.push(state);
            } else {
                next_active.push(state);
            }
        }

        for state in deadended {
            if state.pc == self.target {
                tracing::info!(
                    "DirectedSearch: Found target in deadended at 0x{:X}",
                    self.target
                );
                found.push(state);
            } else if self.avoid.contains(&state.pc) {
                tracing::info!(
                    "DirectedSearch: Avoiding state in deadended at 0x{:X}",
                    state.pc
                );
                avoided.push(state);
            } else {
                next_deadended.push(state);
            }
        }

        stashes
            .entry("found".to_string())
            .or_default()
            .extend(found);
        stashes
            .entry("avoid".to_string())
            .or_default()
            .extend(avoided);
        stashes.insert("active".to_string(), next_active);
        stashes.insert("deadended".to_string(), next_deadended);
    }

    fn is_complete(&self, stashes: &HashMap<String, Vec<SimState>>) -> bool {
        stashes.get("found").map(|f| !f.is_empty()).unwrap_or(false)
    }
}

/// Cap how many guest instructions a single path may execute. States that
/// exceed it are moved to the `length_limited` stash.
pub struct LengthLimiter {
    pub max_length: u64,
}

impl LengthLimiter {
    pub fn new(max_length: u64) -> Self {
        Self { max_length }
    }
}

impl ExplorationTechnique for LengthLimiter {
    fn step(&mut self, stashes: &mut HashMap<String, Vec<SimState>>) {
        let active = stashes.remove("active").unwrap_or_default();
        let mut kept = Vec::new();
        let mut limited = Vec::new();
        for state in active {
            if state.step_index > self.max_length {
                limited.push(state);
            } else {
                kept.push(state);
            }
        }
        stashes.insert("active".to_string(), kept);
        if !limited.is_empty() {
            stashes
                .entry("length_limited".to_string())
                .or_default()
                .extend(limited);
        }
    }
}

/// Discard states that revisit the same branch more than `max_visits` times,
/// parking them in `spinning` and giving them another chance when nothing
/// else is active.
pub struct LoopSeer {
    pub max_visits: usize,
}

impl LoopSeer {
    pub fn new(max_visits: usize) -> Self {
        Self {
            max_visits: max_visits.max(1),
        }
    }
}

impl ExplorationTechnique for LoopSeer {
    fn step(&mut self, stashes: &mut HashMap<String, Vec<SimState>>) {
        let active = stashes.remove("active").unwrap_or_default();
        let mut kept = Vec::new();
        let mut spinning = Vec::new();
        for state in active {
            let mut counts: HashMap<u64, usize> = HashMap::new();
            let trips = state.history.branch_pcs.iter().any(|pc| {
                let count = counts.entry(*pc).or_insert(0);
                *count += 1;
                *count > self.max_visits
            });
            if trips {
                spinning.push(state);
            } else {
                kept.push(state);
            }
        }
        let had_spinning = stashes
            .get("spinning")
            .is_some_and(|states| !states.is_empty());
        if !spinning.is_empty() {
            stashes
                .entry("spinning".to_string())
                .or_default()
                .extend(spinning);
        }
        if kept.is_empty()
            && had_spinning
            && let Some(spinning) = stashes.get_mut("spinning")
            && let Some(state) = spinning.pop()
        {
            kept.push(state);
        }
        stashes.insert("active".to_string(), kept);
    }
}

fn merge_identical_states(stashes: &mut HashMap<String, Vec<SimState>>) -> usize {
    let Some(active) = stashes.get_mut("active") else {
        return 0;
    };
    let mut merged_states: Vec<SimState> = Vec::with_capacity(active.len());
    let mut merges = 0usize;
    for state in active.drain(..) {
        let mut merged = false;
        for existing in merged_states.iter_mut() {
            if let Some(combined) = existing.merge_identical(&state) {
                *existing = combined;
                merges += 1;
                merged = true;
                break;
            }
        }
        if !merged {
            merged_states.push(state);
        }
    }
    *active = merged_states;
    merges
}

/// Merge active states that reconverged at the same PC/step with identical
/// concrete machine checkpoints, OR-ing their path constraints.
pub struct StateMerger;

impl ExplorationTechnique for StateMerger {
    fn step(&mut self, stashes: &mut HashMap<String, Vec<SimState>>) {
        merge_identical_states(stashes);
    }
}

/// Minimal veritesting: eagerly merge reconverged states with identical
/// concrete checkpoints (the static-region discovery of full veritesting is
/// left to a later step). `max_steps` is retained as a compatibility bound
/// for callers constructing the angr-style technique.
pub struct Veritesting {
    pub max_steps: u64,
}

impl Veritesting {
    pub fn new(max_steps: u64) -> Self {
        Self { max_steps }
    }
}

impl ExplorationTechnique for Veritesting {
    fn step(&mut self, stashes: &mut HashMap<String, Vec<SimState>>) {
        let _ = self.max_steps;
        merge_identical_states(stashes);
    }
}

/// Keep at most `max_active` states in the active stash, parking the excess
/// in an in-memory `spilled` stash and refilling when active runs empty.
///
/// The full OS checkpoint is not serializable (it holds opaque OS snapshots),
/// so this is an in-memory spill boundary rather than a disk spill.
pub struct Spiller {
    pub max_active: usize,
}

impl Spiller {
    pub fn new(max_active: usize) -> Self {
        Self {
            max_active: max_active.max(1),
        }
    }
}

impl ExplorationTechnique for Spiller {
    fn step(&mut self, stashes: &mut HashMap<String, Vec<SimState>>) {
        let active = stashes.remove("active").unwrap_or_default();
        let mut kept = active;
        if kept.len() > self.max_active {
            let extra = kept.split_off(self.max_active);
            stashes
                .entry("spilled".to_string())
                .or_default()
                .extend(extra);
        }
        if kept.is_empty()
            && let Some(spilled) = stashes.get_mut("spilled")
            && let Some(state) = spilled.pop()
        {
            kept.push(state);
        }
        stashes.insert("active".to_string(), kept);
    }
}
