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

    /// Emulator-aware hook used by `SimulationManager`; techniques that need
    /// to compare full guest state override this instead of `step`.
    fn step_with_emulator(
        &mut self,
        _emu: &mut fission_emulator::core::Emulator,
        stashes: &mut HashMap<String, Vec<SimState>>,
    ) {
        self.step(stashes);
    }

    /// Optional hard per-path instruction budget the manager enforces while
    /// running states (absolute guest instruction count along the path).
    fn max_path_instructions(&self) -> Option<u64> {
        None
    }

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
        let mut limited = Vec::new();
        for stash in ["active", "deadended"] {
            let states = stashes.remove(stash).unwrap_or_default();
            let mut kept = Vec::new();
            for state in states {
                if state.step_index >= self.max_length {
                    limited.push(state);
                } else {
                    kept.push(state);
                }
            }
            stashes.insert(stash.to_string(), kept);
        }
        if !limited.is_empty() {
            stashes
                .entry("length_limited".to_string())
                .or_default()
                .extend(limited);
        }
    }

    fn max_path_instructions(&self) -> Option<u64> {
        Some(self.max_length)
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
            if !state.history.branch_history_valid {
                kept.push(state);
                continue;
            }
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

fn merge_identical_states(
    emu: &mut fission_emulator::core::Emulator,
    stashes: &mut HashMap<String, Vec<SimState>>,
) -> usize {
    let Some(active) = stashes.get_mut("active") else {
        return 0;
    };
    let mut merged_states: Vec<SimState> = Vec::with_capacity(active.len());
    let mut merges = 0usize;
    for state in active.drain(..) {
        let mut merged = false;
        for existing in merged_states.iter_mut() {
            if let Some(combined) = existing.merge_identical(&state, emu) {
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
    fn step(&mut self, _stashes: &mut HashMap<String, Vec<SimState>>) {}

    fn step_with_emulator(
        &mut self,
        emu: &mut fission_emulator::core::Emulator,
        stashes: &mut HashMap<String, Vec<SimState>>,
    ) {
        merge_identical_states(emu, stashes);
    }
}

/// Experimental bounded eager-merge technique, not full static veritesting.
///
/// It merges reconverged states only when their complete guest checkpoints
/// compare equal, and attempts at most `max_steps` merge rounds; once those
/// rounds are spent it stops merging. Static-region discovery and
/// postdominator-based meriting of veritesting are not implemented.
pub struct Veritesting {
    pub max_steps: u64,
    rounds: u64,
}

impl Veritesting {
    pub fn new(max_steps: u64) -> Self {
        Self {
            max_steps,
            rounds: 0,
        }
    }

    pub fn rounds_used(&self) -> u64 {
        self.rounds
    }
}

impl ExplorationTechnique for Veritesting {
    fn step(&mut self, _stashes: &mut HashMap<String, Vec<SimState>>) {}

    fn step_with_emulator(
        &mut self,
        emu: &mut fission_emulator::core::Emulator,
        stashes: &mut HashMap<String, Vec<SimState>>,
    ) {
        if self.rounds >= self.max_steps {
            return;
        }
        self.rounds = self.rounds.saturating_add(1);
        merge_identical_states(emu, stashes);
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
