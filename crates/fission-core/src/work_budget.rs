//! Deterministic per-function work budgets for the decompile stages.
//!
//! A budget counts units of work, never elapsed time, so where an attempt
//! stops -- and therefore what `decomp` prints -- is the same on an idle
//! machine and on one at load 300. The wall clock is left to supervision
//! only: [`crate::cancellation`] deadlines kill a stuck worker and are
//! reported as an infrastructure timeout, never as a decompile result.
//!
//! Stages charge units to the meter bound on the current thread by
//! [`enter_work_scope`]. The first charge that takes a stage past its limit
//! latches a [`BudgetExhausted`] naming the stage and the limit; every later
//! [`is_exhausted`] returns `true`, so the existing abort checkpoints stop the
//! function and the caller fails it closed with that typed outcome. Without a
//! bound meter, charges are free and nothing is ever exhausted.
//!
//! Counters only ever grow within a scope, including across retries and
//! recovery attempts of the same function, so a function that exhausts a
//! budget cannot be rescued by a later attempt that happens to run first on a
//! faster machine.

use std::cell::{Cell, RefCell};
use std::fmt;
use std::rc::Rc;

/// A decompile stage with its own work budget.
///
/// Decode/lift is not here: it is bounded by the instruction and byte budgets
/// of the lift contract. Structuring keeps its own limits, which degrade a
/// region instead of failing the function.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WorkStage {
    /// P-code to NIR: lowering-site visits and varnode-lowering steps.
    NirBuild,
    /// PreHIR normalization: statements visited by each pass run.
    Normalize,
    /// Printing: bytes of rendered pseudocode.
    Render,
}

impl WorkStage {
    pub const ALL: [Self; 3] = [Self::NirBuild, Self::Normalize, Self::Render];

    /// The stable name used in JSON rows and diagnostics.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NirBuild => "nir_build",
            Self::Normalize => "normalize",
            Self::Render => "render",
        }
    }

    fn index(self) -> usize {
        match self {
            Self::NirBuild => 0,
            Self::Normalize => 1,
            Self::Render => 2,
        }
    }
}

impl fmt::Display for WorkStage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A stage ran out of its work budget.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BudgetExhausted {
    pub stage: WorkStage,
    /// The limit the stage's counter crossed.
    pub limit: u64,
}

impl fmt::Display for BudgetExhausted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "budget_exhausted: {} work exceeded its limit of {}",
            self.stage, self.limit
        )
    }
}

/// Per-stage limits for one function, in each stage's own unit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StageWorkLimits {
    pub nir_build: u64,
    pub normalize: u64,
    pub render: u64,
}

impl StageWorkLimits {
    /// No stage is ever exhausted.
    pub const UNLIMITED: Self = Self {
        nir_build: u64::MAX,
        normalize: u64::MAX,
        render: u64::MAX,
    };

    fn get(&self, stage: WorkStage) -> u64 {
        match stage {
            WorkStage::NirBuild => self.nir_build,
            WorkStage::Normalize => self.normalize,
            WorkStage::Render => self.render,
        }
    }
}

/// Units charged per stage so far.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StageWorkUsage {
    pub nir_build: u64,
    pub normalize: u64,
    pub render: u64,
}

#[derive(Debug)]
struct MeterState {
    limits: StageWorkLimits,
    used: [Cell<u64>; 3],
    exhausted: Cell<Option<BudgetExhausted>>,
}

/// Handle on one function's meter; read it after the work to learn whether a
/// budget ran out and how much each stage used.
#[derive(Clone, Debug)]
pub struct WorkMeter(Rc<MeterState>);

impl WorkMeter {
    pub fn new(limits: StageWorkLimits) -> Self {
        Self(Rc::new(MeterState {
            limits,
            used: Default::default(),
            exhausted: Cell::new(None),
        }))
    }

    pub fn limits(&self) -> StageWorkLimits {
        self.0.limits
    }

    /// The first budget that ran out, if any.
    pub fn exhausted(&self) -> Option<BudgetExhausted> {
        self.0.exhausted.get()
    }

    pub fn usage(&self) -> StageWorkUsage {
        StageWorkUsage {
            nir_build: self.0.used[WorkStage::NirBuild.index()].get(),
            normalize: self.0.used[WorkStage::Normalize.index()].get(),
            render: self.0.used[WorkStage::Render.index()].get(),
        }
    }

    /// Add `units` to `stage`; `true` once any budget has run out.
    pub fn charge(&self, stage: WorkStage, units: u64) -> bool {
        let slot = &self.0.used[stage.index()];
        let used = slot.get().saturating_add(units);
        slot.set(used);
        let limit = self.0.limits.get(stage);
        if used > limit && self.0.exhausted.get().is_none() {
            self.0.exhausted.set(Some(BudgetExhausted { stage, limit }));
        }
        self.0.exhausted.get().is_some()
    }
}

thread_local! {
    static ACTIVE_METER: RefCell<Option<WorkMeter>> = const { RefCell::new(None) };
}

/// RAII guard restoring the previously bound meter on drop.
pub struct WorkScopeGuard {
    previous: Option<WorkMeter>,
}

impl Drop for WorkScopeGuard {
    fn drop(&mut self) {
        let previous = self.previous.take();
        let _ = ACTIVE_METER.try_with(|slot| *slot.borrow_mut() = previous);
    }
}

/// Bind `meter` to this thread until the guard drops (including on unwind).
pub fn enter_work_scope(meter: WorkMeter) -> WorkScopeGuard {
    let previous = ACTIVE_METER
        .try_with(|slot| slot.borrow_mut().replace(meter))
        .unwrap_or(None);
    WorkScopeGuard { previous }
}

/// Run `f` with `meter` bound to this thread.
pub fn with_work_scope<T>(meter: WorkMeter, f: impl FnOnce() -> T) -> T {
    let _guard = enter_work_scope(meter);
    f()
}

/// The meter bound to this thread, if any.
pub fn current_work_meter() -> Option<WorkMeter> {
    ACTIVE_METER
        .try_with(|slot| slot.borrow().clone())
        .ok()
        .flatten()
}

/// Charge `units` of `stage` work to the bound meter; `true` once any budget
/// has run out. Free, and always `false`, without a bound meter.
#[inline]
pub fn charge(stage: WorkStage, units: u64) -> bool {
    ACTIVE_METER
        .try_with(|slot| {
            slot.borrow()
                .as_ref()
                .is_some_and(|meter| meter.charge(stage, units))
        })
        .unwrap_or(false)
}

/// `true` once a budget of the bound meter has run out.
#[inline]
pub fn is_exhausted() -> bool {
    current_exhaustion().is_some()
}

/// The first budget of the bound meter that ran out, if any.
pub fn current_exhaustion() -> Option<BudgetExhausted> {
    ACTIVE_METER
        .try_with(|slot| slot.borrow().as_ref().and_then(WorkMeter::exhausted))
        .ok()
        .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits(nir_build: u64, normalize: u64, render: u64) -> StageWorkLimits {
        StageWorkLimits {
            nir_build,
            normalize,
            render,
        }
    }

    #[test]
    fn crossing_a_limit_latches_the_first_stage_and_its_limit() {
        let meter = WorkMeter::new(limits(10, 5, 100));
        with_work_scope(meter.clone(), || {
            assert!(
                !charge(WorkStage::NirBuild, 10),
                "reaching the limit is fine"
            );
            assert!(!is_exhausted());
            assert!(charge(WorkStage::NirBuild, 1), "crossing it is not");
            // A later stage crossing its own limit does not replace the first.
            assert!(charge(WorkStage::Normalize, 50));
            assert_eq!(
                current_exhaustion(),
                Some(BudgetExhausted {
                    stage: WorkStage::NirBuild,
                    limit: 10
                })
            );
        });
        assert_eq!(meter.usage().nir_build, 11);
        assert_eq!(meter.usage().normalize, 50);
        assert_eq!(
            meter.exhausted().map(|e| e.stage),
            Some(WorkStage::NirBuild)
        );
    }

    #[test]
    fn without_a_bound_meter_nothing_is_counted_or_exhausted() {
        assert!(!charge(WorkStage::Render, u64::MAX));
        assert!(!is_exhausted());
        assert!(current_work_meter().is_none());
    }

    #[test]
    fn scopes_nest_and_restore() {
        let outer = WorkMeter::new(limits(1, 1, 1));
        let inner = WorkMeter::new(StageWorkLimits::UNLIMITED);
        with_work_scope(outer.clone(), || {
            with_work_scope(inner.clone(), || {
                assert!(!charge(WorkStage::Render, 1_000));
            });
            assert!(
                charge(WorkStage::Render, 2),
                "the outer meter is bound again"
            );
        });
        assert_eq!(inner.usage().render, 1_000);
        assert_eq!(outer.usage().render, 2);
        assert!(current_work_meter().is_none());
    }

    #[test]
    fn the_same_work_trips_at_the_same_unit_every_time() {
        // Determinism in its simplest form: the unit at which a budget trips
        // depends on the sequence of charges alone.
        let trip_unit = || {
            let meter = WorkMeter::new(limits(u64::MAX, 1_000, u64::MAX));
            with_work_scope(meter, || {
                (1..)
                    .find(|_| charge(WorkStage::Normalize, 7))
                    .expect("a finite limit trips")
            })
        };
        let first = trip_unit();
        assert_eq!(first, 1_000 / 7 + 1);
        assert!((0..16).all(|_| trip_unit() == first));
    }
}
