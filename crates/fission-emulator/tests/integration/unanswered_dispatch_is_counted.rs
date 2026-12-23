//! A userop, syscall or HLE call the environment cannot answer is run as a
//! no-op that leaves zero behind. A report of what a run reached must say so
//! for every way that happens, not only for the userop with no handler:
//!
//! - the bare-metal environment answers every supervisor call (and every MMIO
//!   name) with zero and no kernel behind it;
//! - a handler that returns `Err` is swallowed into "continue".
//!
//! Both used to leave the counters at zero, so a run past them looked clean.

use fission_emulator::core::Emulator;
use fission_emulator::os::{BareMetalEnv, HleResult, OsEnvironment};
use fission_emulator::{UnansweredUserop, UnansweredUseropCause, UnansweredUseropPolicy};
use fission_loader::loader::LoadedBinary;

use crate::userop_dispatch::x64_machine;

/// `syscall`.
const SYSCALL: [u8; 2] = [0x0F, 0x05];
/// `rdtsc`.
const RDTSC: [u8; 2] = [0x0F, 0x31];

/// An environment whose every handler fails.
struct FailingEnv;

impl OsEnvironment for FailingEnv {
    fn patch_imports(
        &self,
        _state: &mut fission_emulator::MachineState,
        _binary: &LoadedBinary,
    ) -> anyhow::Result<()> {
        Ok(())
    }

    fn resolve_stub(&self, _binary: &LoadedBinary, _magic_addr: u64) -> Option<String> {
        None
    }

    fn dispatch_hle(&self, _emu: &mut Emulator, _func_name: &str) -> anyhow::Result<HleResult> {
        anyhow::bail!("no kernel")
    }

    fn dispatch_userop(
        &self,
        _emu: &mut Emulator,
        _userop_name: &str,
        _input_vals: &[u64],
        _output_size: u32,
    ) -> anyhow::Result<HleResult> {
        anyhow::bail!("no handler")
    }
}

#[test]
fn a_supervisor_call_on_bare_metal_is_counted() {
    let mut emu = x64_machine(&SYSCALL, 1);
    let env: Box<dyn OsEnvironment> = Box::new(BareMetalEnv::new());
    emu.os = env.into();
    emu.run().expect("run the syscall");
    assert_eq!(emu.inst_count, 1, "the syscall retired");
    assert_eq!(
        emu.metrics.hle_misses.get("syscall"),
        Some(&1),
        "{:?}",
        emu.metrics.hle_misses
    );
}

#[test]
fn a_userop_handler_that_fails_is_counted() {
    let mut emu = x64_machine(&RDTSC, 1);
    let env: Box<dyn OsEnvironment> = Box::new(FailingEnv);
    emu.os = env.into();
    // Counting is what is under test, so run past the miss: the default
    // (`Fail`) stops at it, see `a_failing_userop_handler_stops_the_run_by_default`.
    emu.set_unanswered_userop_policy(UnansweredUseropPolicy::ContinueAsZero);
    emu.run().expect("run the rdtsc");
    assert_eq!(emu.inst_count, 1, "the rdtsc retired");
    assert_eq!(
        emu.metrics.unhandled_userops.get("rdtsc (dispatch error)"),
        Some(&1),
        "{:?}",
        emu.metrics.unhandled_userops
    );
}

#[test]
fn a_syscall_handler_that_fails_is_counted() {
    let mut emu = x64_machine(&SYSCALL, 1);
    let env: Box<dyn OsEnvironment> = Box::new(FailingEnv);
    emu.os = env.into();
    emu.run().expect("run the syscall");
    assert_eq!(emu.inst_count, 1, "the syscall retired");
    assert_eq!(
        emu.metrics.hle_misses.get("syscall (dispatch error)"),
        Some(&1),
        "{:?}",
        emu.metrics.hle_misses
    );
}

#[test]
fn a_failing_userop_handler_stops_the_run_by_default() {
    let mut emu = x64_machine(&RDTSC, 1);
    let env: Box<dyn OsEnvironment> = Box::new(FailingEnv);
    emu.os = env.into();
    let err = emu
        .run()
        .expect_err("a handler that failed answered nothing, so the run stops");
    let typed = err
        .downcast_ref::<UnansweredUserop>()
        .unwrap_or_else(|| panic!("typed error, got {err:#}"));
    assert_eq!(typed.name, "rdtsc");
    assert!(matches!(
        typed.cause,
        UnansweredUseropCause::HandlerFailed(_)
    ));
}
