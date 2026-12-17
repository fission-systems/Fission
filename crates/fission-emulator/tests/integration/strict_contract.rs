//! The strict execution contract: an unmodelled event stops the run with a
//! typed error instead of a value nothing computed.
//!
//! The permissive default is pinned by `unanswered_dispatch_is_counted`; these
//! tests run the same machines under `ExecutionContract::Strict`.

use fission_emulator::os::{BareMetalEnv, HleResult, OsEnvironment};
use fission_emulator::{ExecutionContract, UnsupportedExecution, UnsupportedKind};
use fission_loader::loader::LoadedBinary;

use crate::userop_dispatch::x64_machine;

const SYSCALL: [u8; 2] = [0x0F, 0x05];
const RDTSC: [u8; 2] = [0x0F, 0x31];

/// An environment whose userop handler fails (counted as an unanswered userop).
struct FailingUserops;

impl OsEnvironment for FailingUserops {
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
    fn dispatch_hle(
        &self,
        _emu: &mut fission_emulator::Emulator,
        _func_name: &str,
    ) -> anyhow::Result<HleResult> {
        Ok(HleResult::Continue)
    }
    fn dispatch_userop(
        &self,
        _emu: &mut fission_emulator::Emulator,
        _userop_name: &str,
        _input_vals: &[u64],
        _output_size: u32,
    ) -> anyhow::Result<HleResult> {
        anyhow::bail!("no handler")
    }
}

fn unsupported(err: &anyhow::Error) -> &UnsupportedExecution {
    err.downcast_ref::<UnsupportedExecution>()
        .unwrap_or_else(|| panic!("expected UnsupportedExecution, got {err:#}"))
}

#[test]
fn strict_run_stops_at_an_unanswered_userop() {
    let mut emu = x64_machine(&RDTSC, 1).with_contract(ExecutionContract::Strict);
    let env: Box<dyn OsEnvironment> = Box::new(FailingUserops);
    emu.os = env.into();
    let err = emu
        .run()
        .expect_err("a strict run must not continue past it");
    let u = unsupported(&err);
    assert_eq!(u.kind, UnsupportedKind::Userop);
    assert_eq!(u.name, "rdtsc (dispatch error)");
    assert_eq!(
        emu.metrics.exit_reason.as_deref(),
        Some("unsupported:userop:rdtsc (dispatch error)")
    );
}

#[test]
fn strict_run_stops_at_an_hle_procedure_with_no_model() {
    let mut emu = x64_machine(&SYSCALL, 1).with_contract(ExecutionContract::Strict);
    let env: Box<dyn OsEnvironment> = Box::new(BareMetalEnv::new());
    emu.os = env.into();
    let err = emu
        .run()
        .expect_err("bare metal answers a syscall with a fake zero");
    assert_eq!(unsupported(&err).kind, UnsupportedKind::HleProcedure);
}

#[test]
fn permissive_run_is_unchanged() {
    let mut emu = x64_machine(&RDTSC, 1);
    assert_eq!(emu.contract, ExecutionContract::Permissive);
    let env: Box<dyn OsEnvironment> = Box::new(FailingUserops);
    emu.os = env.into();
    emu.run().expect("permissive default keeps running");
    assert_eq!(emu.inst_count, 1);
}

#[test]
fn strict_run_that_meets_nothing_unmodelled_is_unaffected() {
    // `rdtsc` is answered by the processor handler under a real environment.
    let mut emu = x64_machine(&RDTSC, 1).with_contract(ExecutionContract::Strict);
    let env: Box<dyn OsEnvironment> = Box::new(fission_emulator::LinuxEnv::new());
    emu.os = env.into();
    emu.run()
        .expect("an answered userop is not an unsupported event");
    assert_eq!(emu.inst_count, 1);
}
