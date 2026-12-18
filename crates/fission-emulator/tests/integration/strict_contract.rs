//! The strict execution contract: an unmodelled opcode or HLE procedure stops
//! the run with a typed error instead of a value nothing computed.
//!
//! An unanswered userop is the other owner's event (`UnansweredUseropPolicy`,
//! pinned by `unanswered_dispatch_is_counted`); the first test below pins that
//! the contract does not duplicate it.

use fission_emulator::os::{BareMetalEnv, HleResult, OsEnvironment};
use fission_emulator::{
    ExecutionContract, UnansweredUserop, UnsupportedExecution, UnsupportedKind,
};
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
fn an_unanswered_userop_is_the_policys_error_not_the_contracts() {
    // Strict adds nothing here: the typed policy already stops the run, and
    // the error is `UnansweredUserop`, never `UnsupportedExecution`.
    let mut emu = x64_machine(&RDTSC, 1).with_contract(ExecutionContract::Strict);
    let env: Box<dyn OsEnvironment> = Box::new(FailingUserops);
    emu.os = env.into();
    let err = emu.run().expect_err("the default policy fails closed");
    assert!(err.downcast_ref::<UnansweredUserop>().is_some(), "{err:#}");
    assert!(err.downcast_ref::<UnsupportedExecution>().is_none());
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
fn permissive_contract_runs_on_past_an_hle_miss() {
    let mut emu = x64_machine(&SYSCALL, 1);
    assert_eq!(emu.contract, ExecutionContract::Permissive);
    let env: Box<dyn OsEnvironment> = Box::new(BareMetalEnv::new());
    emu.os = env.into();
    emu.run().expect("the permissive default keeps running");
    assert_eq!(emu.inst_count, 1);
    assert!(!emu.metrics.hle_misses.is_empty());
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
