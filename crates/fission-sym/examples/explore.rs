//! Run a bounded concolic exploration over the emulator's standalone
//! `x64_concolic_branch_sys.elf` fixture (or a binary passed as the first
//! argument), printing the solved stdin byte that reaches the target address.
//!
//! ```bash
//! cargo run -p fission-sym --example explore
//! cargo run -p fission-sym --example explore -- path/to/elf 0x4000a2
//! ```

use std::path::PathBuf;

use fission_emulator::MachineState;
use fission_emulator::arch::ArchInfo;
use fission_emulator::core::Emulator;
use fission_emulator::os::LinuxEnv;
use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::RuntimeSleighFrontend;
use fission_sym::SymbolicExecutor;
use fission_sym::exploration::DirectedSearch;

const DEFAULT_TARGET: u64 = 0x4000a2;

fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    let path = args.next().map(PathBuf::from).unwrap_or_else(|| {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../fission-emulator/fixtures/x64_concolic_branch_sys.elf")
    });
    let target = match args.next() {
        Some(text) => {
            let text = text.trim_start_matches("0x");
            u64::from_str_radix(text, 16)?
        }
        None => DEFAULT_TARGET,
    };

    let binary = LoadedBinary::from_file(&path)?;
    let mut state = MachineState::new();
    let info = fission_emulator::os::linux::loader::load_elf(&mut state, &binary)?;
    let load_spec = binary
        .load_spec()
        .ok_or_else(|| anyhow::anyhow!("no load spec"))?
        .clone();
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)?
        .into_iter()
        .next()
        .ok_or_else(|| anyhow::anyhow!("no SLEIGH frontend"))?;
    let arch = ArchInfo::from_language_id(load_spec.pair.language_id.as_str(), Some(&binary))?;
    let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(LinuxEnv::new()))?
        .with_max_inst(Some(256))
        .with_concolic_stop(true);
    emu.apply_linux_image(info)?;
    emu.seed_stdin(b"B");

    let mut mgr = SymbolicExecutor::new(emu).with_max_steps(16);
    mgr.use_technique(Box::new(DirectedSearch::new(target, Vec::new())));
    mgr.explore()?;
    let report = mgr.report(8);
    println!("{}", serde_json::to_string_pretty(&report)?);
    if let Some(found) = report.found.first() {
        println!(
            "target 0x{target:x} reached with inputs: {:?}",
            found.inputs
        );
    } else {
        println!(
            "target 0x{target:x} not reached within {} steps",
            report.steps
        );
    }
    Ok(())
}
