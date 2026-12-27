//! Dynamic ELF32 (x86-32 PIE/non-PIE and ARM32/Thumb) on the HLE GOT path.
//!
//! The fixtures in `fixtures/src/elf32_dyn.c` import `puts` through the PLT;
//! loading must apply their 32-bit REL relocations and route the HLE import
//! through the 32-bit magic trampoline range.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use fission_emulator::MachineState;
use fission_emulator::arch::ArchInfo;
use fission_emulator::core::{Emulator, RunOutcome};
use fission_emulator::os::LinuxEnv;
use fission_emulator::os::linux::dynlink::{DynlinkMode, prepare_dynlink};
use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::RuntimeSleighFrontend;

const STOP: u64 = 0x6000_0000;
const STEP_BUDGET: u64 = 100_000;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(name)
}

fn function_address(binary: &LoadedBinary, name: &str) -> Option<u64> {
    binary
        .inner()
        .functions
        .iter()
        .find(|f| f.name == name)
        .map(|f| f.address)
}

fn run_call(path: &Path, name: &str, args: &[u64]) -> Result<(Emulator, &'static str, u64)> {
    let binary = LoadedBinary::from_file(path)
        .with_context(|| format!("load dynamic ELF32 {}", path.display()))?;
    let address = function_address(&binary, name)
        .with_context(|| format!("fixture {} has no function `{name}`", path.display()))?;
    assert!(
        binary
            .inner()
            .iat_symbols
            .values()
            .any(|symbol| symbol == "puts"),
        "{}: fixture must import puts through a GOT/PLT slot",
        path.display()
    );

    let mut state = MachineState::new();
    let info = fission_emulator::os::linux::loader::load_elf(&mut state, &binary)?;
    assert_eq!(
        info.dynlink.mode,
        DynlinkMode::HleGot,
        "{}: dynamic ELF32 must use the HLE GOT path",
        path.display()
    );
    assert!(
        info.dynlink.interp_path.is_some(),
        "{}: PT_INTERP should be parsed even on the HLE path",
        path.display()
    );
    let load_spec = binary.load_spec().context("missing load_spec")?.clone();
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)?
        .into_iter()
        .next()
        .context("no Sleigh frontend")?;
    let arch = ArchInfo::from_language_id(load_spec.pair.language_id.as_str(), Some(&binary))?;
    let return_reg = arch.cc.return_reg();
    let load_bias = info.load_addr.wrapping_sub(binary.inner().image_base);
    let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(LinuxEnv::new()))?
        .with_max_inst(Some(STEP_BUDGET));
    emu.apply_linux_image(info)?;
    let entry = emu.normalize_low_bit_code_entry(address.wrapping_add(load_bias));
    emu.set_call_frame(args, STOP)?;
    emu.pc = entry;
    let outcome = emu.run_until_pc(STOP).expect("ELF32 dynamic call");
    assert!(
        matches!(outcome, RunOutcome::Returned),
        "{}: call {name} -> {outcome:?}, metrics={}",
        path.display(),
        emu.metrics.summary_line()
    );
    let value = emu.read_register_u64(return_reg)?;
    Ok((emu, return_reg, value))
}

/// Every fixture loads through `prepare_dynlink` as HLE GOT and exposes the
/// interpreter path and modeled runtime libs.
#[test]
fn dynamic_elf32_fixtures_load_on_the_hle_got_path() {
    for (name, interp, lib) in [
        ("x86_32_dyn_pie.elf", "/lib/ld-linux.so.2", "libc.so.6"),
        ("x86_32_dyn_nopie.elf", "/lib/ld-linux.so.2", "libc.so.6"),
        ("arm32_dyn_arm.elf", "/lib/ld-musl-armhf.so.1", "libc.so"),
        ("arm32_dyn_thumb.elf", "/lib/ld-musl-armhf.so.1", "libc.so"),
    ] {
        let path = fixture(name);
        let binary = LoadedBinary::from_file(&path).unwrap_or_else(|e| panic!("{name}: {e}"));
        let mut state = MachineState::new();
        let info = prepare_dynlink(&mut state, &binary)
            .unwrap_or_else(|e| panic!("{name}: prepare_dynlink: {e:#}"));
        assert_eq!(info.mode, DynlinkMode::HleGot, "{name}");
        assert_eq!(info.interp_path.as_deref(), Some(interp), "{name}");
        assert!(
            info.hle_modeled_libs.iter().any(|n| n == lib),
            "{name}: {:?}",
            info.hle_modeled_libs
        );
        assert!(info.interp_entry == 0 && info.interp_base == 0, "{name}");
    }
}

/// Calls across all four fixture shapes: `add1(41)`, the PLT import `say()`,
/// and `main()` (which reads a relocated/position-independent static array).
#[test]
fn dynamic_elf32_fixtures_call_through_relocations_and_hle_imports() {
    for name in [
        "x86_32_dyn_pie.elf",
        "x86_32_dyn_nopie.elf",
        "arm32_dyn_arm.elf",
        "arm32_dyn_thumb.elf",
    ] {
        let path = fixture(name);
        let (_, _, add1) =
            run_call(&path, "add1", &[41]).unwrap_or_else(|e| panic!("{name} add1: {e:#}"));
        assert_eq!(add1, 42, "{name} add1(41)");
        let (emu, _, say) =
            run_call(&path, "say", &[]).unwrap_or_else(|e| panic!("{name} say: {e:#}"));
        assert_eq!(say, 3, "{name} say() via puts HLE");
        assert_eq!(
            emu.metrics.hle_misses.get("puts").copied().unwrap_or(0),
            0,
            "{name}: puts must resolve to the Linux HLE procedure"
        );
        let (_, _, main) =
            run_call(&path, "main", &[]).unwrap_or_else(|e| panic!("{name} main: {e:#}"));
        assert_eq!(main, 4, "{name} main()");
    }
}
