//! A `CALLOTHER` dispatched to the OS layer may replace that OS layer.
//!
//! `emu.os` is a public field, and an OS layer's userop handler receives
//! `&mut Emulator`, so safe code can swap the layer out from under the very
//! method that is running. The dispatcher must keep the running layer alive
//! until the call returns (it holds its own reference for the duration), and
//! the replacement must still take effect afterwards.
//!
//! The userop is reached the way a guest reaches it: an x86-64 `rdtsc`
//! (`0F 31`), which lifts to a `CALLOTHER` that is not a vector userop, so the
//! interpreter hands it to the OS layer's `dispatch_userop`.

use std::path::PathBuf;

use fission_emulator::MachineState;
use fission_emulator::arch::ArchInfo;
use fission_emulator::core::Emulator;
use fission_emulator::os::LinuxEnv;
use fission_emulator::pcode::page_map::prot;
use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::RuntimeSleighFrontend;

const CODE: u64 = 0x5000_0000;

mod self_replacing_os {
    use fission_emulator::MachineState;
    use fission_emulator::core::Emulator;
    use fission_emulator::os::{BareMetalEnv, HleResult, OsEnvironment};
    use fission_loader::loader::LoadedBinary;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    pub static ENV_DROPPED: AtomicBool = AtomicBool::new(false);
    pub static DROPPED_WHILE_DISPATCHING: AtomicBool = AtomicBool::new(false);
    pub static DISPATCHED_USEROP: Mutex<Option<String>> = Mutex::new(None);

    /// An OS layer whose userop handler swaps the emulator's OS layer out from
    /// under itself -- safe code, and legal through the public `os` field.
    pub struct SelfReplacingEnv;

    impl Drop for SelfReplacingEnv {
        fn drop(&mut self) {
            ENV_DROPPED.store(true, Ordering::SeqCst);
        }
    }

    impl OsEnvironment for SelfReplacingEnv {
        fn patch_imports(
            &self,
            _state: &mut MachineState,
            _binary: &LoadedBinary,
        ) -> anyhow::Result<()> {
            Ok(())
        }

        fn resolve_stub(&self, _binary: &LoadedBinary, _magic_addr: u64) -> Option<String> {
            None
        }

        fn dispatch_hle(&self, _emu: &mut Emulator, _func_name: &str) -> anyhow::Result<HleResult> {
            Ok(HleResult::Continue)
        }

        fn dispatch_userop(
            &self,
            emu: &mut Emulator,
            userop_name: &str,
            _input_vals: &[u64],
            _output_size: u32,
        ) -> anyhow::Result<HleResult> {
            *DISPATCHED_USEROP.lock().unwrap() = Some(userop_name.to_string());
            let replacement: Box<dyn OsEnvironment> = Box::new(BareMetalEnv::new());
            emu.os = replacement.into();
            // `self` must still be alive here: the dispatcher is running one of
            // its methods. Only the flag is read, never `self`.
            DROPPED_WHILE_DISPATCHING.store(ENV_DROPPED.load(Ordering::SeqCst), Ordering::SeqCst);
            Ok(HleResult::Continue)
        }
    }
}

/// The x86-64 fixture's register and stack spaces, with `code` placed on a
/// page of its own and the PC pointing at it.
pub(crate) fn x64_machine(code: &[u8], count: u64) -> Emulator {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/x64_static_printf_malloc.elf");
    let binary = LoadedBinary::from_file(&path).expect("load");
    let mut state = MachineState::new();
    let info = fission_emulator::os::linux::loader::load_elf(&mut state, &binary).expect("elf");
    let load_spec = binary.load_spec().expect("spec").clone();
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
        .expect("frontend")
        .into_iter()
        .next()
        .expect("sleigh");
    let arch = ArchInfo::from_language_id(load_spec.pair.language_id.as_str(), Some(&binary))
        .expect("arch");
    let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(LinuxEnv::new()))
        .expect("emulator")
        .with_max_inst(Some(count));
    emu.apply_linux_image(info).expect("image");

    emu.state.page_map.map_region(CODE, 0x1000, prot::RX, true);
    let ram = emu.state.ram_space();
    let mut bytes = code.to_vec();
    bytes.resize(0x100, 0x90);
    let enforce = std::mem::replace(&mut emu.state.enforce_page_faults, false);
    emu.state.write_space(ram, CODE, &bytes).expect("code");
    emu.state.enforce_page_faults = enforce;
    emu.pc = CODE;
    emu
}

#[test]
fn os_layer_replaced_during_its_own_callother_dispatch_outlives_the_call() {
    use self_replacing_os::*;
    use std::sync::atomic::Ordering;

    let mut emu = x64_machine(&[0x0F, 0x31], 1); // rdtsc
    let env: Box<dyn fission_emulator::os::OsEnvironment> = Box::new(SelfReplacingEnv);
    emu.os = env.into();

    emu.run().expect("run the rdtsc");

    assert_eq!(emu.inst_count, 1, "the rdtsc retired");
    assert_eq!(
        DISPATCHED_USEROP.lock().unwrap().as_deref(),
        Some("rdtsc"),
        "the guest's CALLOTHER never reached the OS layer's userop handler"
    );
    assert!(
        !DROPPED_WHILE_DISPATCHING.load(Ordering::SeqCst),
        "the OS layer was freed while one of its methods was still executing"
    );
    assert!(
        ENV_DROPPED.load(Ordering::SeqCst),
        "the replacement must still take effect once dispatch returns"
    );
}
