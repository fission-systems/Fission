//! A memory access named directly by a varnode is reported to observers.
//!
//! SLEIGH folds a RIP-relative or absolute address into a constant, so
//! `mov byte [rip+d], 1` lifts to a COPY into a RAM varnode, never a STORE.
//! The interpreter once reported only LOAD and STORE (the JIT reported every
//! access from its space callbacks), and `verify`'s harness, which learns what
//! the machine wrote from these events, then saw it leave a global untouched
//! (three false divergences on the musl -O2 verify-gate fixtures).

use std::path::PathBuf;

use fission_emulator::MachineState;
use fission_emulator::arch::ArchInfo;
use fission_emulator::core::Emulator;
use fission_emulator::observe::{ObserveMask, Observer};
use fission_emulator::os::BareMetalEnv;
use fission_emulator::pcode::page_map::prot;
use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::RuntimeSleighFrontend;

const CODE: u64 = 0x1000_0000;
const DATA: u64 = CODE + 0x1000;
const STACK_TOP: u64 = 0x2000_0000;

/// x86-64:
///
/// ```text
/// 00: c6 05 f9 0f 00 00 01   mov byte [rip+0xff9], 1   ; DATA
/// 07: 8a 05 f3 0f 00 00      mov al, [rip+0xff3]       ; DATA
/// 0d: eb fe                  jmp $
/// ```
const PROGRAM: &[u8] = &[
    0xC6, 0x05, 0xF9, 0x0F, 0x00, 0x00, 0x01, //
    0x8A, 0x05, 0xF3, 0x0F, 0x00, 0x00, //
    0xEB, 0xFE,
];

#[derive(Default)]
struct MemLog(Vec<(u64, u32, bool, u64)>);

impl Observer for MemLog {
    fn interest(&self) -> ObserveMask {
        ObserveMask {
            mem: true,
            ..ObserveMask::NONE
        }
    }
    fn on_mem(&mut self, addr: u64, size: u32, write: bool, value: u64) {
        self.0.push((addr, size, write, value));
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

fn run() -> Vec<(u64, u32, bool, u64)> {
    // Only here to resolve an x86-64 frontend; none of its code runs.
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/x64_static_printf_malloc.elf");
    let binary = LoadedBinary::from_file(&path).expect("committed fixture loads");
    let load_spec = binary.load_spec().expect("load spec").clone();
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
        .expect("frontend")
        .into_iter()
        .next()
        .expect("an x86-64 frontend");
    let arch = ArchInfo::from_language_id(load_spec.pair.language_id.as_str(), Some(&binary))
        .expect("arch");
    let mut state = MachineState::new();
    let ram = state.ram_space();
    state
        .page_map
        .map_region(CODE, 0x1000, prot::VALID | prot::READ | prot::EXEC, true);
    state
        .page_map
        .map_region(DATA, 0x1000, prot::VALID | prot::RW, true);
    state
        .page_map
        .map_region(STACK_TOP - 0x10000, 0x10000, prot::VALID | prot::RW, true);
    state.write_space(ram, CODE, PROGRAM).expect("code fits");
    let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(BareMetalEnv::new()))
        .expect("emulator")
        .with_max_inst(Some(100));
    emu.pc = CODE;
    emu.write_register_u64("RSP", STACK_TOP - 0x2000).unwrap();
    emu.add_observer(Box::new(MemLog::default()));
    let _ = emu.run();
    let observers = emu.take_observers();
    observers
        .iter()
        .find_map(|o| o.as_any().downcast_ref::<MemLog>())
        .expect("memory log")
        .0
        .clone()
}

#[test]
fn a_constant_address_write_and_read_are_both_reported() {
    let log = run();
    assert!(
        log.contains(&(DATA, 1, true, 1)),
        "the write of 1 to the global was not reported: {log:x?}"
    );
    assert!(
        log.contains(&(DATA, 1, false, 1)),
        "the read back of the global was not reported: {log:x?}"
    );
}

/// A branch or call names its target with a RAM varnode, but jumping there is
/// not a read of it: reporting it would fire a read watchpoint on every jump
/// target. The program ends in `jmp $`, a BRANCH to `CODE + 0xd`.
#[test]
fn a_branch_target_is_not_reported_as_a_read() {
    let log = run();
    let code_reads: Vec<_> = log
        .iter()
        .filter(|(addr, _, write, _)| !write && (CODE..CODE + 0x1000).contains(addr))
        .collect();
    assert!(
        code_reads.is_empty(),
        "jump targets were reported as reads: {code_reads:x?}"
    );
}
