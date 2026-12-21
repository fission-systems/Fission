//! SPARC register-window `save`/`restore` state and observer memory semantics.
//!
//! A leaf `save %sp, -0xb0, %sp; ret; restore` must leave callee-saved locals
//! (`%l2`, `%l7`) untouched, and the register-space window spill must not be
//! reported as a RAM write at the register-space offset.

use fission_emulator::MachineState;
use fission_emulator::arch::ArchInfo;
use fission_emulator::core::{Emulator, RunOutcome};
use fission_emulator::observe::{ObserveMask, Observer};
use fission_emulator::os::BareMetalEnv;
use fission_emulator::pcode::page_map::prot;
use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder};
use fission_sleigh::runtime::RuntimeSleighFrontend;

const CODE: u64 = 0x1000;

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

fn sparc_machine(code: &[u8]) -> Emulator {
    let binary = LoadedBinaryBuilder::new("raw.bin".into(), DataBuffer::Heap(code.to_vec()))
        .format("raw")
        .is_64bit(true)
        .image_base(CODE)
        .entry_point(CODE)
        .add_section(fission_loader::loader::SectionInfo {
            name: ".text".into(),
            virtual_address: CODE,
            virtual_size: 0x1000,
            file_offset: 0,
            file_size: code.len() as u64,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .arch_spec("sparc:BE:64:default")
        .build()
        .expect("build raw binary");
    let load_spec = binary.load_spec().expect("raw load_spec").clone();
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
        .expect("frontends")
        .into_iter()
        .next()
        .expect("a frontend");
    let arch = ArchInfo::from_language_id("sparc:BE:64:default", Some(&binary)).expect("ArchInfo");
    let mut emu = Emulator::new(
        MachineState::new(),
        binary,
        sleigh,
        arch,
        Box::new(BareMetalEnv::new()),
    )
    .expect("emulator")
    .with_max_inst(Some(32));
    let ram = emu.state.ram_space();
    emu.state
        .page_map
        .map_region(CODE & !0xfff, 0x1000, prot::RWX, true);
    emu.state.write_space(ram, CODE, code).unwrap();
    emu.pc = CODE;
    emu
}

/// `save %sp, -0xb0, %sp; ret; restore` (ret's delay slot is the restore).
const SAVE_RET_RESTORE: &[u8] = &[
    0x9d, 0xe3, 0xbf, 0x50, // save %sp, -0xb0, %sp
    0x81, 0xc7, 0xe0, 0x08, // ret
    0x81, 0xe8, 0x00, 0x00, // restore (delay slot)
];

#[test]
fn save_and_restore_preserve_callee_saved_locals() {
    let mut emu = sparc_machine(SAVE_RET_RESTORE);
    for (reg, value) in [
        ("L2", 0x1111_2222_3333_4444),
        ("L3", 0x3333_4444_5555_6666),
        ("L6", 0x6666_7777_8888_9999),
        ("L7", 0x7777_8888_9999_aaaa),
    ] {
        emu.write_register_u64(reg, value).unwrap();
    }
    emu.write_register_u64("SP", 0x3000).unwrap();
    // sparc `ret` returns to i7 + 8; stop at address 0.
    emu.write_register_u64("O7", 0u64.wrapping_sub(8)).unwrap();
    emu.add_observer(Box::new(MemLog::default()));

    let outcome = emu.run_until_pc(0).expect("save/ret/restore runs");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(
        emu.read_register_u64("L2").unwrap(),
        0x1111_2222_3333_4444,
        "%l2 is callee-saved"
    );
    assert_eq!(
        emu.read_register_u64("L7").unwrap(),
        0x7777_8888_9999_aaaa,
        "%l7 is callee-saved"
    );
    assert_eq!(emu.read_register_u64("SP").unwrap(), 0x3000);

    let observers = emu.take_observers();
    let log = &observers
        .iter()
        .find_map(|o| o.as_any().downcast_ref::<MemLog>())
        .expect("memory log")
        .0;
    assert!(
        log.is_empty(),
        "register-space window spills must not be reported as RAM accesses: {log:x?}"
    );
}
