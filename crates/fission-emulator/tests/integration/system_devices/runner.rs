//! The devices under [`SystemRunner`]: time passes because the guest runs.

use std::sync::{Arc, Mutex};

use super::storage::{Command, Nvme};
use fission_emulator::arch::ArchInfo;
use fission_emulator::core::Emulator;
use fission_emulator::pcode::state::MachineState;
use fission_emulator::system::x86::cr0;
use fission_emulator::system::{PcMachine, SystemBusRamAdapter, SystemEnv, SystemRunner};
use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder, SectionInfo};
use fission_sleigh::runtime::RuntimeSleighFrontend;

const CODE: u64 = 0x30_0000;

/// Run 64-bit `code` with paging off for `steps` and return RAX.
fn run_guest(machine: &Arc<Mutex<PcMachine>>, code: &[u8], steps: u64) -> u64 {
    {
        let mut m = machine.lock().expect("machine");
        m.cpu.cr0 &= !cr0::PG;
        m.bus.load_phys_bytes(CODE, code).expect("RAM");
    }
    let len = code.len() as u64;
    let binary = LoadedBinaryBuilder::new("guest.bin".into(), DataBuffer::Heap(code.to_vec()))
        .format("raw")
        .is_64bit(true)
        .image_base(CODE)
        .entry_point(CODE)
        .add_section(SectionInfo {
            name: ".text".into(),
            virtual_address: CODE,
            virtual_size: len,
            file_offset: 0,
            file_size: len,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .arch_spec("x86:LE:64:default")
        .build()
        .expect("image");
    let spec = binary.load_spec().expect("load spec").clone();
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&spec)
        .expect("frontends")
        .into_iter()
        .next()
        .expect("a frontend");
    let arch = ArchInfo::from_language_id("x86:LE:64:default", Some(&binary)).expect("arch");
    let mut state = MachineState::new();
    state.system_ram = Some(Arc::new(SystemBusRamAdapter::new(Arc::clone(machine))));
    let env = SystemEnv::from_shared(Arc::clone(machine));
    let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(env)).expect("emulator");
    SystemRunner::new(Arc::clone(machine))
        .run(&mut emu, steps)
        .expect("run");
    emu.read_register_u64("RAX").expect("RAX")
}

#[test]
fn a_running_guest_sees_the_completion_of_a_command_it_issued() {
    let mut nvme = Nvme::new();
    let identify = Command {
        opcode: 0x06,
        nsid: 0,
        prp: [0x20_0000, 0],
        cdw: [1, 0, 0],
    };
    nvme.queue(0, 0x77, &identify);
    let machine = Arc::new(Mutex::new(nvme.m));
    #[rustfmt::skip]
    let code = [
        0xB9, 0x00, 0x10, 0xB1, 0xFE,       // mov ecx, 0xFEB11000 (SQ0 tail doorbell)
        0xC7, 0x01, 0x01, 0x00, 0x00, 0x00, // mov dword [rcx], 1
        0xB9, 0x0C, 0x10, 0x10, 0x00,       // mov ecx, 0x10100C (DW3 of the first completion)
        0x8B, 0x01,                         // wait: mov eax, [rcx]
        0xA9, 0x00, 0x00, 0x01, 0x00,       // test eax, 0x10000 (phase)
        0x74, 0xF7,                         // jz wait
        0xFA, 0xF4,                         // cli; hlt
    ];
    assert_eq!(run_guest(&machine, &code, 100), 0x1_0077);
    let m = machine.lock().expect("machine");
    assert!(m.bus.is_irq_asserted(11));
}
