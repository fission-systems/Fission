//! m68k Linux process support: `trap #0`, the m68k syscall numbers and private
//! calls, the stack calling convention, and code above 0x8000_0000, where
//! static m68k executables are linked.

use fission_emulator::MachineState;
use fission_emulator::arch::ArchInfo;
use fission_emulator::core::Emulator;
use fission_emulator::os::LinuxEnv;
use fission_emulator::pcode::page_map::prot;
use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder, SectionInfo};
use fission_sleigh::runtime::RuntimeSleighFrontend;

const LANGUAGE: &str = "68000:BE:32:default";
const CODE: u64 = 0x8000_1000;
const STACK: u64 = 0x7000_0000;

/// ```text
///         jsr     0x80001100.l
///         set_thread_area(0x12345678); d5 = get_thread_area()
///         d6 = atomic_cmpxchg_32(new=2, old=1, mem=0x80001200)
///         d7 = *0x80001200
///         d4 = write(1, 0x80001204, 6)
///         exit(7)
///         .org 0x100
///         moveq   #99,d3
///         rts
///         .org 0x200
///         .long   1
///         .ascii  "m68k!\n"
/// ```
const PROGRAM: &str = "4eb980001100203c0000014e223c123456784e40203c0000014d4e402a0041f980001200203c0000\
    014f720274014e402c002e1070047201243c8000120476064e402800700172074e40000000000000\
    00000000000000000000000000000000000000000000000000000000000000000000000000000000\
    00000000000000000000000000000000000000000000000000000000000000000000000000000000\
    00000000000000000000000000000000000000000000000000000000000000000000000000000000\
    00000000000000000000000000000000000000000000000000000000000000000000000000000000\
    0000000000000000000000000000000074634e750000000000000000000000000000000000000000\
    00000000000000000000000000000000000000000000000000000000000000000000000000000000\
    00000000000000000000000000000000000000000000000000000000000000000000000000000000\
    00000000000000000000000000000000000000000000000000000000000000000000000000000000\
    00000000000000000000000000000000000000000000000000000000000000000000000000000000\
    00000000000000000000000000000000000000000000000000000000000000000000000000000000\
    0000000000000000000000000000000000000000000000000000000000000000000000016d36386b\
    210a";

fn emulator(code: &[u8]) -> Emulator {
    let binary = LoadedBinaryBuilder::new("raw.bin".into(), DataBuffer::Heap(code.to_vec()))
        .format("raw")
        .image_base(CODE)
        .entry_point(CODE)
        .add_section(SectionInfo {
            name: ".text".into(),
            virtual_address: CODE,
            virtual_size: 0x1000,
            file_offset: 0,
            file_size: code.len() as u64,
            is_executable: true,
            is_readable: true,
            is_writable: true,
        })
        .arch_spec(LANGUAGE)
        .build()
        .expect("build raw binary");
    let load_spec = binary.load_spec().expect("raw load_spec").clone();
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
        .expect("frontends")
        .into_iter()
        .next()
        .expect("a frontend");
    let arch = ArchInfo::from_language_id(LANGUAGE, Some(&binary)).expect("ArchInfo");
    let mut emu = Emulator::new(
        MachineState::new(),
        binary,
        sleigh,
        arch,
        Box::new(LinuxEnv::new()),
    )
    .expect("emulator")
    .with_max_inst(Some(1000));
    emu.set_host_stdout_echo(false);
    let ram = emu.state.ram_space();
    emu.state.page_map.map_region(CODE, 0x1000, prot::RWX, true);
    emu.state.page_map.map_region(STACK, 0x1000, prot::RW, true);
    emu.state.write_space(ram, CODE, code).unwrap();
    emu.write_register_u64("SP", STACK + 0x800).unwrap();
    emu.pc = CODE;
    emu
}

#[test]
fn m68k_linux_program_runs_to_exit() {
    let code: Vec<u8> = (0..PROGRAM.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&PROGRAM[i..i + 2], 16).unwrap())
        .collect();
    let mut emu = emulator(&code);
    emu.run()
        .unwrap_or_else(|error| panic!("at {:#x}: {error:#}", emu.pc));
    assert_eq!(emu.exit_code, Some(7), "{}", emu.metrics.summary_line());
    assert_eq!(emu.guest_stdout_bytes(), b"m68k!\n");
    for (register, value) in [
        ("D3", 6),
        ("D4", 6),
        ("D5", 0x1234_5678),
        ("D6", 1),
        ("D7", 2),
    ] {
        assert_eq!(
            emu.read_register_u64(register).unwrap(),
            value,
            "{register}"
        );
    }
}

#[test]
fn m68k_calls_pass_arguments_on_the_stack_and_return_in_d0_and_a0() {
    let mut emu = emulator(&[0x4e, 0x75]);
    let ram = emu.state.ram_space();
    // At the callee's entry 0(SP) is the return address.
    for (offset, value) in [(4u64, 0x1111u32), (8, 0x2222)] {
        emu.state
            .write_space(ram, STACK + 0x800 + offset, &value.to_be_bytes())
            .unwrap();
    }
    assert_eq!(emu.read_arg(0).unwrap(), 0x1111);
    assert_eq!(emu.read_arg(1).unwrap(), 0x2222);
    emu.write_return_val(0xcafe_f00d).unwrap();
    assert_eq!(emu.read_register_u64("D0").unwrap(), 0xcafe_f00d);
    assert_eq!(emu.read_register_u64("A0").unwrap(), 0xcafe_f00d);
}
