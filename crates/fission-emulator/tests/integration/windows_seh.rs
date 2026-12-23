//! 32-bit SEH delivery for illegal instructions, through the interpreter.
//!
//! A guest installs a registration record at `FS:[0]` and raises `#UD`. The
//! handler must be reached on every execution path: a full translation block,
//! a single step, and the tail of an instruction budget.

use fission_emulator::MachineState;
use fission_emulator::core::{Emulator, RunOutcome};
use fission_emulator::os::WindowsEnv;
use fission_emulator::pcode::page_map::prot;

const CODE: u64 = 0x0040_0000;
const HANDLER: u64 = CODE + 0x100;
const STACK: u64 = 0x0050_0000;
const TEB: u64 = 0x0060_0000;

/// `mov eax,[esp+0xC]; add dword [eax+0xB8], skip; xor eax,eax; ret`: resume
/// `skip` bytes past the fault (`ExceptionContinueExecution`).
fn skip_handler(skip: u8) -> [u8; 14] {
    [
        0x8B, 0x44, 0x24, 0x0C, 0x83, 0x80, 0xB8, 0x00, 0x00, 0x00, skip, 0x31, 0xC0, 0xC3,
    ]
}

/// A 32-bit Windows machine at `code`, with `handler` registered (or no
/// registration record at all).
fn machine(code: &[u8], handler: Option<&[u8]>) -> Emulator {
    let mut emu = Emulator::from_image(
        MachineState::new(),
        "x86:LE:32:default",
        "PE",
        Box::new(WindowsEnv::new()),
    )
    .expect("emulator");
    emu.state
        .page_map
        .map_region(CODE, 0x1000, prot::READ | prot::WRITE | prot::EXEC, true);
    emu.state
        .page_map
        .map_region(STACK, 0x10000, prot::RW, true);
    emu.state.page_map.map_region(TEB, 0x1000, prot::RW, true);
    let ram = emu.state.ram_space();
    emu.state.write_space(ram, CODE, code).expect("code");

    let record = STACK + 0x9000;
    let head = match handler {
        Some(handler) => {
            emu.state
                .write_space(ram, HANDLER, handler)
                .expect("handler");
            // { Next = end of chain, Handler }
            emu.state
                .write_space(ram, record, &u32::MAX.to_le_bytes())
                .expect("next");
            emu.state
                .write_space(ram, record + 4, &(HANDLER as u32).to_le_bytes())
                .expect("handler address");
            record as u32
        }
        None => u32::MAX,
    };
    emu.state
        .write_space(ram, TEB, &head.to_le_bytes())
        .expect("FS:[0]");
    emu.set_fs_base(TEB);
    emu.write_register_u64("ESP", STACK + 0x8000).expect("esp");
    emu.pc = CODE;
    emu
}

/// `ud2; mov eax, 0x1234; jmp $`
const UD2_THEN_MOV: [u8; 9] = [0x0F, 0x0B, 0xB8, 0x34, 0x12, 0x00, 0x00, 0xEB, 0xFE];

#[test]
fn ud2_reaches_the_handler_and_execution_continues() {
    let mut emu = machine(&UD2_THEN_MOV, Some(&skip_handler(2)));
    let outcome = emu.run_until_pc(CODE + 7).expect("the handler takes #UD");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    assert_eq!(emu.read_register_u64("EAX").unwrap(), 0x1234);
}

#[test]
fn ud2_reaches_the_handler_when_single_stepping() {
    let mut emu = machine(&UD2_THEN_MOV, Some(&skip_handler(2)));
    emu.step_instruction().expect("the handler takes #UD");
    assert_eq!(emu.pc, HANDLER);
}

#[test]
fn ud2_reaches_the_handler_in_the_instruction_budget_tail() {
    let mut emu = machine(&UD2_THEN_MOV, Some(&skip_handler(2)));
    // Fewer than a translation block holds, so every block runs as a slice.
    emu.max_inst = Some(7);
    emu.run().expect("the handler takes #UD");
    assert_eq!(emu.read_register_u64("EAX").unwrap(), 0x1234);
    assert_eq!(emu.pc, CODE + 7);
}

#[test]
fn an_undecodable_0f3f_reaches_the_handler_when_single_stepping() {
    let mut emu = machine(&[0x0F, 0x3F, 0x07, 0x0B], Some(&skip_handler(4)));
    emu.step_instruction().expect("the handler takes #UD");
    assert_eq!(emu.pc, HANDLER);
}

#[test]
fn ud2_without_a_handler_is_still_an_error() {
    let mut emu = machine(&UD2_THEN_MOV, None);
    let error = emu.run_until_pc(CODE + 7).expect_err("nothing takes #UD");
    assert!(
        format!("{error:#}").contains("invalid guest instruction"),
        "{error:#}"
    );
}
