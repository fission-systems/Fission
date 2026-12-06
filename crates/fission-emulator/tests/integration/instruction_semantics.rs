//! Single x86-64 instructions, run from their machine-code bytes in the
//! interpreter and checked against what the processor does.
//!
//! The lifter's control flow *inside* one instruction -- the `goto <label>`
//! constructs in SLEIGH -- has no second implementation to be compared with,
//! so these check against the architecture instead.

use std::path::PathBuf;

use fission_emulator::MachineState;
use fission_emulator::arch::ArchInfo;
use fission_emulator::core::Emulator;
use fission_emulator::os::LinuxEnv;
use fission_emulator::pcode::page_map::prot;
use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::RuntimeSleighFrontend;

/// Where the instructions go, and a data page next to them.
const CODE: u64 = 0x5000_0000;
const DATA: u64 = 0x5001_0000;

/// An x86-64 machine with `code` at `CODE` (followed by `hlt`-free padding)
/// and nothing else of interest, set to run exactly `count` instructions.
fn machine(code: &[u8], count: u64) -> Emulator {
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
    emu.state.page_map.map_region(DATA, 0x1000, prot::RW, true);
    let ram = emu.state.ram_space();
    let mut bytes = code.to_vec();
    bytes.resize(0x40, 0x90); // nops after, so a block can run on
    let enforce = std::mem::replace(&mut emu.state.enforce_page_faults, false);
    emu.state.write_space(ram, CODE, &bytes).expect("code");
    emu.state.enforce_page_faults = enforce;
    emu.pc = CODE;
    emu
}

fn write_u32(emu: &mut Emulator, address: u64, value: u32) {
    let ram = emu.state.ram_space();
    emu.state
        .write_space(ram, address, &value.to_le_bytes())
        .expect("write");
}

fn read_u32(emu: &mut Emulator, address: u64) -> u32 {
    let ram = emu.state.ram_space();
    u32::from_le_bytes(
        emu.state
            .read_space(ram, address, 4)
            .unwrap()
            .try_into()
            .unwrap(),
    )
}

/// `cmpxchg [rdi], esi` when `[rdi]` is not `eax`: the comparison fails, so
/// `eax` takes the memory value, memory is untouched and ZF is clear. That
/// path ends with `goto <end>` -- a branch to one past the instruction's last
/// p-code op -- and the step that resolves in-instruction branches only
/// accepted targets strictly inside the instruction.
#[test]
fn a_failed_cmpxchg_loads_the_memory_value_and_stores_nothing() {
    // mov eax, 1 ; cmpxchg [rdi], esi ; mov ebx, 7
    let code = [
        0xB8, 0x01, 0x00, 0x00, 0x00, //
        0x0F, 0xB1, 0x37, //
        0xBB, 0x07, 0x00, 0x00, 0x00,
    ];
    let mut emu = machine(&code, 3);
    emu.write_register_u64("RDI", DATA).unwrap();
    emu.write_register_u64("RSI", 5).unwrap();
    write_u32(&mut emu, DATA, 2);
    let _ = emu.run();
    assert_eq!(emu.inst_count, 3, "ran three instructions");
    assert_eq!(read_u32(&mut emu, DATA), 2, "memory untouched");
    assert_eq!(emu.read_register_u64("RAX").unwrap(), 2, "eax = memory");
    assert_eq!(emu.read_register_u64("ZF").unwrap() & 1, 0, "ZF clear");
    assert_eq!(
        emu.read_register_u64("RBX").unwrap(),
        7,
        "and on to the next"
    );
}

/// The succeeding comparison, for contrast: memory takes `esi`, ZF is set.
#[test]
fn a_successful_cmpxchg_stores_the_new_value() {
    // mov eax, 2 ; cmpxchg [rdi], esi ; mov ebx, 7
    let code = [
        0xB8, 0x02, 0x00, 0x00, 0x00, //
        0x0F, 0xB1, 0x37, //
        0xBB, 0x07, 0x00, 0x00, 0x00,
    ];
    let mut emu = machine(&code, 3);
    emu.write_register_u64("RDI", DATA).unwrap();
    emu.write_register_u64("RSI", 5).unwrap();
    write_u32(&mut emu, DATA, 2);
    let _ = emu.run();
    assert_eq!(read_u32(&mut emu, DATA), 5, "memory = esi");
    assert_eq!(emu.read_register_u64("ZF").unwrap() & 1, 1, "ZF set");
    assert_eq!(
        emu.read_register_u64("RBX").unwrap(),
        7,
        "and on to the next"
    );
}

/// A snapshot saved to disk and loaded back restores the registers the guest
/// wrote. Registers live in the flat host-side register file, which the
/// serialiser once skipped: the loaded file was empty while its bounds check
/// used the full size, so the first register read after `restore_into`
/// panicked.
#[test]
fn a_snapshot_round_trips_through_disk_with_its_registers() {
    // mov eax, 0x1234 ; mov ebx, 0x5678
    let code = [0xB8, 0x34, 0x12, 0x00, 0x00, 0xBB, 0x78, 0x56, 0x00, 0x00];
    let mut emu = machine(&code, 2);
    let _ = emu.run();
    assert_eq!(emu.read_register_u64("RAX").unwrap(), 0x1234);

    let snapshot = fission_emulator::EmulatorSnapshot::capture(&emu, emu.pc);
    let dir = std::env::temp_dir().join(format!("fission-snapshot-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("snapshot.bin");
    snapshot.save_to_disk(&path).expect("save");
    let loaded = fission_emulator::EmulatorSnapshot::load_from_disk(&path).expect("load");
    std::fs::remove_dir_all(&dir).ok();

    let mut fresh = machine(&[0x90], 1);
    loaded.restore_into(&mut fresh).expect("restore");
    assert_eq!(fresh.read_register_u64("RAX").unwrap(), 0x1234);
    assert_eq!(fresh.read_register_u64("RBX").unwrap(), 0x5678);
}

/// With no OS image to set it, the stack pointer starts inside the stack
/// `map_binary_to_state` maps, so the first push lands in it.
#[test]
fn the_default_stack_pointer_is_inside_the_default_stack() {
    use fission_emulator::loader::{
        DEFAULT_STACK_SIZE, DEFAULT_STACK_TOP_32, DEFAULT_STACK_TOP_64, map_binary_to_state,
    };
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/x64_static_printf_malloc.elf");
    let binary = LoadedBinary::from_file(&path).expect("load");
    let mut state = MachineState::new();
    map_binary_to_state(&mut state, &binary).expect("map");
    let load_spec = binary.load_spec().expect("spec").clone();
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
        .expect("frontend")
        .into_iter()
        .next()
        .expect("sleigh");
    let arch = ArchInfo::from_language_id(load_spec.pair.language_id.as_str(), Some(&binary))
        .expect("arch");
    let mut emu = Emulator::new(
        state,
        binary,
        sleigh,
        arch,
        Box::new(fission_emulator::os::BareMetalEnv::new()),
    )
    .expect("emulator");
    let sp = emu.read_register_u64("RSP").unwrap();
    let ram = emu.state.ram_space();
    emu.state
        .write_space(ram, sp - 8, &[0xAB; 8])
        .expect("a push at the default stack pointer is in mapped memory");

    // The 32-bit one has no 32-bit fixture to run on; it must at least be
    // clear of the HLE trampolines (0x7FFF_0000..0x8000_0000), which is where
    // it used to be.
    let trampolines = 0x7FFF_0000u64..0x8000_0000;
    assert!(!trampolines.contains(&(DEFAULT_STACK_TOP_32 - 8)));
    assert!(!trampolines.contains(&(DEFAULT_STACK_TOP_32 - DEFAULT_STACK_SIZE)));
    assert_eq!(sp, DEFAULT_STACK_TOP_64);
}

/// Runs one instruction after `setup`, returning the emulator for the
/// caller's checks.
fn run_one(code: &[u8], setup: impl Fn(&mut Emulator)) -> Emulator {
    let mut emu = machine(code, 1);
    setup(&mut emu);
    let _ = emu.run();
    assert_eq!(emu.inst_count, 1);
    emu
}

/// AF is the carry or borrow out of bit 3 (SDM Vol. 1, 3.4.3.1), set by every
/// add/subtract form (Vol. 2, Flags Affected). Upstream's specs never wrote
/// it (fission-systems/Fission#1048); each case starts with AF the opposite
/// of the expected value.
#[test]
fn arithmetic_sets_af_from_the_carry_out_of_bit_3() {
    /// name, bytes, al, cl, CF in, AF out
    type AfCase = (&'static str, &'static [u8], u64, u64, u64, u64);
    let cases: &[AfCase] = &[
        ("add al, cl", &[0x00, 0xC8], 0x0F, 0x01, 0, 1),
        ("add al, cl", &[0x00, 0xC8], 0x10, 0x10, 0, 0),
        ("adc al, cl", &[0x10, 0xC8], 0x08, 0x07, 1, 1),
        ("adc al, cl", &[0x10, 0xC8], 0x08, 0x07, 0, 0),
        ("sub al, cl", &[0x28, 0xC8], 0x10, 0x01, 0, 1),
        ("sub al, cl", &[0x28, 0xC8], 0x1F, 0x01, 0, 0),
        ("sbb al, cl", &[0x18, 0xC8], 0x10, 0x00, 1, 1),
        ("cmp al, cl", &[0x38, 0xC8], 0x20, 0x01, 0, 1),
        ("neg al", &[0xF6, 0xD8], 0x01, 0x00, 0, 1),
        ("neg al", &[0xF6, 0xD8], 0x10, 0x00, 0, 0),
        ("inc eax", &[0xFF, 0xC0], 0x0F, 0x00, 0, 1),
        ("inc eax", &[0xFF, 0xC0], 0x0E, 0x00, 0, 0),
        ("dec eax", &[0xFF, 0xC8], 0x10, 0x00, 0, 1),
        ("dec eax", &[0xFF, 0xC8], 0x11, 0x00, 0, 0),
        ("xadd al, cl", &[0x0F, 0xC0, 0xC8], 0x0F, 0x01, 0, 1),
    ];
    let mut failures: Vec<String> = Vec::new();
    for &(name, code, al, cl, cf, af) in cases {
        let mut emu = run_one(code, |emu| {
            emu.write_register_u64("RAX", al).unwrap();
            emu.write_register_u64("RCX", cl).unwrap();
            emu.write_register_u64("CF", cf).unwrap();
            emu.write_register_u64("AF", af ^ 1).unwrap();
        });
        if emu.read_register_u64("AF").unwrap() & 1 != af {
            failures.push(format!(
                "{name} with al={al:#x}, cl={cl:#x}, CF={cf}: AF != {af}"
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// The memory and LOCK forms of the arithmetic go through the same flag
/// macros (lockable.sinc has its own constructors), and INC/DEC memory forms
/// set AF inline. Each case starts with AF the opposite of the expected value.
#[test]
fn memory_and_lock_arithmetic_sets_af_from_the_carry_out_of_bit_3() {
    /// name, bytes, [rdi] before, cl, CF in, [rdi] after, AF out
    type MemCase = (&'static str, &'static [u8], u8, u64, u64, u8, u64);
    let cases: &[MemCase] = &[
        ("add byte [rdi], cl", &[0x00, 0x0F], 0x0F, 1, 0, 0x10, 1),
        (
            "lock add byte [rdi], cl",
            &[0xF0, 0x00, 0x0F],
            0x0F,
            1,
            0,
            0x10,
            1,
        ),
        (
            "lock add byte [rdi], cl",
            &[0xF0, 0x00, 0x0F],
            0x10,
            1,
            0,
            0x11,
            0,
        ),
        (
            "lock adc byte [rdi], cl",
            &[0xF0, 0x10, 0x0F],
            0x08,
            7,
            1,
            0x10,
            1,
        ),
        (
            "lock sub byte [rdi], cl",
            &[0xF0, 0x28, 0x0F],
            0x10,
            1,
            0,
            0x0F,
            1,
        ),
        (
            "lock sbb byte [rdi], cl",
            &[0xF0, 0x18, 0x0F],
            0x10,
            0,
            1,
            0x0F,
            1,
        ),
        ("neg byte [rdi]", &[0xF6, 0x1F], 0x01, 0, 0, 0xFF, 1),
        (
            "lock neg byte [rdi]",
            &[0xF0, 0xF6, 0x1F],
            0x10,
            0,
            0,
            0xF0,
            0,
        ),
        ("inc byte [rdi]", &[0xFE, 0x07], 0x0F, 0, 0, 0x10, 1),
        ("inc byte [rdi]", &[0xFE, 0x07], 0x0E, 0, 0, 0x0F, 0),
        (
            "lock inc byte [rdi]",
            &[0xF0, 0xFE, 0x07],
            0x2F,
            0,
            0,
            0x30,
            1,
        ),
        ("dec byte [rdi]", &[0xFE, 0x0F], 0x10, 0, 0, 0x0F, 1),
        (
            "lock dec byte [rdi]",
            &[0xF0, 0xFE, 0x0F],
            0x11,
            0,
            0,
            0x10,
            0,
        ),
        ("cmp byte [rdi], cl", &[0x38, 0x0F], 0x20, 1, 0, 0x20, 1),
        (
            "lock xadd byte [rdi], cl",
            &[0xF0, 0x0F, 0xC0, 0x0F],
            0x0F,
            1,
            0,
            0x10,
            1,
        ),
        (
            "lock cmpxchg byte [rdi], cl",
            &[0xF0, 0x0F, 0xB0, 0x0F],
            0x01,
            5,
            0,
            0x01,
            1,
        ),
    ];
    let mut failures: Vec<String> = Vec::new();
    for &(name, code, before, cl, cf, after, af) in cases {
        let mut emu = run_one(code, |emu| {
            // al = 0x20 makes cmpxchg's `al - [rdi]` borrow out of bit 3.
            emu.write_register_u64("RAX", 0x20).unwrap();
            emu.write_register_u64("RDI", DATA).unwrap();
            emu.write_register_u64("RCX", cl).unwrap();
            emu.write_register_u64("CF", cf).unwrap();
            emu.write_register_u64("AF", af ^ 1).unwrap();
            write_u32(emu, DATA, u32::from(before));
        });
        let memory = read_u32(&mut emu, DATA);
        let got_af = emu.read_register_u64("AF").unwrap() & 1;
        if (memory, got_af) != (u32::from(after), af) {
            failures.push(format!(
                "{name} with [rdi]={before:#x}, cl={cl:#x}, CF={cf}: \
                 [rdi]={memory:#x} AF={got_af}, want [rdi]={after:#x} AF={af}"
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

const NAN64: u64 = 0x7FF8_0000_0000_0000;

/// CVTSD2SI rounds by MXCSR.RC (round to nearest, ties to even, by default;
/// #1049) and returns the integer indefinite for a NaN or a result out of
/// range (#1050); CVTTSD2SI truncates, with the same indefinite. SDM Vol. 2,
/// CVTSD2SI / CVTTSD2SI.
#[test]
fn scalar_conversions_round_to_even_and_return_the_integer_indefinite() {
    let cvtsd2si_eax = [0xF2, 0x0F, 0x2D, 0xC1];
    let cvtsd2si_rax = [0xF2, 0x48, 0x0F, 0x2D, 0xC1];
    let cvttsd2si_eax = [0xF2, 0x0F, 0x2C, 0xC1];
    let cvttsd2si_rax = [0xF2, 0x48, 0x0F, 0x2C, 0xC1];
    let cvtss2si_eax = [0xF3, 0x0F, 0x2D, 0xC1];
    let cvttss2si_eax = [0xF3, 0x0F, 0x2C, 0xC1];
    let cvttss2si_rax = [0xF3, 0x48, 0x0F, 0x2C, 0xC1];
    let d = |x: f64| x.to_bits();
    let s = |x: f32| u64::from(x.to_bits());
    let cases: &[(&str, &[u8], u64, u64)] = &[
        ("cvtsd2si eax, 2.5", &cvtsd2si_eax, d(2.5), 2),
        ("cvtsd2si eax, 3.5", &cvtsd2si_eax, d(3.5), 4),
        ("cvtsd2si eax, -2.5", &cvtsd2si_eax, d(-2.5), 0xFFFF_FFFE),
        ("cvtsd2si eax, 2.25", &cvtsd2si_eax, d(2.25), 2),
        ("cvtsd2si eax, 2.75", &cvtsd2si_eax, d(2.75), 3),
        (
            "cvtsd2si eax, 2147483646.5",
            &cvtsd2si_eax,
            d(2147483646.5),
            0x7FFF_FFFE,
        ),
        (
            "cvtsd2si eax, 2147483647.5",
            &cvtsd2si_eax,
            d(2147483647.5),
            0x8000_0000,
        ),
        ("cvtsd2si eax, NaN", &cvtsd2si_eax, NAN64, 0x8000_0000),
        (
            "cvtsd2si eax, -inf",
            &cvtsd2si_eax,
            d(f64::NEG_INFINITY),
            0x8000_0000,
        ),
        ("cvtsd2si rax, 0.5", &cvtsd2si_rax, d(0.5), 0),
        (
            "cvtsd2si rax, 1e19",
            &cvtsd2si_rax,
            d(1e19),
            0x8000_0000_0000_0000,
        ),
        ("cvttsd2si eax, -3.9", &cvttsd2si_eax, d(-3.9), 0xFFFF_FFFD),
        (
            "cvttsd2si eax, 2147483647.9",
            &cvttsd2si_eax,
            d(2147483647.9),
            0x7FFF_FFFF,
        ),
        // The lower bound of the double -> int32 truncation is -2^31 - 1,
        // exclusive. -2147483648.5 is in range but truncates to -2^31, whose
        // bits equal the indefinite, so it cannot show a wrong bound; its
        // neighbours do (-2147483647.9 a bound that is too tight,
        // -2147483649.0 one that is too loose).
        (
            "cvttsd2si eax, -2147483647.9",
            &cvttsd2si_eax,
            d(-2147483647.9),
            0x8000_0001,
        ),
        (
            "cvttsd2si eax, -2147483648.5",
            &cvttsd2si_eax,
            d(-2147483648.5),
            0x8000_0000,
        ),
        (
            "cvttsd2si eax, -2147483649.0",
            &cvttsd2si_eax,
            d(-2147483649.0),
            0x8000_0000,
        ),
        (
            "cvttsd2si eax, 2147483648.0",
            &cvttsd2si_eax,
            d(2147483648.0),
            0x8000_0000,
        ),
        ("cvttsd2si eax, NaN", &cvttsd2si_eax, NAN64, 0x8000_0000),
        (
            "cvttsd2si rax, -1e19",
            &cvttsd2si_rax,
            d(-1e19),
            0x8000_0000_0000_0000,
        ),
        (
            "cvttsd2si rax, -5.5",
            &cvttsd2si_rax,
            d(-5.5),
            (-5i64) as u64,
        ),
        ("cvtss2si eax, 1.5", &cvtss2si_eax, s(1.5), 2),
        ("cvtss2si eax, 0.5", &cvtss2si_eax, s(0.5), 0),
        ("cvtss2si eax, 3e9", &cvtss2si_eax, s(3e9), 0x8000_0000),
        ("cvttss2si eax, -7.9", &cvttss2si_eax, s(-7.9), 0xFFFF_FFF9),
        (
            "cvttss2si eax, NaN",
            &cvttss2si_eax,
            0x7FC0_0000,
            0x8000_0000,
        ),
        // Signed zeroes and halves. A negative result in (-1, 0) is the
        // integer 0, not the indefinite.
        ("cvtsd2si eax, -0.5", &cvtsd2si_eax, d(-0.5), 0),
        ("cvtsd2si eax, -1.5", &cvtsd2si_eax, d(-1.5), 0xFFFF_FFFE),
        ("cvtsd2si eax, -0.0", &cvtsd2si_eax, d(-0.0), 0),
        ("cvttsd2si eax, -0.5", &cvttsd2si_eax, d(-0.5), 0),
        ("cvtss2si eax, -0.5", &cvtss2si_eax, s(-0.5), 0),
        ("cvtss2si eax, -1.5", &cvtss2si_eax, s(-1.5), 0xFFFF_FFFE),
        // The 32-bit range: 2^31 - 1 is the largest result, -2^31 the
        // smallest, and 2^31 itself is out of range.
        (
            "cvtsd2si eax, 2147483647",
            &cvtsd2si_eax,
            d(2147483647.0),
            0x7FFF_FFFF,
        ),
        (
            "cvtsd2si eax, -2147483648",
            &cvtsd2si_eax,
            d(-2147483648.0),
            0x8000_0000,
        ),
        (
            "cvtsd2si eax, -2147483647.5",
            &cvtsd2si_eax,
            d(-2147483647.5),
            0x8000_0000,
        ),
        (
            "cvtsd2si eax, -2147483646.5",
            &cvtsd2si_eax,
            d(-2147483646.5),
            0x8000_0002,
        ),
        (
            "cvtsd2si eax, 2147483648",
            &cvtsd2si_eax,
            d(2147483648.0),
            0x8000_0000,
        ),
        (
            "cvtsd2si eax, +inf",
            &cvtsd2si_eax,
            d(f64::INFINITY),
            0x8000_0000,
        ),
        (
            "cvttsd2si eax, +inf",
            &cvttsd2si_eax,
            d(f64::INFINITY),
            0x8000_0000,
        ),
        // The 64-bit range: +2^63 is out of range, -2^63 is the smallest
        // result (the same bits as the indefinite), and the largest double
        // below 2^63 converts.
        (
            "cvtsd2si rax, 2^63",
            &cvtsd2si_rax,
            d(9223372036854775808.0),
            0x8000_0000_0000_0000,
        ),
        (
            "cvtsd2si rax, -2^63",
            &cvtsd2si_rax,
            d(-9223372036854775808.0),
            0x8000_0000_0000_0000,
        ),
        (
            "cvtsd2si rax, below 2^63",
            &cvtsd2si_rax,
            d(9223372036854774784.0),
            0x7FFF_FFFF_FFFF_FC00,
        ),
        (
            "cvttsd2si rax, 2^63",
            &cvttsd2si_rax,
            d(9223372036854775808.0),
            0x8000_0000_0000_0000,
        ),
        (
            "cvttsd2si rax, above -2^63",
            &cvttsd2si_rax,
            d(-9223372036854774784.0),
            0x8000_0000_0000_0400,
        ),
        (
            "cvttsd2si rax, +inf",
            &cvttsd2si_rax,
            d(f64::INFINITY),
            0x8000_0000_0000_0000,
        ),
        // CVTTSS2SI into a 64-bit register: the same bounds for a float32.
        (
            "cvttss2si rax, 2^63",
            &cvttss2si_rax,
            s(9223372036854775808.0),
            0x8000_0000_0000_0000,
        ),
        (
            "cvttss2si rax, -2^63",
            &cvttss2si_rax,
            s(-9223372036854775808.0),
            0x8000_0000_0000_0000,
        ),
        (
            "cvttss2si rax, below 2^63",
            &cvttss2si_rax,
            s(9223371487098961920.0),
            0x7FFF_FF80_0000_0000,
        ),
        (
            "cvttss2si rax, above -2^63",
            &cvttss2si_rax,
            s(-9223371487098961920.0),
            0x8000_0080_0000_0000,
        ),
        (
            "cvttss2si rax, -2^64",
            &cvttss2si_rax,
            s(-18446744073709551616.0),
            0x8000_0000_0000_0000,
        ),
        (
            "cvttss2si rax, +inf",
            &cvttss2si_rax,
            s(f32::INFINITY),
            0x8000_0000_0000_0000,
        ),
        (
            "cvttss2si rax, -7.9",
            &cvttss2si_rax,
            s(-7.9),
            (-7i64) as u64,
        ),
    ];
    let mut failures: Vec<String> = Vec::new();
    for &(name, code, bits, expected) in cases {
        let mut emu = run_one(code, |emu| {
            emu.write_register_u64("RAX", 0x1234_5678_9ABC_DEF0)
                .unwrap();
            emu.write_register_u64("XMM1_Qa", bits).unwrap();
        });
        let rax = emu.read_register_u64("RAX").unwrap();
        if rax != expected {
            failures.push(format!("{name} gave {rax:#x}, want {expected:#x}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// The packed forms: CVTPS2DQ rounds each lane to even and CVTTPS2DQ
/// truncates; a NaN or out-of-range lane becomes 0x80000000. CVTPD2DQ and
/// CVTTPD2DQ do the same for two doubles and zero the upper half.
#[test]
fn packed_conversions_round_to_even_and_return_the_integer_indefinite() {
    let f = |x: f32| x.to_bits();
    let lanes = [f(0.5), f(1.5), f(-2.5), 0x7FC0_0000];
    let set_ps = |emu: &mut Emulator| {
        emu.write_register_u64("XMM1_Qa", u64::from(lanes[0]) | u64::from(lanes[1]) << 32)
            .unwrap();
        emu.write_register_u64("XMM1_Qb", u64::from(lanes[2]) | u64::from(lanes[3]) << 32)
            .unwrap();
        emu.write_register_u64("XMM0_Qa", u64::MAX).unwrap();
        emu.write_register_u64("XMM0_Qb", u64::MAX).unwrap();
    };
    let set_pd = |emu: &mut Emulator| {
        emu.write_register_u64("XMM1_Qa", 4.5f64.to_bits()).unwrap();
        emu.write_register_u64("XMM1_Qb", 3e9f64.to_bits()).unwrap();
        emu.write_register_u64("XMM0_Qa", u64::MAX).unwrap();
        emu.write_register_u64("XMM0_Qb", u64::MAX).unwrap();
    };
    let neg = |x: i32| u64::from(x as u32);
    type PackedCase<'a> = (
        &'static str,
        &'static [u8],
        &'a dyn Fn(&mut Emulator),
        [u64; 2],
    );
    let cases: [PackedCase; 4] = [
        (
            "cvtps2dq",
            &[0x66, 0x0F, 0x5B, 0xC1],
            &set_ps,
            [2 << 32, neg(-2) | 0x8000_0000 << 32],
        ),
        (
            "cvttps2dq",
            &[0xF3, 0x0F, 0x5B, 0xC1],
            &set_ps,
            [1 << 32, neg(-2) | 0x8000_0000 << 32],
        ),
        (
            "cvtpd2dq",
            &[0xF2, 0x0F, 0xE6, 0xC1],
            &set_pd,
            [4 | 0x8000_0000 << 32, 0],
        ),
        (
            "cvttpd2dq",
            &[0x66, 0x0F, 0xE6, 0xC1],
            &set_pd,
            [4 | 0x8000_0000 << 32, 0],
        ),
    ];
    let mut failures: Vec<String> = Vec::new();
    for (name, code, setup, expected) in cases {
        let mut emu = run_one(code, setup);
        let got = [
            emu.read_register_u64("XMM0_Qa").unwrap(),
            emu.read_register_u64("XMM0_Qb").unwrap(),
        ];
        if got != expected {
            failures.push(format!("{name} gave {got:x?}, want {expected:x?}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

fn write_reg_u128(emu: &mut Emulator, name: &str, lo: u64, hi: u64) {
    let &(space_id, offset, size) = emu
        .register_map
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .expect("register in map")
        .1;
    assert_eq!(size, 16, "{name} size mismatch");
    let mut bytes = Vec::with_capacity(16);
    bytes.extend_from_slice(&lo.to_le_bytes());
    bytes.extend_from_slice(&hi.to_le_bytes());
    emu.state.write_space(space_id, offset, &bytes).unwrap();
}

fn read_reg_u128(emu: &mut Emulator, name: &str) -> [u64; 2] {
    let &(space_id, offset, size) = emu
        .register_map
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .expect("register in map")
        .1;
    assert_eq!(size, 16, "{name} size mismatch");
    let bytes = emu.state.read_space(space_id, offset, 16).unwrap();
    [
        u64::from_le_bytes(bytes[..8].try_into().unwrap()),
        u64::from_le_bytes(bytes[8..].try_into().unwrap()),
    ]
}

fn write_u64_mem(emu: &mut Emulator, address: u64, value: u64) {
    let ram = emu.state.ram_space();
    emu.state
        .write_space(ram, address, &value.to_le_bytes())
        .expect("write_u64_mem");
}

/// VEX scalar conversions (VCVTSD2SI/VCVTSS2SI/VCVTTSD2SI/VCVTTSS2SI) follow
/// the same MXCSR.RC=00 ties-to-even rounding and integer indefinite rules as
/// the SSE forms, and 32-bit GPR forms zero-extend into 64 bits (#1396).
#[test]
fn vex_scalar_conversions_round_to_even_and_return_the_integer_indefinite() {
    // 3-byte VEX, mmmmm=1 (0F), R=1 X=1 B=1 => 0xE1; R=0 (r8d) => 0x61.
    let vcvtsd2si_eax = [0xC4, 0xE1, 0x7B, 0x2D, 0xC1];
    let vcvtsd2si_r8d = [0xC4, 0x61, 0x7B, 0x2D, 0xC1];
    let vcvtsd2si_rax = [0xC4, 0xE1, 0xFB, 0x2D, 0xC1];
    let vcvttsd2si_eax = [0xC4, 0xE1, 0x7B, 0x2C, 0xC1];
    let vcvttsd2si_r8d = [0xC4, 0x61, 0x7B, 0x2C, 0xC1];
    let vcvttsd2si_rax = [0xC4, 0xE1, 0xFB, 0x2C, 0xC1];
    let vcvtss2si_eax = [0xC4, 0xE1, 0x7A, 0x2D, 0xC1];
    let vcvtss2si_r8d = [0xC4, 0x61, 0x7A, 0x2D, 0xC1];
    let vcvtss2si_rax = [0xC4, 0xE1, 0xFA, 0x2D, 0xC1];
    let vcvttss2si_eax = [0xC4, 0xE1, 0x7A, 0x2C, 0xC1];
    let vcvttss2si_r8d = [0xC4, 0x61, 0x7A, 0x2C, 0xC1];
    let vcvttss2si_rax = [0xC4, 0xE1, 0xFA, 0x2C, 0xC1];
    let d = |x: f64| x.to_bits();
    let s = |x: f32| u64::from(x.to_bits());
    let cases: &[(&str, &[u8], &str, u64, u64)] = &[
        // Upstream rounded ties away from zero (`2.5 -> 3`).
        ("vcvtsd2si eax, 2.5", &vcvtsd2si_eax, "RAX", d(2.5), 2),
        ("vcvtsd2si eax, 3.5", &vcvtsd2si_eax, "RAX", d(3.5), 4),
        (
            "vcvtsd2si eax, -2.5",
            &vcvtsd2si_eax,
            "RAX",
            d(-2.5),
            0xFFFF_FFFE,
        ),
        (
            "vcvtsd2si eax, NaN",
            &vcvtsd2si_eax,
            "RAX",
            NAN64,
            0x8000_0000,
        ),
        (
            "vcvtsd2si eax, 2147483647.5",
            &vcvtsd2si_eax,
            "RAX",
            d(2147483647.5),
            0x8000_0000,
        ),
        ("vcvtsd2si r8d, 2.5", &vcvtsd2si_r8d, "R8", d(2.5), 2),
        // Upstream wrote raw `round(x)` (a double bit pattern) into Reg64.
        ("vcvtsd2si rax, 2.5", &vcvtsd2si_rax, "RAX", d(2.5), 2),
        ("vcvtsd2si rax, 0.5", &vcvtsd2si_rax, "RAX", d(0.5), 0),
        (
            "vcvtsd2si rax, 1e19",
            &vcvtsd2si_rax,
            "RAX",
            d(1e19),
            0x8000_0000_0000_0000,
        ),
        (
            "vcvttsd2si eax, -3.9",
            &vcvttsd2si_eax,
            "RAX",
            d(-3.9),
            0xFFFF_FFFD,
        ),
        (
            "vcvttsd2si eax, -2147483647.9",
            &vcvttsd2si_eax,
            "RAX",
            d(-2147483647.9),
            0x8000_0001,
        ),
        (
            "vcvttsd2si eax, -2147483649.0",
            &vcvttsd2si_eax,
            "RAX",
            d(-2147483649.0),
            0x8000_0000,
        ),
        (
            "vcvttsd2si eax, NaN",
            &vcvttsd2si_eax,
            "RAX",
            NAN64,
            0x8000_0000,
        ),
        // Upper 32 bits of 64-bit GPR must be cleared for check_Reg32_dest.
        (
            "vcvttsd2si r8d, -3.9",
            &vcvttsd2si_r8d,
            "R8",
            d(-3.9),
            0xFFFF_FFFD,
        ),
        (
            "vcvttsd2si rax, -1e19",
            &vcvttsd2si_rax,
            "RAX",
            d(-1e19),
            0x8000_0000_0000_0000,
        ),
        ("vcvtss2si eax, 1.5", &vcvtss2si_eax, "RAX", s(1.5), 2),
        ("vcvtss2si eax, 0.5", &vcvtss2si_eax, "RAX", s(0.5), 0),
        ("vcvtss2si eax, -0.5", &vcvtss2si_eax, "RAX", s(-0.5), 0),
        (
            "vcvtss2si eax, 3e9",
            &vcvtss2si_eax,
            "RAX",
            s(3e9),
            0x8000_0000,
        ),
        ("vcvtss2si r8d, 1.5", &vcvtss2si_r8d, "R8", s(1.5), 2),
        ("vcvtss2si rax, 2.5", &vcvtss2si_rax, "RAX", s(2.5), 2),
        (
            "vcvtss2si rax, 1e19",
            &vcvtss2si_rax,
            "RAX",
            s(1e19),
            0x8000_0000_0000_0000,
        ),
        (
            "vcvttss2si eax, -7.9",
            &vcvttss2si_eax,
            "RAX",
            s(-7.9),
            0xFFFF_FFF9,
        ),
        (
            "vcvttss2si eax, NaN",
            &vcvttss2si_eax,
            "RAX",
            0x7FC0_0000,
            0x8000_0000,
        ),
        (
            "vcvttss2si r8d, -7.9",
            &vcvttss2si_r8d,
            "R8",
            s(-7.9),
            0xFFFF_FFF9,
        ),
        (
            "vcvttss2si rax, +inf",
            &vcvttss2si_rax,
            "RAX",
            s(f32::INFINITY),
            0x8000_0000_0000_0000,
        ),
    ];
    let mut failures: Vec<String> = Vec::new();
    for &(name, code, reg, bits, expected) in cases {
        let mut emu = run_one(code, |emu| {
            emu.write_register_u64(reg, 0x1234_5678_9ABC_DEF0).unwrap();
            emu.write_register_u64("XMM1_Qa", bits).unwrap();
        });
        let got = emu.read_register_u64(reg).unwrap();
        if got != expected {
            failures.push(format!("{name} gave {got:#x}, want {expected:#x}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// VEX packed truncating conversions (VCVTTPS2DQ / VCVTTPD2DQ 128- and
/// 256-bit) return 0x80000000 for NaN/out-of-range lanes and zero bits above
/// the destination width (#1396).
#[test]
fn vex_packed_truncating_conversions_return_the_integer_indefinite() {
    let f = |x: f32| u64::from(x.to_bits());
    let d = |x: f64| x.to_bits();
    let neg = |x: i32| u64::from(x as u32);
    let clear_ymm0 = |emu: &mut Emulator| {
        emu.write_register_u64("XMM0_Qa", u64::MAX).unwrap();
        emu.write_register_u64("XMM0_Qb", u64::MAX).unwrap();
        write_reg_u128(emu, "YMM0_H", u64::MAX, u64::MAX);
    };

    // 1. VCVTTPS2DQ xmm0, xmm1
    {
        let mut emu = run_one(&[0xC4, 0xE1, 0x7A, 0x5B, 0xC1], |emu| {
            emu.write_register_u64("XMM1_Qa", f(1.9) | (f(-2.9) << 32))
                .unwrap();
            emu.write_register_u64("XMM1_Qb", u64::from(0x7FC0_0000u32) | (f(3e9) << 32))
                .unwrap();
            clear_ymm0(emu);
        });
        assert_eq!(
            emu.read_register_u64("XMM0_Qa").unwrap(),
            1 | (neg(-2) << 32)
        );
        assert_eq!(
            emu.read_register_u64("XMM0_Qb").unwrap(),
            0x8000_0000 | (0x8000_0000 << 32)
        );
        assert_eq!(read_reg_u128(&mut emu, "YMM0_H"), [0, 0]);
    }

    // 2. VCVTTPS2DQ ymm0, ymm1
    {
        let mut emu = run_one(&[0xC4, 0xE1, 0x7E, 0x5B, 0xC1], |emu| {
            emu.write_register_u64("XMM1_Qa", f(0.5) | (f(1.5) << 32))
                .unwrap();
            emu.write_register_u64("XMM1_Qb", f(-2.5) | (u64::from(0x7FC0_0000u32) << 32))
                .unwrap();
            write_reg_u128(
                emu,
                "YMM1_H",
                f(3e9) | (f(-3e9) << 32),
                f(f32::INFINITY) | (f(-9.9) << 32),
            );
            clear_ymm0(emu);
        });
        assert_eq!(
            emu.read_register_u64("XMM0_Qa").unwrap(),
            (1 << 32) // trunc(0.5)=0, trunc(1.5)=1
        );
        assert_eq!(
            emu.read_register_u64("XMM0_Qb").unwrap(),
            neg(-2) | (0x8000_0000 << 32)
        );
        assert_eq!(
            read_reg_u128(&mut emu, "YMM0_H"),
            [
                0x8000_0000 | (0x8000_0000 << 32),
                0x8000_0000 | (neg(-9) << 32)
            ]
        );
    }

    // 3. VCVTTPD2DQ xmm0, xmm1
    {
        let mut emu = run_one(&[0xC4, 0xE1, 0x79, 0xE6, 0xC1], |emu| {
            emu.write_register_u64("XMM1_Qa", d(-4.9)).unwrap();
            emu.write_register_u64("XMM1_Qb", d(3e9)).unwrap();
            clear_ymm0(emu);
        });
        assert_eq!(
            emu.read_register_u64("XMM0_Qa").unwrap(),
            neg(-4) | (0x8000_0000 << 32)
        );
        assert_eq!(emu.read_register_u64("XMM0_Qb").unwrap(), 0);
        assert_eq!(read_reg_u128(&mut emu, "YMM0_H"), [0, 0]);
    }

    // 4. VCVTTPD2DQ xmm0, ymm1
    {
        let mut emu = run_one(&[0xC4, 0xE1, 0x7D, 0xE6, 0xC1], |emu| {
            emu.write_register_u64("XMM1_Qa", d(7.9)).unwrap();
            emu.write_register_u64("XMM1_Qb", d(-2147483649.0)).unwrap();
            write_reg_u128(emu, "YMM1_H", d(-2147483647.9), NAN64);
            clear_ymm0(emu);
        });
        assert_eq!(
            emu.read_register_u64("XMM0_Qa").unwrap(),
            7 | (0x8000_0000 << 32)
        );
        assert_eq!(
            emu.read_register_u64("XMM0_Qb").unwrap(),
            0x8000_0001 | (0x8000_0000 << 32)
        );
        assert_eq!(read_reg_u128(&mut emu, "YMM0_H"), [0, 0]);
    }
}

/// MMX conversions (CVTPD2PI/CVTPS2PI/CVTTPD2PI/CVTTPS2PI, register and
/// memory forms) convert to signed 32-bit integers with MXCSR rounding and the
/// integer indefinite (#1396). Upstream had `CVTPS2PI` writing float bits
/// (`round(x)` without `trunc`) and `CVTPD2PI` truncating instead of rounding.
#[test]
fn mmx_conversions_round_to_even_and_return_the_integer_indefinite() {
    let f = |x: f32| u64::from(x.to_bits());
    let d = |x: f64| x.to_bits();
    let neg = |x: i32| u64::from(x as u32);
    let set_pd = |emu: &mut Emulator| {
        emu.write_register_u64("XMM1_Qa", d(2.5)).unwrap();
        emu.write_register_u64("XMM1_Qb", d(2147483647.5)).unwrap();
        emu.write_register_u64("RDI", DATA).unwrap();
        write_u64_mem(emu, DATA, d(3.5));
        write_u64_mem(emu, DATA + 8, NAN64);
        emu.write_register_u64("MM0", u64::MAX).unwrap();
    };
    let set_ps = |emu: &mut Emulator| {
        emu.write_register_u64("XMM1_Qa", f(1.5) | (f(-2.5) << 32))
            .unwrap();
        emu.write_register_u64("RDI", DATA).unwrap();
        write_u64_mem(emu, DATA, f(0.5) | (f(3e9) << 32));
        emu.write_register_u64("MM0", u64::MAX).unwrap();
    };
    type MmxCase<'a> = (&'static str, &'static [u8], &'a dyn Fn(&mut Emulator), u64);
    let cases: [MmxCase; 8] = [
        (
            "cvtpd2pi mm0, xmm1",
            &[0x66, 0x0F, 0x2D, 0xC1],
            &set_pd,
            2 | (0x8000_0000 << 32),
        ),
        (
            "cvtpd2pi mm0, [rdi]",
            &[0x66, 0x0F, 0x2D, 0x07],
            &set_pd,
            4 | (0x8000_0000 << 32),
        ),
        (
            "cvttpd2pi mm0, xmm1",
            &[0x66, 0x0F, 0x2C, 0xC1],
            &set_pd,
            2 | (0x7FFF_FFFF << 32),
        ),
        (
            "cvttpd2pi mm0, [rdi]",
            &[0x66, 0x0F, 0x2C, 0x07],
            &set_pd,
            3 | (0x8000_0000 << 32),
        ),
        (
            "cvtps2pi mm0, xmm1",
            &[0x0F, 0x2D, 0xC1],
            &set_ps,
            2 | (neg(-2) << 32),
        ),
        (
            "cvtps2pi mm0, [rdi]",
            &[0x0F, 0x2D, 0x07],
            &set_ps,
            0x8000_0000 << 32,
        ),
        (
            "cvttps2pi mm0, xmm1",
            &[0x0F, 0x2C, 0xC1],
            &set_ps,
            1 | (neg(-2) << 32),
        ),
        (
            "cvttps2pi mm0, [rdi]",
            &[0x0F, 0x2C, 0x07],
            &set_ps,
            0x8000_0000 << 32,
        ),
    ];
    let mut failures: Vec<String> = Vec::new();
    for (name, code, setup, expected) in cases {
        let mut emu = run_one(code, setup);
        let got = emu.read_register_u64("MM0").unwrap();
        if got != expected {
            failures.push(format!("{name} gave {got:#x}, want {expected:#x}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
