//! MC6800-family flags, shifts and bit instructions, checked against the definitions in the
//! M6800 Programming Reference Manual and the M68HC11 Reference Manual.

use fission_emulator::core::{Emulator, RunOutcome};
use fission_emulator::pcode::page_map::prot;

use crate::raw_image::raw_emulator;

const CODE: u64 = 0x1000;
const DATA: u64 = 0x2100;
const EXIT: u64 = 0x3000;
const C: u64 = 1;
const V: u64 = 2;
const Z: u64 = 4;
const N: u64 = 8;
const H: u64 = 32;

/// A machine running `code` followed by `JMP EXIT`.
fn machine(language: &str, code: &[u8]) -> Emulator {
    let code = [code, &[0x7e, (EXIT >> 8) as u8, EXIT as u8]].concat();
    let mut emu = raw_emulator(&code, language, CODE);
    emu.state
        .page_map
        .map_region(DATA & !0xfff, 0x1000, prot::RW, true);
    emu.state.page_map.map_region(EXIT, 0x1000, prot::RX, true);
    emu
}

/// Run `code` once from the start with `registers` set.
fn run(emu: &mut Emulator, registers: &[(&str, u64)]) {
    for &(name, value) in registers {
        emu.write_register_u64(name, value).unwrap();
    }
    emu.pc = CODE;
    let outcome = emu.run_until_pc(EXIT).expect("run");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
}

fn read(emu: &mut Emulator, name: &str) -> u64 {
    emu.read_register_u64(name).unwrap()
}

fn nz(result: u64, sign: u64) -> u64 {
    (if result == 0 { Z } else { 0 }) | (if result & sign != 0 { N } else { 0 })
}

/// N, Z from the result, C from the bit shifted out, V = N xor C.
fn shift_flags(result: u64, sign: u64, carry: bool) -> u64 {
    let flags = nz(result, sign) | (if carry { C } else { 0 });
    flags | (if (flags & N != 0) != carry { V } else { 0 })
}

#[test]
fn eight_bit_shifts_and_rotates_match_the_manual_for_every_value() {
    type Model = fn(u64, u64) -> (u64, bool);
    let operations: [(&str, u8, Model); 5] = [
        ("LSRA", 0x44, |a, _| (a >> 1, a & 1 != 0)),
        ("RORA", 0x46, |a, c| ((a >> 1) | (c << 7), a & 1 != 0)),
        ("ASRA", 0x47, |a, _| ((a >> 1) | (a & 0x80), a & 1 != 0)),
        ("ASLA", 0x48, |a, _| ((a << 1) & 0xff, a & 0x80 != 0)),
        ("ROLA", 0x49, |a, c| (((a << 1) | c) & 0xff, a & 0x80 != 0)),
    ];
    for (name, opcode, model) in operations {
        let mut emu = machine("MC6800:BE:16:default", &[opcode]);
        for a in 0..256 {
            for carry in 0..2 {
                run(&mut emu, &[("A", a), ("CC", carry)]);
                let (result, out) = model(a, carry);
                assert_eq!(
                    (read(&mut emu, "A"), read(&mut emu, "CC")),
                    (result, shift_flags(result, 0x80, out)),
                    "{name} A={a:#x} C={carry}"
                );
            }
        }
    }
}

#[test]
fn sixteen_bit_shifts_and_multiply() {
    for language in [
        "MC6801:BE:16:default",
        "HD6301:BE:16:default",
        "MC68HC11:BE:16:default",
    ] {
        let mut lsrd = machine(language, &[0x04]);
        let mut asld = machine(language, &[0x05]);
        for d in [0, 1, 2, 0x4000, 0x7fff, 0x8000, 0x8002, 0xffff] {
            run(&mut lsrd, &[("D", d), ("CC", 0)]);
            assert_eq!(
                (read(&mut lsrd, "D"), read(&mut lsrd, "CC")),
                (d >> 1, shift_flags(d >> 1, 0x8000, d & 1 != 0)),
                "{language} LSRD {d:#x}"
            );
            run(&mut asld, &[("D", d), ("CC", 0)]);
            let result = (d << 1) & 0xffff;
            assert_eq!(
                (read(&mut asld, "D"), read(&mut asld, "CC")),
                (result, shift_flags(result, 0x8000, d & 0x8000 != 0)),
                "{language} ASLD {d:#x}"
            );
        }
        let mut mul = machine(language, &[0x3d]);
        for (a, b) in [(0xff, 0x01), (0x02, 0x40), (0xff, 0xff), (0x10, 0x10)] {
            run(&mut mul, &[("A", a), ("B", b), ("CC", 0)]);
            assert_eq!(read(&mut mul, "D"), a * b);
            assert_eq!(
                read(&mut mul, "CC"),
                (a * b) >> 7 & 1,
                "{language} MUL {a}*{b}"
            );
        }
    }
}

#[test]
fn test_daa_aba_and_condition_code_transfers() {
    let language = "MC6800:BE:16:default";
    // TSTA clears V and C.
    let mut tst = machine(language, &[0x4d]);
    run(&mut tst, &[("A", 0x80), ("CC", C | V)]);
    assert_eq!(read(&mut tst, "CC"), N);

    // DAA keeps a carry it was given.
    let mut daa = machine(language, &[0x19]);
    run(&mut daa, &[("A", 0x00), ("CC", C)]);
    assert_eq!((read(&mut daa, "A"), read(&mut daa, "CC") & C), (0x60, C));
    run(&mut daa, &[("A", 0x9a), ("CC", 0)]);
    assert_eq!((read(&mut daa, "A"), read(&mut daa, "CC") & C), (0x00, C));
    run(&mut daa, &[("A", 0x0a), ("CC", 0)]);
    assert_eq!((read(&mut daa, "A"), read(&mut daa, "CC") & C), (0x10, 0));

    // ABA sets the half carry.
    let mut aba = machine(language, &[0x1b]);
    run(&mut aba, &[("A", 0x0f), ("B", 0x01), ("CC", 0)]);
    assert_eq!((read(&mut aba, "A"), read(&mut aba, "CC")), (0x10, H));

    // TAP; TPA: six flags, bits 7 and 6 read as ones.
    let mut tap = machine(language, &[0x06, 0x07]);
    run(&mut tap, &[("A", 0xff), ("CC", 0)]);
    assert_eq!((read(&mut tap, "CC"), read(&mut tap, "A")), (0x3f, 0xff));
    run(&mut tap, &[("A", 0x00), ("CC", 0)]);
    assert_eq!(read(&mut tap, "A"), 0xc0);

    // The 68HC11 has S and X there: TAP may clear X and cannot set it.
    let mut hc11 = machine("MC68HC11:BE:16:default", &[0x06, 0x07]);
    run(&mut hc11, &[("A", 0xff), ("CC", 0)]);
    assert_eq!((read(&mut hc11, "CC"), read(&mut hc11, "A")), (0xbf, 0xbf));
    run(&mut hc11, &[("A", 0xff), ("CC", 0x40)]);
    assert_eq!(read(&mut hc11, "CC"), 0xff);
    run(&mut hc11, &[("A", 0x00), ("CC", 0x40)]);
    assert_eq!(read(&mut hc11, "CC"), 0x00);
}

#[test]
fn hc11_bit_branches_and_bit_updates() {
    let language = "MC68HC11:BE:16:default";
    // BRSET $80,#$03,+2: taken only when both bits are set. Fall-through runs LDAA #1.
    let mut brset = machine(language, &[0x12, 0x80, 0x03, 0x02, 0x86, 0x01]);
    brset.state.page_map.map_region(0, 0x1000, prot::RW, true);
    let ram = brset.state.ram_space();
    for (memory, taken) in [(0x00, false), (0x01, false), (0x03, true), (0xff, true)] {
        brset.state.write_space(ram, 0x80, &[memory]).unwrap();
        run(&mut brset, &[("A", 0), ("CC", 0)]);
        assert_eq!(
            read(&mut brset, "A"),
            u64::from(!taken),
            "BRSET {memory:#x}"
        );
    }

    // BSET/BCLR $80: N and Z from the result, V cleared, C kept.
    for (opcode, memory, mask, result) in [
        (0x14, 0x00u8, 0x80u8, 0x80u8),
        (0x14, 0x00, 0x00, 0x00),
        (0x15, 0x81, 0x80, 0x01),
        (0x15, 0xff, 0xff, 0x00),
    ] {
        let mut emu = machine(language, &[opcode, 0x80, mask]);
        emu.state.page_map.map_region(0, 0x1000, prot::RW, true);
        let ram = emu.state.ram_space();
        emu.state.write_space(ram, 0x80, &[memory]).unwrap();
        run(&mut emu, &[("CC", V | C)]);
        assert_eq!(emu.state.read_space(ram, 0x80, 1).unwrap(), [result]);
        assert_eq!(read(&mut emu, "CC"), nz(u64::from(result), 0x80) | C);
    }
}
