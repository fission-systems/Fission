//! MOS 6502 family semantics, run as machine code. Expected values are those of
//! the sim65 simulator (6502 and 65C02) and of the WDC and Hudson manuals.

use fission_emulator::pcode::page_map::prot;
use fission_emulator::{ArchInfo, Emulator, MachineState, os::linux::LinuxEnv};
use fission_sleigh::runtime::RuntimeSleighFrontend;

const ENTRY: u64 = 0x0400;

/// A 64 KiB RAM image with `code` at [`ENTRY`] and each `(address, bytes)` of
/// `data` written over it.
fn machine(language: &str, code: &[u8], data: &[(u64, &[u8])]) -> Emulator {
    let binary = fission_loader::loader::LoadedBinaryBuilder::new(
        "raw.bin".into(),
        fission_loader::loader::DataBuffer::Heap(code.to_vec()),
    )
    .format("raw")
    .is_64bit(false)
    .image_base(ENTRY)
    .entry_point(ENTRY)
    .add_section(fission_loader::loader::SectionInfo {
        name: ".text".into(),
        virtual_address: ENTRY,
        virtual_size: code.len() as u64,
        file_offset: 0,
        file_size: code.len() as u64,
        is_executable: true,
        is_readable: true,
        is_writable: false,
    })
    .arch_spec(language)
    .build()
    .expect("raw binary");
    let load_spec = binary.load_spec().expect("load spec").clone();
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
        .expect("frontends")
        .into_iter()
        .next()
        .expect("frontend");
    let arch = ArchInfo::from_language_id(language, Some(&binary)).expect("ArchInfo");
    let mut emu = Emulator::new(
        MachineState::new(),
        binary,
        sleigh,
        arch,
        Box::new(LinuxEnv::new()),
    )
    .expect("emulator")
    .with_max_inst(Some(256));
    let ram = emu.state.ram_space();
    emu.state.page_map.map_region(0, 0x2_0000, prot::RWX, true);
    emu.state.write_space(ram, ENTRY, code).expect("code");
    for (address, bytes) in data {
        emu.state.write_space(ram, *address, bytes).expect("data");
    }
    emu.pc = ENTRY;
    emu
}

/// Run `code` to its end. A `JMP` to the next address follows it: the run
/// loop sees the program counter at block ends only.
fn run(language: &str, code: &[u8], data: &[(u64, &[u8])]) -> Emulator {
    let mut emu = machine(language, code, data);
    finish(&mut emu, code.len()).unwrap_or_else(|error| panic!("{language}: {error:#}"));
    emu
}

fn finish(emu: &mut Emulator, len: usize) -> anyhow::Result<()> {
    let end = ENTRY + len as u64;
    let exit = end + 3;
    let ram = emu.state.ram_space();
    let [low, high] = (exit as u16).to_le_bytes();
    emu.state.write_space(ram, end, &[0x4c, low, high])?;
    emu.run_until_pc(exit)?;
    anyhow::ensure!(emu.pc == exit, "stopped at {:#x}", emu.pc);
    Ok(())
}

fn reg(emu: &mut Emulator, name: &str) -> u64 {
    emu.read_register_u64(name).expect(name)
}

fn bytes(emu: &mut Emulator, address: u64, len: usize) -> Vec<u8> {
    let ram = emu.state.ram_space();
    emu.state.read_space(ram, address, len).expect("read")
}

const NMOS: &str = "6502:LE:16:default";
const CMOS: &str = "65C02:LE:16:default";

#[test]
fn adc_adds_the_carry_into_the_carry_and_sets_signed_overflow() {
    // CLC; LDA #$FF; ADC #$01; STA $10; LDA #$FF; ADC #$00; STA $11;
    // LDA #$FF; ADC #$00; STA $12; LDA #$00; ADC #$00; STA $13
    let code = [
        0x18, 0xa9, 0xff, 0x69, 0x01, 0x85, 0x10, 0xa9, 0xff, 0x69, 0x00, 0x85, 0x11, 0xa9, 0xff,
        0x69, 0x00, 0x85, 0x12, 0xa9, 0x00, 0x69, 0x00, 0x85, 0x13,
    ];
    // CLC; LDA #$7F; ADC #$01
    let overflow = [0x18, 0xa9, 0x7f, 0x69, 0x01];
    for language in [NMOS, CMOS] {
        let mut emu = run(language, &code, &[]);
        assert_eq!(bytes(&mut emu, 0x10, 4), [0, 0, 0, 1], "{language}");
        let mut emu = run(language, &overflow, &[]);
        assert_eq!((reg(&mut emu, "V"), reg(&mut emu, "C")), (1, 0));
    }
    // 65C02 ADC ($20) with a carry in: $FF + $00 + 1.
    let mut emu = run(
        CMOS,
        &[0x38, 0xa9, 0xff, 0x72, 0x20],
        &[(0x20, &[0x00, 0x03]), (0x300, &[0x00])],
    );
    assert_eq!((reg(&mut emu, "A"), reg(&mut emu, "C")), (0, 1));
}

#[test]
fn sbc_leaves_carry_clear_on_borrow() {
    // SEC; LDA #$00; SBC #$01; STA $10; LDA #$00; SBC #$00; STA $11;
    // LDA #$01; SBC #$00; STA $12
    let code = [
        0x38, 0xa9, 0x00, 0xe9, 0x01, 0x85, 0x10, 0xa9, 0x00, 0xe9, 0x00, 0x85, 0x11, 0xa9, 0x01,
        0xe9, 0x00, 0x85, 0x12,
    ];
    for language in [NMOS, CMOS] {
        let mut emu = run(language, &code, &[]);
        assert_eq!(bytes(&mut emu, 0x10, 3), [0xff, 0xff, 0x00], "{language}");
        assert_eq!(reg(&mut emu, "C"), 1);
    }
}

#[test]
fn decimal_mode_adds_and_subtracts_bcd() {
    // SED; CLC; LDA #$19; ADC #$28; STA $10; SEC; SBC #$28; STA $11;
    // CLC; LDA #$99; ADC #$01
    let code = [
        0xf8, 0x18, 0xa9, 0x19, 0x69, 0x28, 0x85, 0x10, 0x38, 0xe9, 0x28, 0x85, 0x11, 0x18, 0xa9,
        0x99, 0x69, 0x01,
    ];
    for language in [NMOS, CMOS, "HuC6280:LE:16:default"] {
        // The HuC6280 zero page is logical page $20.
        let zero_page = if language.starts_with("HuC") {
            0x2000
        } else {
            0
        };
        let mut emu = run(language, &code, &[]);
        assert_eq!(
            bytes(&mut emu, zero_page + 0x10, 2),
            [0x47, 0x19],
            "{language}"
        );
        assert_eq!(
            (reg(&mut emu, "A"), reg(&mut emu, "C")),
            (0, 1),
            "{language}"
        );
        // NMOS takes Z from the binary sum ($9A); the CMOS parts from the result.
        let z = u64::from(language != NMOS);
        assert_eq!(reg(&mut emu, "Z"), z, "{language}");
    }
}

#[test]
fn the_stack_pointer_starts_in_page_one() {
    for language in [NMOS, CMOS] {
        let mut emu = machine(language, &[0xea], &[]);
        assert_eq!(reg(&mut emu, "SP"), 0x01ff, "{language}");
    }
}

#[test]
fn jsr_pushes_the_address_of_its_last_byte() {
    // JSR $0410; JMP $0420. At $0410: PLA; TAX; PLA; TAY; PHA; TXA; PHA; RTS
    let mut code = vec![0x20, 0x10, 0x04, 0x4c, 0x20, 0x04];
    code.resize(0x10, 0xea);
    code.extend([0x68, 0xaa, 0x68, 0xa8, 0x48, 0x8a, 0x48, 0x60]);
    code.resize(0x20, 0xea);
    for language in [NMOS, CMOS] {
        let mut emu = run(language, &code, &[]);
        assert_eq!((reg(&mut emu, "X"), reg(&mut emu, "Y")), (0x02, 0x04));
        assert_eq!(reg(&mut emu, "SP"), 0x01ff, "the stack is page 1");
    }
    // The RTS dispatch: push the target minus one, then RTS.
    // LDA #$04; PHA; LDA #$0F; PHA; RTS. At $0410: LDA #$11
    let mut trick = vec![0xa9, 0x04, 0x48, 0xa9, 0x0f, 0x48, 0x60];
    trick.resize(0x10, 0x00);
    trick.extend([0xa9, 0x11]);
    let mut emu = run(NMOS, &trick, &[]);
    assert_eq!(reg(&mut emu, "A"), 0x11);
}

#[test]
fn php_and_brk_push_the_b_bit() {
    // PHP; PLA
    for language in [NMOS, CMOS] {
        let mut emu = run(language, &[0x08, 0x68], &[]);
        assert_eq!(reg(&mut emu, "A"), 0x30, "{language}");
    }
    let mut emu = run("HuC6280:LE:16:default", &[0x08, 0x68], &[]);
    assert_eq!(reg(&mut emu, "A") & 0x10, 0x10);
    // BRK through the vector at $FFFE to $0410: it skips a signature byte.
    let mut code = vec![0x00, 0xea];
    code.resize(0x10, 0xea);
    let mut emu = machine(NMOS, &code, &[(0xfffe, &[0x10, 0x04])]);
    emu.run_until_pc(0x0410).expect("BRK");
    let pushed = bytes(&mut emu, 0x01fd, 3);
    assert_eq!((pushed[0] & 0x10, &pushed[1..]), (0x10, &[0x02, 0x04][..]));
}

#[test]
fn tsb_trb_and_immediate_bit_set_only_z_from_the_and() {
    // LDA #$81; TSB $10
    let mut emu = run(CMOS, &[0xa9, 0x81, 0x04, 0x10], &[(0x10, &[0x0a])]);
    assert_eq!(
        (reg(&mut emu, "Z"), bytes(&mut emu, 0x10, 1)),
        (1, vec![0x8b])
    );
    // LDA #$81; TRB $10
    let mut emu = run(CMOS, &[0xa9, 0x81, 0x14, 0x10], &[(0x10, &[0x81])]);
    assert_eq!(
        (reg(&mut emu, "Z"), bytes(&mut emu, 0x10, 1)),
        (0, vec![0x00])
    );
    // LDA #$01; BIT #$C0 leaves N and V alone.
    let mut emu = run(CMOS, &[0xa9, 0x01, 0x89, 0xc0], &[]);
    let flags = (reg(&mut emu, "N"), reg(&mut emu, "V"), reg(&mut emu, "Z"));
    assert_eq!(flags, (0, 0, 1));
}

#[test]
fn zero_page_pointers_and_nmos_indirect_jumps_wrap_in_their_page() {
    let pointer: [(u64, &[u8]); 4] = [
        (0x00ff, &[0x00]),
        (0x0000, &[0x03]),
        (0x0100, &[0x05]),
        (0x0300, &[0x11]),
    ];
    let wrong: (u64, &[u8]) = (0x0500, &[0x22]);
    let data = [pointer[0], pointer[1], pointer[2], pointer[3], wrong];
    // LDY #$00; LDA ($FF),Y
    let indirect_y = [0xa0, 0x00, 0xb1, 0xff];
    // LDX #$01; LDA ($FE,X)
    let indirect_x = [0xa2, 0x01, 0xa1, 0xfe];
    for language in [NMOS, CMOS] {
        for code in [indirect_y, indirect_x] {
            let mut emu = run(language, &code, &data);
            assert_eq!(reg(&mut emu, "A"), 0x11, "{language} {code:02x?}");
        }
    }
    // 65C02 LDA ($FF).
    let mut emu = run(CMOS, &[0xb2, 0xff], &data);
    assert_eq!(reg(&mut emu, "A"), 0x11);

    // JMP ($02FF): NMOS reads the high byte from $0200, the 65C02 from $0300.
    let data: [(u64, &[u8]); 2] = [(0x02ff, &[0x10, 0x06]), (0x0200, &[0x05])];
    for (language, target) in [(NMOS, 0x0510), (CMOS, 0x0610)] {
        let mut emu = machine(language, &[0x6c, 0xff, 0x02], &data);
        emu.run_until_pc(target).expect("JMP indirect");
        assert_eq!(emu.pc, target, "{language}");
    }
}

const WDC: &str = "65816:LE:16:default";

#[test]
fn w65816_compare_sets_carry_without_sign() {
    // Native 16-bit (the default context): LDX #$285D; CPX #$FF00
    let mut emu = run(WDC, &[0xa2, 0x5d, 0x28, 0xe0, 0x00, 0xff], &[]);
    assert_eq!(reg(&mut emu, "CF"), 0);
    // LDY #$FF00; CPY #$285D
    let mut emu = run(WDC, &[0xa0, 0x00, 0xff, 0xc0, 0x5d, 0x28], &[]);
    assert_eq!(reg(&mut emu, "CF"), 1);
    // LDA #$0010; CMP #$8000
    let mut emu = run(WDC, &[0xa9, 0x10, 0x00, 0xc9, 0x00, 0x80], &[]);
    assert_eq!(reg(&mut emu, "CF"), 0);
    // SEP #$30; LDA #$10; CMP #$80; then LDX #$80; CPX #$10
    let mut emu = run(WDC, &[0xe2, 0x30, 0xa9, 0x10, 0xc9, 0x80], &[]);
    assert_eq!(reg(&mut emu, "CF"), 0);
    let mut emu = run(WDC, &[0xe2, 0x30, 0xa2, 0x80, 0xe0, 0x10], &[]);
    assert_eq!(reg(&mut emu, "CF"), 1);
    let mut emu = run(WDC, &[0xe2, 0x30, 0xa0, 0x10, 0xc0, 0x80], &[]);
    assert_eq!(reg(&mut emu, "CF"), 0);
}

#[test]
fn w65816_xba_swaps_the_accumulator_bytes() {
    // LDA #$2AE4; XBA
    let mut emu = run(WDC, &[0xa9, 0xe4, 0x2a, 0xeb], &[]);
    assert_eq!(reg(&mut emu, "C"), 0xe42a);
    assert_eq!((reg(&mut emu, "NF"), reg(&mut emu, "ZF")), (0, 0));
}

#[test]
fn w65816_jumps_and_calls_reach_their_targets() {
    // JMP / JML / JMP ($0200) / JML [$0200] to $0500.
    let data: [(u64, &[u8]); 1] = [(0x0200, &[0x00, 0x05, 0x00])];
    for code in [
        &[0x4c, 0x00, 0x05][..],
        &[0x5c, 0x00, 0x05, 0x00],
        &[0x6c, 0x00, 0x02],
        &[0xdc, 0x00, 0x02],
    ] {
        let mut emu = machine(WDC, code, &data);
        emu.run_until_pc(0x0500).expect("jump");
        assert_eq!(emu.pc, 0x0500, "{code:02x?}");
    }
    // JSR $0410 / JSR ($0200,X) / JSL $000410, each returning with RTS or RTL.
    let data: [(u64, &[u8]); 1] = [(0x0200, &[0x10, 0x04])];
    for (call, ret) in [
        (&[0x20, 0x10, 0x04][..], 0x60),
        (&[0xfc, 0x00, 0x02], 0x60),
        (&[0x22, 0x10, 0x04, 0x00], 0x6b),
    ] {
        // LDX #$0000; <call>; BRA past. At $0410: LDA #$1234; RTS/RTL
        let mut code = vec![0xa2, 0x00, 0x00];
        code.extend(call);
        code.extend([0x80, (0x20 - code.len() - 2) as u8]);
        code.resize(0x10, 0xea);
        code.extend([0xa9, 0x34, 0x12, ret]);
        code.resize(0x20, 0xea);
        let mut emu = machine(WDC, &code, &data);
        emu.write_register_u64("SP", 0x01ff).expect("SP");
        emu.run_until_pc(0x0420).expect("call");
        assert_eq!(emu.pc, 0x0420, "{call:02x?}");
        assert_eq!(reg(&mut emu, "C"), 0x1234, "{call:02x?}");
    }
    // In bank 1 a jump and a return stay in bank 1.
    let code = [0x22, 0x00, 0x00, 0x01];
    let data: [(u64, &[u8]); 2] = [
        // JSR $0010; JML $000404. At $010010: LDA #$4321; RTS
        (0x1_0000, &[0x20, 0x10, 0x00, 0x5c, 0x04, 0x04, 0x00]),
        (0x1_0010, &[0xa9, 0x21, 0x43, 0x60]),
    ];
    let mut emu = machine(WDC, &code, &data);
    emu.write_register_u64("SP", 0x01ff).expect("SP");
    emu.run_until_pc(0x0404).expect("bank 1");
    assert_eq!((emu.pc, reg(&mut emu, "C")), (0x0404, 0x4321));
}

#[test]
fn w65816_native_interrupts_push_the_bank_of_the_instruction() {
    // JSL $010000. There: BRK/COP #$00, then JML $000404. The handler is an RTI.
    let code = [0x22, 0x00, 0x00, 0x01];
    for (opcode, vector) in [(0x00, 0xffe6), (0x02, 0xffe4)] {
        let bank1 = [opcode, 0x00, 0x5c, 0x04, 0x04, 0x00];
        let data: [(u64, &[u8]); 3] = [
            (0x1_0000, &bank1),
            (vector, &[0x00, 0x06]),
            (0x0600, &[0x40]),
        ];
        let mut emu = machine(WDC, &code, &data);
        emu.write_register_u64("SP", 0x01ff).expect("SP");
        emu.run_until_pc(0x0404).expect("return to bank 1");
        assert_eq!(emu.pc, 0x0404, "opcode {opcode:#04x}");
        // JSL left the SP at $01FC, where the interrupt pushed the bank.
        assert_eq!(bytes(&mut emu, 0x01fc, 1), [0x01], "opcode {opcode:#04x}");
    }
}

#[test]
fn w65816_php_pushes_m_and_x_as_decoded() {
    for (rep_sep, widths) in [
        (&[0xc2, 0x30][..], 0x00),
        (&[0xe2, 0x10], 0x10),
        (&[0xe2, 0x20], 0x20),
        (&[0xe2, 0x30], 0x30),
    ] {
        let mut code = rep_sep.to_vec();
        code.push(0x08); // PHP
        let mut emu = machine(WDC, &code, &[]);
        emu.write_register_u64("SP", 0x01ff).expect("SP");
        finish(&mut emu, code.len()).expect("PHP");
        assert_eq!(bytes(&mut emu, 0x01ff, 1)[0] & 0x30, widths, "{code:02x?}");
    }
}

#[test]
fn w65816_plp_runs_when_the_widths_are_unchanged_and_refuses_otherwise() {
    // SEP #$30; SEC; PHP; CLC; PLP
    let code = [0xe2, 0x30, 0x38, 0x08, 0x18, 0x28];
    let mut emu = machine(WDC, &code, &[]);
    emu.write_register_u64("SP", 0x01ff).expect("SP");
    finish(&mut emu, code.len()).expect("PLP");
    assert_eq!(reg(&mut emu, "CF"), 1);
    // PHP; SEP #$30; PLP would return to 16-bit registers, which the decoder
    // cannot follow.
    let code = [0x08, 0xe2, 0x30, 0x28];
    let mut emu = machine(WDC, &code, &[]);
    emu.write_register_u64("SP", 0x01ff).expect("SP");
    let error = finish(&mut emu, code.len()).expect_err("width change");
    assert!(
        format!("{error:#}").contains("unknown_native_status_pull"),
        "{error:#}"
    );
}

#[test]
fn huc6280_clock_and_video_instructions_run() {
    // CSH; CSL; ST0 #$01; ST1 #$02; ST2 #$03; LDA #$2A
    let code = [0xd4, 0x54, 0x03, 0x01, 0x13, 0x02, 0x23, 0x03, 0xa9, 0x2a];
    let mut emu = run("HuC6280:LE:16:default", &code, &[]);
    assert_eq!(reg(&mut emu, "A"), 0x2a);
}
