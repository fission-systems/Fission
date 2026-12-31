//! 8-bit microcontrollers: instruction semantics and reset state.
//!
//! Each test builds machine code, runs it as a flat image (as `sandbox
//! --language` does) and reads the results back from data memory. Expected
//! values are the architecture manuals' definitions; for STM8, HC08/HCS08 and
//! MCS-51 the same instruction forms were also run in uCsim 4.2.0 (`sstm8`,
//! `shc08`, `s51`), except HC `daa`, which shc08 does not execute. There is no
//! PDK oracle here: its expectations follow the Padauk instruction set's
//! word-addressed `call`/`ret`/`pcadd`.

use fission_emulator::MachineState;
use fission_emulator::arch::ArchInfo;
use fission_emulator::core::Emulator;
use fission_emulator::os::BareMetalEnv;
use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder, SectionInfo};
use fission_sleigh::runtime::RuntimeSleighFrontend;

/// Run `code`, loaded at `base`, for at most `max` instructions. The code ends
/// in a branch to itself, so the budget is all that stops it.
fn run(language: &str, base: u64, code: &[u8], max: u64) -> Emulator {
    let mut emu = load(language, base, code).with_max_inst(Some(max));
    emu.run().expect("run");
    emu
}

/// `code` as a flat image at `base`, before its first instruction.
fn load(language: &str, base: u64, code: &[u8]) -> Emulator {
    let binary = LoadedBinaryBuilder::new("raw.bin".into(), DataBuffer::Heap(code.to_vec()))
        .format("Raw Binary")
        .is_64bit(false)
        .image_base(base)
        .entry_point(base)
        .add_section(SectionInfo {
            name: ".text".into(),
            virtual_address: base,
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
    let sleigh = RuntimeSleighFrontend::new_for_load_spec(&load_spec).expect("frontend");
    let arch = ArchInfo::from_language_id(language, Some(&binary)).expect("ArchInfo");
    let mut state = MachineState::new();
    fission_emulator::loader::map_binary_to_state(&mut state, &binary).expect("map");
    Emulator::new(state, binary, sleigh, arch, Box::new(BareMetalEnv::new())).expect("emulator")
}

/// `len` bytes at `address` of the named address space.
fn read(emu: &Emulator, space: &str, address: u64, len: usize) -> Vec<u8> {
    let layout = &emu.state.spaces_layout;
    let id = layout
        .by_name
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(space))
        .map(|(_, &id)| id)
        .unwrap_or_else(|| panic!("no space {space}: {:?}", layout.by_name));
    emu.state
        .read_space_readonly(id, address, len)
        .expect("read")
}

fn word(value: u16) -> [u8; 2] {
    value.to_be_bytes()
}

// ── STM8 ────────────────────────────────────────────────────────────────────

const STM8: &str = "STM8:BE:16:default";
const STM8_BASE: u64 = 0x8000;
/// `jra .`
const STM8_STOP: [u8; 2] = [0x20, 0xFE];
/// V, H, N, Z, C of the STM8 condition code register.
const STM8_FLAGS: u8 = 0b1001_0111;

fn stm8_flags(v: bool, h: bool, n: bool, z: bool, c: bool) -> u8 {
    u8::from(v) << 7 | u8::from(h) << 4 | u8::from(n) << 2 | u8::from(z) << 1 | u8::from(c)
}

/// `ld longmem, a; push cc; pop a; ld longmem+1, a`
fn stm8_store_a_cc(code: &mut Vec<u8>, at: u16) {
    code.push(0xC7);
    code.extend(word(at));
    code.extend([0x8A, 0x84, 0xC7]);
    code.extend(word(at + 1));
}

#[test]
fn stm8_sbc_subtracts_the_incoming_carry() {
    let values = [0x00u8, 0x01, 0x10, 0x7F, 0x80, 0xFF];
    let mut code = Vec::new();
    let mut cases = Vec::new();
    for a in values {
        for m in values {
            for carry in [false, true] {
                // ld a,#a; scf|rcf; sbc a,#m
                code.extend([0xA6, a, if carry { 0x99 } else { 0x98 }, 0xA2, m]);
                stm8_store_a_cc(&mut code, 0x100 + 2 * cases.len() as u16);
                cases.push((a, m, carry));
            }
        }
    }
    code.extend(STM8_STOP);
    let emu = run(STM8, STM8_BASE, &code, 2000);
    let got = read(&emu, "RAM", 0x100, 2 * cases.len());
    for (i, (a, m, carry)) in cases.into_iter().enumerate() {
        let wide = i16::from(a as i8) - i16::from(m as i8) - i16::from(carry);
        let r = a.wrapping_sub(m).wrapping_sub(u8::from(carry));
        let borrow = u16::from(a) < u16::from(m) + u16::from(carry);
        // H is not affected; it is clear after reset.
        let flags = stm8_flags(
            !(-128..=127).contains(&wide),
            false,
            r & 0x80 != 0,
            r == 0,
            borrow,
        );
        assert_eq!(
            (got[2 * i], got[2 * i + 1] & STM8_FLAGS & !0x10),
            (r, flags),
            "sbc {a:#04x} - {m:#04x} - {carry}"
        );
    }
}

#[test]
fn stm8_subw_sets_h_from_the_borrow_into_the_high_byte() {
    let values = [
        0x0000u16, 0x0001, 0x0018, 0x00F0, 0x00FF, 0x0100, 0x1234, 0x7FFF, 0x8000, 0xFFFF,
    ];
    let mut code = Vec::new();
    let mut cases = Vec::new();
    for x in values {
        for m in values {
            let at = 0x100 + 3 * cases.len() as u16;
            code.push(0xAE); // ldw x,#x
            code.extend(word(x));
            code.push(0x1D); // subw x,#m
            code.extend(word(m));
            code.extend([0x8A, 0x84, 0xC7]); // push cc; pop a; ld at+2,a
            code.extend(word(at + 2));
            code.push(0xCF); // ldw at,x
            code.extend(word(at));
            cases.push((x, m));
        }
    }
    code.extend(STM8_STOP);
    let emu = run(STM8, STM8_BASE, &code, 2000);
    let got = read(&emu, "RAM", 0x100, 3 * cases.len());
    for (i, (x, m)) in cases.into_iter().enumerate() {
        let r = x.wrapping_sub(m);
        let flags = stm8_flags(
            (x as i16).checked_sub(m as i16).is_none(),
            x & 0xFF < m & 0xFF,
            r & 0x8000 != 0,
            r == 0,
            x < m,
        );
        assert_eq!(
            (&got[3 * i..3 * i + 2], got[3 * i + 2] & STM8_FLAGS),
            (&word(r)[..], flags),
            "subw {x:#06x} - {m:#06x}"
        );
    }
}

#[test]
fn stm8_jrh_and_jrnh_test_the_half_carry() {
    // (a, addend): neither flag, H alone, V alone, both.
    let cases = [(0x01u8, 0x01u8), (0x0F, 0x01), (0x70, 0x10), (0x7F, 0x01)];
    let mut code = Vec::new();
    for (i, (a, m)) in cases.into_iter().enumerate() {
        for (j, opcode) in [0x29u8, 0x28].into_iter().enumerate() {
            let at = 0x100 + 2 * i as u16 + j as u16;
            // ld a,#a; add a,#m; jrh|jrnh +5 (over the mov of 0); else mov at,#0
            code.extend([0xA6, a, 0xAB, m, 0x90, opcode, 0x06, 0x35, 0x00]);
            code.extend(word(at));
            code.extend([0x20, 0x04, 0x35, 0x01]); // jra +4; mov at,#1
            code.extend(word(at));
        }
    }
    code.extend(STM8_STOP);
    let emu = run(STM8, STM8_BASE, &code, 200);
    let got = read(&emu, "RAM", 0x100, 8);
    let expected: Vec<u8> = cases
        .iter()
        .flat_map(|&(a, m)| {
            let half = (a & 0x0F) + (m & 0x0F) > 0x0F;
            [u8::from(half), u8::from(!half)]
        })
        .collect();
    assert_eq!(got, expected);
}

/// Every indexed and indirect `jp`/`call` form reaches its effective address.
#[test]
fn stm8_indirect_jumps_and_calls_branch_to_the_effective_address() {
    // Each form as (bytes before the offset-or-pointer, set-up, operand).
    // `ldw x,#v` is AE, `ldw y,#v` is 90 AE.
    #[derive(Clone, Copy)]
    enum Form {
        /// (x), (y): the register holds the target.
        Register(&'static [u8], &'static [u8]),
        /// (off8,x), (off16,x), (off8,y): register = 2, offset = target - 2.
        Offset8(&'static [u8], &'static [u8]),
        Offset16(&'static [u8], &'static [u8]),
        /// [ptr8], [ptr16]: the pointer holds the target.
        Pointer(&'static [u8], usize),
        /// ([ptr8],x) ...: pointer = target - 2, register = 2.
        PointerIndexed(&'static [u8], &'static [u8], usize),
    }
    const X: &[u8] = &[0xAE];
    const Y: &[u8] = &[0x90, 0xAE];
    // `jp` opcodes; the matching `call` is the opcode + 1.
    let forms: [(Form, u8); 10] = [
        (Form::Register(&[], X), 0xFC),
        (Form::Register(&[0x90], Y), 0xFC),
        (Form::Offset8(&[], X), 0xEC),
        (Form::Offset16(&[], X), 0xDC),
        (Form::Offset8(&[0x90], Y), 0xEC),
        (Form::Pointer(&[0x92], 1), 0xCC),
        (Form::Pointer(&[0x72], 2), 0xCC),
        (Form::PointerIndexed(&[0x92], X, 1), 0xDC),
        (Form::PointerIndexed(&[0x72], X, 2), 0xDC),
        (Form::PointerIndexed(&[0x91], Y, 1), 0xDC),
    ];
    for is_call in [false, true] {
        for (index, &(form, jp)) in forms.iter().enumerate() {
            let opcode = jp + u8::from(is_call);
            let emit = |target: u16| {
                let mut code = Vec::new();
                match form {
                    Form::Register(prefix, load) => {
                        code.extend(load);
                        code.extend(word(target));
                        code.extend(prefix);
                        code.push(opcode);
                    }
                    Form::Offset8(prefix, load) => {
                        // register = target - 2, offset 2
                        code.extend(load);
                        code.extend(word(target - 2));
                        code.extend(prefix);
                        code.extend([opcode, 2]);
                    }
                    Form::Offset16(prefix, load) => {
                        code.extend(load);
                        code.extend(word(2));
                        code.extend(prefix);
                        code.push(opcode);
                        code.extend(word(target - 2));
                    }
                    Form::Pointer(prefix, width) => {
                        // ldw x,#target; ldw ptr,x
                        code.push(0xAE);
                        code.extend(word(target));
                        code.extend([0xCF, 0x00, 0x20]);
                        code.extend(prefix);
                        code.push(opcode);
                        code.extend(&word(0x20)[2 - width..]);
                    }
                    Form::PointerIndexed(prefix, load, width) => {
                        code.push(0xAE);
                        code.extend(word(target - 2));
                        code.extend([0xCF, 0x00, 0x20]);
                        code.extend(load);
                        code.extend(word(2));
                        code.extend(prefix);
                        code.push(opcode);
                        code.extend(&word(0x20)[2 - width..]);
                    }
                }
                // Fall-through (a call returns here): mov 0x101,#1; jra .
                code.extend([0x35, 0x01, 0x01, 0x01]);
                code.extend(STM8_STOP);
                code
            };
            let target = STM8_BASE as u16 + emit(0x8000).len() as u16;
            let mut code = emit(target);
            code.extend([0x35, 0x5A, 0x01, 0x00]); // mov 0x100,#0x5a
            if is_call {
                code.push(0x81); // ret
            } else {
                code.extend(STM8_STOP);
            }
            let emu = run(STM8, STM8_BASE, &code, 20);
            assert_eq!(
                read(&emu, "RAM", 0x100, 2),
                [0x5A, u8::from(is_call)],
                "form {index}, call {is_call}"
            );
        }
    }
}

/// A flat image gets the part's memory: compiled code writes peripherals and
/// reads addresses the image does not cover.
#[test]
fn stm8_flat_image_reads_and_writes_outside_the_image() {
    // ld a,#0x42; ld 0x5000,a; clr a; ld a,0x5000; bcp a,0xa601 (SDCC's skip
    // idiom); ld 0x0100,a; jra .
    let code = [
        0xA6, 0x42, 0xC7, 0x50, 0x00, 0x4F, 0xC6, 0x50, 0x00, 0xC5, 0xA6, 0x01, 0xC7, 0x01, 0x00,
        0x20, 0xFE,
    ];
    let emu = run(STM8, STM8_BASE, &code, 10);
    assert_eq!(read(&emu, "RAM", 0x100, 1), [0x42]);
}

// ── HC08 / HCS08 ────────────────────────────────────────────────────────────

const HC_BASE: u64 = 0x8000;
/// `bra .`
const HC_STOP: [u8; 2] = [0x20, 0xFE];
const HC_LANGUAGES: [&str; 2] = ["HCS08:BE:16:default", "HC08:BE:16:default"];

/// `lda #ccr; tap`
fn hc_set_ccr(code: &mut Vec<u8>, ccr: u8) {
    code.extend([0xA6, ccr, 0x84]);
}

/// `sta at; tpa; sta at+1`
fn hc_store_a_ccr(code: &mut Vec<u8>, at: u16) {
    code.push(0xC7);
    code.extend(word(at));
    code.extend([0x85, 0xC7]);
    code.extend(word(at + 1));
}

#[test]
fn hc_bge_branches_when_n_equals_v_and_tpa_reads_bits_6_and_5_as_ones() {
    for language in HC_LANGUAGES {
        let ccrs = [0x00u8, 0x04, 0x80, 0x84];
        let mut code = Vec::new();
        for (i, ccr) in ccrs.into_iter().enumerate() {
            let at = 0x100 + 2 * i as u16;
            hc_set_ccr(&mut code, ccr);
            code.extend([0x85, 0xC7]); // tpa; sta at
            code.extend(word(at));
            hc_set_ccr(&mut code, ccr);
            // bge +7; lda #0; sta at+1; bra +5; lda #1; sta at+1
            code.extend([0x90, 0x07, 0xA6, 0x00, 0xC7]);
            code.extend(word(at + 1));
            code.extend([0x20, 0x05, 0xA6, 0x01, 0xC7]);
            code.extend(word(at + 1));
        }
        code.extend(HC_STOP);
        let emu = run(language, HC_BASE, &code, 200);
        let expected: Vec<u8> = ccrs
            .iter()
            .flat_map(|&ccr| {
                let n = ccr & 0x04 != 0;
                let v = ccr & 0x80 != 0;
                [ccr | 0x60, u8::from(n == v)]
            })
            .collect();
        assert_eq!(read(&emu, "RAM", 0x100, 8), expected, "{language}");
    }
}

#[test]
fn hc_cphx_direct_compares_with_the_word_at_the_address() {
    let values = [0x0000u16, 0x0001, 0x1234, 0x7FFF, 0x8000, 0xFFFF];
    for language in HC_LANGUAGES {
        let mut code = Vec::new();
        let mut cases = Vec::new();
        for hx in values {
            for m in values {
                // ldhx #m; sthx *0x80; ldhx #hx; cphx *0x80; tpa; sta at
                code.push(0x45);
                code.extend(word(m));
                code.extend([0x35, 0x80, 0x45]);
                code.extend(word(hx));
                code.extend([0x75, 0x80, 0x85, 0xC7]);
                code.extend(word(0x100 + cases.len() as u16));
                cases.push((hx, m));
            }
        }
        code.extend(HC_STOP);
        let emu = run(language, HC_BASE, &code, 2000);
        let got = read(&emu, "RAM", 0x100, cases.len());
        for (i, (hx, m)) in cases.into_iter().enumerate() {
            let r = hx.wrapping_sub(m);
            let v = (hx as i16).checked_sub(m as i16).is_none();
            let expected = u8::from(v) << 7
                | u8::from(r & 0x8000 != 0) << 2
                | u8::from(r == 0) << 1
                | u8::from(hx < m);
            assert_eq!(
                got[i] & 0x87,
                expected,
                "{language}: cphx {hx:#06x}, {m:#06x}"
            );
        }
    }
}

#[test]
fn hc_daa_adjusts_every_accumulator_value() {
    for language in HC_LANGUAGES {
        for (h, c) in [(false, false), (false, true), (true, false), (true, true)] {
            let ccr = u8::from(h) << 4 | u8::from(c);
            let mut code = Vec::new();
            for a in 0..=255u8 {
                hc_set_ccr(&mut code, ccr);
                code.extend([0xA6, a, 0x72]); // lda #a; daa
                hc_store_a_ccr(&mut code, 0x100 + 2 * u16::from(a));
            }
            code.extend(HC_STOP);
            let emu = run(language, HC_BASE, &code, 4000);
            let got = read(&emu, "RAM", 0x100, 512);
            for a in 0..=255u8 {
                let mut r = a;
                if h || a & 0x0F > 9 {
                    r = r.wrapping_add(0x06);
                }
                let carry = c || a > 0x99;
                if carry {
                    r = r.wrapping_add(0x60);
                }
                let i = 2 * usize::from(a);
                assert_eq!(
                    (got[i], got[i + 1] & 0x07),
                    (
                        r,
                        u8::from(r & 0x80 != 0) << 2 | u8::from(r == 0) << 1 | u8::from(carry)
                    ),
                    "{language}: daa {a:#04x} h={h} c={c}"
                );
            }
        }
    }
}

/// A flat HC08 image starts with SP = $00FF, has RAM under it, and takes its
/// entry from the reset vector when its own entry names nothing.
#[test]
fn hc_flat_image_has_reset_stack_ram_and_vector() {
    for language in ["HC05:BE:16:default", "HC08:BE:16:default"] {
        // jsr 0x8007; bra . ; (pad) ; lda #0x42; sta *0x80; rts
        let code = [
            0xCD, 0x80, 0x07, 0x20, 0xFE, 0x9D, 0x9D, 0xA6, 0x42, 0xB7, 0x80, 0x81,
        ];
        let emu = run(language, HC_BASE, &code, 10);
        assert_eq!(read(&emu, "RAM", 0x80, 1), [0x42], "{language}");
        // The return address the `jsr` pushed, below $00FF.
        assert_eq!(read(&emu, "RAM", 0x00FE, 2), [0x80, 0x03], "{language}");
    }
}

// ── MCS-51 ──────────────────────────────────────────────────────────────────

/// The MCS-51 languages whose data lives in `INTMEM`.
const MCS51_LANGUAGES: [&str; 3] = [
    "8051:BE:16:default",
    "8051:BE:24:cip-51",
    "80390:BE:24:default",
];

/// `lcall target`; the flat 80390 takes and pushes a 24-bit address.
fn lcall(language: &str, target: u8) -> Vec<u8> {
    if language.starts_with("80390") {
        vec![0x12, 0x00, 0x00, target]
    } else {
        vec![0x12, 0x00, target]
    }
}

#[test]
fn mcs51_languages_start_with_sp_07_and_run() {
    for language in MCS51_LANGUAGES {
        // mov a,sp; mov 0x30,a; lcall f; sjmp .; f: mov 0x31,#0x42; ret
        let end = 4 + lcall(language, 0).len() as u8;
        let mut code = vec![0xE5, 0x81, 0xF5, 0x30];
        code.extend(lcall(language, end + 2));
        code.extend([0x80, 0xFE, 0x75, 0x31, 0x42, 0x22]);
        let emu = run(language, 0, &code, 12);
        assert_eq!(read(&emu, "INTMEM", 0x30, 2), [0x07, 0x42], "{language}");
        // The return address, above SP = 07H, low byte first.
        assert_eq!(read(&emu, "INTMEM", 0x08, 2), [end, 0x00], "{language}");
    }
}

#[test]
fn mcs51_direct_address_81_is_the_stack_pointer() {
    for language in MCS51_LANGUAGES {
        // mov sp,#0x40; lcall f; sjmp .; f: mov 0x30,sp; ret
        let end = 3 + lcall(language, 0).len() as u8;
        let mut code = vec![0x75, 0x81, 0x40];
        code.extend(lcall(language, end + 2));
        code.extend([0x80, 0xFE, 0x85, 0x81, 0x30, 0x22]);
        let width = lcall(language, 0).len() as u8 - 1;
        let emu = run(language, 0, &code, 8);
        assert_eq!(read(&emu, "INTMEM", 0x30, 1), [0x40 + width], "{language}");
        assert_eq!(read(&emu, "INTMEM", 0x41, 1), [end], "{language}");
    }
}

#[test]
fn mcs51_direct_addresses_0_to_7_are_the_registers() {
    // mov r4,#0x55; push 0x04; pop 0x30; mov 0x05,#0x66; mov a,r5; mov 0x31,a;
    // mov 0x32,0x04; sjmp .
    let code = [
        0x7C, 0x55, 0xC0, 0x04, 0xD0, 0x30, 0x75, 0x05, 0x66, 0xED, 0xF5, 0x31, 0x85, 0x04, 0x32,
        0x80, 0xFE,
    ];
    for language in MCS51_LANGUAGES {
        let emu = run(language, 0, &code, 9);
        assert_eq!(
            read(&emu, "INTMEM", 0x30, 3),
            [0x55, 0x66, 0x55],
            "{language}"
        );
    }
}

/// Internal RAM 00H-07H is R0-R7 whether an instruction names it directly or
/// points at it.
#[test]
fn mcs51_at_ri_below_8_reaches_the_registers() {
    // mov 0x02,#0x05; mov r0,#2; mov a,@r0; mov 0x30,a;
    // mov @r0,#0x66; mov a,0x02; mov 0x31,a; mov 0x32,r2;
    // mov r1,#3; mov r3,#0x0f; inc @r1; mov 0x33,r3;
    // mov r2,#0x77; xch a,@r0; mov 0x34,a; mov 0x35,r2;
    // mov sp,#4; mov r5,#0; push 0x30; mov 0x36,r5; sjmp .
    let code = [
        0x75, 0x02, 0x05, 0x78, 0x02, 0xE6, 0xF5, 0x30, 0x76, 0x66, 0xE5, 0x02, 0xF5, 0x31, 0x8A,
        0x32, 0x79, 0x03, 0x7B, 0x0F, 0x07, 0x8B, 0x33, 0x7A, 0x77, 0xC6, 0xF5, 0x34, 0x8A, 0x35,
        0x75, 0x81, 0x04, 0x7D, 0x00, 0xC0, 0x30, 0x8D, 0x36, 0x80, 0xFE,
    ];
    for language in MCS51_LANGUAGES {
        let emu = run(language, 0, &code, 21);
        assert_eq!(
            read(&emu, "INTMEM", 0x30, 7),
            // The last: a push with SP = 04H writes R5.
            [0x05, 0x66, 0x66, 0x10, 0x77, 0x66, 0x05],
            "{language}"
        );
        assert_eq!(read(&emu, "register", 2, 1), [0x66], "{language}");
        assert_eq!(read(&emu, "INTMEM", 2, 1), [0x66], "{language}");
    }
}

/// The port latches reset to FFH, so `movx @Ri` before any write of P2
/// addresses page FFH.
#[test]
fn mcs51_movx_at_ri_uses_page_ff_after_reset() {
    // mov r0,#0x34; mov a,#0x5a; movx @r0,a; mov dptr,#0xff34; clr a;
    // movx a,@dptr; mov 0x30,a; mov 0x31,0xa0; sjmp .
    let code = [
        0x78, 0x34, 0x74, 0x5A, 0xF2, 0x90, 0xFF, 0x34, 0xE4, 0xE0, 0xF5, 0x30, 0x85, 0xA0, 0x31,
        0x80, 0xFE,
    ];
    let emu = run("8051:BE:16:default", 0, &code, 12);
    assert_eq!(read(&emu, "INTMEM", 0x30, 2), [0x5A, 0xFF]);
}

#[test]
fn mcs51_movx_at_ri_uses_p2_as_the_page() {
    // mov P2,#0x12; mov r0,#0x34; mov a,#0x5a; movx @r0,a;
    // mov dptr,#0x1234; movx a,@dptr; mov 0x30,a;
    // mov dptr,#0x1235; mov a,#0xa5; movx @dptr,a; inc r0; movx a,@r0; mov 0x31,a; sjmp .
    let code = [
        0x75, 0xA0, 0x12, 0x78, 0x34, 0x74, 0x5A, 0xF2, 0x90, 0x12, 0x34, 0xE0, 0xF5, 0x30, 0x90,
        0x12, 0x35, 0x74, 0xA5, 0xF0, 0x08, 0xE2, 0xF5, 0x31, 0x80, 0xFE,
    ];
    let emu = run("8051:BE:16:default", 0, &code, 20);
    assert_eq!(read(&emu, "INTMEM", 0x30, 2), [0x5A, 0xA5]);
}

// ── Padauk PDK ──────────────────────────────────────────────────────────────

/// `ret`, `ret #k` and `pcadd` take word addresses.
#[test]
fn pdk_returns_and_pcadd_use_word_addresses() {
    // mov a,#0x40; mov sp,a; mov a,#1; call f; mov 0x10,a; call g;
    // mov 0x11,a; mov a,#2; pcadd a; goto bad; goto good;
    // bad: mov a,#0xbb; goto done; good: mov a,#0xaa; done: mov 0x12,a; goto .
    // f: add a,#0x10; ret          g: ret #0x5c
    let code = [
        0x40, 0x17, 0x82, 0x00, 0x01, 0x17, 0x10, 0x1C, 0xD0, 0x05, 0x12, 0x1C, 0xD1, 0x05, 0x02,
        0x17, 0x17, 0x00, 0x0B, 0x18, 0x0D, 0x18, 0xBB, 0x17, 0x0E, 0x18, 0xAA, 0x17, 0xD2, 0x05,
        0x0F, 0x18, 0x10, 0x10, 0x3A, 0x00, 0x5C, 0x01,
    ];
    let emu = run("pdk13:LE:16:default", 0, &code, 40);
    assert_eq!(read(&emu, "ram", 0x10, 3), [0x11, 0x5C, 0xAA]);
}

// ── Calls from outside the guest ───────────────────────────────────────────

/// The call pushes with a decrement after the store, so the return address is
/// one byte above the stack pointer: read at it, a procedure standing in for
/// the callee returned to an address made of one unrelated byte.
#[test]
fn a_simulated_return_takes_the_address_the_call_pushed() {
    // `call 0x8005`, a branch to itself at 0x8003, and one at 0x8005. The
    // opcodes are the same on both families.
    let code = [0xCD, 0x80, 0x05, 0x20, 0xFE, 0x20, 0xFE];
    for language in [STM8, "HC08:BE:16:default", "HCS08:BE:16:default"] {
        let mut emu = run(language, STM8_BASE, &code, 5);
        assert_eq!(emu.pc, 0x8005, "{language}: in the callee");
        let sp = emu.read_register_u64("SP").expect("SP");
        emu.simulate_return_for("").expect("return");
        assert_eq!(emu.pc, 0x8003, "{language}: back in the caller");
        assert_eq!(emu.read_register_u64("SP").expect("SP"), sp + 2);
    }
}

/// Arguments of these conventions do not take one pointer-sized slot each, so a
/// frame built that way gives the function values it was never passed.
#[test]
fn a_call_frame_is_refused_where_the_convention_is_not_modelled() {
    for language in [
        STM8,
        "HC08:BE:16:default",
        "8051:BE:16:default",
        "6502:LE:16:default",
        "HuC6280:LE:16:default",
        "pms152:LE:16:default",
    ] {
        let mut emu = load(language, STM8_BASE, &[0; 4]);
        let error = emu
            .set_call_frame(&[1, 2], 0)
            .expect_err("no frame can be built")
            .to_string();
        assert!(error.contains("not modelled"), "{language}: {error}");
    }
}
