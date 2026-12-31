//! FR-V condition-register logic and FT32 `bins`/`flip`, which were unanswered user operations.
//! The expected values are the truth tables and functions of the GNU sim (sim/frv/frv.c
//! `cr_logic`, sim/ft32/interp.c `bins`/`flip`).

use fission_emulator::core::{Emulator, RunOutcome};
use fission_emulator::pcode::page_map::prot;

use crate::raw_image::raw_emulator;

const CODE: u64 = 0x1000;
const EXIT: u64 = 0x2000;

fn run(emu: &mut Emulator) {
    emu.pc = CODE;
    let outcome = emu.run_until_pc(EXIT).expect("run");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
}

/// U is an undefined result; F and T are the CC encodings 2 and 3.
const U: u64 = 0;
const F: u64 = 2;
const T: u64 = 3;

#[test]
fn frv_condition_register_logic_follows_its_three_valued_tables() {
    // Rows are CRi = undefined (0 or 1), false, true; columns CRj likewise.
    let tables: [(&str, u32, [[u64; 3]; 3]); 9] = [
        ("andcr", 0x40, [[U, U, U], [U, U, U], [U, F, T]]),
        ("orcr", 0x48, [[U, F, T], [F, F, T], [T, T, T]]),
        ("xorcr", 0x50, [[U, U, U], [U, F, T], [T, T, F]]),
        ("nandcr", 0x60, [[U, U, U], [U, U, U], [U, T, F]]),
        ("norcr", 0x68, [[U, T, F], [T, T, F], [F, F, F]]),
        ("andncr", 0x80, [[U, U, U], [U, F, T], [U, U, U]]),
        ("orncr", 0x88, [[U, F, T], [T, T, T], [F, F, T]]),
        ("nandncr", 0xa0, [[U, U, U], [U, T, F], [U, U, U]]),
        ("norncr", 0xa8, [[U, T, F], [F, F, F], [T, T, F]]),
    ];
    for (name, opcode, table) in tables {
        // <op> cc1,cc2,cc3 ; setlos EXIT,gr10 ; jmpl @(gr10,gr0)
        let words: [u32; 3] = [
            (1 << 31) | (3 << 25) | (0x50 << 15) | (1 << 12) | (opcode << 3) | 2,
            (1 << 31) | (10 << 25) | (0xfc << 16) | EXIT as u32,
            (1 << 31) | (0x0c << 18) | (10 << 12),
        ];
        let code: Vec<u8> = words.iter().flat_map(|w| w.to_be_bytes()).collect();
        let mut emu = raw_emulator(&code, "FRV:BE:32:default", CODE);
        emu.state.page_map.map_region(EXIT, 0x1000, prot::RX, true);
        for i in 0..4u64 {
            for j in 0..4u64 {
                emu.write_register_u64("cc1", i).unwrap();
                emu.write_register_u64("cc2", j).unwrap();
                emu.write_register_u64("cc3", 1).unwrap();
                run(&mut emu);
                let row = |v: u64| v.saturating_sub(1) as usize;
                assert_eq!(
                    emu.read_register_u64("cc3").unwrap(),
                    table[row(i)][row(j)],
                    "{name} {i} {j}"
                );
            }
        }
    }
}

/// `movgs` of CCR and CCCR sets the condition-code registers they are the packed view of, and
/// `movsg` reads them back (GNU sim `spr_ccr` and `spr_cccr` handlers).
#[test]
fn frv_ccr_and_cccr_are_the_condition_registers() {
    let ccr = [
        "icc3", "icc2", "icc1", "icc0", "fcc3", "fcc2", "fcc1", "fcc0",
    ];
    let cccr = ["cc7", "cc6", "cc5", "cc4", "cc3", "cc2", "cc1", "cc0"];
    // Neighbouring fields differ, so a swapped or shifted one shows.
    let cases = [
        (0u32, 4u32, ccr, 0x1b2d_4e8fu64),
        (7, 2, cccr, 0b01_10_11_00_10_01_00_11),
    ];
    for (low, width, fields, packed) in cases {
        // movgs gr8,<spr> ; movsg <spr>,gr9 ; setlos EXIT,gr10 ; jmpl @(gr10,gr0)
        let words: [u32; 4] = [
            (1 << 31) | (4 << 25) | (3 << 18) | (low << 12) | (6 << 6) | 8,
            (1 << 31) | (4 << 25) | (3 << 18) | (low << 12) | (7 << 6) | 9,
            (1 << 31) | (10 << 25) | (0xfc << 16) | EXIT as u32,
            (1 << 31) | (0x0c << 18) | (10 << 12),
        ];
        let code: Vec<u8> = words.iter().flat_map(|w| w.to_be_bytes()).collect();
        let mut emu = raw_emulator(&code, "FRV:BE:32:default", CODE);
        emu.state.page_map.map_region(EXIT, 0x1000, prot::RX, true);
        emu.write_register_u64("gr8", packed).unwrap();
        run(&mut emu);
        for (field, shift) in fields
            .into_iter()
            .rev()
            .zip((0u32..).step_by(width as usize))
        {
            let expected = (packed >> shift) & ((1 << width) - 1);
            assert_eq!(emu.read_register_u64(field).unwrap(), expected, "{field}");
        }
        assert_eq!(emu.read_register_u64("gr9").unwrap(), packed, "spr {low}");
    }
}

fn bins(d: u32, operand: u32) -> u32 {
    let width = match (operand >> 5) & 0xf {
        0 => 16,
        w => w,
    };
    let position = operand & 31;
    let mask = ((1u32 << width) - 1) << position;
    (d & !mask) | (((operand >> 10) << position) & mask)
}

fn flip(mut x: u32, operand: u32) -> u32 {
    for (i, low) in [
        0x5555_5555u32,
        0x3333_3333,
        0x0f0f_0f0f,
        0x00ff_00ff,
        0x0000_ffff,
    ]
    .into_iter()
    .enumerate()
    {
        if operand & (1 << i) != 0 {
            let shift = 1 << i;
            x = ((x & low) << shift) | ((x >> shift) & low);
        }
    }
    x
}

#[test]
fn ft32_bins_and_flip_match_the_sim() {
    for (al, model) in [(0xbu32, bins as fn(u32, u32) -> u32), (0xe, flip)] {
        // <op>.l r0,r1,r2 ; jmp EXIT
        let words: [u32; 2] = [
            (0x08 << 27) | (2 << 25) | (1 << 15) | (2 << 4) | al,
            (3 << 20) | (EXIT as u32 >> 2),
        ];
        let code: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        let mut emu = raw_emulator(&code, "ft32:LE:32:default", CODE);
        emu.state.page_map.map_region(EXIT, 0x1000, prot::RX, true);
        let values = [0u32, 1, 0x8000_0001, 0x1234_5678, 0xdead_beef, u32::MAX];
        let operands = [
            0u32,
            1,
            2,
            4,
            8,
            16,
            31,
            0x1f,
            0x25,
            0x1e5,
            0x3f0,
            0x0012_3489,
            0xffff_fc7c,
            u32::MAX,
        ];
        for value in values {
            for operand in operands {
                emu.write_register_u64("r1", u64::from(value)).unwrap();
                emu.write_register_u64("r2", u64::from(operand)).unwrap();
                run(&mut emu);
                assert_eq!(
                    emu.read_register_u64("r0").unwrap(),
                    u64::from(model(value, operand)),
                    "al={al:#x} {value:#x} {operand:#x}"
                );
            }
        }
    }
}
