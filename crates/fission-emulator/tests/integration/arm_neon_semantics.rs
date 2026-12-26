//! A32 Advanced SIMD saturating shifts and VFP `vcvt.f16.{s32,u32}` against qemu-arm.
//!
//! `vqshl` (register and immediate forms), `vqshlu` and `vqrshl` lifted to the same opaque
//! user op as the non-saturating `vshl` or failed to decode, and `vcvt.f16.{s32,u32}`
//! converted only the low 16 bits of the integer. The expected values are qemu-arm 8.2's
//! (`fixtures/arm_neon_qemu_vectors.txt`).

use fission_emulator::arch::ArchInfo;

use crate::float_varnodes::{TEST_CODE, one_insn_machine};

const VECTORS: &str = include_str!("../../fixtures/arm_neon_qemu_vectors.txt");

struct Row {
    word: u32,
    asm: &'static str,
    a: [u64; 2],
    b: [u64; 2],
    d: [u64; 2],
}

fn rows() -> Vec<Row> {
    let mut asm = "";
    let mut rows = Vec::new();
    for line in VECTORS.lines() {
        if let Some(comment) = line.strip_prefix("# ") {
            asm = comment;
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() != 7 {
            continue;
        }
        let hex = |text: &str| u64::from_str_radix(text, 16).expect("hex");
        rows.push(Row {
            word: u32::from_str_radix(fields[0].trim_start_matches("0x"), 16).expect("word"),
            asm,
            a: [hex(fields[1]), hex(fields[2])],
            b: [hex(fields[3]), hex(fields[4])],
            d: [hex(fields[5]), hex(fields[6])],
        });
    }
    rows
}

/// Every row whose instruction `select` accepts, executed by Fission's emulator.
fn check(select: impl Fn(&str) -> bool) {
    let rows: Vec<Row> = rows().into_iter().filter(|r| select(r.asm)).collect();
    assert!(!rows.is_empty(), "no vectors selected");
    let mut failures = Vec::new();
    let mut emu = None;
    let mut word = 0;
    for row in &rows {
        if emu.is_none() || word != row.word {
            word = row.word;
            let mut machine = one_insn_machine(
                "ARM:LE:32:v8",
                ArchInfo::arm32(),
                word.to_le_bytes(),
                0xe320_f000u32.to_le_bytes(), // nop
            );
            machine.max_inst = None;
            emu = Some(machine);
        }
        let emu = emu.as_mut().expect("machine");
        let cvt = row.asm.starts_with("vcvt");
        for (reg, value) in [
            ("d0", 0),
            ("d1", 0),
            ("d2", row.a[0]),
            ("d3", row.a[1]),
            ("d4", row.b[0]),
            ("d5", row.b[1]),
        ] {
            emu.write_register_u64(reg, value).unwrap();
        }
        if cvt {
            emu.write_register_u64("s2", row.a[0]).unwrap();
        }
        emu.pc = TEST_CODE;
        if let Err(err) = emu.step_instruction() {
            failures.push(format!("{}: {err:#}", row.asm));
            continue;
        }
        let got = [
            emu.read_register_u64("d0").unwrap(),
            emu.read_register_u64("d1").unwrap(),
        ];
        // The VCVT forms leave their source in d1; only the result is compared.
        let matches = got[0] == row.d[0] && (cvt || got[1] == row.d[1]);
        if !matches {
            failures.push(format!(
                "{} a={:x?} b={:x?}: got {got:x?}, qemu {:x?}",
                row.asm, row.a, row.b, row.d
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} executions differ from qemu; first ones:\n{}",
        failures.len(),
        rows.len(),
        failures[..failures.len().min(8)].join("\n")
    );
}

#[test]
fn saturating_shifts_by_register_match_qemu() {
    check(|asm| !asm.contains('#') && asm.starts_with("vqshl."));
}

#[test]
fn saturating_rounding_shifts_by_register_match_qemu() {
    check(|asm| asm.starts_with("vqrshl."));
}

#[test]
fn saturating_shifts_by_immediate_match_qemu() {
    check(|asm| asm.contains('#') && asm.starts_with("vqshl."));
}

#[test]
fn signed_to_unsigned_saturating_shifts_match_qemu() {
    check(|asm| asm.starts_with("vqshlu."));
}

#[test]
fn integer_to_half_precision_reads_the_whole_integer() {
    check(|asm| asm.starts_with("vcvt.f16."));
}
