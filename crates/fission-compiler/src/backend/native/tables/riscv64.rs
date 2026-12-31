// Generated from the SLEIGH spec named below. Do not edit.

use std::borrow::Cow;

use fission_sleigh::instruction_form::{BitRun, Field, InstructionTemplate, Range, TableHeader};
use fission_sleigh::runtime::Base;

#[cfg_attr(not(test), allow(dead_code))] // only tests read the header
pub const HEADER: TableHeader = TableHeader {
    spec_digest: Cow::Borrowed("e18be2f38034384da04258504eaf9c86903b2f17cfde7ce768dba7195005ee20"),
    context: [0x08000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000],
    context_known: [0x0c000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000],
};

const N0: &[(&str, u32)] = &[("zero", 0), ("ra", 1), ("sp", 2), ("gp", 3), ("tp", 4), ("t0", 5), ("t1", 6), ("t2", 7), ("s0", 8), ("s1", 9), ("a0", 10), ("a1", 11), ("a2", 12), ("a3", 13), ("a4", 14), ("a5", 15), ("a6", 16), ("a7", 17), ("s2", 18), ("s3", 19), ("s4", 20), ("s5", 21), ("s6", 22), ("s7", 23), ("s8", 24), ("s9", 25), ("s10", 26), ("s11", 27), ("t3", 28), ("t4", 29), ("t5", 30), ("t6", 31)];
const R1: &[BitRun] = &[BitRun { from: 0, to: 7, len: 5 }];
const R2: &[BitRun] = &[BitRun { from: 0, to: 15, len: 5 }];
const R3: &[BitRun] = &[BitRun { from: 0, to: 20, len: 5 }];
const F4: &[Field] = &[Field::Register { names: Cow::Borrowed(N0), runs: Cow::Borrowed(R1) }, Field::Register { names: Cow::Borrowed(N0), runs: Cow::Borrowed(R2) }, Field::Register { names: Cow::Borrowed(N0), runs: Cow::Borrowed(R3) }];
const D5: &[Range] = &[Range { min: -2048, max: 2047, stride: 1 }];
const R6: &[BitRun] = &[BitRun { from: 0, to: 20, len: 12 }];
const F7: &[Field] = &[Field::Register { names: Cow::Borrowed(N0), runs: Cow::Borrowed(R1) }, Field::Register { names: Cow::Borrowed(N0), runs: Cow::Borrowed(R2) }, Field::Integer { domain: Cow::Borrowed(D5), bias: 0, signed: true, invert: false, runs: Cow::Borrowed(R6) }];
const D8: &[Range] = &[Range { min: 0, max: 63, stride: 1 }];
const R9: &[BitRun] = &[BitRun { from: 0, to: 20, len: 6 }];
const F10: &[Field] = &[Field::Register { names: Cow::Borrowed(N0), runs: Cow::Borrowed(R1) }, Field::Register { names: Cow::Borrowed(N0), runs: Cow::Borrowed(R2) }, Field::Integer { domain: Cow::Borrowed(D8), bias: 0, signed: false, invert: false, runs: Cow::Borrowed(R9) }];
const F11: &[Field] = &[Field::Register { names: Cow::Borrowed(N0), runs: Cow::Borrowed(R1) }, Field::Integer { domain: Cow::Borrowed(D5), bias: 0, signed: true, invert: false, runs: Cow::Borrowed(R6) }, Field::Register { names: Cow::Borrowed(N0), runs: Cow::Borrowed(R2) }];
const R12: &[BitRun] = &[BitRun { from: 0, to: 7, len: 5 }, BitRun { from: 5, to: 25, len: 7 }];
const F13: &[Field] = &[Field::Register { names: Cow::Borrowed(N0), runs: Cow::Borrowed(R3) }, Field::Integer { domain: Cow::Borrowed(D5), bias: 0, signed: true, invert: false, runs: Cow::Borrowed(R12) }, Field::Register { names: Cow::Borrowed(N0), runs: Cow::Borrowed(R2) }];
const D14: &[Range] = &[Range { min: 0, max: 1048575, stride: 1 }];
const R15: &[BitRun] = &[BitRun { from: 0, to: 12, len: 20 }];
const F16: &[Field] = &[Field::Register { names: Cow::Borrowed(N0), runs: Cow::Borrowed(R1) }, Field::Integer { domain: Cow::Borrowed(D14), bias: 0, signed: false, invert: false, runs: Cow::Borrowed(R15) }];
const D17: &[Range] = &[Range { min: 0, max: 0, stride: 1 }];
const R18: &[BitRun] = &[];
const F19: &[Field] = &[Field::Register { names: Cow::Borrowed(N0), runs: Cow::Borrowed(R1) }, Field::Integer { domain: Cow::Borrowed(D17), bias: 0, signed: false, invert: false, runs: Cow::Borrowed(R18) }];
const D20: &[Range] = &[Range { min: -1048576, max: 1048574, stride: 2 }];
const R21: &[BitRun] = &[BitRun { from: 12, to: 12, len: 8 }, BitRun { from: 11, to: 20, len: 1 }, BitRun { from: 1, to: 21, len: 10 }, BitRun { from: 20, to: 31, len: 1 }];
const F22: &[Field] = &[Field::Register { names: Cow::Borrowed(N0), runs: Cow::Borrowed(R1) }, Field::Address { base: Base::Instruction, domain: Cow::Borrowed(D20), runs: Cow::Borrowed(R21) }];
const D23: &[Range] = &[Range { min: -4096, max: 4094, stride: 2 }];
const R24: &[BitRun] = &[BitRun { from: 11, to: 7, len: 1 }, BitRun { from: 1, to: 8, len: 4 }, BitRun { from: 5, to: 25, len: 6 }, BitRun { from: 12, to: 31, len: 1 }];
const F25: &[Field] = &[Field::Register { names: Cow::Borrowed(N0), runs: Cow::Borrowed(R2) }, Field::Register { names: Cow::Borrowed(N0), runs: Cow::Borrowed(R3) }, Field::Address { base: Base::Instruction, domain: Cow::Borrowed(D23), runs: Cow::Borrowed(R24) }];
const F26: &[Field] = &[];

pub const TEMPLATES: &[InstructionTemplate] = &[
    // Add
    InstructionTemplate { word: 0x00000033, fields: Cow::Borrowed(F4) },
    // Sub
    InstructionTemplate { word: 0x40000033, fields: Cow::Borrowed(F4) },
    // Sll
    InstructionTemplate { word: 0x00001033, fields: Cow::Borrowed(F4) },
    // Slt
    InstructionTemplate { word: 0x00002033, fields: Cow::Borrowed(F4) },
    // Sltu
    InstructionTemplate { word: 0x00003033, fields: Cow::Borrowed(F4) },
    // Xor
    InstructionTemplate { word: 0x00004033, fields: Cow::Borrowed(F4) },
    // Srl
    InstructionTemplate { word: 0x00005033, fields: Cow::Borrowed(F4) },
    // Sra
    InstructionTemplate { word: 0x40005033, fields: Cow::Borrowed(F4) },
    // Or
    InstructionTemplate { word: 0x00006033, fields: Cow::Borrowed(F4) },
    // And
    InstructionTemplate { word: 0x00007033, fields: Cow::Borrowed(F4) },
    // Addi
    InstructionTemplate { word: 0x00000013, fields: Cow::Borrowed(F7) },
    // Addiw
    InstructionTemplate { word: 0x0000001b, fields: Cow::Borrowed(F7) },
    // Andi
    InstructionTemplate { word: 0x00007013, fields: Cow::Borrowed(F7) },
    // Ori
    InstructionTemplate { word: 0x00006013, fields: Cow::Borrowed(F7) },
    // Xori
    InstructionTemplate { word: 0x00004013, fields: Cow::Borrowed(F7) },
    // Sltiu
    InstructionTemplate { word: 0x00003013, fields: Cow::Borrowed(F7) },
    // Jalr
    InstructionTemplate { word: 0x00000067, fields: Cow::Borrowed(F7) },
    // Slli
    InstructionTemplate { word: 0x00001013, fields: Cow::Borrowed(F10) },
    // Srli
    InstructionTemplate { word: 0x00005013, fields: Cow::Borrowed(F10) },
    // Srai
    InstructionTemplate { word: 0x40005013, fields: Cow::Borrowed(F10) },
    // Lb
    InstructionTemplate { word: 0x00000003, fields: Cow::Borrowed(F11) },
    // Lh
    InstructionTemplate { word: 0x00001003, fields: Cow::Borrowed(F11) },
    // Lw
    InstructionTemplate { word: 0x00002003, fields: Cow::Borrowed(F11) },
    // Ld
    InstructionTemplate { word: 0x00003003, fields: Cow::Borrowed(F11) },
    // Lbu
    InstructionTemplate { word: 0x00004003, fields: Cow::Borrowed(F11) },
    // Lhu
    InstructionTemplate { word: 0x00005003, fields: Cow::Borrowed(F11) },
    // Lwu
    InstructionTemplate { word: 0x00006003, fields: Cow::Borrowed(F11) },
    // Sb
    InstructionTemplate { word: 0x00000023, fields: Cow::Borrowed(F13) },
    // Sh
    InstructionTemplate { word: 0x00001023, fields: Cow::Borrowed(F13) },
    // Sw
    InstructionTemplate { word: 0x00002023, fields: Cow::Borrowed(F13) },
    // Sd
    InstructionTemplate { word: 0x00003023, fields: Cow::Borrowed(F13) },
    // Lui
    InstructionTemplate { word: 0x00000037, fields: Cow::Borrowed(F16) },
    // Auipc
    InstructionTemplate { word: 0x00000017, fields: Cow::Borrowed(F19) },
    // Jal
    InstructionTemplate { word: 0x0000006f, fields: Cow::Borrowed(F22) },
    // Beq
    InstructionTemplate { word: 0x00000063, fields: Cow::Borrowed(F25) },
    // Bne
    InstructionTemplate { word: 0x00001063, fields: Cow::Borrowed(F25) },
    // Bltu
    InstructionTemplate { word: 0x00006063, fields: Cow::Borrowed(F25) },
    // Ebreak
    InstructionTemplate { word: 0x00100073, fields: Cow::Borrowed(F26) },
];
