// Generated from the SLEIGH spec named below. Do not edit.

use std::borrow::Cow;

use fission_sleigh::instruction_form::{BitRun, Field, InstructionTemplate, Range, TableHeader};
use fission_sleigh::runtime::Base;

#[cfg_attr(not(test), allow(dead_code))] // only tests read the header
pub const HEADER: TableHeader = TableHeader {
    spec_digest: Cow::Borrowed("683e078ce82d116100e6df25adaeda37f935c9c4a74dce47f26be7c5d0908d9b"),
    context: [0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000],
    context_known: [0x03c00000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000],
};

const N0: &[(&str, u32)] = &[("x0", 0), ("x1", 1), ("x2", 2), ("x3", 3), ("x4", 4), ("x5", 5), ("x6", 6), ("x7", 7), ("x8", 8), ("x9", 9), ("x10", 10), ("x11", 11), ("x12", 12), ("x13", 13), ("x14", 14), ("x15", 15), ("x16", 16), ("x17", 17), ("x18", 18), ("x19", 19), ("x20", 20), ("x21", 21), ("x22", 22), ("x23", 23), ("x24", 24), ("x25", 25), ("x26", 26), ("x27", 27), ("x28", 28), ("x29", 29), ("x30", 30), ("xzr", 31)];
const R1: &[BitRun] = &[BitRun { from: 0, to: 0, len: 5 }];
const D2: &[Range] = &[Range { min: 0, max: 65535, stride: 1 }];
const R3: &[BitRun] = &[BitRun { from: 0, to: 5, len: 16 }];
const F4: &[Field] = &[Field::Register { names: Cow::Borrowed(N0), runs: Cow::Borrowed(R1) }, Field::Integer { domain: Cow::Borrowed(D2), bias: 0, signed: false, invert: false, runs: Cow::Borrowed(R3) }];
const D5: &[Range] = &[Range { min: 65536, max: 4294901760, stride: 65536 }];
const R6: &[BitRun] = &[BitRun { from: 16, to: 5, len: 16 }];
const F7: &[Field] = &[Field::Register { names: Cow::Borrowed(N0), runs: Cow::Borrowed(R1) }, Field::Integer { domain: Cow::Borrowed(D5), bias: 0, signed: false, invert: false, runs: Cow::Borrowed(R6) }];
const D8: &[Range] = &[Range { min: 4294967296, max: 281470681743360, stride: 4294967296 }];
const R9: &[BitRun] = &[BitRun { from: 32, to: 5, len: 16 }];
const F10: &[Field] = &[Field::Register { names: Cow::Borrowed(N0), runs: Cow::Borrowed(R1) }, Field::Integer { domain: Cow::Borrowed(D8), bias: 0, signed: false, invert: false, runs: Cow::Borrowed(R9) }];
const D11: &[Range] = &[Range { min: 281474976710656, max: 9223090561878065152, stride: 281474976710656 }, Range { min: -9223372036854775808, max: -281474976710656, stride: 281474976710656 }];
const R12: &[BitRun] = &[BitRun { from: 48, to: 5, len: 16 }];
const F13: &[Field] = &[Field::Register { names: Cow::Borrowed(N0), runs: Cow::Borrowed(R1) }, Field::Integer { domain: Cow::Borrowed(D11), bias: 0, signed: true, invert: false, runs: Cow::Borrowed(R12) }];
const R14: &[BitRun] = &[BitRun { from: 0, to: 5, len: 5 }];
const R15: &[BitRun] = &[BitRun { from: 0, to: 16, len: 5 }];
const F16: &[Field] = &[Field::Register { names: Cow::Borrowed(N0), runs: Cow::Borrowed(R1) }, Field::Register { names: Cow::Borrowed(N0), runs: Cow::Borrowed(R14) }, Field::Register { names: Cow::Borrowed(N0), runs: Cow::Borrowed(R15) }];
const N17: &[(&str, u32)] = &[("x0", 0), ("x1", 1), ("x2", 2), ("x3", 3), ("x4", 4), ("x5", 5), ("x6", 6), ("x7", 7), ("x8", 8), ("x9", 9), ("x10", 10), ("x11", 11), ("x12", 12), ("x13", 13), ("x14", 14), ("x15", 15), ("x16", 16), ("x17", 17), ("x18", 18), ("x19", 19), ("x20", 20), ("x21", 21), ("x22", 22), ("x23", 23), ("x24", 24), ("x25", 25), ("x26", 26), ("x27", 27), ("x28", 28), ("x29", 29), ("x30", 30)];
const F18: &[Field] = &[Field::Register { names: Cow::Borrowed(N0), runs: Cow::Borrowed(R1) }, Field::Register { names: Cow::Borrowed(N17), runs: Cow::Borrowed(R14) }, Field::Register { names: Cow::Borrowed(N0), runs: Cow::Borrowed(R15) }];
const N19: &[(&str, u32)] = &[("x0", 0), ("x1", 1), ("x2", 2), ("x3", 3), ("x4", 4), ("x5", 5), ("x6", 6), ("x7", 7), ("x8", 8), ("x9", 9), ("x10", 10), ("x11", 11), ("x12", 12), ("x13", 13), ("x14", 14), ("x15", 15), ("x16", 16), ("x17", 17), ("x18", 18), ("x19", 19), ("x20", 20), ("x21", 21), ("x22", 22), ("x23", 23), ("x24", 24), ("x25", 25), ("x26", 26), ("x27", 27), ("x28", 28), ("x29", 29), ("x30", 30), ("sp", 31)];
const N20: &[(&str, u32)] = &[("sp", 0)];
const R21: &[BitRun] = &[];
const F22: &[Field] = &[Field::Register { names: Cow::Borrowed(N19), runs: Cow::Borrowed(R1) }, Field::Register { names: Cow::Borrowed(N20), runs: Cow::Borrowed(R21) }, Field::Register { names: Cow::Borrowed(N0), runs: Cow::Borrowed(R15) }];
const D23: &[Range] = &[Range { min: 0, max: 4095, stride: 1 }];
const R24: &[BitRun] = &[BitRun { from: 0, to: 10, len: 12 }];
const F25: &[Field] = &[Field::Register { names: Cow::Borrowed(N19), runs: Cow::Borrowed(R1) }, Field::Register { names: Cow::Borrowed(N19), runs: Cow::Borrowed(R14) }, Field::Integer { domain: Cow::Borrowed(D23), bias: 0, signed: false, invert: false, runs: Cow::Borrowed(R24) }];
const R26: &[BitRun] = &[BitRun { from: 0, to: 10, len: 5 }];
const F27: &[Field] = &[Field::Register { names: Cow::Borrowed(N0), runs: Cow::Borrowed(R1) }, Field::Register { names: Cow::Borrowed(N0), runs: Cow::Borrowed(R14) }, Field::Register { names: Cow::Borrowed(N0), runs: Cow::Borrowed(R15) }, Field::Register { names: Cow::Borrowed(N17), runs: Cow::Borrowed(R26) }];
const F28: &[Field] = &[Field::Register { names: Cow::Borrowed(N0), runs: Cow::Borrowed(R1) }, Field::Register { names: Cow::Borrowed(N0), runs: Cow::Borrowed(R15) }];
const N29: &[(&str, u32)] = &[("w0", 0), ("w1", 1), ("w2", 2), ("w3", 3), ("w4", 4), ("w5", 5), ("w6", 6), ("w7", 7), ("w8", 8), ("w9", 9), ("w10", 10), ("w11", 11), ("w12", 12), ("w13", 13), ("w14", 14), ("w15", 15), ("w16", 16), ("w17", 17), ("w18", 18), ("w19", 19), ("w20", 20), ("w21", 21), ("w22", 22), ("w23", 23), ("w24", 24), ("w25", 25), ("w26", 26), ("w27", 27), ("w28", 28), ("w29", 29), ("w30", 30), ("wzr", 31)];
const F30: &[Field] = &[Field::Register { names: Cow::Borrowed(N0), runs: Cow::Borrowed(R1) }, Field::Register { names: Cow::Borrowed(N29), runs: Cow::Borrowed(R14) }];
const D31: &[Range] = &[Range { min: 0, max: 0, stride: 1 }];
const D32: &[Range] = &[Range { min: 1, max: 7, stride: 1 }, Range { min: 9, max: 15, stride: 1 }, Range { min: 17, max: 31, stride: 1 }, Range { min: 33, max: 63, stride: 1 }];
const R33: &[BitRun] = &[BitRun { from: 0, to: 10, len: 6 }];
const F34: &[Field] = &[Field::Register { names: Cow::Borrowed(N0), runs: Cow::Borrowed(R1) }, Field::Register { names: Cow::Borrowed(N0), runs: Cow::Borrowed(R14) }, Field::Integer { domain: Cow::Borrowed(D31), bias: 0, signed: false, invert: false, runs: Cow::Borrowed(R21) }, Field::Integer { domain: Cow::Borrowed(D32), bias: 1, signed: false, invert: false, runs: Cow::Borrowed(R33) }];
const D35: &[Range] = &[Range { min: 1, max: 63, stride: 1 }];
const F36: &[Field] = &[Field::Register { names: Cow::Borrowed(N0), runs: Cow::Borrowed(R1) }, Field::Register { names: Cow::Borrowed(N0), runs: Cow::Borrowed(R14) }, Field::Integer { domain: Cow::Borrowed(D31), bias: 0, signed: false, invert: false, runs: Cow::Borrowed(R21) }, Field::Integer { domain: Cow::Borrowed(D35), bias: 1, signed: false, invert: false, runs: Cow::Borrowed(R33) }];
const F37: &[Field] = &[Field::Register { names: Cow::Borrowed(N17), runs: Cow::Borrowed(R14) }, Field::Register { names: Cow::Borrowed(N0), runs: Cow::Borrowed(R15) }];
const F38: &[Field] = &[Field::Register { names: Cow::Borrowed(N0), runs: Cow::Borrowed(R1) }];
const F39: &[Field] = &[Field::Register { names: Cow::Borrowed(N0), runs: Cow::Borrowed(R1) }, Field::Register { names: Cow::Borrowed(N19), runs: Cow::Borrowed(R14) }];
const F40: &[Field] = &[Field::Register { names: Cow::Borrowed(N29), runs: Cow::Borrowed(R1) }, Field::Register { names: Cow::Borrowed(N19), runs: Cow::Borrowed(R14) }];
const D41: &[Range] = &[Range { min: 0, max: 32760, stride: 8 }];
const R42: &[BitRun] = &[BitRun { from: 3, to: 10, len: 12 }];
const F43: &[Field] = &[Field::Register { names: Cow::Borrowed(N0), runs: Cow::Borrowed(R1) }, Field::Register { names: Cow::Borrowed(N19), runs: Cow::Borrowed(R14) }, Field::Integer { domain: Cow::Borrowed(D41), bias: 0, signed: false, invert: false, runs: Cow::Borrowed(R42) }];
const F44: &[Field] = &[Field::Register { names: Cow::Borrowed(N0), runs: Cow::Borrowed(R1) }, Field::Address { base: Base::Page, domain: Cow::Borrowed(D31), runs: Cow::Borrowed(R21) }];
const D45: &[Range] = &[Range { min: -134217728, max: 134217724, stride: 4 }];
const R46: &[BitRun] = &[BitRun { from: 2, to: 0, len: 26 }];
const F47: &[Field] = &[Field::Address { base: Base::Instruction, domain: Cow::Borrowed(D45), runs: Cow::Borrowed(R46) }];
const F48: &[Field] = &[Field::Address { base: Base::Instruction, domain: Cow::Borrowed(D31), runs: Cow::Borrowed(R21) }];
const D49: &[Range] = &[Range { min: -1048576, max: 1048572, stride: 4 }];
const R50: &[BitRun] = &[BitRun { from: 2, to: 5, len: 19 }];
const F51: &[Field] = &[Field::Register { names: Cow::Borrowed(N0), runs: Cow::Borrowed(R1) }, Field::Address { base: Base::Instruction, domain: Cow::Borrowed(D49), runs: Cow::Borrowed(R50) }];
const F52: &[Field] = &[Field::Register { names: Cow::Borrowed(N0), runs: Cow::Borrowed(R14) }];
const F53: &[Field] = &[Field::Integer { domain: Cow::Borrowed(D2), bias: 0, signed: false, invert: false, runs: Cow::Borrowed(R3) }];
const F54: &[Field] = &[];

pub const TEMPLATES: &[InstructionTemplate] = &[
    // MovHw0
    InstructionTemplate { word: 0xd2800000, fields: Cow::Borrowed(F4) },
    // MovHw1
    InstructionTemplate { word: 0xd2a00000, fields: Cow::Borrowed(F7) },
    // MovHw2
    InstructionTemplate { word: 0xd2c00000, fields: Cow::Borrowed(F10) },
    // MovHw3
    InstructionTemplate { word: 0xd2e00000, fields: Cow::Borrowed(F13) },
    // MovkLsl16
    InstructionTemplate { word: 0xf2a00000, fields: Cow::Borrowed(F4) },
    // MovkLsl32
    InstructionTemplate { word: 0xf2c00000, fields: Cow::Borrowed(F4) },
    // MovkLsl48
    InstructionTemplate { word: 0xf2e00000, fields: Cow::Borrowed(F4) },
    // AddShifted
    InstructionTemplate { word: 0x8b000000, fields: Cow::Borrowed(F16) },
    // SubShifted
    InstructionTemplate { word: 0xcb000000, fields: Cow::Borrowed(F18) },
    // AddSpBase
    InstructionTemplate { word: 0x8b2063e0, fields: Cow::Borrowed(F22) },
    // SubSpBase
    InstructionTemplate { word: 0xcb2063e0, fields: Cow::Borrowed(F22) },
    // AddImm
    InstructionTemplate { word: 0x91000000, fields: Cow::Borrowed(F25) },
    // SubImm
    InstructionTemplate { word: 0xd1000000, fields: Cow::Borrowed(F25) },
    // And
    InstructionTemplate { word: 0x8a000000, fields: Cow::Borrowed(F16) },
    // Eor
    InstructionTemplate { word: 0xca000000, fields: Cow::Borrowed(F16) },
    // Lsl
    InstructionTemplate { word: 0x9ac02000, fields: Cow::Borrowed(F16) },
    // Lsr
    InstructionTemplate { word: 0x9ac02400, fields: Cow::Borrowed(F16) },
    // Asr
    InstructionTemplate { word: 0x9ac02800, fields: Cow::Borrowed(F16) },
    // Mul
    InstructionTemplate { word: 0x9b007c00, fields: Cow::Borrowed(F16) },
    // Sdiv
    InstructionTemplate { word: 0x9ac00c00, fields: Cow::Borrowed(F16) },
    // Udiv
    InstructionTemplate { word: 0x9ac00800, fields: Cow::Borrowed(F16) },
    // Orr
    InstructionTemplate { word: 0xaa000000, fields: Cow::Borrowed(F18) },
    // Msub
    InstructionTemplate { word: 0x9b008000, fields: Cow::Borrowed(F27) },
    // MovReg
    InstructionTemplate { word: 0xaa0003e0, fields: Cow::Borrowed(F28) },
    // Sxtb
    InstructionTemplate { word: 0x93401c00, fields: Cow::Borrowed(F30) },
    // Sxth
    InstructionTemplate { word: 0x93403c00, fields: Cow::Borrowed(F30) },
    // Sxtw
    InstructionTemplate { word: 0x93407c00, fields: Cow::Borrowed(F30) },
    // Sbfx
    InstructionTemplate { word: 0x93400000, fields: Cow::Borrowed(F34) },
    // Ubfx
    InstructionTemplate { word: 0xd3400000, fields: Cow::Borrowed(F36) },
    // Cmp
    InstructionTemplate { word: 0xeb00001f, fields: Cow::Borrowed(F37) },
    // CsetEq
    InstructionTemplate { word: 0x9a9f17e0, fields: Cow::Borrowed(F38) },
    // CsetNe
    InstructionTemplate { word: 0x9a9f07e0, fields: Cow::Borrowed(F38) },
    // CsetLt
    InstructionTemplate { word: 0x9a9fa7e0, fields: Cow::Borrowed(F38) },
    // CsetCc
    InstructionTemplate { word: 0x9a9f27e0, fields: Cow::Borrowed(F38) },
    // CsetLe
    InstructionTemplate { word: 0x9a9fc7e0, fields: Cow::Borrowed(F38) },
    // CsetLs
    InstructionTemplate { word: 0x9a9f87e0, fields: Cow::Borrowed(F38) },
    // LdrX
    InstructionTemplate { word: 0xf9400000, fields: Cow::Borrowed(F39) },
    // LdrW
    InstructionTemplate { word: 0xb9400000, fields: Cow::Borrowed(F40) },
    // Ldrb
    InstructionTemplate { word: 0x39400000, fields: Cow::Borrowed(F40) },
    // Ldrsb
    InstructionTemplate { word: 0x39800000, fields: Cow::Borrowed(F39) },
    // Ldrh
    InstructionTemplate { word: 0x79400000, fields: Cow::Borrowed(F40) },
    // Ldrsh
    InstructionTemplate { word: 0x79800000, fields: Cow::Borrowed(F39) },
    // Ldrsw
    InstructionTemplate { word: 0xb9800000, fields: Cow::Borrowed(F39) },
    // StrX
    InstructionTemplate { word: 0xf9000000, fields: Cow::Borrowed(F39) },
    // StrW
    InstructionTemplate { word: 0xb9000000, fields: Cow::Borrowed(F40) },
    // Strb
    InstructionTemplate { word: 0x39000000, fields: Cow::Borrowed(F40) },
    // Strh
    InstructionTemplate { word: 0x79000000, fields: Cow::Borrowed(F40) },
    // LdrXImm
    InstructionTemplate { word: 0xf9400000, fields: Cow::Borrowed(F43) },
    // StrXImm
    InstructionTemplate { word: 0xf9000000, fields: Cow::Borrowed(F43) },
    // Adrp
    InstructionTemplate { word: 0x90000000, fields: Cow::Borrowed(F44) },
    // B
    InstructionTemplate { word: 0x14000000, fields: Cow::Borrowed(F47) },
    // Bl
    InstructionTemplate { word: 0x94000000, fields: Cow::Borrowed(F48) },
    // Cbz
    InstructionTemplate { word: 0xb4000000, fields: Cow::Borrowed(F51) },
    // Cbnz
    InstructionTemplate { word: 0xb5000000, fields: Cow::Borrowed(F51) },
    // Blr
    InstructionTemplate { word: 0xd63f0000, fields: Cow::Borrowed(F52) },
    // Brk
    InstructionTemplate { word: 0xd4200000, fields: Cow::Borrowed(F53) },
    // Ret
    InstructionTemplate { word: 0xd65f03c0, fields: Cow::Borrowed(F54) },
];
