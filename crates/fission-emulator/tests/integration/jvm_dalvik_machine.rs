//! The emulator runs JVM and Dalvik bytecode (ADR 0031, phase 1).
//!
//! `ArchInfo::from_language_id` used to reject both languages, so no `Emulator`
//! could be built for them and `verify` had no way to execute a method. These
//! tests build a raw-bytes emulator for each language, run a short method and
//! compare the result with what the bytecode means by its specification
//! (JVMS 6.5 for JVM, the Dalvik bytecode reference for DEX), not with a
//! decompiler's output.
//!
//! Only instructions whose p-code is self-contained run here: arithmetic,
//! locals, the operand stack, branches. Anything that names a constant-pool
//! entry (`ldc`, `invoke*`, `getstatic`) is a `CallOther` the lifter leaves to
//! the host (ADR 0031, item 1) and is not covered.

use fission_emulator::MachineState;
use fission_emulator::arch::ArchInfo;
use fission_emulator::core::{Emulator, RunOutcome};
use fission_emulator::os::BareMetalEnv;
use fission_emulator::pcode::page_map::prot;
use fission_loader::loader::LoadedBinaryBuilder;
use fission_sleigh::runtime::RuntimeSleighFrontend;

const CODE: u64 = 0x1000;
/// The stack lives below this address (it grows toward lower addresses).
const STACK_TOP: u64 = 0x3000;

fn build(code: &[u8], language_id: &str, max_inst: u64) -> Emulator {
    let binary = LoadedBinaryBuilder::new(
        "raw.bin".into(),
        fission_loader::loader::DataBuffer::Heap(code.to_vec()),
    )
    .format("raw")
    .is_64bit(false)
    .image_base(CODE)
    .entry_point(CODE)
    .add_section(fission_loader::loader::SectionInfo {
        name: ".text".into(),
        virtual_address: CODE,
        virtual_size: 0x1000,
        file_offset: 0,
        file_size: code.len() as u64,
        is_executable: true,
        is_readable: true,
        is_writable: false,
    })
    .arch_spec(language_id)
    .build()
    .expect("build raw binary");
    let load_spec = binary.load_spec().expect("raw load_spec").clone();
    assert_eq!(load_spec.pair.language_id.as_str(), language_id);
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
        .expect("frontends")
        .into_iter()
        .next()
        .expect("a frontend");
    let arch = ArchInfo::from_language_id(language_id, Some(&binary)).expect("ArchInfo");
    let mut emu = Emulator::new(
        MachineState::new(),
        binary,
        sleigh,
        arch,
        Box::new(BareMetalEnv::new()),
    )
    .expect("emulator")
    .with_max_inst(Some(max_inst));
    let ram = emu.state.ram_space();
    emu.state
        .page_map
        .map_region(CODE & !0xfff, 0x1000, prot::RWX, true);
    emu.state
        .page_map
        .map_region(STACK_TOP - 0x1000, 0x1000, prot::RW, true);
    emu.state.write_space(ram, CODE, code).unwrap();
    emu.pc = CODE;
    emu
}

/// Run a JVM method body; `locals` are the first local-variable words (a
/// static method's parameters). Returns the emulator after `return`.
fn run_jvm(code: &[u8], locals: &[u32]) -> Emulator {
    let mut emu = build(code, "JVM:BE:32:default", 4096);
    let lva = emu.state.spaces_layout.by_name["localVariableArray"];
    for (i, word) in locals.iter().enumerate() {
        emu.state
            .write_space(lva, 4 * i as u64, &word.to_be_bytes())
            .unwrap();
    }
    emu.write_register_u64("SP", STACK_TOP).unwrap();
    // `return [return_address]` with return_address = 0.
    let outcome = emu.run_until_pc(0).expect("JVM method runs");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    emu
}

fn jvm_int_result(emu: &mut Emulator) -> i32 {
    emu.read_register_u64("return_value").unwrap() as u32 as i32
}

#[test]
fn both_languages_have_a_machine_description() {
    let jvm = ArchInfo::from_language_id("JVM:BE:32:default", None).unwrap();
    assert_eq!((jvm.pointer_size, jvm.sp_reg), (4, "SP"));
    assert_eq!(jvm.cc.return_reg(), "cat2_return_value");
    for id in [
        "Dalvik:LE:32:default",
        "Dalvik:LE:32:DEX_Oreo",
        "Dalvik:LE:32:Marshmallow",
        "Dalvik:LE:32:DEX_Android13",
    ] {
        let dalvik = ArchInfo::from_language_id(id, None).unwrap();
        assert_eq!(dalvik.name, id, "a variant keeps its own id");
        assert_eq!(dalvik.cc.return_reg(), "resultregw");
    }
    // Not a Dalvik id: no silent prefix match.
    assert!(ArchInfo::from_language_id("Dalvik:LE:32:DEX_Nonexistent", None).is_err());
    assert!(ArchInfo::from_language_id("JVM:LE:32:default", None).is_err());
}

/// `iconst_2; iconst_3; iadd; ireturn` returns 5 (JVMS 6.5 iconst_<i>, iadd,
/// ireturn).
#[test]
fn jvm_operand_stack_arithmetic() {
    let mut emu = run_jvm(&[0x05, 0x06, 0x60, 0xac], &[]);
    assert_eq!(jvm_int_result(&mut emu), 5);
    // The stack is balanced: ireturn popped the one value left.
    assert_eq!(emu.read_register_u64("SP").unwrap(), STACK_TOP);
}

/// A static `int add(int a, int b)` body: `iload_0; iload_1; iadd; ireturn`
/// with the parameters in locals 0 and 1 (JVMS 2.6.1).
#[test]
fn jvm_parameters_are_the_first_local_variables() {
    let mut emu = run_jvm(&[0x1a, 0x1b, 0x60, 0xac], &[20, 22]);
    assert_eq!(jvm_int_result(&mut emu), 42);
    let mut emu = run_jvm(&[0x1a, 0x1b, 0x64, 0xac], &[7, 10]); // isub
    assert_eq!(jvm_int_result(&mut emu), -3);
}

/// `bipush 7; istore_1; iload_1; iload_1; imul; ireturn`: a local written then
/// read twice.
#[test]
fn jvm_local_store_and_load() {
    let mut emu = run_jvm(&[0x10, 0x07, 0x3c, 0x1b, 0x1b, 0x68, 0xac], &[]);
    assert_eq!(jvm_int_result(&mut emu), 49);
}

/// The sum 1..=10 by a counted loop: both branches (a taken conditional and a
/// back edge) and `iinc`.
///
/// ```text
///  0: iconst_0      1: istore_1     (sum = 0)
///  2: iconst_1      3: istore_2     (i = 1)
///  4: iload_2       5: bipush 10    7: if_icmpgt +13 -> 20
/// 10: iload_1      11: iload_2     12: iadd   13: istore_1
/// 14: iinc 2, 1    17: goto -13 -> 4
/// 20: iload_1      21: ireturn
/// ```
#[test]
fn jvm_counted_loop() {
    let code = [
        0x03, 0x3c, 0x04, 0x3d, // sum = 0; i = 1
        0x1c, 0x10, 0x0a, 0xa3, 0x00, 0x0d, // 4: iload_2; bipush 10; if_icmpgt 20
        0x1b, 0x1c, 0x60, 0x3c, // 10: sum += i
        0x84, 0x02, 0x01, // 14: iinc 2, 1
        0xa7, 0xff, 0xf3, // 17: goto 4
        0x1b, 0xac, // 20: iload_1; ireturn
    ];
    let mut emu = run_jvm(&code, &[]);
    assert_eq!(jvm_int_result(&mut emu), 55);
}

fn run_dalvik(code: &[u8], language_id: &str) -> Emulator {
    let mut emu = build(code, language_id, 4096);
    // `return [sp]` branches to the address that `sp` holds (SLEIGH's
    // `return [x]` jumps to `x`, not through memory), so the method returns
    // when the pc reaches that value.
    emu.write_register_u64("sp", STACK_TOP).unwrap();
    let outcome = emu.run_until_pc(STACK_TOP).expect("Dalvik method runs");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    emu
}

/// `const/4 v0, #5; const/4 v1, #3; add-int/2addr v0, v1; return v0` returns 8
/// (Dalvik bytecode reference: const/4, add-int/2addr, return).
#[test]
fn dalvik_frame_register_arithmetic() {
    let code = [0x12, 0x50, 0x12, 0x31, 0xb0, 0x10, 0x0f, 0x00];
    for id in ["Dalvik:LE:32:default", "Dalvik:LE:32:DEX_Oreo"] {
        let mut emu = run_dalvik(&code, id);
        assert_eq!(emu.read_register_u64("resultreg").unwrap(), 8, "{id}");
        // The frame register itself holds the sum (add-int/2addr writes vA).
        assert_eq!(emu.read_register_u64("v0").unwrap(), 8, "{id}");
        assert_eq!(emu.read_register_u64("v1").unwrap(), 3, "{id}");
    }
}

/// `float-to-int` saturates and maps NaN to zero (Dalvik bytecode reference,
/// float-to-int). `const v1, 0x4f800000` is 2^32, above `Integer.MAX_VALUE`;
/// `0x7fc00000` is a NaN; `0xcf800000` is -2^32.
///
/// This is the `trunc` of `Dalvik_Base.sinc` under `ArchInfo::dalvik`'s
/// `TruncOverflow::SaturateSigned`.
#[test]
fn dalvik_float_to_int_saturates() {
    for (bits, expected) in [
        (0x4f80_0000u32, i32::MAX),
        (0xcf80_0000, i32::MIN),
        (0x7fc0_0000, 0),
        (0x4120_0000, 10), // 10.0
        (0xc120_0000, -10),
    ] {
        let b = bits.to_le_bytes();
        // const v1, #bits; float-to-int v0, v1; return v0
        let code = [0x14, 0x01, b[0], b[1], b[2], b[3], 0x87, 0x10, 0x0f, 0x00];
        let mut emu = run_dalvik(&code, "Dalvik:LE:32:default");
        assert_eq!(
            emu.read_register_u64("resultreg").unwrap() as u32 as i32,
            expected,
            "float bits {bits:#x}"
        );
    }
}

/// Run `code` (which leaves an int in the named register on return).
fn jvm_int(code: &[u8], locals: &[u32]) -> i32 {
    jvm_int_result(&mut run_jvm(code, locals))
}

/// JVMS 6.5 f2i, d2i, f2l, d2l: round toward zero, saturate, NaN to 0.
#[test]
fn jvm_float_to_integer_truncates_and_saturates() {
    for (value, expected) in [
        (2.0f32, 2),
        (2.75, 2),
        (-2.75, -2),
        (1e20, i32::MAX),
        (-1e20, i32::MIN),
        (f32::NAN, 0),
    ] {
        // fload_0; f2i; ireturn
        assert_eq!(
            jvm_int(&[0x22, 0x8b, 0xac], &[value.to_bits()]),
            expected,
            "f2i {value}"
        );
        // fload_0; f2l; l2i; ireturn: the low word of the long.
        let long = value as i64;
        assert_eq!(
            jvm_int(&[0x22, 0x8c, 0x88, 0xac], &[value.to_bits()]),
            long as i32,
            "f2l low word of {value}"
        );
        // ... and its high word: bipush 32; lushr
        assert_eq!(
            jvm_int(
                &[0x22, 0x8c, 0x10, 0x20, 0x7d, 0x88, 0xac],
                &[value.to_bits()]
            ),
            (long >> 32) as i32,
            "f2l high word of {value}"
        );
    }
    for value in [3.9f64, -3.9, 1e300, -1e300, f64::NAN] {
        let bits = value.to_bits();
        let words = [(bits >> 32) as u32, bits as u32];
        // dload_0; d2i; ireturn
        assert_eq!(
            jvm_int(&[0x26, 0x8e, 0xac], &words),
            value as i32,
            "d2i {value}"
        );
        // dload_0; d2l; l2i; ireturn
        assert_eq!(
            jvm_int(&[0x26, 0x8f, 0x88, 0xac], &words),
            value as i64 as i32,
            "d2l {value}"
        );
    }
}

/// JVMS 6.5 fcmp<op>, dcmp<op>: on a NaN operand the g forms push 1 and the l
/// forms -1.
#[test]
fn jvm_compare_bias_decides_nan() {
    for (a, b, ordered) in [
        (1.0f32, 2.0f32, Some(-1)),
        (2.0, 1.0, Some(1)),
        (1.0, 1.0, Some(0)),
        (f32::NAN, 1.0, None),
        (1.0, f32::NAN, None),
    ] {
        let floats = [a.to_bits(), b.to_bits()];
        // fload_0; fload_1; fcmp{l,g}; ireturn
        assert_eq!(
            jvm_int(&[0x22, 0x23, 0x95, 0xac], &floats),
            ordered.unwrap_or(-1)
        );
        assert_eq!(
            jvm_int(&[0x22, 0x23, 0x96, 0xac], &floats),
            ordered.unwrap_or(1)
        );
        let (a, b) = (f64::from(a).to_bits(), f64::from(b).to_bits());
        let doubles = [(a >> 32) as u32, a as u32, (b >> 32) as u32, b as u32];
        // dload_0; dload_2; dcmp{l,g}; ireturn
        assert_eq!(
            jvm_int(&[0x26, 0x28, 0x97, 0xac], &doubles),
            ordered.unwrap_or(-1)
        );
        assert_eq!(
            jvm_int(&[0x26, 0x28, 0x98, 0xac], &doubles),
            ordered.unwrap_or(1)
        );
    }
}

/// JVMS 6.5 frem, drem: the remainder of the truncating quotient, with the
/// sign of the dividend.
#[test]
fn jvm_float_remainder_runs() {
    for (a, b) in [(7.5f32, 2.0f32), (-7.5, 2.0), (-0.0, 7.0)] {
        // fload_0; fload_1; frem; f2i is not enough to see -0.0: compare bits
        // through fstore_2 and iload_2.
        let code = [0x22, 0x23, 0x72, 0x45, 0x1c, 0xac];
        assert_eq!(
            jvm_int(&code, &[a.to_bits(), b.to_bits()]) as u32,
            (a % b).to_bits(),
            "frem {a} {b}"
        );
        let (a, b) = (f64::from(a), f64::from(b));
        let (x, y) = (a.to_bits(), b.to_bits());
        let locals = [(x >> 32) as u32, x as u32, (y >> 32) as u32, y as u32];
        // dload_0; dload_2; drem; dstore 4; iload 4 / iload 5
        let high = [0x26, 0x28, 0x73, 0x39, 0x04, 0x15, 0x04, 0xac];
        let low = [0x26, 0x28, 0x73, 0x39, 0x04, 0x15, 0x05, 0xac];
        let bits = (u64::from(jvm_int(&high, &locals) as u32) << 32)
            | u64::from(jvm_int(&low, &locals) as u32);
        assert_eq!(bits, (a % b).to_bits(), "drem {a} {b}");
    }
}

/// Run Dalvik code that loads `v0..=v3` with `const`, applies `insn` and
/// returns the register pair at `v4`.
fn dalvik_wide(registers: [u32; 4], insn: &[u8]) -> u64 {
    let mut code = Vec::new();
    for (i, value) in registers.iter().enumerate() {
        // const vAA, #+BBBBBBBB
        code.extend([0x14, i as u8]);
        code.extend(value.to_le_bytes());
    }
    code.extend(insn);
    code.extend([0x10, 0x04]); // return-wide v4
    run_dalvik(&code, "Dalvik:LE:32:default")
        .read_register_u64("resultregw")
        .unwrap()
}

/// Dalvik shifts use the low 5 bits of an int count and the low 6 of a long
/// count, in the 23x, 2addr and lit8 forms.
#[test]
fn dalvik_shift_counts_are_masked() {
    let x = 0x8000_0041u32;
    let count = 33u32;
    for (op, expected) in [
        (0x98u8, x.wrapping_shl(count)),
        (0x99, (x as i32).wrapping_shr(count) as u32),
        (0x9a, x.wrapping_shr(count)),
    ] {
        // <op> v4, v0, v1
        assert_eq!(
            dalvik_wide([x, count, 0, 0], &[op, 4, 0, 1]) as u32,
            expected,
            "{op:#x}"
        );
        // <op>/2addr v0, v1; move v4, v0
        assert_eq!(
            dalvik_wide([x, count, 0, 0], &[op + 0x20, 0x10, 0x01, 0x04]) as u32,
            expected,
            "{op:#x}/2addr"
        );
        // <op>/lit8 v4, v0, #33
        assert_eq!(
            dalvik_wide([x, 0, 0, 0], &[op + 0x48, 4, 0, 33]) as u32,
            expected,
            "{op:#x}/lit8"
        );
    }
    let (low, high, count) = (0x41u32, 0x8000_0000u32, 65u32);
    let x = (u64::from(high) << 32) | u64::from(low);
    for (op, expected) in [
        (0xa3u8, x.wrapping_shl(count)),
        (0xa4, (x as i64).wrapping_shr(count) as u64),
        (0xa5, x.wrapping_shr(count)),
    ] {
        // <op> v4, v0, v2
        assert_eq!(
            dalvik_wide([low, high, count, 0], &[op, 4, 0, 2]),
            expected,
            "{op:#x}"
        );
        // <op>/2addr v0, v2; move-wide v4, v0
        assert_eq!(
            dalvik_wide([low, high, count, 0], &[op + 0x20, 0x20, 0x04, 0x04]),
            expected,
            "{op:#x}/2addr"
        );
    }
}

#[test]
fn dalvik_neg_double_negates_the_pair() {
    let bits = (-1.5f64).to_bits();
    // neg-double v4, v0
    let got = dalvik_wide([bits as u32, (bits >> 32) as u32, 0, 0], &[0x80, 0x04]);
    assert_eq!(got, 1.5f64.to_bits());
}

/// `rem-float`/`rem-double` are the floating-point remainder, and the `cmpg`
/// forms give 1 on NaN.
#[test]
fn dalvik_float_remainder_and_nan_bias() {
    for (a, b) in [(7.5f32, 2.0f32), (-7.5, 2.0), (-0.0, 7.0)] {
        let registers = [a.to_bits(), b.to_bits(), 0, 0];
        let expected = (a % b).to_bits();
        // rem-float v4, v0, v1 and rem-float/2addr v0, v1; move v4, v0
        assert_eq!(dalvik_wide(registers, &[0xaa, 4, 0, 1]) as u32, expected);
        assert_eq!(
            dalvik_wide(registers, &[0xca, 0x10, 0x01, 0x04]) as u32,
            expected
        );

        let (a, b) = (f64::from(a), f64::from(b));
        let (x, y) = (a.to_bits(), b.to_bits());
        let registers = [x as u32, (x >> 32) as u32, y as u32, (y >> 32) as u32];
        assert_eq!(dalvik_wide(registers, &[0xaf, 4, 0, 2]), (a % b).to_bits());
        assert_eq!(
            dalvik_wide(registers, &[0xcf, 0x20, 0x04, 0x04]),
            (a % b).to_bits()
        );
    }
    let nan = f32::NAN.to_bits();
    let one = 1.0f32.to_bits();
    for (op, expected) in [(0x2du8, -1i32), (0x2e, 1)] {
        for registers in [[nan, one, 0, 0], [one, nan, 0, 0]] {
            assert_eq!(
                dalvik_wide(registers, &[op, 4, 0, 1]) as u32 as i32,
                expected
            );
        }
    }
    let nan = f64::NAN.to_bits();
    let registers = [nan as u32, (nan >> 32) as u32, 0, 0];
    for (op, expected) in [(0x2fu8, -1i32), (0x30, 1)] {
        assert_eq!(
            dalvik_wide(registers, &[op, 4, 0, 2]) as u32 as i32,
            expected
        );
    }
}
