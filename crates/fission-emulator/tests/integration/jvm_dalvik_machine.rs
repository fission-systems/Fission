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
/// `TruncOverflow::SaturateSigned`. (JVM's `f2i`/`d2i`/`f2l`/`d2l` are not
/// run: `JVM.slaspec` lowers them to `round`, a float-to-float rounding, so the
/// result is not an integer at all; see the PR notes.)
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
