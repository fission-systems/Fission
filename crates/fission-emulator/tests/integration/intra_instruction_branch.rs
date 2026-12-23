//! A register read after a branch *inside* one instruction.
//!
//! AArch64 `csel` lifts to a p-code `CBRANCH` that skips the copy of its
//! second operand. An engine that caches a register at its first read -- as
//! the removed Cranelift JIT did -- loses it when that first read sits in the
//! skipped arm: the cache has no definition on the taken path, so a later
//! read of the same register gets zero. `cmp w1,#2; mov w8,#2;
//! csel w10,wzr,w8,eq; mov w0,w8; ret` returned 0 where the hardware returns
//! 2. This pins the interpreter to what the hardware returns.
//!
//! The expected values are native: the same three sequences, built as naked
//! functions and run on an AArch64 host, return
//!
//! ```text
//! b=1 h=2 k=2 m=0
//! b=2 h=2 k=0 m=2
//! b=3 h=2 k=2 m=0
//! ```

use std::path::PathBuf;

use fission_emulator::arch::ArchInfo;
use fission_emulator::block::GuestInsn;
use fission_emulator::core::{Emulator, RunOutcome};
use fission_emulator::interp::InterpExit;
use fission_emulator::os::LinuxEnv;
use fission_emulator::{BareMetalEnv, MachineState};
use fission_loader::loader::LoadedBinary;
use fission_pcode_ir::ir::{PcodeOp, PcodeOpcode, Varnode};
use fission_sleigh::runtime::RuntimeSleighFrontend;

/// Where `ret` lands. Nothing is mapped there; the run stops on arrival.
const SENTINEL: u64 = 0xDEAD_0000;

fn aarch64() -> Emulator {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/aarch64_control_flow.elf");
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
    let mut emu =
        Emulator::new(state, binary, sleigh, arch, Box::new(LinuxEnv::new())).expect("emulator");
    emu.apply_linux_image(info).expect("image");
    emu
}

/// Run `code` at the image entry as `f(a, b)` and return `w0`.
fn call(code: &[u32], a: u64, b: u64) -> u64 {
    let mut emu = aarch64();
    let entry = emu.pc;
    let bytes: Vec<u8> = code.iter().flat_map(|w| w.to_le_bytes()).collect();
    emu.state
        .write_ram_unprotected(entry, &bytes)
        .expect("write code");
    emu.write_register_u64("x0", a).unwrap();
    emu.write_register_u64("x1", b).unwrap();
    // Garbage in the registers the sequence writes, so a stale or zero read
    // cannot pass by accident.
    emu.write_register_u64("x8", 0x5555_5555_5555_5555).unwrap();
    emu.write_register_u64("x10", 0x6666_6666_6666_6666)
        .unwrap();
    emu.write_register_u64("x30", SENTINEL).unwrap();
    let outcome = emu.run_until_pc(SENTINEL).expect("run");
    assert!(matches!(outcome, RunOutcome::Returned), "{outcome:?}");
    emu.read_register_u64("x0").unwrap() & 0xFFFF_FFFF
}

const CMP_W1_2: u32 = 0x7100_083f;
const MOV_W8_2: u32 = 0x5280_0048;
const CSEL_W10_WZR_W8_EQ: u32 = 0x1a88_03ea;
const CSEL_W10_W8_WZR_EQ: u32 = 0x1a9f_010a;
const MOV_W0_W8: u32 = 0x2a08_03e0;
const MOV_W0_W10: u32 = 0x2a0a_03e0;
const RET: u32 = 0xd65f_03c0;

const H: [u32; 5] = [CMP_W1_2, MOV_W8_2, CSEL_W10_WZR_W8_EQ, MOV_W0_W8, RET];
const K: [u32; 5] = [CMP_W1_2, MOV_W8_2, CSEL_W10_WZR_W8_EQ, MOV_W0_W10, RET];
const M: [u32; 5] = [CMP_W1_2, MOV_W8_2, CSEL_W10_W8_WZR_EQ, MOV_W0_W10, RET];

/// (b, h, k, m) as the hardware computes them.
const NATIVE: [(u64, u64, u64, u64); 3] = [(1, 2, 2, 0), (2, 2, 0, 2), (3, 2, 2, 0)];

#[test]
fn matches_native_csel() {
    for (b, h, k, m) in NATIVE {
        assert_eq!(call(&H, 1, b), h, "h(1, {b})");
        assert_eq!(call(&K, 1, b), k, "k(1, {b})");
        assert_eq!(call(&M, 1, b), m, "m(1, {b})");
    }
}

const X64: &str = "x86:LE:64:default";

fn bare() -> Emulator {
    let env = Box::new(BareMetalEnv::new());
    Emulator::from_image(MachineState::new(), X64, "ELF", env).expect("emulator")
}

/// A jump whose guest address is a small number was read as a distance in
/// p-code operations and fell through to the next instruction. The lifter
/// marks a distance by its constant space. Only the low 32 bits were read,
/// so an address just above 2^32 went wrong too.
#[test]
fn a_low_guest_address_is_not_a_distance() {
    let sleigh = RuntimeSleighFrontend::new_for_language(X64).expect("frontend");
    for (name, code, pc, target) in [
        ("jmp 1", [0xEB, 0xEF], 0x10, 0x1),
        ("jnz 1", [0x75, 0xEF], 0x10, 0x1),
        ("jmp 2^32 + 1", [0xEB, 0xEF], 0x1_0000_0010, 0x1_0000_0001),
    ] {
        let mut bytes = [0u8; 16];
        bytes[..2].copy_from_slice(&code);
        let (ops, len) = sleigh.decode_and_lift_with_len(&bytes, pc).expect("lift");
        let len = len as u32;
        let exit = bare()
            .interpret_translation_block(&[GuestInsn { pc, len, ops }])
            .expect("run");
        assert!(
            matches!(exit, InterpExit::Branch(to) if to == target),
            "{name} did not reach its target"
        );
    }
}

/// One instruction that adds 1 to a register, then one that branches `delta`
/// operations away from its only operation.
fn branch_by(delta: i64) -> (Emulator, Vec<GuestInsn>) {
    let mut emu = bare();
    emu.max_inst = Some(4);
    let counter = Varnode {
        space_id: emu.state.register_space(),
        offset: 0x40,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let op = |opcode, output, inputs| PcodeOp {
        seq_num: 0,
        opcode,
        address: 0,
        output,
        inputs,
        asm_mnemonic: None,
    };
    let one = Varnode::constant(1, 4);
    let add = op(
        PcodeOpcode::IntAdd,
        Some(counter.clone()),
        vec![counter, one],
    );
    let branch = op(PcodeOpcode::Branch, None, vec![Varnode::constant(delta, 4)]);
    let insn = |pc, op| GuestInsn {
        pc,
        len: 4,
        ops: vec![op],
    };
    (emu, vec![insn(0x1000, add), insn(0x1004, branch)])
}

/// A distance of zero is the branch itself. It was read as the block's first
/// operation, so the instruction before the branch ran again. Only the
/// instruction limit ends the loop.
#[test]
fn a_zero_distance_stays_on_the_branch() {
    let (mut emu, insns) = branch_by(0);
    emu.interpret_translation_block(&insns).expect("a loop");
    let register = emu.state.register_space();
    assert_eq!(
        emu.state.read_space(register, 0x40, 4).unwrap(),
        [1, 0, 0, 0]
    );
}

/// No label reaches another instruction. Such a distance was read as an index
/// into the whole block.
#[test]
fn a_distance_out_of_the_instruction_is_refused() {
    for delta in [-1, 2] {
        let (mut emu, insns) = branch_by(delta);
        let error = emu.interpret_translation_block(&insns).err();
        let error = error.expect("a malformed block").to_string();
        assert!(error.contains("outside its instruction"), "{error}");
    }
}
