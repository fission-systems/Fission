//! `LOAD` whose space operand names the constant space.
//!
//! SLEIGH's dynamic `*[const]:N ptr` (Alpha `lda`, for one) is the pointer
//! value itself. The lifter owns that rule: it lowers the dereference to a
//! COPY / ZEXT / SUBPIECE, so the decompiler and the emulator read the same
//! p-code. A `LOAD` from the const space that still reaches the evaluator is
//! refused: the constant space has no storage, and reading it as memory (what
//! the evaluator once did) gave whatever another space held at that offset.

use fission_emulator::MachineState;
use fission_emulator::pcode::eval::Evaluator;
use fission_pcode_ir::ir::{PcodeOp, PcodeOpcode, Varnode};
use fission_solver::Solver;

fn varnode(space_id: u64, offset: u64, size: u32) -> Varnode {
    Varnode {
        space_id,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

fn space_operand(space_id: u64) -> Varnode {
    Varnode {
        space_id: 0,
        offset: space_id,
        size: 8,
        is_constant: true,
        constant_val: space_id as i64,
    }
}

fn load(
    state: &mut MachineState,
    space_id: u64,
    ptr: &Varnode,
    out: &Varnode,
) -> anyhow::Result<Vec<u8>> {
    let mut solver = Solver::new();
    Evaluator::new(state, &mut solver).step(&PcodeOp {
        seq_num: 0,
        opcode: PcodeOpcode::Load,
        address: 0x1000,
        output: Some(out.clone()),
        inputs: vec![space_operand(space_id), ptr.clone()],
        asm_mnemonic: None,
    })?;
    Ok(state
        .read_space(out.space_id, out.offset, out.size as usize)
        .unwrap())
}

#[test]
fn a_load_from_the_const_space_is_refused() {
    let mut state = MachineState::new();
    let layout = state.spaces_layout.clone();
    let ptr = varnode(layout.register, 0x10, 8);
    let address: u64 = 0x2000;
    state
        .write_space(ptr.space_id, ptr.offset, &address.to_le_bytes())
        .unwrap();
    // Something else lives at that address in another space; the const-space
    // load must not read it.
    state
        .write_space(layout.unique, address, &[0xaa; 8])
        .unwrap();

    let out8 = varnode(layout.register, 0x40, 8);
    let err = load(&mut state, layout.const_space, &ptr, &out8)
        .expect_err("a const-space LOAD is the lifter's to lower");
    assert!(err.to_string().contains("const space"), "{err}");
    assert_eq!(
        state.read_space(out8.space_id, out8.offset, 8).unwrap(),
        [0; 8],
        "the output is left as it was"
    );
    // Control: the same LOAD from a space with storage reads memory.
    assert_eq!(
        load(&mut state, layout.unique, &ptr, &out8).unwrap(),
        [0xaa; 8]
    );
}
