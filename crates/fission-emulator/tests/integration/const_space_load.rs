//! `LOAD` whose space operand names the constant space.
//!
//! SLEIGH's dynamic `*[const]:N ptr` (Alpha `lda`, for one) lifts to a `LOAD`
//! from the `const` space. The constant space has no storage: the value at
//! "address" `ptr` is `ptr` itself. The evaluator used to read the constant
//! space as if it held memory.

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

fn load(state: &mut MachineState, space_id: u64, ptr: &Varnode, out: &Varnode) -> Vec<u8> {
    let mut solver = Solver::new();
    Evaluator::new(state, &mut solver)
        .step(&PcodeOp {
            seq_num: 0,
            opcode: PcodeOpcode::Load,
            address: 0x1000,
            output: Some(out.clone()),
            inputs: vec![space_operand(space_id), ptr.clone()],
            asm_mnemonic: None,
        })
        .expect("LOAD runs");
    state
        .read_space(out.space_id, out.offset, out.size as usize)
        .unwrap()
}

#[test]
fn a_load_from_the_const_space_yields_the_pointer() {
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
    assert_eq!(
        load(&mut state, layout.const_space, &ptr, &out8),
        address.to_le_bytes()
    );
    let out4 = varnode(layout.register, 0x60, 4);
    assert_eq!(
        load(&mut state, layout.const_space, &ptr, &out4),
        (address as u32).to_le_bytes(),
        "a narrower output keeps the low bytes"
    );
    // Control: the same LOAD from a space with storage reads memory.
    assert_eq!(load(&mut state, layout.unique, &ptr, &out8), [0xaa; 8]);
}
