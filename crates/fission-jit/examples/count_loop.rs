//! Compile a guest loop and run it under an instruction budget.
//!
//! `cargo run -p fission-jit --example count_loop`

use fission_jit::{GuestBlock, GuestSpaces, JitContext, JitEngine, JitExitReason};
use fission_pcode_ir::ir::{PcodeOp, PcodeOpcode, Varnode};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    if !JitEngine::is_supported_host() {
        println!("no JIT on this host");
        return Ok(());
    }
    let spaces = GuestSpaces {
        register: 1,
        unique: 2,
        ram: 3,
    };
    let varnode = |space_id, offset, size| Varnode {
        space_id,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    };
    let op = |opcode, inputs, output| PcodeOp {
        opcode,
        inputs,
        output,
        address: 0x1000,
        seq_num: 0,
        asm_mnemonic: None,
    };

    // loop: count = count - 1; if (count != 0) goto loop
    let count = varnode(spaces.register, 0, 8);
    let more = varnode(spaces.unique, 0x80, 1);
    let mut block = GuestBlock::new(0x1000, spaces);
    block.push_instruction(
        &[op(
            PcodeOpcode::IntSub,
            vec![count.clone(), Varnode::constant(1, 8)],
            Some(count.clone()),
        )],
        0x1004,
    )?;
    block.push_instruction(
        &[
            op(
                PcodeOpcode::IntNotEqual,
                vec![count, Varnode::constant(0, 8)],
                Some(more.clone()),
            ),
            op(
                PcodeOpcode::CBranch,
                vec![varnode(spaces.ram, 0x1000, 8), more],
                None,
            ),
        ],
        0x1008,
    )?;

    let mut engine = JitEngine::new(64 * 1024)?;
    engine.install(&block)?;

    let mut context = JitContext::new(1_500);
    context.regs[0] = 1_000;
    let mut runs = 1;
    let mut exit = engine.run(0x1000, &mut context)?;
    while exit.reason == JitExitReason::BudgetExhausted {
        context.set_budget(1_500);
        exit = engine.run(exit.pc, &mut context)?;
        runs += 1;
    }
    println!(
        "left the loop for 0x{:x} after {runs} runs, count = {}",
        exit.pc, context.regs[0]
    );
    Ok(())
}
