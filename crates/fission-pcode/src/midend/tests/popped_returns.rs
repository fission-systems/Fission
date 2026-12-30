//! A callee that removes its own stack arguments pops the return address,
//! drops the arguments and jumps. That jump is a return: read as a tail call
//! it would call through the caller's return address, and the value the
//! function computed would be lost.

use super::*;
use crate::midend::cfg::with_popped_returns;

const BASE: u64 = 0x8000;

type Insn = Vec<(PcodeOpcode, Option<Varnode>, Vec<Varnode>)>;

fn function(insns: Vec<Insn>) -> PcodeFunction {
    let mut ops = Vec::new();
    for (index, insn) in insns.into_iter().enumerate() {
        for (opcode, output, inputs) in insn {
            ops.push(PcodeOp {
                seq_num: ops.len() as u32,
                opcode,
                address: BASE + 2 * index as u64,
                output,
                inputs,
                asm_mnemonic: None,
            });
        }
    }
    PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: BASE,
            successors: vec![],
            ops,
        }],
    }
}

/// A 16-bit convention that returns a byte in `a()` and a word in `x()`, as
/// STM8's does: the stack pointer names the next free byte, so the return
/// address starts one above it, and the arguments follow.
fn two_result_options() -> MlilPreviewOptions {
    MlilPreviewOptions {
        pe_x64_only: false,
        is_64bit: false,
        is_big_endian: true,
        pointer_size: 2,
        format: "ELF".to_string(),
        calling_convention: CallingConvention::Generic,
        cspec_stack_pointer_offset: Some(sp().offset),
        cspec_stack_arg_base: Some(3),
        cspec_extrapop: Some(2),
        cspec_return_offset: Some(a().offset),
        cspec_return_live_outs: Some(vec![(a().offset, 1), (x().offset, 2)]),
        ..Default::default()
    }
}

fn a() -> Varnode {
    reg(0x0, 1)
}

fn x() -> Varnode {
    reg(0x2, 2)
}

fn y() -> Varnode {
    reg(0x4, 2)
}

fn sp() -> Varnode {
    reg(0x6, 2)
}

/// `ld/ldw dest, (disp, sp)`
fn load_argument(dest: Varnode, disp: i64) -> Insn {
    let address = uniq(0x100, 2);
    vec![
        (
            PcodeOpcode::IntAdd,
            Some(address.clone()),
            vec![sp(), cst(disp, 2)],
        ),
        (PcodeOpcode::Load, Some(dest), vec![cst(3, 2), address]),
    ]
}

/// `popw y; addw sp, #2; jp (y)`
fn leave_through_the_return_address() -> Vec<Insn> {
    let mut pop = load_argument(y(), 1);
    pop.push((PcodeOpcode::IntAdd, Some(sp()), vec![sp(), cst(2, 2)]));
    vec![
        pop,
        vec![(PcodeOpcode::IntAdd, Some(sp()), vec![sp(), cst(2, 2)])],
        vec![(PcodeOpcode::BranchInd, None, vec![y()])],
    ]
}

fn result_register(body: Vec<Insn>) -> Result<Option<u64>, MlilPreviewError> {
    let func = function([body, leave_through_the_return_address()].concat());
    let rewritten = with_popped_returns(&func, &two_result_options())?;
    let (func, options) = rewritten.expect("the jump goes to the popped return address");
    assert_eq!(
        func.blocks[0].ops.last().map(|op| op.opcode),
        Some(PcodeOpcode::Return)
    );
    Ok(options.cspec_return_offset)
}

#[test]
fn the_result_register_is_the_one_the_function_wrote() {
    assert_eq!(
        result_register(vec![load_argument(x(), 3)]),
        Ok(Some(x().offset))
    );
    assert_eq!(
        result_register(vec![load_argument(a(), 3)]),
        Ok(Some(a().offset))
    );
}

#[test]
fn two_result_registers_left_for_the_caller_are_refused() {
    assert_eq!(
        result_register(vec![load_argument(a(), 3), load_argument(x(), 4)]),
        Err(MlilPreviewError::UnsupportedCfgBranchTarget)
    );
}

#[test]
fn a_jump_through_an_argument_stays_a_jump() {
    let func = function(vec![
        load_argument(y(), 3),
        vec![(PcodeOpcode::BranchInd, None, vec![y()])],
    ]);
    assert!(
        with_popped_returns(&func, &two_result_options())
            .expect("nothing to refuse")
            .is_none()
    );
}

/// `mov eax, 7; pop ecx; add esp, 8; jmp ecx` on i386.
#[test]
fn a_callee_that_drops_its_arguments_returns_its_value() {
    let (eax, ecx, esp) = (reg(0x0, 4), reg(0x4, 4), reg(0x10, 4));
    let func = function(vec![
        vec![(PcodeOpcode::Copy, Some(eax), vec![cst(7, 4)])],
        vec![
            (
                PcodeOpcode::Load,
                Some(ecx.clone()),
                vec![cst(3, 4), esp.clone()],
            ),
            (
                PcodeOpcode::IntAdd,
                Some(esp.clone()),
                vec![esp.clone(), cst(4, 4)],
            ),
        ],
        vec![(PcodeOpcode::IntAdd, Some(esp.clone()), vec![esp, cst(8, 4)])],
        vec![(PcodeOpcode::BranchInd, None, vec![ecx])],
    ]);
    let mut options = MlilPreviewOptions {
        pe_x64_only: false,
        is_64bit: false,
        pointer_size: 4,
        format: "ELF".to_string(),
        calling_convention: CallingConvention::X86_32,
        ..Default::default()
    };
    apply_cspec_for_convention(&mut options);
    let code = render_mlil_preview(&func, "f", BASE, &options).expect("preview render");
    assert!(code.contains("return 7;"), "{code}");
}
