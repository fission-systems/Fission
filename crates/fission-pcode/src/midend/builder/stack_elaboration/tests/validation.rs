//! The typing rules, case by case: each case states the judgement it
//! exercises and the exact verdict. `wasm.rs` asks V8 for the same verdicts.

use super::*;
use BinOp::Add;
use Instr::*;
use ValType::{I32, I64};

fn function(params: &[ValType], results: &[ValType], body: Vec<Instr>) -> StackFunction {
    StackFunction {
        params: params.to_vec(),
        results: results.to_vec(),
        locals: vec![I32],
        body,
    }
}

fn block(params: &[ValType], results: &[ValType]) -> BlockType {
    BlockType {
        params: params.to_vec(),
        results: results.to_vec(),
    }
}

type Case = (&'static str, StackFunction, Result<(), ValidationError>);

pub(super) fn cases() -> Vec<Case> {
    use ValidationError::*;
    vec![
        ("empty function", function(&[], &[], vec![]), Ok(())),
        (
            "a value left over at the function end",
            function(&[], &[], vec![Const(I32, 1)]),
            Err(ExtraValues { at: vec![] }),
        ),
        (
            "a missing result",
            function(&[], &[I32], vec![]),
            Err(Underflow { at: vec![] }),
        ),
        (
            "an operation with one operand",
            function(&[], &[I32], vec![Const(I32, 1), Binary(I32, Add)]),
            Err(Underflow { at: vec![1] }),
        ),
        (
            "operands of the wrong width",
            function(
                &[],
                &[I32],
                vec![Const(I64, 1), Const(I32, 2), Binary(I32, Add)],
            ),
            Err(TypeMismatch {
                at: vec![2],
                expected: I32,
                found: I64,
            }),
        ),
        (
            "a block that does not produce its result",
            function(&[], &[I32], vec![Block(block(&[], &[I32]), vec![])]),
            Err(Underflow { at: vec![0] }),
        ),
        (
            "a block whose result arrives by branch",
            function(
                &[],
                &[I32],
                vec![Block(block(&[], &[I32]), vec![Const(I32, 1), Br(0)])],
            ),
            Ok(()),
        ),
        (
            "a branch carrying the wrong type",
            function(
                &[],
                &[I32],
                vec![Block(block(&[], &[I32]), vec![Const(I64, 1), Br(0)])],
            ),
            Err(TypeMismatch {
                at: vec![0, 1],
                expected: I32,
                found: I64,
            }),
        ),
        (
            "a branch to a loop passes the loop's parameters",
            function(
                &[],
                &[I32],
                vec![Const(I32, 0), Loop(block(&[I32], &[I32]), vec![Br(0)])],
            ),
            Ok(()),
        ),
        (
            "a branch to a block passes the block's results, not its parameters",
            function(
                &[],
                &[I64],
                vec![Const(I32, 0), Block(block(&[I32], &[I64]), vec![Br(0)])],
            ),
            Err(TypeMismatch {
                at: vec![1, 0],
                expected: I64,
                found: I32,
            }),
        ),
        (
            "an if without else must pass its parameters through",
            function(
                &[],
                &[I32],
                vec![
                    Const(I32, 1),
                    If(block(&[], &[I32]), vec![Const(I32, 2)], vec![]),
                ],
            ),
            Err(Underflow { at: vec![1] }),
        ),
        (
            "an if without else whose parameters are its results",
            function(
                &[],
                &[I32],
                vec![
                    Const(I32, 5),
                    Const(I32, 1),
                    If(
                        block(&[I32], &[I32]),
                        vec![Const(I32, 1), Binary(I32, Add)],
                        vec![],
                    ),
                ],
            ),
            Ok(()),
        ),
        (
            "after unreachable, pops yield whatever is needed",
            function(&[], &[I32], vec![Unreachable, Binary(I32, Add)]),
            Ok(()),
        ),
        (
            "after unreachable, a known value still has its type",
            function(
                &[],
                &[I32],
                vec![Unreachable, Const(I64, 0), Binary(I32, Add)],
            ),
            Err(TypeMismatch {
                at: vec![2],
                expected: I32,
                found: I64,
            }),
        ),
        (
            "select of two unknowns yields an unknown",
            function(&[], &[I64], vec![Unreachable, Select]),
            Ok(()),
        ),
        (
            "after return, the frame end still checks what was pushed",
            function(&[], &[I32], vec![Const(I32, 1), Return, Binary(I64, Add)]),
            Err(TypeMismatch {
                at: vec![],
                expected: I32,
                found: I64,
            }),
        ),
        (
            "after unreachable, a frame cannot end with extra values",
            function(
                &[],
                &[],
                vec![Block(block(&[], &[]), vec![Unreachable, Const(I32, 1)])],
            ),
            Err(ExtraValues { at: vec![0] }),
        ),
        (
            "a branch from reachable code needs its values",
            function(&[], &[I32], vec![Block(block(&[], &[I32]), vec![Br(0)])]),
            Err(Underflow { at: vec![0, 0] }),
        ),
        (
            "a branch past the function",
            function(&[], &[], vec![Br(1)]),
            Err(UnknownLabel {
                at: vec![0],
                depth: 1,
            }),
        ),
        (
            "a branch to the function returns",
            function(&[], &[I32], vec![Const(I32, 1), Br(0)]),
            Ok(()),
        ),
        (
            "a local that does not exist",
            function(&[I64], &[], vec![LocalGet(2), Drop]),
            Err(UnknownLocal {
                at: vec![0],
                index: 2,
            }),
        ),
        (
            "a parameter is local 0",
            function(&[I64], &[I64], vec![LocalGet(0)]),
            Ok(()),
        ),
        (
            "setting a local to the wrong type",
            function(&[I64], &[], vec![Const(I32, 1), LocalSet(0)]),
            Err(TypeMismatch {
                at: vec![1],
                expected: I64,
                found: I32,
            }),
        ),
        (
            "select of two different types",
            function(
                &[],
                &[I32],
                vec![Const(I32, 1), Const(I64, 2), Const(I32, 0), Select],
            ),
            Err(OperandsDisagree { at: vec![3] }),
        ),
        (
            "a value left over in a block",
            function(&[], &[], vec![Block(block(&[], &[]), vec![Const(I32, 1)])]),
            Err(ExtraValues { at: vec![0] }),
        ),
        (
            "br_if leaves its values when not taken",
            function(
                &[],
                &[I32],
                vec![Block(
                    block(&[], &[I32]),
                    vec![Const(I32, 1), Const(I32, 0), BrIf(0)],
                )],
            ),
            Ok(()),
        ),
        (
            "br_if needs an i32 condition",
            function(
                &[],
                &[],
                vec![Block(block(&[], &[]), vec![Const(I64, 0), BrIf(0)])],
            ),
            Err(TypeMismatch {
                at: vec![0, 1],
                expected: I32,
                found: I64,
            }),
        ),
        (
            "a block cannot reach below its parameters",
            function(
                &[],
                &[I32],
                vec![
                    Const(I32, 1),
                    Const(I32, 2),
                    Block(block(&[I32], &[I32]), vec![Binary(I32, Add)]),
                ],
            ),
            Err(Underflow { at: vec![2, 0] }),
        ),
        (
            "two results",
            function(
                &[],
                &[I32, I64],
                vec![Block(
                    block(&[], &[I32, I64]),
                    vec![Const(I32, 1), Const(I64, 2)],
                )],
            ),
            Ok(()),
        ),
        (
            "two results in the wrong order",
            function(&[], &[I32, I64], vec![Const(I64, 2), Const(I32, 1)]),
            Err(TypeMismatch {
                at: vec![],
                expected: I64,
                found: I32,
            }),
        ),
        (
            "the else arm is checked on its own",
            function(
                &[],
                &[I32],
                vec![
                    Const(I32, 1),
                    If(block(&[], &[I32]), vec![Const(I32, 2)], vec![Const(I64, 3)]),
                ],
            ),
            Err(TypeMismatch {
                at: vec![1],
                expected: I32,
                found: I64,
            }),
        ),
    ]
}

#[test]
fn each_typing_rule_gives_its_verdict() {
    let cases = cases();
    for (name, function, expected) in &cases {
        assert_eq!(&validate(function), expected, "{name}");
        // Elaboration validates first and refuses exactly what validation
        // refuses.
        for storage in [StackStorage::Typed, StackStorage::Memory] {
            assert_eq!(
                elaborate(function, storage).err().as_ref(),
                expected.as_ref().err(),
                "{name}"
            );
        }
    }
    eprintln!("hand-written cases: {}", cases.len());
}

#[test]
fn a_valid_mutant_elaborates_to_what_the_reference_computes() {
    // Mutation makes programs the generator would not: inserted
    // `unreachable`, swapped instructions, retyped constants. The ones that
    // still validate must still run correctly, and the reference interpreter
    // (which trusts validation) must not fail on them.
    let mut rng = Rng(0xa11d);
    let (mut valid, mut runs) = (0u64, 0u64);
    for seed in 0..3000 {
        let mut function = random_function(seed, Dialect::Full);
        super::wasm::mutate(&mut function, &mut rng);
        if validate(&function).is_err() {
            continue;
        }
        valid += 1;
        let elaborations = [
            elaborate(&function, StackStorage::Typed).expect("valid"),
            elaborate(&function, StackStorage::Memory).expect("valid"),
        ];
        for run in 0..6 {
            let args = arguments(&function, run, Dialect::Full);
            let Some(expected) = interpret(&function, &args, FUEL) else {
                continue;
            };
            runs += 1;
            for e in &elaborations {
                let interface = interface_of(e, function.params.len());
                let got = execute_with_memory(&e.function, &interface, &args, false, run, STEPS);
                assert_eq!(got, Ok(expected.clone()), "seed {seed}\n{function:#?}");
            }
        }
    }
    eprintln!("valid mutants: {valid} of 3000, {runs} runs equal to the reference");
    assert!(valid > 300);
}
