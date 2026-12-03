//! Every printed statement, condition and return carries the address of the
//! instruction it was lowered from (`StmtOrigin` -> `RecoveredLineMapping`),
//! calls or no calls.

use super::*;

fn op(
    seq_num: u32,
    opcode: PcodeOpcode,
    address: u64,
    output: Option<Varnode>,
    inputs: Vec<Varnode>,
) -> PcodeOp {
    PcodeOp {
        seq_num,
        opcode,
        address,
        output,
        inputs,
        asm_mnemonic: None,
    }
}

/// `if (rcx == 0) return 7; else { rax = rcx + 5; return rax; }`, with no
/// call anywhere: before statement origins it mapped no line at all.
fn branchy_function_without_calls() -> PcodeFunction {
    let is_zero = uniq(0x100, 1);
    let sum = reg(0x00, 8);
    let taken = Varnode {
        space_id: 1,
        offset: 0x5030,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x5000,
                successors: vec![],
                ops: vec![
                    op(
                        0,
                        PcodeOpcode::IntEqual,
                        0x5000,
                        Some(is_zero.clone()),
                        vec![reg(0x08, 8), cst(0, 8)],
                    ),
                    op(1, PcodeOpcode::CBranch, 0x5004, None, vec![taken, is_zero]),
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x5010,
                successors: vec![],
                ops: vec![
                    op(
                        0,
                        PcodeOpcode::IntAdd,
                        0x5010,
                        Some(sum.clone()),
                        vec![reg(0x08, 8), cst(5, 8)],
                    ),
                    op(0, PcodeOpcode::Return, 0x5014, None, vec![cst(0, 8), sum]),
                ],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x5030,
                successors: vec![],
                ops: vec![op(
                    0,
                    PcodeOpcode::Return,
                    0x5030,
                    None,
                    vec![cst(0, 8), cst(7, 8)],
                )],
            },
        ],
    }
}

fn instruction_addresses(func: &PcodeFunction) -> Vec<u64> {
    func.blocks
        .iter()
        .flat_map(|block| block.ops.iter().map(|op| op.address))
        .collect()
}

#[test]
fn a_function_without_calls_maps_its_condition_and_returns() {
    let func = branchy_function_without_calls();
    let output =
        render_nir_with_context_output(&func, "branchy", 0x5000, &preview_options(), None, None)
            .expect("render");
    let code = output.code.clone();
    let lines: Vec<&str> = code.lines().collect();
    let mapped = |predicate: &dyn Fn(&str) -> bool| -> Vec<(usize, Vec<u64>)> {
        output
            .line_mappings
            .iter()
            .filter(|mapping| predicate(lines[mapping.line_number - 1].trim()))
            .map(|mapping| (mapping.line_number, mapping.addresses.clone()))
            .collect()
    };

    // The test is the conditional branch.
    let conditions = mapped(&|line| line.starts_with("if ("));
    assert!(
        conditions
            .iter()
            .any(|(_, addresses)| addresses.contains(&0x5004)),
        "the `if` line maps to the CBRANCH:\n{code}\n{:?}",
        output.line_mappings
    );
    // Each `return` maps to its own RETURN instruction.
    let returns = mapped(&|line| line.starts_with("return"));
    let return_addresses: Vec<u64> = returns.iter().flat_map(|(_, a)| a.clone()).collect();
    assert!(return_addresses.contains(&0x5014), "{code}\n{returns:?}");
    assert!(return_addresses.contains(&0x5030), "{code}\n{returns:?}");

    // Every statement, condition and return line is mapped.
    let mapped_lines: std::collections::BTreeSet<usize> = output
        .line_mappings
        .iter()
        .map(|mapping| mapping.line_number)
        .collect();
    for (index, line) in lines.iter().enumerate() {
        let text = line.trim();
        let is_statement =
            text.starts_with("if (") || text.starts_with("return") || text.contains(" = ");
        let is_declaration = line.starts_with("    ")
            && !line.starts_with("        ")
            && !text.contains(" = ")
            && text.ends_with(';');
        if is_statement && !is_declaration {
            assert!(
                mapped_lines.contains(&(index + 1)),
                "line {} `{text}` has no instruction:\n{code}",
                index + 1
            );
        }
    }
}

#[test]
fn line_mapping_addresses_are_instructions_of_the_function() {
    let func = branchy_function_without_calls();
    let instructions = instruction_addresses(&func);
    let output =
        render_nir_with_context_output(&func, "branchy", 0x5000, &preview_options(), None, None)
            .expect("render");
    assert!(!output.line_mappings.is_empty(), "{}", output.code);
    let line_count = output.code.lines().count();
    for mapping in &output.line_mappings {
        assert!(
            (1..=line_count).contains(&mapping.line_number),
            "{mapping:?}"
        );
        for address in &mapping.addresses {
            assert!(
                instructions.contains(address),
                "{address:#x} is not an instruction of the function: {mapping:?}"
            );
        }
    }
}
