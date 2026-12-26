use super::*;
use crate::midend::orchestrate::render_nir_with_context;

/// A signed remainder of the first argument.
fn remainder_of_first_argument() -> PcodeFunction {
    let result = uniq(0x200, 8);
    PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x2000,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::IntSRem,
                    address: 0x2000,
                    output: Some(result.clone()),
                    inputs: vec![reg(0x08, 8), cst(2, 8)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Return,
                    address: 0x2001,
                    output: None,
                    inputs: vec![cst(0, 8), result],
                    asm_mnemonic: None,
                },
            ],
        }],
    }
}

/// Nothing names this function's parameter, so the output spells it by
/// position, in the code and in the variables reported beside it. The tree
/// that is verified keeps the builder's name.
#[test]
fn an_unnamed_parameter_is_printed_by_position() {
    let func = remainder_of_first_argument();
    let options = preview_options();
    let output = render_nir_with_context_output(&func, "mod_ll", 0x2000, &options, None, None)
        .expect("typed preview render");

    assert!(output.code.contains(" a1)"), "{}", output.code);
    assert!(!output.code.contains("param_1"), "{}", output.code);
    let variables: Vec<&str> = output
        .recovered_variables
        .as_deref()
        .expect("the in-process render reports its variables")
        .iter()
        .map(|variable| variable.name.as_str())
        .collect();
    assert!(variables.contains(&"a1"), "{variables:?}");
    assert!(!variables.contains(&"param_1"), "{variables:?}");
    let printed_hir = output.printed_hir.as_ref().expect("the verified tree");
    assert_eq!(printed_hir.params[0].name, "param_1");
    assert_eq!(output.surface_names["param_1"], "a1");
}

/// A name the function's hints carry stays; a hint that only fixes the arity
/// spells no name, so its parameter is still printed by position.
#[test]
fn a_parameter_named_by_its_hints_keeps_the_name() {
    let func = remainder_of_first_argument();
    let options = preview_options();
    let render = |param_name: &str| {
        let context = PreviewTypeContext {
            function_hints: Some(PreviewFunctionHints {
                param_names: vec![param_name.to_string()],
                ..Default::default()
            }),
            ..Default::default()
        };
        render_nir_with_context_output(&func, "mod_ll", 0x2000, &options, Some(&context), None)
            .expect("typed preview render")
            .code
    };
    let named = render("divisor_of_two");
    assert!(named.contains(" divisor_of_two)"), "{named}");
    let placeholder = render("param_1");
    assert!(placeholder.contains(" a1)"), "{placeholder}");
}

#[test]
fn typed_render_output_owns_all_pipeline_observations() {
    let func = remainder_of_first_argument();
    let options = preview_options();

    let legacy_code = render_nir_with_context(&func, "mod_ll", 0x2000, &options, None, None)
        .expect("legacy preview render");

    let output = render_nir_with_context_output(&func, "mod_ll", 0x2000, &options, None, None)
        .expect("typed preview render");

    assert_eq!(legacy_code, output.code);
    assert!(output.raw_hir.is_some());
    assert!(output.prehir.is_some());
    assert!(output.hir_function.is_some());
    let printed_hir = output
        .printed_hir
        .as_ref()
        .expect("typed preview render owns the final printed tree");
    // The code is that tree under the output's variable names, and nothing else.
    let mut surface = printed_hir.clone();
    fission_presentation::rename_variables(&mut surface, &output.surface_names);
    let (printed_code, _) = crate::render::render_hir_function_with_provenance(
        &surface,
        &options,
        None,
        crate::render::PrintProfile::Hir,
        &Default::default(),
    );
    assert_eq!(output.code, printed_code);
    assert!(output.recovered_variables.is_some());
    assert!(output.build_stats.is_some());
}

/// The structured return type is the one the signature line prints, so a
/// consumer never has to parse it out of the code.
#[test]
fn typed_render_output_return_type_is_the_printed_signature_type() {
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x2000,
            successors: vec![],
            ops: vec![PcodeOp {
                seq_num: 0,
                opcode: PcodeOpcode::Return,
                address: 0x2000,
                output: None,
                inputs: vec![cst(0, 8), cst(7, 4)],
                asm_mnemonic: None,
            }],
        }],
    };
    let options = preview_options();
    let output = render_nir_with_context_output(&func, "ret_fn", 0x2000, &options, None, None)
        .expect("typed preview render");
    let return_type = output
        .recovered_return_type
        .as_deref()
        .expect("the in-process render reports its return type");
    assert!(!return_type.is_empty());
    let signature = output
        .code
        .lines()
        .find(|line| line.contains("ret_fn("))
        .expect("the code prints the function's signature");
    assert!(
        signature.starts_with(&format!("{return_type} ret_fn(")),
        "signature `{signature}` does not start with the reported type `{return_type}`"
    );
}
