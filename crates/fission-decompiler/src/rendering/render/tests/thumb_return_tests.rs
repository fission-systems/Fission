use super::*;

#[test]
fn thumb_guarded_write_reaches_implicit_return_slot() {
    use fission_sleigh::runtime::{DecodeContract, DecodeMemoryContext, RuntimeSleighFrontend};

    const LANGUAGE: &str = "ARM:LE:32:v8";
    // cmp r1,#0; itt eq; moveq r0,#0; bxeq lr; movs r0,#42; bx lr
    let code = vec![0, 0x29, 4, 0xbf, 0, 0x20, 0x70, 0x47, 42, 0x20, 0x70, 0x47];
    let frontend = RuntimeSleighFrontend::new_for_language(LANGUAGE).expect("ARM runtime");
    let entry = frontend.normalize_low_bit_code_address(0x1001);
    let lifted = frontend
        .lift_raw_pcode_function_with_context_and_memory_context(
            &code,
            entry.address,
            DecodeContract::strict_function(32),
            &DecodeMemoryContext::default(),
            entry.context_override,
        )
        .expect("lift Thumb function");
    assert_eq!(lifted.function.blocks.len(), 5);
    let binary = test_binary_with_code("thumb_return.elf", LANGUAGE, code);
    let mut options = nir_options_with_recovery(&binary, false, false);
    options.pe_x64_only = false;
    let output = render_nir_with_context_output(
        &lifted.function,
        "choose",
        entry.address,
        &options,
        None,
        None,
    )
    .expect("render Thumb function");
    assert!(output.code.contains("return 42;"), "{}", output.code);
    let zero_reaches_return = output.code.contains("return 0;")
        || output.code.lines().any(|line| {
            line.trim()
                .strip_suffix(" = 0;")
                .is_some_and(|name| output.code.contains(&format!("return {name};")))
        });
    assert!(zero_reaches_return, "{}", output.code);
}
