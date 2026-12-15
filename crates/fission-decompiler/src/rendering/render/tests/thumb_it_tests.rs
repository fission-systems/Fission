//! Thumb-2 IT blocks: each conditional instruction is lifted as a same-block
//! skip around its guarded body, so the guarded write shares one basic block
//! with the code after it.

use super::*;
use fission_sleigh::runtime::{DecodeContract, DecodeMemoryContext, RuntimeSleighFrontend};

const LANGUAGE: &str = "ARM:LE:32:v8";

fn render_thumb(name: &str, code: Vec<u8>) -> String {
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
    let binary = test_binary_with_code(&format!("{name}.elf"), LANGUAGE, code);
    let mut options = nir_options_with_recovery(&binary, false, false);
    options.pe_x64_only = false;
    render_nir_with_context_output(&lifted.function, name, entry.address, &options, None, None)
        .unwrap_or_else(|err| panic!("render {name}: {err}"))
        .code
}

/// `if (r1 == 0) return 0; return 42;` with the early return in an IT block.
/// The guarded `r0 = 0` must reach the return only under the `r1 == 0` guard.
#[test]
fn thumb_guarded_write_reaches_the_return_under_its_guard() {
    // cmp r1,#0; itt eq; moveq r0,#0; bxeq lr; movs r0,#42; bx lr
    let code = vec![0, 0x29, 4, 0xbf, 0, 0x20, 0x70, 0x47, 42, 0x20, 0x70, 0x47];
    let code = render_thumb("choose", code);
    assert!(code.contains("return 42;"), "{code}");
    assert!(
        code.contains("!param_2") || code.contains("param_2 == 0"),
        "the zero is returned only when r1 == 0: {code}"
    );
    let zero_reaches_return = code.contains("return 0;")
        || code.lines().any(|line| {
            line.trim()
                .strip_suffix(" = 0;")
                .is_some_and(|name| code.contains(&format!("return {name};")))
        });
    assert!(zero_reaches_return, "{code}");
}

/// The FreshBench armv7 `mk_vhost_lookup` shape: a list walk whose match
/// exit is an IT block that zeroes the cursor and returns.
///
/// ```text
///     push {r4, lr}; ldr r0, [r0]
/// 1:  cmp r0, r1; itt eq; moveq r0, #0; popeq {r4, pc}
///     ldr r2, [r0, #-52]; cmp r2, r3; beq 2f; ldr r0, [r0]; b 1b
/// 2:  subs r0, #52; pop {r4, pc}
/// ```
///
/// The `ldr r2, [r0, #-52]` runs only on the path that skipped `r0 = 0`, so
/// it reads the list cursor, not address -52; and the guarded write must
/// update the cursor's own variable, or the fall-through reads a variable
/// that only the skipped path assigned.
#[test]
fn thumb_it_exit_inside_a_loop_keeps_the_loop_cursor() {
    let code = vec![
        0x10, 0xb5, 0x00, 0x68, 0x88, 0x42, 0x04, 0xbf, 0x00, 0x20, 0x10, 0xbd, 0x50, 0xf8, 0x34,
        0x2c, 0x9a, 0x42, 0x01, 0xd0, 0x00, 0x68, 0xf5, 0xe7, 0x34, 0x38, 0x10, 0xbd,
    ];
    let code = render_thumb("lookup", code);
    let assignment = |line: &str| {
        let (lhs, rhs) = line.trim().split_once(" = ")?;
        lhs.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
            .then(|| (lhs.to_string(), rhs.to_string()))
    };
    // `cur = *cur`, however it is cast.
    let cursor = code
        .lines()
        .filter_map(assignment)
        .find(|(lhs, rhs)| rhs.contains(&format!("*{lhs})")) || rhs.contains(&format!("*{lhs};")))
        .map(|(lhs, _)| lhs)
        .unwrap_or_else(|| panic!("the loop advances its cursor: {code}"));
    // The match exit returns 0. The guarded `r0 = 0` may be folded into that
    // return (it is dead there); if it is still printed, it must write the
    // cursor itself, not a fresh variable the fall-through would then read.
    let zero_writes: Vec<String> = code
        .lines()
        .filter_map(assignment)
        .filter(|(_, rhs)| rhs == "0;" || rhs.ends_with("(0);"))
        .map(|(lhs, _)| lhs)
        .collect();
    assert!(
        zero_writes.iter().all(|lhs| *lhs == cursor),
        "the guarded r0 = 0 writes the cursor `{cursor}`, not {zero_writes:?}: {code}"
    );
    assert!(
        code.contains("return 0;")
            || (!zero_writes.is_empty() && code.contains(&format!("return {cursor};"))),
        "the match exit returns 0: {code}"
    );
    assert!(
        code.contains(&format!("{cursor}[-13]"))
            || code.contains(&format!("{cursor} - 52"))
            || code.contains(&format!("({cursor}) - 52")),
        "the fall-through loads through the cursor: {code}"
    );
}
