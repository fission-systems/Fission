//! Advanced SIMD lane operations in the printed C.

use super::*;
use fission_sleigh::runtime::{DecodeContract, DecodeMemoryContext, RuntimeSleighFrontend};

const LANGUAGE: &str = "ARM:LE:32:v8";

fn render_arm(name: &str, instructions: &[u32]) -> String {
    let code: Vec<u8> = instructions.iter().flat_map(|w| w.to_le_bytes()).collect();
    let frontend = RuntimeSleighFrontend::new_for_language(LANGUAGE).expect("ARM runtime");
    let lifted = frontend
        .lift_raw_pcode_function_with_context_and_memory_context(
            &code,
            0x1000,
            DecodeContract::strict_function(32),
            &DecodeMemoryContext::default(),
            None,
        )
        .expect("lift ARM function");
    let binary = test_binary_with_code(&format!("{name}.elf"), LANGUAGE, code);
    let mut options = nir_options_with_recovery(&binary, false, false);
    options.pe_x64_only = false;
    let spec = binary.load_spec().expect("load spec");
    options.userops = fission_sleigh::runtime::userop_map_for_load_spec(spec)
        .expect("ARM userop table")
        .into_iter()
        .collect();
    render_nir_with_context_output(&lifted.function, name, 0x1000, &options, None, None)
        .unwrap_or_else(|err| panic!("render {name}: {err}"))
        .code
}

/// A Q-register saturating shift by register builds a one in every lane from a
/// 16-byte all-ones value. Written as `sext(-1:8)` it printed as
/// `(__int128)0xffffffffffffffffULL`, which is zero in the upper eight bytes, so
/// lanes there never shifted left.
#[test]
fn q_register_saturating_shifts_print_an_all_ones_value_of_sixteen_bytes() {
    // vdup.{8,16} q8, r1; vdup.{8,16} q9, r2; <shift> q8, q8, q9;
    // vst1.8 {d16-d17}, [r0]; bx lr
    for (name, dup_a, dup_b, shift) in [
        ("vqshl_s8", 0xeee0_1b90, 0xeee2_2b90, 0xf242_04f0),
        ("vqrshl_s16", 0xeea0_1bb0, 0xeea2_2bb0, 0xf252_05f0),
    ] {
        let code = render_arm(name, &[dup_a, dup_b, shift, 0xf440_0a0f, 0xe12f_ff1e]);
        // The first operand of the shift that leaves one in every lane.
        let ones = code
            .lines()
            .filter(|line| !line.starts_with("extern "))
            .find_map(|line| line.split_once("lane_shr_u(").map(|(_, rest)| rest))
            .and_then(|rest| rest.split(", ").next())
            .unwrap_or_else(|| panic!("{name}: no lane_shr_u of the all-ones value:\n{code}"));
        // `-1`, however it is cast, or the complement of a zero.
        assert!(
            ones.ends_with("-1") || ones.starts_with('~'),
            "{name}: `{ones}` is not all ones in 16 bytes:\n{code}"
        );
        assert!(!code.contains("0xffffffffffffffff"), "{name}:\n{code}");
    }
}
