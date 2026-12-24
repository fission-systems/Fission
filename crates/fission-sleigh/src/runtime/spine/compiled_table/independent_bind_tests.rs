use super::*;

const ADDRESS: u64 = 0x1000;

/// A whole result: the value's `Debug` form, or the whole error chain.
/// Anyhow's own `Debug` also holds the host backtrace when enabled, so the
/// chain is rendered without call-site stacks.
fn record<T: std::fmt::Debug>(result: Result<T>) -> Result<String, String> {
    result.map(|value| format!("{value:?}")).map_err(|err| {
        err.chain()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("\ncaused by: ")
    })
}

fn compile(arch: &str, file: &str) -> CompiledFrontend {
    crate::compiler::compile_frontend_for_entry_spec(
        &crate::compiler::spec_root_for_arch(arch).join(file),
    )
    .unwrap()
}

/// 256 byte strings of 1 to 16 bytes from one fixed seed.
fn matrix() -> impl Iterator<Item = Vec<u8>> {
    let mut seed = 0x2498_137a_5c60_e1bdu64;
    (0..256usize).map(move |index| {
        (0..1 + index % 16)
            .map(|_| {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                (seed >> 32) as u8
            })
            .collect()
    })
}

/// Lifts one byte string every way there is, asserts that they agree, and
/// returns what the ordinary lift gave.
fn check_case(compiled: &CompiledFrontend, bytes: &[u8], case: &str) -> Result<String, String> {
    let lift = || {
        record(decode_instruction_and_lift_with_context_override(
            compiled, bytes, ADDRESS, None,
        ))
    };
    let first = lift();
    assert_eq!(first, lift(), "{case}");
    if let Ok(state) = decode_instruction_raw_state(compiled, bytes, ADDRESS) {
        let completed = record(lift_existing_bound_instruction_with_details(
            compiled, bytes, ADDRESS, &state,
        ));
        assert_eq!(first, completed, "bound completion {case}");
    }
    let raw = || record(decode_instruction_raw_state(compiled, bytes, ADDRESS));
    assert_eq!(raw(), raw(), "raw state {case}");
    first
}

/// Complete successful decoded/lifted tuples and complete error chains are the
/// same from one run to the next, and the same from a bind made on its own as
/// from the ordinary lift. No corpus identity or oracle is involved.
#[test]
fn decode_matrix_is_repeatable_and_matches_an_independent_bind() {
    let entries = [
        ("x86", "x86.slaspec"),
        ("x86", "x86-64.slaspec"),
        ("AARCH64", "AARCH64.slaspec"),
        ("ARM", "ARM8m_le.slaspec"),
    ];
    let mut results = Vec::new();
    for (arch, file) in entries {
        let compiled = compile(arch, file);
        for (index, bytes) in matrix().enumerate() {
            let case = format!("{file} matrix case {index}");
            results.push(check_case(&compiled, &bytes, &case));
        }
    }
    let records = results.len();
    let successes = results.iter().filter(|result| result.is_ok()).count();
    let errors = records - successes;
    let traced_errors = results
        .iter()
        .filter(|result| {
            let (Ok(text) | Err(text)) = result;
            text.contains("sleigh parser path:")
        })
        .count();
    assert!(successes > 0 && errors > 0 && traced_errors > 0);
    eprintln!("bind matrix: {records} records / {successes} successes / {errors} errors / {traced_errors} traced errors");
}

#[test]
fn independent_bind_preserves_memory_context_and_delay_details() {
    for (arch, file, cases) in [
        (
            "x86",
            "x86-64.slaspec",
            vec![
                vec![0x48, 0x89, 0xc8],
                vec![0x48, 0x8b, 0x44, 0x8b, 0x10],
                vec![0x48, 0x8b, 0x05, 0x11, 0, 0, 0],
                vec![0xf3, 0xa4],
            ],
        ),
        (
            "AARCH64",
            "AARCH64.slaspec",
            vec![vec![0xfd, 0x7b, 0xbf, 0xa9], vec![0xfd, 0x7b, 0xc1, 0xa8]],
        ),
        ("ARM", "ARM8m_le.slaspec", vec![vec![0x88, 0xbf]]),
        (
            "MIPS",
            "mips32be.slaspec",
            vec![
                vec![0x10, 0, 0, 1, 0, 0, 0, 0],
                vec![0x10, 0, 0, 1], // truncated delay slot must fail equally
            ],
        ),
    ] {
        let compiled = compile(arch, file);
        for bytes in cases {
            let state = decode_instruction_raw_state(&compiled, &bytes, ADDRESS).unwrap();
            let original =
                decode_instruction_and_lift_with_context_override(&compiled, &bytes, ADDRESS, None);
            let completed =
                lift_existing_bound_instruction_with_details(&compiled, &bytes, ADDRESS, &state);
            if file == "ARM8m_le.slaspec" {
                assert!(!completed
                    .as_ref()
                    .unwrap()
                    .3
                    .pending_context_commits
                    .is_empty());
            } else if file == "mips32be.slaspec" && bytes.len() == 4 {
                assert!(completed.is_err());
            } else {
                assert!(completed.is_ok());
            }
            assert_eq!(record(original), record(completed), "{file} {bytes:x?}");
        }
    }
}
