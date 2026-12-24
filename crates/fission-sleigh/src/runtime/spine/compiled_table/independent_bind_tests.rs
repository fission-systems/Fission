use super::*;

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
    let mut records = 0;
    let mut successes = 0;
    let mut errors = 0;
    let mut traced_errors = 0;
    for (arch, file) in entries {
        let compiled = crate::compiler::compile_frontend_for_entry_spec(
            &crate::compiler::spec_root_for_arch(arch).join(file),
        )
        .unwrap();
        let mut seed = 0x2498_137a_5c60_e1bdu64;
        for index in 0..256 {
            let length = 1 + index % 16;
            let bytes: Vec<_> = (0..length)
                .map(|_| {
                    seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                    (seed >> 32) as u8
                })
                .collect();
            let render = || {
                match crate::runtime::spine::compiled_table::decode_instruction_and_lift_with_context_override(
                    &compiled, &bytes, 0x1000, None,
                ) {
                    Ok(tuple) => (true, format!("{tuple:?}")),
                    Err(err) => (
                        false,
                        err.chain().map(ToString::to_string).collect::<Vec<_>>().join("\ncaused by: "),
                    ),
                }
            };
            let first = render();
            assert_eq!(first, render(), "{file} matrix case {index}");
            successes += usize::from(first.0);
            errors += usize::from(!first.0);
            traced_errors += usize::from(first.1.contains("sleigh parser path:"));
            let trace_render =
                || match crate::runtime::spine::compiled_table::decode_instruction_raw_state(
                    &compiled, &bytes, 0x1000,
                ) {
                    Ok(state) => (true, format!("{state:?}")),
                    Err(err) => (
                        false,
                        err.chain()
                            .map(ToString::to_string)
                            .collect::<Vec<_>>()
                            .join("\ncaused by: "),
                    ),
                };
            if let Ok(state) = decode_instruction_raw_state(&compiled, &bytes, 0x1000) {
                let completed = match lift_existing_bound_instruction_with_details(
                    &compiled, &bytes, 0x1000, &state,
                ) {
                    Ok(tuple) => (true, format!("{tuple:?}")),
                    Err(err) => (
                        false,
                        err.chain()
                            .map(ToString::to_string)
                            .collect::<Vec<_>>()
                            .join("\ncaused by: "),
                    ),
                };
                assert_eq!(first, completed, "{file} bound completion case {index}");
            }
            let traces = trace_render();
            assert_eq!(traces, trace_render());
            records += 1;
        }
    }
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
        let compiled = crate::compiler::compile_frontend_for_entry_spec(
            &crate::compiler::spec_root_for_arch(arch).join(file),
        )
        .unwrap();
        for bytes in cases {
            let state = decode_instruction_raw_state(&compiled, &bytes, 0x1000).unwrap();
            let original =
                decode_instruction_and_lift_with_context_override(&compiled, &bytes, 0x1000, None);
            let completed =
                lift_existing_bound_instruction_with_details(&compiled, &bytes, 0x1000, &state);
            // Anyhow's Debug also contains the host backtrace when enabled.
            // Compare complete results/error chains, excluding call-site stacks.
            let original_record = original
                .as_ref()
                .map(|value| format!("{value:?}"))
                .map_err(|err| err.chain().map(ToString::to_string).collect::<Vec<_>>());
            let completed_record = completed
                .as_ref()
                .map(|value| format!("{value:?}"))
                .map_err(|err| err.chain().map(ToString::to_string).collect::<Vec<_>>());
            assert_eq!(original_record, completed_record, "{file} {bytes:x?}");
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
        }
    }
}
