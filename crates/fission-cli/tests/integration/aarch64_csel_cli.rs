//! AArch64 `csel`/`cinc`/`cset` lift to `tmp = a; if (cond) goto L; tmp = b;
//! L: use(tmp)`. The skip is a p-code-internal label; read as a machine address
//! it printed a call to address 2 and dropped the select. The oracle is
//! `fission_cli verify`'s ground truth: the machine code run in the emulator
//! against the decompiled function, so the test does not depend on how the
//! pseudocode happens to be spelled.

use serde_json::Value;
use std::process::Command;

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../fission-sleigh/fixtures/a64_csel_select.so"
);

fn cli(args: &[&str]) -> Vec<u8> {
    let output = Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(args)
        .env("FISSION_BENCHMARK_NO_CACHE", "1")
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
        .output()
        .expect("run fission_cli");
    assert!(output.status.success(), "{output:?}");
    output.stdout
}

fn address_of(name: &str) -> String {
    let functions: Value =
        serde_json::from_slice(&cli(&["list", FIXTURE, "--json", "--no-db"])).expect("list json");
    functions
        .as_array()
        .expect("function list")
        .iter()
        .find(|f| f["name"] == name)
        .and_then(|f| f["address"].as_str())
        .unwrap_or_else(|| panic!("{name} missing from the fixture"))
        .to_string()
}

#[test]
fn a_select_agrees_with_the_machine_code_and_calls_nothing() {
    for name in ["sel_zero", "sel_two", "sel_inc", "sel_cst", "count_char"] {
        let address = address_of(name);
        let body: Value = serde_json::from_slice(&cli(&[
            "decomp", FIXTURE, "--addr", &address, "--json", "--no-db",
        ]))
        .expect("decomp json");
        let code = body[0]["code"].as_str().expect("code");
        assert!(
            !code.contains("sub_"),
            "{name}: a select must not print a call:\n{code}"
        );

        let verdict: Value = serde_json::from_slice(&cli(&[
            "verify", FIXTURE, "--addr", &address, "--name", name, "--json",
        ]))
        .expect("verify json");
        let ground_truth = &verdict["tiers"]["ground_truth"];
        // `a64_csel_select.so` is ET_DYN; with page 0 unmapped (#2952), one
        // additional low/NULL pointer run faults with SIGSEGV instead of
        // reading the ELF header (253 -> 252 checked runs, 0 diverged).
        let (category, checked) = if name == "count_char" {
            ("inconclusive", 252)
        } else {
            ("equivalent", 256)
        };
        assert_eq!(ground_truth["category"], category, "{name}: {ground_truth}");
        assert_eq!(ground_truth["denominators"]["planned_runs"], 256);
        assert_eq!(ground_truth["denominators"]["checked_runs"], checked);
        assert_eq!(ground_truth["denominators"]["agreed_runs"], checked);
        assert_eq!(ground_truth["denominators"]["diverged_runs"], 0);
        if matches!(name, "sel_zero" | "sel_two" | "sel_inc" | "sel_cst") {
            assert_eq!(
                verdict["tiers"]["concrete"]["category"], "equivalent",
                "{name}: {}",
                verdict["tiers"]["concrete"]
            );
            assert_ne!(
                verdict["tiers"]["symbolic"]["category"], "diverged",
                "{name}: {}",
                verdict["tiers"]["symbolic"]
            );
        }
    }
}
