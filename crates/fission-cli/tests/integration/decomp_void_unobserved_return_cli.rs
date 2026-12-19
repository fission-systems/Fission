//! Caller return-use evidence marks unused internal void results void without
//! turning a forwarded value-returning wrapper (integer or floating) void.
use serde_json::Value;
use std::path::PathBuf;
use std::process::{Command, Output};

fn fixture(name: &str) -> String {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../fission-loader/fixtures")
        .join(name)
        .to_string_lossy()
        .into_owned()
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(args)
        .env_remove("FISSION_CONTRACT")
        .env("FISSION_BENCHMARK_NO_CACHE", "1")
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
        .output()
        .expect("run fission_cli")
}

fn decomp(fixture_name: &str, address: &str) -> (String, String) {
    let fixture = fixture(fixture_name);
    let output = run(&[
        "--no-db",
        "decomp",
        &fixture,
        "--addr",
        address,
        "--json",
        "--no-warnings",
    ]);
    assert!(
        output.status.success(),
        "{fixture_name} {address}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let rows: Vec<Value> = serde_json::from_slice(&output.stdout).expect("decomp JSON");
    let row = rows.first().expect("one decomp row");
    assert!(
        row.get("error").is_none(),
        "{fixture_name} {address}: {row}"
    );
    let code = row["code"].as_str().expect("code string").to_string();
    let return_type = row["return_type"].as_str().unwrap_or_default().to_string();
    (return_type, code)
}

#[test]
fn unobserved_internal_void_result_and_forwarded_value_are_separated() {
    let fixture = "void_unobserved_return.elf";
    let (return_type, latch) = decomp(fixture, "0x11230");
    assert_eq!(
        return_type, "void",
        "ignored internal void result was not recovered as void:\n{latch}"
    );
    assert!(
        latch.contains("void latch(int param_1)"),
        "ignored internal void result was not recovered as void:\n{latch}"
    );
    assert!(
        !latch.contains("uint latch") && !latch.contains("int latch"),
        "void function kept a fabricated return type:\n{latch}"
    );

    // `forward_value` returns `helper_value`'s result without an explicit read,
    // and `_start` stores the forwarded value. Recursive forwarding evidence
    // must keep the value-returning helper non-void.
    let (_, helper) = decomp(fixture, "0x11280");
    assert!(
        helper.contains("int helper_value(int param_1)"),
        "forwarded value-returning function became void:\n{helper}"
    );
    assert!(
        helper.contains("return param_1 + 1;"),
        "forwarded return expression was dropped:\n{helper}"
    );

    // The caller of the recovered-void function must not assign its missing
    // result back to a variable.
    let (_, start) = decomp(fixture, "0x11200");
    assert!(
        start.contains("latch(7);"),
        "void call should remain a statement:\n{start}"
    );
    assert!(
        !start.contains("= latch(7)"),
        "void call result was assigned by its caller:\n{start}"
    );
}

#[test]
fn floating_return_forwarded_through_a_wrapper_is_not_marked_void() {
    let fixture = "float_forwarded_return.elf";

    let (helper_type, helper) = decomp(fixture, "0x11260");
    assert_eq!(
        helper_type, "double",
        "floating value-returning callee became void:\n{helper}"
    );
    assert!(
        helper.lines().any(|line| {
            let line = line.trim();
            line.starts_with("return ") && line.ends_with(';')
        }),
        "floating return expression was dropped:\n{helper}"
    );

    // `wrapper_float` forwards the floating return carrier after storing to a
    // global and restoring RAX in its epilogue; `_start` observes the double.
    let (wrapper_type, wrapper) = decomp(fixture, "0x11220");
    assert_ne!(
        wrapper_type, "void",
        "floating forwarding wrapper became void:\n{wrapper}"
    );
    assert!(
        wrapper.lines().any(|line| {
            let line = line.trim();
            line.starts_with("return ") && line.ends_with(';')
        }),
        "wrapper return statement was dropped:\n{wrapper}"
    );
}
