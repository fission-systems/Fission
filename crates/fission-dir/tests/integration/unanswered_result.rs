//! `EmulatorHarness::run_past_unanswered`: a result is reported past an import
//! no stub answers only while it stays the same for other answers.

use fission_dir::{CallOutcome, EmulatorHarness};
use std::path::Path;

fn call(name: &str) -> anyhow::Result<(Option<u64>, Vec<String>)> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join("unanswered_import_fixture.so");
    let binary = fission_loader::loader::LoadedBinary::from_file(&path)?;
    let address = (binary.functions.iter())
        .find(|function| function.name == name)
        .expect("the function is exported")
        .address;
    let mut harness = EmulatorHarness::from_binary(binary, Some(10_000))?;
    harness.run_past_unanswered(|harness| match harness.call(address, &[5])? {
        CallOutcome::Returned(value) => Ok(Some(value & 0xffff_ffff)),
        _ => Ok(None),
    })
}

#[test]
fn a_result_the_import_does_not_decide_is_reported() {
    let (result, unanswered) = call("ignored").expect("a result");
    assert_eq!(result, Some(15));
    assert_eq!(unanswered, ["note (unimplemented HLE)"]);
}

#[test]
fn a_result_the_import_decides_is_refused() {
    // Its integer value, a test of it, and its floating-point value.
    for name in ["used", "guarded", "converted"] {
        let error = call(name).expect_err(name).to_string();
        assert!(error.contains("depends on their values"), "{name}: {error}");
    }
    // The import was handed the address of a local it could have filled.
    let error = call("filled").expect_err("filled").to_string();
    assert!(error.contains("unknown"), "{error}");
}
