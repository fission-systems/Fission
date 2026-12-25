//! A relocatable object's COMMON symbols (`-fcommon`) have no address until
//! the link. Named at their `st_value`, which is an alignment, all of them
//! shared address 4: only one was declared, stores to the others were removed
//! as writes to unread locals, and a scale of 4 printed as that symbol.

use std::process::Command;

fn decompile(fixture: &str, function: &str) -> String {
    let path = format!(
        "{}/../fission-loader/fixtures/{fixture}",
        env!("CARGO_MANIFEST_DIR")
    );
    let output = Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(["decomp", &path, "--name", function, "--no-db"])
        .env("FISSION_BENCHMARK_NO_CACHE", "1")
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
        .output()
        .expect("run fission_cli");
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).expect("utf-8 output")
}

#[test]
fn every_store_to_a_common_symbol_is_printed() {
    for fixture in ["x64_common_object.o", "x86_common_object.o"] {
        let code = decompile(fixture, "set_all");
        assert!(code.contains("x = "), "{fixture}: {code}");
        assert!(code.contains("y = "), "{fixture}: {code}");
    }
}

#[test]
fn an_index_scale_is_not_printed_as_a_common_symbol() {
    for fixture in ["x64_common_object.o", "x86_common_object.o"] {
        let code = decompile(fixture, "set_element");
        assert!(code.contains("&table"), "{fixture}: {code}");
        assert!(code.contains("* 4"), "{fixture}: {code}");
        assert!(
            !code.contains("&x") && !code.contains("&y"),
            "{fixture}: {code}"
        );
    }
}
