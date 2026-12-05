//! Name the processors whose SLEIGH language files `init()` mounts, and give
//! the module the stack the CLI gives a render.
//!
//! The SLEIGH spec source is in the module as `fission-sleigh-specs`'
//! compressed archive (ADR 0022); `init()` mounts the processors
//! `FISSION_WASM_PROCESSORS` (comma separated, default `x86`) names from it.
//! The Ghidra data is compiled into `fission-core` (`fission-resources`) and
//! read in place, so nothing is embedded here.

use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    let processors: Vec<String> = env::var("FISSION_WASM_PROCESSORS")
        .unwrap_or_else(|_| "x86".to_string())
        .split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(str::to_string)
        .collect();
    println!("cargo:rerun-if-env-changed=FISSION_WASM_PROCESSORS");

    let out = format!(
        "/// Processors whose language files are mounted.\npub static PROCESSORS: &[&str] = &{processors:?};\n"
    );
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    fs::write(out_dir.join("embedded.rs"), out).unwrap();

    // The CLI renders `decomp` on a worker thread with a 32 MiB stack; a
    // wasm module renders on its one thread, whose stack is 1 MiB unless the
    // module says otherwise. Give it the stack the CLI gives a render.
    if env::var("CARGO_CFG_TARGET_FAMILY").as_deref() == Ok("wasm") {
        println!(
            "cargo:rustc-link-arg-cdylib=-zstack-size={}",
            32 * 1024 * 1024
        );
    }
}
