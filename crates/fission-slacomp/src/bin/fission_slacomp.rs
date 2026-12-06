#![forbid(unsafe_code)]
// Modified for Fission from kuna's decompiler/crates/kuna-slacomp/src/bin/slacomp.rs (Apache-2.0, kuna c6cf22c45f5eb608808e71d6f1e85ff59d243cfe); see the crate README.md.
use std::process::ExitCode;

fn main() -> ExitCode {
    fission_slacomp::slacomp_main(std::env::args().collect())
}
