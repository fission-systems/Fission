//! Precompute the name-keyed half of `NirCallParamRule`.
//!
//! `build_nir_call_param_rules` walks all 151,408 signatures and their 835,245
//! parameters to arrive at ~716 rules. Those rules depend only on the signature
//! tables and the struct layouts -- both static -- so nothing about them needs
//! recomputing per binary, and that walk is the only thing forcing the whole
//! signature table into memory at startup.
//!
//! Emitting them offline is what lets the signature database be read lazily;
//! addresses are attached at analysis time from the binary's own call targets.
//!
//! The struct sizes depend on the pointer width, so there is one file for
//! 64-bit targets and one for the rest. Both are compiled in from the directory
//! below; a unit test fails when either no longer matches the tables.
//!
//! Usage: cargo run -p fission-decompiler --bin export_call_param_rules -- \
//!            crates/fission-resources/data/signatures/typeinfo/win32

use fission_decompiler::facts::{call_param_rules_file, name_keyed_call_param_rules_for_bitness};

fn main() {
    let Some(dir) = std::env::args_os().nth(1).map(std::path::PathBuf::from) else {
        eprintln!("usage: export_call_param_rules <out-dir>");
        std::process::exit(2);
    };
    for is_64bit in [true, false] {
        let rules = name_keyed_call_param_rules_for_bitness(is_64bit);
        let out = dir.join(call_param_rules_file(is_64bit));
        let json = serde_json::to_string(&rules).expect("serialize rules");
        std::fs::write(&out, json).expect("write rules");
        eprintln!("[+] {} rules -> {}", rules.len(), out.display());
    }
}
