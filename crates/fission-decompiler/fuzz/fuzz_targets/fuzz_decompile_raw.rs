//! Decompile arbitrary bytes as one function: lift, NIR build, normalize,
//! structuring and HIR rendering, the path `decomp` runs on every function.
//!
//! The loader and decoder targets stop at parsing and single instructions;
//! crafted control flow (jump tables, irreducible loops, overlapping
//! instructions, self-referencing branches) only reaches the pipeline as a
//! whole. A panic, stack overflow, unbounded allocation or hang here is a crash
//! or a stuck `decomp` on a hostile binary.
//!
//! Byte 0 picks the language; the rest is a raw image mapped at `BASE` and
//! decompiled from its first byte, under the same limits `decomp` uses.
//!
//! Run from `crates/fission-decompiler`: `cargo fuzz run fuzz_decompile_raw`.

#![no_main]

use fission_core::architecture::{ArchitectureDescriptor, BinaryLoadSpec};
use fission_decompiler::{RustSleighDecompileConfig, decompile_with_rust_sleigh};
use fission_loader::loader::DataBuffer;
use fission_loader::loader::formats::raw::{BinaryLoader, RawLoadHint};
use libfuzzer_sys::fuzz_target;

const BASE: u64 = 0x1000;

/// (processor, bits, language id): the four ISAs the decoder target covers.
const LANGUAGES: [(&str, u8, &str); 4] = [
    ("x86", 64, "x86:LE:64:default"),
    ("x86", 32, "x86:LE:32:default"),
    ("AARCH64", 64, "AARCH64:LE:64:v8A"),
    ("ARM", 32, "ARM:LE:32:v8"),
];

fn hint(index: usize) -> RawLoadHint {
    let (processor, bits, language) = LANGUAGES[index];
    RawLoadHint {
        image_base: BASE,
        entry_point: BASE,
        architecture: ArchitectureDescriptor::new(
            processor,
            "little",
            bits,
            "default",
            Some("raw".to_string()),
            "fuzz",
        ),
        load_spec: BinaryLoadSpec::new("Raw Binary", BASE, language, "default", "fuzz"),
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 2 {
        return;
    }
    let index = usize::from(data[0]) % LANGUAGES.len();
    let Ok(binary) = BinaryLoader::parse_with_hint(
        DataBuffer::Heap(data[1..].to_vec()),
        "fuzz.bin".to_string(),
        hint(index),
    ) else {
        return;
    };
    let config = RustSleighDecompileConfig::cli_defaults();
    // An Err is a typed refusal (decode error, budget, unsupported); only a
    // panic, an abort or a hang is a finding.
    let _ = decompile_with_rust_sleigh(&binary, BASE, "fuzz_entry", &config, None, None);
});
