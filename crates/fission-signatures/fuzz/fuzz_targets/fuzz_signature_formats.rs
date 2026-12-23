#![no_main]

use fission_signatures::{FlirtDatabase, fpk::FpkReader, parse_ghidra_pattern_xml};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let data = &data[..data.len().min(16384)];
    let _ = FlirtDatabase::parse(data);
    let _ = FpkReader::from_bytes(data.to_vec());
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = parse_ghidra_pattern_xml(text);
    }
});
