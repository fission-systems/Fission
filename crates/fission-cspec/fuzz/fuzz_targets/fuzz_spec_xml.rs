#![no_main]

use fission_cspec::{CspecDocument, dwarf_regs::DwarfRegisterMappings, pspec::PspecDocument};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(&data[..data.len().min(16384)]) {
        let _ = CspecDocument::parse_str(text);
        let _ = PspecDocument::parse_str(text);
        let _ = DwarfRegisterMappings::parse_str(text);
    }
});
