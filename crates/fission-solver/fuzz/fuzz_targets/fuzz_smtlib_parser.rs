#![no_main]

use fission_solver::smtlib::{parse_incremental_script, parse_script};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(&data[..data.len().min(4096)]) {
        // The parser must reject malformed/unsupported input without panicking.
        // Do not solve arbitrary queries: their resource cost is unbounded.
        let _ = parse_script(text);
        let _ = parse_incremental_script(text);
    }
});
