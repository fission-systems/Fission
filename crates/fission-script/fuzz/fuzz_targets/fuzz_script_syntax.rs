#![no_main]

use fission_script::check_script;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(source) = std::str::from_utf8(&data[..data.len().min(4096)]) {
        // Compile only; never execute untrusted source.
        let _ = check_script(source);
    }
});
