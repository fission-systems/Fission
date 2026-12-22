#![no_main]

use fission_util::hex::to_hex;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let data = &data[..data.len().min(4096)];
    let expected: String = data.iter().map(|byte| format!("{byte:02x}")).collect();
    assert_eq!(to_hex(data), expected);
});
