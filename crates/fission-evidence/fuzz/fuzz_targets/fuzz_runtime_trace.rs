#![no_main]

use fission_evidence::{HexBytes, RuntimeTrace};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let data = &data[..data.len().min(16384)];
    let bytes = HexBytes(data.to_vec());
    let encoded = String::from(bytes.clone());
    assert_eq!(HexBytes::try_from(encoded).unwrap(), bytes);
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(trace) = RuntimeTrace::from_json(text) {
            let roundtrip = RuntimeTrace::from_json(&trace.to_json().unwrap()).unwrap();
            assert_eq!(roundtrip, trace);
            assert_eq!(roundtrip.run_id(), trace.run_id());
        }
    }
});
