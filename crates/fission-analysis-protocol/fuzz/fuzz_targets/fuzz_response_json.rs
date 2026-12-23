#![no_main]

use fission_analysis_protocol::{CallGraphResponse, DisasmResponse, FunctionsResponse};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let data = &data[..data.len().min(16384)];
    macro_rules! roundtrip {
        ($ty:ty) => {
            if let Ok(value) = serde_json::from_slice::<$ty>(data) {
                let encoded = serde_json::to_vec(&value).unwrap();
                assert_eq!(serde_json::from_slice::<$ty>(&encoded).unwrap(), value);
            }
        };
    }
    roundtrip!(FunctionsResponse);
    roundtrip!(CallGraphResponse);
    roundtrip!(DisasmResponse);
});
