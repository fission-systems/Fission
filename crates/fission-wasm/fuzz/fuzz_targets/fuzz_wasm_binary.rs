//! Feed arbitrary bounded binaries through the WASM `load` request.
//!
//! Every call uses the same request and the exported C ABI. `load` resets the
//! module's session before parsing the bytes, so one input cannot influence
//! the next.

#![no_main]

use fission_wasm::{fission_call, fission_response_len, fission_response_ptr};
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

const REQUEST: &[u8] = br#"{"op":"load","name":"fuzz-input"}"#;
const MAX_BINARY_BYTES: usize = 64 * 1024;

fuzz_target!(|data: &[u8]| {
    let data = &data[..data.len().min(MAX_BINARY_BYTES)];
    let data_ptr = if data.is_empty() {
        std::ptr::null()
    } else {
        data.as_ptr()
    };

    // SAFETY: both slices remain alive through the call and contain initialized
    // bytes; empty input uses the null/zero form explicitly accepted by the ABI.
    let status = unsafe { fission_call(REQUEST.as_ptr(), REQUEST.len(), data_ptr, data.len()) };
    let response_ptr = fission_response_ptr();
    let response_len = fission_response_len();
    assert!(!response_ptr.is_null());

    // SAFETY: the response buffer remains valid until the next ABI call.
    let response_bytes = unsafe { std::slice::from_raw_parts(response_ptr, response_len) };
    let response: Value = serde_json::from_slice(response_bytes)
        .expect("fission_call always returns a JSON response");
    let expected_status = if response["status"] == "ok" { 0 } else { 1 };
    assert_eq!(status, expected_status, "ABI status matches JSON response");
});
