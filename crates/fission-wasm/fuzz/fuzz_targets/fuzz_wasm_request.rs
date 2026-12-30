//! Exercise the WASM module's raw C ABI with arbitrary request bytes.
//!
//! The input is deliberately passed as bytes so invalid UTF-8, malformed JSON,
//! and valid but ill-typed request objects all reach the same exported entry
//! point a host calls.

#![no_main]

use std::ptr;

use fission_wasm::{fission_call, fission_response_len, fission_response_ptr};
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

const MAX_REQUEST_BYTES: usize = 64 * 1024;

fn call(request: &[u8]) {
    let request = &request[..request.len().min(MAX_REQUEST_BYTES)];
    let request_ptr = if request.is_empty() {
        ptr::null()
    } else {
        request.as_ptr()
    };

    // SAFETY: `request_ptr` addresses `request.len()` initialized bytes, or is
    // null for the zero-length case accepted by the ABI. No binary is passed.
    let status = unsafe { fission_call(request_ptr, request.len(), ptr::null(), 0) };
    let response_ptr = fission_response_ptr();
    let response_len = fission_response_len();
    assert!(!response_ptr.is_null());

    // SAFETY: the ABI exposes the response buffer for `response_len` bytes;
    // it remains valid until the next call, and this target makes no next call.
    let response_bytes = unsafe { std::slice::from_raw_parts(response_ptr, response_len) };
    let response: Value = serde_json::from_slice(response_bytes)
        .expect("fission_call always returns a JSON response");
    let expected_status = if response["status"] == "ok" { 0 } else { 1 };
    assert_eq!(status, expected_status, "ABI status matches JSON response");
}

fuzz_target!(|data: &[u8]| {
    call(data);
});
