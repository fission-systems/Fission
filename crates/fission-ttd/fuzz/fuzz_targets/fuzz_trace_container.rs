#![no_main]

use fission_ttd::trace::{Trace, TraceWriter};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let data = &data[..data.len().min(16384)];
    let _ = Trace::read(data);
    let mut writer = TraceWriter::new();
    writer.section(*b"TEST", data);
    let encoded = writer.finish();
    let trace = Trace::read(&encoded).unwrap();
    assert_eq!(trace.section(*b"TEST").unwrap(), data);
    assert!(Trace::read(&encoded[..encoded.len() - 1]).is_err());
    if !data.is_empty() {
        let mut corrupt = encoded;
        corrupt[24] ^= 1;
        assert!(Trace::read(&corrupt).is_err());
    }
});
