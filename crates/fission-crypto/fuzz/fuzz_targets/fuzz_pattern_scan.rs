#![no_main]

use fission_crypto::{all_patterns, scan};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let data = &data[..data.len().min(4096)];
    for big_endian in [false, true] {
        let patterns = all_patterns(big_endian);
        let limit = data.first().copied().unwrap_or(0) as usize;
        let findings = scan(data, patterns, limit);
        assert!(findings.len() <= limit);
        assert!(findings.windows(2).all(|pair| pair[0].offset <= pair[1].offset));
        for finding in findings {
            assert!(data[finding.offset..].starts_with(&finding.pattern.bytes));
        }
    }
});
