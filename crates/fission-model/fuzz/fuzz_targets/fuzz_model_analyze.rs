//! The whole analysis on arbitrary bytes: as a file, and behind the start of a
//! GGUF and of a safetensors file, so that their parsers are reached without a
//! seed corpus.

#![no_main]

use fission_model::{AnalyzeError, Options, Verdict, analyze};
use libfuzzer_sys::fuzz_target;

/// The most rows, so that the window over the rows is exercised.
const LIMIT: usize = 3;

fn check(mut bytes: &[u8]) {
    let options = Options {
        offset: (bytes.len() % 4) as u64,
        limit: LIMIT,
        findings_limit: 2,
    };
    match analyze(&mut bytes, &options) {
        Ok(report) => {
            assert_eq!(report.verdict, Verdict::Unknown);
            assert!(report.tensors.items.len() <= LIMIT);
            assert!(report.metadata.items.len() <= LIMIT);
            assert!(report.findings.items.len() as u64 <= report.findings.total);
            serde_json::to_vec(&report).expect("a report serializes");
        }
        Err(AnalyzeError::NotAModel) => {}
        Err(AnalyzeError::Io(error)) => panic!("a slice failed to read: {error}"),
    }
}

fuzz_target!(|data: &[u8]| {
    check(data);

    let mut gguf = b"GGUF\x03\0\0\0".to_vec();
    gguf.extend_from_slice(data);
    check(&gguf);

    let mut header = br#"{""#.to_vec();
    header.extend_from_slice(data);
    let mut safetensors = (header.len() as u64).to_le_bytes().to_vec();
    safetensors.extend_from_slice(&header);
    check(&safetensors);
});
