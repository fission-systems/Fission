//! The signatures on arbitrary bytes: they never fail on a slice, and whatever
//! one claims gets a report under the same name.

#![no_main]

use fission_model::{Options, analyze, sniff, sniff_source};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut source = data;
    let claimed = sniff_source(&mut source).expect("a slice can be read");
    assert_eq!(sniff(data), claimed);
    if let Some(format) = claimed {
        let mut source = data;
        let report = analyze(&mut source, &Options::default()).expect("a claimed file");
        assert_eq!(report.format, format.to_string());
    }
});
