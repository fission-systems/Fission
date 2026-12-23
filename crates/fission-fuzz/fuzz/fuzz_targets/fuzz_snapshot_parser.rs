#![no_main]

use fission_fuzz::{winpe::PeImage, winsnap::SnapImage};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let data = &data[..data.len().min(65536)];
    let _ = PeImage::parse(data.to_vec());
    // Parse only. Do not map or run the guest from arbitrary bytes.
    if let Ok(snapshot) = SnapImage::parse(data.to_vec()) {
        let _ = snapshot.read(snapshot.entry, 1);
    }
});
