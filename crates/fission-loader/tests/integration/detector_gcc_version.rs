//! Regression tests for GCC version extraction in the string detector.
//!
//! The detector hands a bounded snippet around `GCC:` to `extract_gcc_version`.
//! That snippet must keep the whole NUL-terminated comment string, because the
//! 50-byte cap only exists for unterminated input.

use fission_loader::{DetectionType, LoadedBinary, detect};

const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
const IMAGE_SCN_CNT_CODE: u32 = 0x0000_0020;
const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;

/// Minimal one-section COFF object (64-byte header + section) followed by `payload`.
fn coff_with_payload(payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0u8; 64];
    bytes[0..2].copy_from_slice(&IMAGE_FILE_MACHINE_AMD64.to_le_bytes());
    bytes[2..4].copy_from_slice(&1u16.to_le_bytes());
    bytes[20..25].copy_from_slice(b".text");
    bytes[36..40].copy_from_slice(&4u32.to_le_bytes());
    bytes[40..44].copy_from_slice(&60u32.to_le_bytes());
    let chars = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;
    bytes[56..60].copy_from_slice(&chars.to_le_bytes());
    bytes.extend_from_slice(payload);
    bytes
}

/// Run the public detector over `payload` embedded in a minimal COFF object and
/// return the GCC version it reports (outer `None` = no GCC hit).
fn gcc_detection(payload: &[u8]) -> Option<Option<String>> {
    let binary = LoadedBinary::from_bytes(coff_with_payload(payload), "probe.obj".to_string())
        .expect("minimal COFF object should load");
    detect(&binary)
        .by_type(DetectionType::Compiler)
        .into_iter()
        .find(|d| d.name == "GCC")
        .map(|d| d.version.clone())
}

#[test]
fn nul_terminated_gcc_string_longer_than_50_bytes_keeps_its_version() {
    // Arm GNU toolchain `.comment` string: the first digit-led word starts at
    // byte 51 of the `GCC:` run, beyond the unterminated-input cap.
    let comment = b"GCC: (GNU Toolchain for the A-profile Architecture 10.3-2021.07 (arm-10.29)) 10.3.1 20210621\0";
    let version_start = comment
        .windows(b"10.3-2021.07".len())
        .position(|w| w == b"10.3-2021.07")
        .unwrap();
    assert!(
        version_start > 50,
        "fixture must place the version past the 50-byte cap (got {version_start})"
    );

    assert_eq!(
        gcc_detection(comment),
        Some(Some("10.3-2021.07".to_string())),
        "a NUL-terminated comment must not be truncated at 50 bytes"
    );
}

#[test]
fn unterminated_gcc_string_is_still_capped_at_50_bytes() {
    // Same text without the NUL and running to the end of the data: only the
    // first 50 bytes are inspected, so a version past the cap is not reported.
    let unterminated =
        b"GCC: (GNU Toolchain for the A-profile Architecture 10.3-2021.07 (arm-10.29)) 10.3.1 20210621";
    assert_eq!(gcc_detection(unterminated), Some(None));
}
