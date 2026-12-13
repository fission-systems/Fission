//! `LoadedBinary::from_file` reads the file; it does not map it.
//!
//! A mapped file that another process truncates raises SIGBUS on the next read
//! past the new end, and one rewritten in place changes the bytes behind a
//! live `&[u8]`. The loaded binary must keep working on the copy it read.
//!
//! The check runs in a child process (this test binary, re-executed on this
//! one test): if a regression maps the file again, the child dies by signal
//! and this test fails with that status instead of taking the suite with it.

use fission_loader::LoadedBinary;
use std::path::PathBuf;
use std::process::Command;

const CHILD_ENV: &str = "FISSION_LOADER_TRUNCATE_CHILD";
const TEST_NAME: &str = "truncate_after_load::loaded_binary_survives_truncation_and_rewrite";
/// Several pages past the ELF's own bytes, so a read there needs a page that a
/// truncated mapping no longer has.
const PADDING: usize = 4 * 1024 * 1024;

fn checksum(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325_u64, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

fn scratch_file() -> PathBuf {
    std::env::temp_dir().join(format!(
        "fission_truncate_after_load_{}.elf",
        std::process::id()
    ))
}

fn child(mode: &str) {
    let path = scratch_file();
    let mut bytes = std::fs::read(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("testdata")
            .join("arm_dyn_plt_arm.elf"),
    )
    .expect("read fixture");
    let fixture_len = bytes.len();
    bytes.extend((0..PADDING).map(|i| (i % 251) as u8));
    std::fs::write(&path, &bytes).expect("write scratch file");

    let binary = LoadedBinary::from_file(&path).expect("load scratch file");
    let before = checksum(binary.data.as_slice());
    assert_eq!(binary.data.as_slice().len(), bytes.len());
    assert_eq!(before, checksum(&bytes));

    match mode {
        // Rewritten in place, same length: the loaded copy must not change.
        "rewrite" => {
            use std::io::Write;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .open(&path)
                .expect("reopen");
            file.write_all(&vec![0xAAu8; bytes.len()])
                .expect("rewrite in place");
            file.sync_all().expect("sync");
            assert_eq!(checksum(binary.data.as_slice()), before, "in-place rewrite");
        }
        // Truncated: reading every byte, padding included, must not fault.
        "truncate" => {
            std::fs::OpenOptions::new()
                .write(true)
                .open(&path)
                .expect("reopen")
                .set_len(0)
                .expect("truncate");
            assert_eq!(binary.data.as_slice().len(), bytes.len(), "{fixture_len}");
            assert_eq!(checksum(binary.data.as_slice()), before, "truncation");
        }
        other => panic!("unknown mode {other}"),
    }

    // The loaded binary stays usable: its facts were parsed at load time and
    // a clone of it (which copies the buffer) reads the same bytes.
    let copy = binary.clone();
    assert_eq!(
        checksum(copy.data.as_slice()),
        before,
        "clone after truncation"
    );
    std::fs::remove_file(&path).expect("remove scratch file");
}

#[test]
fn loaded_binary_survives_truncation_and_rewrite() {
    if let Ok(mode) = std::env::var(CHILD_ENV) {
        child(&mode);
        return;
    }
    for mode in ["truncate", "rewrite"] {
        let output = Command::new(std::env::current_exe().expect("current exe"))
            .args([TEST_NAME, "--exact", "--nocapture", "--test-threads=1"])
            .env(CHILD_ENV, mode)
            .output()
            .expect("spawn child");
        assert!(
            output.status.success(),
            "{mode}: child {}: stdout:\n{}\nstderr:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }
}
