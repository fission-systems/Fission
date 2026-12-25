//! `GetThreadContext` and `SetThreadContext` need an x86-64 `CONTEXT` on a
//! 16-byte boundary, and the `windows` crate declares the type `repr(C)` only,
//! which is 8. A bare local then works or fails with `ERROR_NOACCESS` depending
//! on where the compiler puts it, so every one is an `AlignedContext`.
//!
//! This reads the sources, because the Windows backend is compiled on Windows
//! only.

use crate::features::rust_files;
use std::path::Path;

#[test]
fn no_thread_context_is_left_to_the_compiler_to_align() {
    let mut files = Vec::new();
    rust_files(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src/windows"),
        &mut files,
    );
    assert!(!files.is_empty(), "no Windows sources found");

    let mut unaligned = Vec::new();
    for path in files {
        let text = std::fs::read_to_string(&path).expect("source file");
        for (number, line) in text.lines().enumerate() {
            let default_built =
                line.contains("CONTEXT::default()") && !line.contains("WOW64_CONTEXT::default()");
            if line.contains(": CONTEXT =") || line.contains("zeroed::<CONTEXT>") || default_built {
                unaligned.push(format!("{}:{}", path.display(), number + 1));
            }
        }
    }
    assert!(
        unaligned.is_empty(),
        "CONTEXT without 16-byte alignment: {unaligned:#?}"
    );
}
