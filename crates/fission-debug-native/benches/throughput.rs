//! Throughput of the capability report: the one operation of
//! `fission-debug-native` that touches no process.
//!
//! Run with: `cargo bench --profile quick-release -p fission-debug-native --bench throughput`

mod common;

fn main() {
    common::header();
    #[cfg(any(
        target_os = "windows",
        target_os = "linux",
        target_os = "macos",
        target_os = "android"
    ))]
    {
        use fission_dynamic::debug::ExecutionBackend;
        use std::hint::black_box;

        let backend = fission_debug_native::PlatformDebugger::default();
        common::measure("capabilities", 20_000, || {
            black_box(black_box(&backend).capabilities());
        });
    }
}
