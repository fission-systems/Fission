//! Print what this host's live debugger can do.
//!
//! Run with: `cargo run -p fission-debug-native --example basic`

fn main() {
    #[cfg(any(
        target_os = "windows",
        target_os = "linux",
        target_os = "macos",
        target_os = "android"
    ))]
    {
        use fission_dynamic::debug::ExecutionBackend;

        let report = fission_debug_native::PlatformDebugger::default().capabilities();
        println!(
            "{}",
            serde_json::to_string_pretty(&report).expect("a capability report is valid JSON")
        );
    }
}
