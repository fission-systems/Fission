//! A debug session over this host's live debugger.

#![cfg(any(
    target_os = "windows",
    target_os = "linux",
    target_os = "macos",
    target_os = "android"
))]

use fission_debug_native::PlatformDebugger;
use fission_dynamic::debug::DebugSession;

#[test]
fn with_timeline_exposes_a_recording_session_timeline() {
    let native = DebugSession::with_backend(Box::new(PlatformDebugger::default()))
        .with_timeline()
        .build();
    let native_timeline = native.timeline.expect("native timeline");
    assert!(native_timeline.lock().unwrap().is_recording());
}
