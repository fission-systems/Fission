//! Live debugger tests against each host's own debug interface: `ptrace` on
//! Linux, the Mach task port on macOS, the Win32 debug API on Windows. Each
//! drives a real process on the host it runs on.
//!
//! One module per host, each compiled only there (its own `#![cfg]`), so on
//! any host this binary holds that host's tests and nothing else. It is a
//! binary of its own, not part of `integration`, because CI selects it by
//! name on each host (`.github/workflows/reusable-premerge.yml`, the
//! `platform-debugger` job) and the macOS tests run from a signed copy of it
//! (`scripts/macos/run-live-debugger-tests.sh`).

mod linux_debug_launch;
mod macos_live;
mod windows_live;
