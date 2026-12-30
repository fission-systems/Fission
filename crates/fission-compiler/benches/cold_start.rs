//! The first native compile in a fresh process.
//!
//! `throughput` times a warm process. What a run pays once (the first use of
//! anything built lazily) shows only here: the parent runs this binary again for
//! every sample and the child times one compile.

mod common;

use std::hint::black_box;
use std::process::Command;
use std::time::Instant;

use fission_compiler::{ArtifactKind, Compiler, NativeBackend};

/// Set on a child: the target it compiles for.
const CHILD_TARGET: &str = "FISSION_COLD_START";
const SAMPLES: usize = 10;

fn main() {
    if let Ok(target) = std::env::var(CHILD_TARGET) {
        println!("{}", compile_once(&target));
        return;
    }
    for target in ["riscv64", "aarch64"] {
        // A machine's first run also compiles the `.sla` image; it is not a sample.
        run_child(target);
        let mut samples: Vec<u128> = (0..SAMPLES).map(|_| run_child(target)).collect();
        samples.sort_unstable();
        let median = (samples[(SAMPLES - 1) / 2] + samples[SAMPLES / 2]) / 2;
        println!(
            "cold_start_{target}: median {:.1} ms, min {:.1} ms (n={SAMPLES})",
            median as f64 / 1000.0,
            samples[0] as f64 / 1000.0,
        );
    }
}

/// Microseconds to compile the bench function once.
fn compile_once(target: &str) -> u128 {
    let start = Instant::now();
    let output = Compiler::new()
        .emit(ArtifactKind::ObjectFile)
        .target(target)
        .compile_c("bench.c", black_box(common::CLAMP_ADD), &NativeBackend)
        .expect("compile");
    black_box(output.artifact.bytes.len());
    start.elapsed().as_micros()
}

fn run_child(target: &str) -> u128 {
    let exe = std::env::current_exe().expect("the bench executable");
    let output = Command::new(exe)
        .env(CHILD_TARGET, target)
        .output()
        .expect("run the child");
    assert!(
        output.status.success(),
        "child for {target}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout)
        .trim()
        .parse()
        .expect("the child prints microseconds")
}
