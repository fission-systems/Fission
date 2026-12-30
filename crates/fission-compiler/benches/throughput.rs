//! Zero-extra-dependency throughput benchmark for `fission-compiler`.

mod common;

use std::hint::black_box;

use fission_compiler::{ArtifactKind, Compiler, InterpreterBackend, NativeBackend};

fn main() {
    let compiler = Compiler::new();
    let backend = InterpreterBackend;
    common::header();
    common::measure("compile_clamp_add", 200, || {
        let out = compiler
            .compile_c("bench.c", black_box(common::CLAMP_ADD), &backend)
            .expect("compile");
        black_box(out.artifact.bytes.len());
    });
    for target in ["riscv64", "aarch64"] {
        let compiler = Compiler::new()
            .emit(ArtifactKind::ObjectFile)
            .target(target);
        common::measure(&format!("emit_{target}_object"), 200, || {
            let out = compiler
                .compile_c("bench.c", black_box(common::CLAMP_ADD), &NativeBackend)
                .expect("compile");
            black_box(out.artifact.bytes.len());
        });
    }
}
