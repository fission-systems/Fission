//! Throughput of `fission-model`'s operations (zero extra dependencies).
//!
//! Run with: `cargo bench --profile quick-release -p fission-model --bench throughput`

mod common;
/// The builders of synthetic files that the tests use.
#[path = "../tests/common/mod.rs"]
mod files;

use std::hint::black_box;

use fission_model::{Options, analyze};

/// A safetensors file of `count` one-byte tensors.
fn safetensors(count: usize) -> Vec<u8> {
    let tensors: Vec<String> = (0..count)
        .map(|i| {
            let end = i + 1;
            format!(
                r#""layers.{i}.weight":{{"dtype":"U8","shape":[1],"data_offsets":[{i},{end}]}}"#
            )
        })
        .collect();
    files::safetensors(&format!("{{{}}}", tensors.join(",")), count)
}

/// A GGUF file of `count` tensors of 32 bytes.
fn gguf(count: usize) -> Vec<u8> {
    let mut file = files::gguf::Gguf::default();
    for index in 0..count {
        let name = format!("blk.{index}.attn.weight");
        file = file.tensor(&name, &[8], 0, 32 * index as u64);
    }
    file.data(32 * count).build()
}

fn main() {
    common::header();
    for bytes in [64, 4 * 1024, 256 * 1024] {
        let iterations = (2_000_000 / (bytes / 64)).max(200);

        // A program, which the signatures give up on within a few bytes.
        let mut program = b"\x7fELF".to_vec();
        program.resize(bytes, 0);
        common::measure(
            &format!("sniff/program/{bytes}"),
            iterations.min(20_000),
            || {
                black_box(fission_model::sniff(black_box(&program)));
            },
        );

        // A pickle of data only, walked to its end or to the opcode budget.
        let mut pickle = b"\x80\x02".to_vec();
        pickle.resize(bytes, b'N');
        common::measure(
            &format!("sniff/pickle/{bytes}"),
            iterations.min(20_000),
            || {
                black_box(fission_model::sniff(black_box(&pickle)));
            },
        );

        // A name with one character in eight that has to be escaped.
        let text = "layer.0\n".repeat(bytes / 8);
        common::measure(&format!("escape/{bytes}"), iterations, || {
            black_box(fission_model::sanitize::escape(black_box(&text)));
        });
    }

    // The whole report, by the number of tensors in the file.
    let options = Options::default();
    for count in [16, 256, 4096] {
        let iterations = (100_000 / count).max(100);
        for (format, file) in [("gguf", gguf(count)), ("safetensors", safetensors(count))] {
            common::measure(&format!("analyze/{format}/{count}"), iterations, || {
                let mut source = black_box(file.as_slice());
                black_box(analyze(&mut source, &options).expect("a report"));
            });
        }
    }
}
