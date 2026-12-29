//! Encoder coverage by language: decode one instruction per root constructor,
//! ask the encoder for the text the decoder printed, and count the answers.
//!
//! `cargo run -p fission-sleigh --profile quick-release --example encode_sweep -- [LANGUAGE...]`
//!
//! One tab-separated line per language; without arguments, every entry spec.
//! `total` counts the constructors the search reached and `undecoded` those of
//! them that could not be decoded again with their p-code.

use std::io::Write;
use std::panic::{self, AssertUnwindSafe};

use anyhow::Result;
use fission_sleigh::compiler::discover_all_entry_specs;
use fission_sleigh::runtime::{
    DirectedSearch, EncodeError, Encoder, InstructionRequest, RuntimeSleighFrontend, ROOT_TABLE,
};

const ADDRESS: u64 = 0x1000;
/// Bytes per instruction: the longest one plus room for a delay slot.
const WINDOW: usize = 32;

#[derive(Default)]
struct Counts {
    total: usize,
    ok: usize,
    unknown_mnemonic: usize,
    no_syntax: usize,
    not_representable: usize,
    shadowed: usize,
    unsupported: usize,
    undecoded: usize,
}

fn sweep(language: &str) -> Result<Counts> {
    let frontend = RuntimeSleighFrontend::new_for_language(language)?;
    let mut search = DirectedSearch::new(&frontend, ADDRESS, WINDOW, 1)?;
    search.search(&mut |_| Vec::new(), 64, 2);
    let encoder = Encoder::new(&frontend)?;
    let mut counts = Counts::default();
    for (key, bytes) in search.found() {
        if key.table != ROOT_TABLE {
            continue;
        }
        counts.total += 1;
        let mut window = bytes.clone();
        window.resize(WINDOW, 0);
        let Ok(decoded) = frontend.decode_instruction_with_context_override(&window, ADDRESS, None)
        else {
            counts.undecoded += 1;
            continue;
        };
        let request = InstructionRequest {
            mnemonic: &decoded.mnemonic,
            syntax: &decoded.operands_text,
            operands: &[],
            accept_aliases: &[],
        };
        let count = match encoder.encode(&request, ADDRESS) {
            Ok(_) => &mut counts.ok,
            Err(EncodeError::UnknownMnemonic(_)) => &mut counts.unknown_mnemonic,
            Err(EncodeError::NoMatchingSyntax) => &mut counts.no_syntax,
            Err(EncodeError::NotRepresentable { .. }) => &mut counts.not_representable,
            Err(EncodeError::Shadowed { .. }) => &mut counts.shadowed,
            Err(EncodeError::Unsupported(_)) => &mut counts.unsupported,
        };
        *count += 1;
    }
    Ok(counts)
}

/// The line for one language. An error or a panic is reported, not fatal.
fn line(language: &str) -> String {
    match panic::catch_unwind(AssertUnwindSafe(|| sweep(language))) {
        Ok(Ok(c)) => format!(
            "{language}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            c.total,
            c.ok,
            c.unknown_mnemonic,
            c.no_syntax,
            c.not_representable,
            c.shadowed,
            c.unsupported,
            c.undecoded,
        ),
        Ok(Err(error)) => format!("{language}\tERROR\t{error:#}"),
        Err(_) => format!("{language}\tERROR\tpanic"),
    }
}

fn main() -> Result<()> {
    let mut languages: Vec<String> = std::env::args().skip(1).collect();
    if languages.is_empty() {
        languages = discover_all_entry_specs()?
            .into_iter()
            .map(|entry| entry.entry_id)
            .collect();
    }
    let mut out = std::io::stdout().lock();
    writeln!(
        out,
        "language\ttotal\tok\tunknown_mnemonic\tno_syntax\tnot_representable\tshadowed\tunsupported\tundecoded"
    )?;
    for language in &languages {
        writeln!(out, "{}", line(language))?;
        out.flush()?;
    }
    Ok(())
}
