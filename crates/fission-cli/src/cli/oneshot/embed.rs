//! The CLI's JSON contract as a library: bytes in, JSON values out.
//!
//! For an embedder that has no command line, no stdout and no files of its
//! own (the `fission-wasm` module). [`Program::load`] does what every
//! one-shot command does before it dispatches -- unpack, load, discover
//! functions -- and each method returns the value the matching `--json`
//! command prints, built by the same function the printer calls. What a
//! file path brings to the CLI is not here: no universal slice or archive
//! member selection, no `--base` raw image, and no analysis-database
//! sidecar (it is read from beside the binary's path).

use std::cell::RefCell;
use std::io;
use std::path::Path;

use anyhow::{Context, Result};
use fission_loader::loader::LoadedBinary;
use serde_json::Value;

/// A binary loaded and analysed the way the one-shot commands load it.
pub struct Program {
    binary: LoadedBinary,
    data: Vec<u8>,
    /// The bytes as given and their name, for `verify`, which loads the
    /// binary again without function discovery, as the CLI's `verify` does.
    original: Vec<u8>,
    name: String,
    /// What `verify` builds before it checks a function, kept for the next
    /// call. Empty until the first `verify`.
    verify_cache: RefCell<Option<VerifyCache>>,
}

/// The parts of a `verify` call that depend on the bytes, not the function.
///
/// The command builds them once per binary and checks every function of a
/// batch against them (`run_verify`); a page that checks one function at a
/// time would otherwise pay for them on each call. The harness also depends
/// on `--max-inst`, so it is kept with the limit it was built for. Each of
/// its calls restores the baseline it was built with, so one check cannot
/// see another.
struct VerifyCache {
    binary: LoadedBinary,
    facts: fission_static::analysis::decomp::facts::FactStore,
    harness: Option<(
        u64,
        std::result::Result<fission_dir::EmulatorHarness, String>,
    )>,
}

/// `verify`'s arguments, parsed by the CLI's own parser so every default is
/// the command line's.
#[derive(clap::Parser)]
struct VerifyCommand {
    #[command(flatten)]
    args: crate::cli::args::VerifyArgs,
}

/// Unpack and parse `bytes` as `load_analysed` does a file, without
/// discovering functions. Also returns the unpacked bytes.
fn parse(bytes: Vec<u8>, name: &str) -> Result<(LoadedBinary, Vec<u8>)> {
    let (bytes, unpacked_from) = crate::cli::unpack::unpack_for_analysis(bytes, Path::new(name));
    let mut binary = LoadedBinary::from_bytes(bytes.clone(), name.to_string())
        .map_err(anyhow::Error::from)
        .with_context(|| format!("failed to parse binary `{name}`"))?;
    binary.unpacked_from = unpacked_from;
    Ok((binary, bytes))
}

impl Program {
    /// Load `bytes`, named `name` in every payload that reports a path.
    pub fn load(bytes: Vec<u8>, name: &str) -> Result<Self> {
        let original = bytes.clone();
        let (mut binary, unpacked) = parse(bytes, name)?;
        // As in `execute_command`: commands that read file offsets read the
        // decoded image when the format decodes into one (Intel HEX, S-record).
        let data = if binary.data.as_slice() == unpacked.as_slice() {
            unpacked
        } else {
            binary.data.as_slice().to_vec()
        };
        fission_static::analysis::discover_functions_with_runtime(&mut binary);
        Ok(Self {
            binary,
            data,
            original,
            name: name.to_string(),
            verify_cache: RefCell::new(None),
        })
    }

    /// The loaded binary every payload below is read from.
    pub fn binary(&self) -> &LoadedBinary {
        &self.binary
    }

    /// `info --json`.
    pub fn info(&self) -> io::Result<Value> {
        super::binary_info::binary_info_value(&self.binary, None, false, false, false)
    }

    /// `list --json`.
    pub fn list(&self) -> Value {
        super::functions::function_list_value(&self.binary, false)
    }

    /// `disasm --addr <address> --count <count> --json`.
    pub fn disasm(&self, address: u64, count: usize) -> io::Result<Value> {
        super::disasm::disasm_value(&self.binary, &self.data, address, count)
    }

    /// `decomp --addr <address> --json`, rendered on the calling thread.
    pub fn decomp(&self, address: u64) -> io::Result<Value> {
        super::rust_decomp::decomp_address_value(&self.binary, address)
    }

    /// `verify <binary> --addr <address> --json <flags>`: the same object,
    /// from the same function (`verify_function_value`). `flags` are the
    /// command's own (`--tier ground-truth`, `--runs 64`, `--seed 7`, ...);
    /// the batch forms (`--all`, `--addresses-file`) conflict with `--addr`
    /// and are refused by the parser.
    pub fn verify(&self, address: u64, flags: &[String]) -> Result<Value> {
        use clap::Parser;
        let address_arg = format!("0x{address:x}");
        let argv = ["verify", "input", "--addr", address_arg.as_str(), "--json"]
            .into_iter()
            .map(str::to_string)
            .chain(flags.iter().cloned());
        let mut args = VerifyCommand::try_parse_from(argv)
            .map_err(|e| anyhow::anyhow!("{}", e.render().to_string().trim_end()))?
            .args;
        args.binary = self.name.clone().into();

        let mut slot = self.verify_cache.borrow_mut();
        if slot.is_none() {
            let (binary, _) = parse(self.original.clone(), &self.name)?;
            let facts = fission_static::analysis::decomp::facts::FactStore::from_binary_without_signature_matches(
                &binary,
            );
            *slot = Some(VerifyCache {
                binary,
                facts,
                harness: None,
            });
        }
        let cache = slot.as_mut().expect("filled above");
        let function = fission_loader::loader::FunctionInfo {
            name: args.name.clone(),
            address,
            ..Default::default()
        };
        // The harness built for this `--max-inst`, else a new one; a call
        // that needs none leaves the kept one alone.
        let needs_harness = super::verify_needs_harness(&args);
        let mut harness = match cache.harness.take() {
            Some((max_inst, harness)) if needs_harness && max_inst == args.max_inst => {
                Some(harness)
            }
            kept => {
                cache.harness = kept;
                super::verify_harness(&args, || {
                    LoadedBinary::from_bytes(self.original.clone(), self.name.clone())
                        .map_err(anyhow::Error::from)
                        .with_context(|| format!("failed to read binary at {}", self.name))
                })
            }
        };
        let out = super::verify_function_value(
            &args,
            &cache.binary,
            &cache.facts,
            &function,
            false,
            &mut harness,
            &mut super::VerifyTotals::default(),
        );
        // A check that failed part way keeps nothing it ran on.
        if out.is_ok()
            && let Some(harness) = harness
        {
            cache.harness = Some((args.max_inst, harness));
        }
        Ok(Value::Object(out?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Option<Vec<u8>> {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../fission-dir/testdata/ground_truth_fixture.elf");
        std::fs::read(path).ok()
    }

    /// The embedder's payloads are the CLI printer's payloads: each one is
    /// built by the function the `--json` printer calls, from a binary
    /// loaded by the same steps.
    #[test]
    fn library_payloads_describe_the_loaded_fixture() {
        let Some(bytes) = fixture() else {
            return;
        };
        let program = Program::load(bytes, "ground_truth_fixture.elf").expect("load fixture");

        let info = program.info().expect("info");
        assert_eq!(info["path"], "ground_truth_fixture.elf");
        assert_eq!(info["arch"], "x86_64");
        assert_eq!(info["bits"], 64);

        let list = program.list();
        let sum_bytes = list
            .as_array()
            .expect("list is an array")
            .iter()
            .find(|f| f["name"] == "sum_bytes")
            .expect("sum_bytes is listed");
        let address = sum_bytes["address"].as_str().expect("hex address");
        let address = u64::from_str_radix(address.trim_start_matches("0x"), 16).unwrap();

        let disasm = program.disasm(address, 4).expect("disasm");
        let rows = disasm.as_array().expect("rows");
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[0]["address"], format!("0x{address:x}"));

        let decomp = program.decomp(address).expect("decomp");
        let row = &decomp.as_array().expect("rows")[0];
        assert_eq!(row["name"], "sum_bytes");
        assert!(
            row["code"]
                .as_str()
                .is_some_and(|code| code.contains("sum_bytes")),
            "decomp row carries code: {row}"
        );
    }

    #[test]
    fn an_address_outside_every_section_is_an_error_not_a_payload() {
        let Some(bytes) = fixture() else {
            return;
        };
        let program = Program::load(bytes, "ground_truth_fixture.elf").expect("load fixture");
        let err = program
            .disasm(0xdead_0000_0000, 1)
            .expect_err("unmapped address");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("not in any section"), "{err}");
    }
}
