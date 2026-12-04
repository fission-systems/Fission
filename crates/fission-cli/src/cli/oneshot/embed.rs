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
//!
//! [`Program::verify_ground_truth`] is `verify --addr <a> --tier
//! ground-truth --json`: it loads the binary the way `verify` does (without
//! function discovery) and builds the emulator from the same bytes, so its
//! verdict is the CLI's verdict for the same arguments.

use std::io;
use std::path::Path;

use anyhow::{Context, Result};
use fission_loader::loader::LoadedBinary;
use serde_json::Value;

/// A binary loaded and analysed the way the one-shot commands load it.
pub struct Program {
    binary: LoadedBinary,
    data: Vec<u8>,
    /// The bytes as given, before any unpacking: what `verify` reads.
    raw: Vec<u8>,
    name: String,
    /// What `verify` builds once per binary, made on first use.
    verifier: Option<Verifier>,
}

/// `verify`'s own view of the binary and its emulator, kept between calls.
struct Verifier {
    binary: LoadedBinary,
    facts: fission_static::analysis::decomp::facts::FactStore,
    /// The emulator for one `max_inst` budget, or why it could not be built.
    harness: (
        u64,
        std::result::Result<fission_dir::EmulatorHarness, String>,
    ),
}

/// The ground-truth tier's knobs, with `verify`'s defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifyOptions {
    /// `--runs`: planned emulator runs.
    pub runs: usize,
    /// `--seed`: run `n` of a seed is always the same initial state.
    pub seed: u64,
    /// `--max-inst`: instruction budget per emulator run.
    pub max_inst: u64,
}

impl Default for VerifyOptions {
    fn default() -> Self {
        Self {
            runs: fission_dir::DEFAULT_RUNS,
            seed: fission_dir::DEFAULT_SEED,
            max_inst: 1_000_000,
        }
    }
}

impl Program {
    /// Load `bytes`, named `name` in every payload that reports a path.
    pub fn load(bytes: Vec<u8>, name: &str) -> Result<Self> {
        let raw = bytes.clone();
        let (bytes, unpacked_from) =
            crate::cli::unpack::unpack_for_analysis(bytes, Path::new(name));
        let mut binary = LoadedBinary::from_bytes(bytes.clone(), name.to_string())
            .map_err(anyhow::Error::from)
            .with_context(|| format!("failed to parse binary `{name}`"))?;
        binary.unpacked_from = unpacked_from;
        // As in `execute_command`: commands that read file offsets read the
        // decoded image when the format decodes into one (Intel HEX, S-record).
        let data = if binary.data.as_slice() == bytes.as_slice() {
            bytes
        } else {
            binary.data.as_slice().to_vec()
        };
        fission_static::analysis::discover_functions_with_runtime(&mut binary);
        Ok(Self {
            binary,
            data,
            raw,
            name: name.to_string(),
            verifier: None,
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

    /// `verify --addr <address> [--name <name>] --tier ground-truth --runs
    /// --seed --max-inst --json`: `{"ground_truth": <detail>, "tiers":
    /// {"ground_truth": {...}}, "seed": <seed>}`. The tier object carries
    /// `category` and `denominators` (planned, checked, agreed runs, ...),
    /// so a verdict is never reported without the runs behind it.
    ///
    /// The emulator is built on the first call and reused, as `verify`
    /// builds one per binary; every run restores the same baseline.
    pub fn verify_ground_truth(
        &mut self,
        address: u64,
        name: Option<&str>,
        options: VerifyOptions,
    ) -> Result<Value> {
        let verifier = match &mut self.verifier {
            Some(verifier) => verifier,
            slot => slot.insert(Verifier::new(&self.raw, &self.name, options.max_inst)?),
        };
        if verifier.harness.0 != options.max_inst {
            verifier.harness = (
                options.max_inst,
                build_harness(&self.raw, &self.name, options.max_inst),
            );
        }
        let func = fission_loader::loader::FunctionInfo {
            name: name.unwrap_or_default().to_string(),
            address,
            ..Default::default()
        };
        let pair = fission_dir::decompile_one(&verifier.binary, &verifier.facts, &func)
            .map_err(anyhow::Error::from)
            .with_context(|| format!("failed to decompile function at 0x{address:x}"))?;
        let plan = fission_dir::RunPlan {
            runs: options.runs,
            seed: options.seed,
        };
        let tier = super::ground_truth_tier(
            &mut verifier.harness.1,
            &verifier.binary,
            address,
            &pair,
            &plan,
        );
        Ok(serde_json::json!({
            "ground_truth": tier.detail.clone(),
            "tiers": { "ground_truth": tier.object() },
            "seed": options.seed,
        }))
    }
}

impl Verifier {
    /// What `verify` does before its loop: `load_analysed` (unpack, parse,
    /// no function discovery), the fact store, and one emulator.
    fn new(raw: &[u8], name: &str, max_inst: u64) -> Result<Self> {
        let (bytes, unpacked_from) =
            crate::cli::unpack::unpack_for_analysis(raw.to_vec(), Path::new(name));
        let mut binary = LoadedBinary::from_bytes(bytes, name.to_string())
            .map_err(anyhow::Error::from)
            .with_context(|| format!("failed to parse binary `{name}`"))?;
        binary.unpacked_from = unpacked_from;
        let facts =
            fission_static::analysis::decomp::facts::FactStore::from_binary_without_signature_matches(
                &binary,
            );
        Ok(Self {
            binary,
            facts,
            harness: (max_inst, build_harness(raw, name, max_inst)),
        })
    }
}

/// `EmulatorHarness::build` reads the file as it is, not unpacked; so does
/// this.
fn build_harness(
    raw: &[u8],
    name: &str,
    max_inst: u64,
) -> std::result::Result<fission_dir::EmulatorHarness, String> {
    LoadedBinary::from_bytes(raw.to_vec(), name.to_string())
        .map_err(anyhow::Error::from)
        .and_then(|binary| fission_dir::EmulatorHarness::from_binary(binary, Some(max_inst)))
        .map_err(|err| err.to_string())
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
