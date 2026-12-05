//! The CLI's JSON contract as a library: bytes in, JSON values out.
//!
//! For an embedder that has no command line, no stdout and no files of its
//! own (the `fission-wasm` module). [`Program::load`] does what every
//! one-shot command does before it dispatches -- unpack, load, discover
//! functions -- and each method returns the value the matching `--json`
//! command prints, built by the same function the printer calls. What a
//! file path brings to the CLI is not here: no universal slice or archive
//! member selection, no `--base` raw image, and no analysis-database
//! sidecar read from beside the binary's path.
//!
//! [`Workspace`] adds what the CLI keeps in files: the analysis project
//! (`fission_cli db`, held in memory and passed in and out as the text of
//! a `.fission.json` file) and patches (`fission_cli patch`, applied to the
//! bytes in memory rather than written to an `--output`).

use std::cell::RefCell;
use std::io;
use std::path::Path;

use anyhow::{Context, Result, bail};
use fission_loader::loader::LoadedBinary;
use fission_project::{Project, ProjectApplyReport, ProjectError};
use serde_json::{Value, json};

/// The edits `fission_cli db` makes, for [`Workspace::db_edit`].
pub use crate::cli::args::DbCommand;

/// A binary loaded and analysed the way the one-shot commands load it.
pub struct Program {
    /// The analysed binary with the decisions of the project put on it.
    binary: LoadedBinary,
    /// The same binary before any project's decisions. An applied name
    /// cannot be taken off a binary, so a changed project is applied to a
    /// copy of this one (an O(1) clone until it is written to).
    undecided: LoadedBinary,
    data: Vec<u8>,
    /// The original bytes and name used to initialize the machine oracle.
    original: Vec<u8>,
    name: String,
    /// What `verify` builds before it checks a function, kept for the next
    /// call. Empty until the first `verify`.
    verify_cache: RefCell<Option<VerifyCache>>,
}

/// The parts of a `verify` call shared by all functions of the current program.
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
            undecided: binary.clone(),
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

    /// Put `project`'s decisions on the program in place of any put there
    /// before, with the function the CLI applies a project sidecar with
    /// ([`Project::apply`]): `list` and `decomp` then show the chosen names
    /// and signatures. A project for another binary is refused.
    pub fn decide(&mut self, project: &Project) -> Result<ProjectApplyReport> {
        let mut binary = self.undecided.clone();
        let report = project
            .apply(&mut binary)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        self.binary = binary;
        self.verify_cache.get_mut().take();
        Ok(report)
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
            let binary = self.binary.without_scan_inferred_functions();
            let facts = super::rust_decomp::shared_fact_store(&binary, false, false);
            *slot = Some(VerifyCache {
                binary,
                facts,
                harness: None,
            });
        }
        let cache = slot.as_mut().expect("filled above");
        let selection = super::OneShotArgs {
            address: Some(address),
            ..Default::default()
        };
        let mut function = super::rust_decomp::collect_target_functions(&selection, &self.binary)?
            .functions
            .into_iter()
            .next()
            .unwrap_or_else(|| fission_loader::loader::FunctionInfo {
                address,
                ..Default::default()
            });
        if !args.name.is_empty() {
            function.name.clone_from(&args.name);
        }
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

/// One patch applied in memory: where, and the bytes before and after.
#[derive(Clone, Debug, PartialEq, Eq)]
struct AppliedPatch {
    address: u64,
    file_offset: usize,
    before: Vec<u8>,
    after: Vec<u8>,
}

impl AppliedPatch {
    fn json(&self, index: usize) -> Value {
        let mut value =
            super::patch::patch_json(self.address, self.file_offset, &self.before, &self.after);
        value["index"] = json!(index);
        value
    }
}

/// A binary as a file, with what the CLI keeps beside it: the analysis
/// project and the patches made to it.
///
/// The project is bound to the binary as loaded, before any patch: it is
/// the project `fission_cli db` opens for that file. A patch changes bytes
/// in place and never moves an address, so its decisions are put on the
/// patched program too. Patches are kept as a list over the original bytes,
/// so any one can be taken back.
pub struct Workspace {
    name: String,
    /// The file as loaded, and its analysed hash (the project's binding).
    original: Vec<u8>,
    original_hash: String,
    patches: Vec<AppliedPatch>,
    /// `original` with every patch applied, in order.
    bytes: Vec<u8>,
    project: Project,
    program: Program,
}

impl Workspace {
    /// Load `bytes` as [`Program::load`] does, with an empty project.
    pub fn load(bytes: Vec<u8>, name: &str) -> Result<Self> {
        let program = Program::load(bytes.clone(), name)?;
        let project = Project::for_binary(program.binary());
        Ok(Self {
            name: name.to_string(),
            original_hash: program.binary().hash.clone(),
            original: bytes.clone(),
            patches: Vec::new(),
            bytes,
            project,
            program,
        })
    }

    /// The program the analysis payloads are read from: the patched bytes
    /// with the project's decisions on them.
    pub fn program(&self) -> &Program {
        &self.program
    }

    /// The file's bytes with every patch applied.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// `fission_cli patch --addr <address> --bytes <hex>` (or `--nop <count>`)
    /// on the bytes in memory: the same checks and refusals, from the same
    /// function, against the file's own bytes (not unpacked, as the command
    /// reads them). The program is then loaded again from the patched bytes,
    /// with the project's decisions on it, so every payload describes the
    /// patched binary. A patch whose result no longer loads is refused and
    /// changes nothing.
    pub fn patch(
        &mut self,
        address: u64,
        bytes: Option<String>,
        nop: Option<usize>,
    ) -> Result<Value> {
        let request = super::PatchRequest {
            address,
            bytes,
            nop,
            output: None,
            force: false,
        };
        let mut patches = self.patches.clone();
        let mut image = self.bytes.clone();
        patches.push(plan_on(&mut image, &self.name, &request)?);
        self.reload(image, patches)?;
        let index = self.patches.len() - 1;
        let mut result = self.patches[index].json(index);
        result["action"] = json!("patch");
        result["sha256"] = json!(sha256_hex(&self.bytes));
        Ok(result)
    }

    /// The patches applied, in the order they were made.
    pub fn patches(&self) -> Value {
        json!({
            "original_sha256": sha256_hex(&self.original),
            "sha256": sha256_hex(&self.bytes),
            "patches": self.patch_list(),
        })
    }

    /// Take back the patch at `index` (the last one when `None`): the other
    /// patches are made again, in order, on the original bytes, with the
    /// same checks as the first time.
    pub fn unpatch(&mut self, index: Option<usize>) -> Result<Value> {
        let Some(last) = self.patches.len().checked_sub(1) else {
            bail!("there are no patches to take back");
        };
        let index = index.unwrap_or(last);
        if index > last {
            bail!(
                "there is no patch {index}; the patches are numbered 0 to {last} (`patches` lists them)"
            );
        }
        let removed = self.patches[index].json(index);
        let mut image = self.original.clone();
        let mut patches = Vec::new();
        for (i, patch) in self.patches.iter().enumerate().filter(|(i, _)| *i != index) {
            let request = super::PatchRequest {
                address: patch.address,
                bytes: Some(super::patch::spaced_hex(&patch.after)),
                nop: None,
                output: None,
                force: false,
            };
            patches.push(
                plan_on(&mut image, &self.name, &request).with_context(|| {
                    format!("patch {i} no longer applies without patch {index}")
                })?,
            );
        }
        self.reload(image, patches)?;
        Ok(json!({
            "action": "unpatch",
            "removed": removed,
            "sha256": sha256_hex(&self.bytes),
            "patches": self.patch_list(),
        }))
    }

    /// Take back every patch.
    pub fn reset(&mut self) -> Result<Value> {
        let removed = self.patches.len();
        if removed > 0 {
            self.reload(self.original.clone(), Vec::new())?;
        }
        Ok(json!({
            "action": "reset",
            "removed": removed,
            "sha256": sha256_hex(&self.bytes),
        }))
    }

    /// The file as it is now, every patch applied: what `fission_cli patch
    /// --output` would have written. `base64` holds the bytes.
    pub fn export(&self) -> Value {
        json!({
            "name": self.name,
            "size": self.bytes.len(),
            "sha256": sha256_hex(&self.bytes),
            "original_sha256": sha256_hex(&self.original),
            "patches": self.patches.len(),
            "base64": base64(&self.bytes),
        })
    }

    /// One `fission_cli db` edit, from the command's own implementation,
    /// answered with the object `db … --json` prints. The decisions are then
    /// put on the program again. A refused edit changes nothing.
    pub fn db_edit(&mut self, command: DbCommand) -> Result<Value> {
        let mut staged = self.project.clone();
        let (value, _) = super::analysis_db::edit(&mut staged, self.program.binary(), command)?;
        self.decide(&staged, &mut None)?;
        self.project = staged;
        Ok(value)
    }

    /// `db show --json`: the project.
    pub fn db_show(&self) -> Result<Value> {
        Ok(serde_json::to_value(&self.project)?)
    }

    /// `db history --json`: the revision journal.
    pub fn db_history(&self) -> Result<Value> {
        Ok(serde_json::to_value(&self.project.history)?)
    }

    /// The project file's name and text, byte for byte what `fission_cli db`
    /// writes beside the unpatched binary.
    pub fn db_export(&self) -> Result<Value> {
        Ok(json!({
            "file_name": format!("{}{}", self.name, fission_project::PROJECT_SUFFIX),
            "text": self.project.to_json_text()?,
        }))
    }

    /// Replace the project with the one in `text` (a `.fission.json` file),
    /// read with the checks `fission_cli` reads a project file with. A
    /// project for another binary is refused: it must be the project of the
    /// file as loaded, before any patch.
    pub fn db_import(&mut self, text: &[u8]) -> Result<Value> {
        let project = Project::from_json_bytes(text, "imported project")
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        if project.binary_hash != self.original_hash {
            bail!(
                "{}",
                ProjectError::WrongBinary {
                    expected: project.binary_hash.clone(),
                    actual: self.original_hash.clone(),
                }
            );
        }
        let mut report = None;
        self.decide(&project, &mut report)?;
        self.project = project;
        let report = report.unwrap_or_default();
        Ok(json!({
            "action": "import",
            "names": report.names_applied,
            "signatures": report.signatures_applied,
            "comments": report.comments_applied,
            "breakpoints": report.breakpoints_applied,
            "watchpoints": report.watchpoints_applied,
        }))
    }

    fn patch_list(&self) -> Vec<Value> {
        self.patches
            .iter()
            .enumerate()
            .map(|(index, patch)| patch.json(index))
            .collect()
    }

    /// Load `image` as the program, with the project's decisions on it, and
    /// keep it with `patches` only if both succeed.
    fn reload(&mut self, image: Vec<u8>, patches: Vec<AppliedPatch>) -> Result<()> {
        let program = Program::load(image.clone(), &self.name)
            .context("the patched binary no longer loads; nothing was changed")?;
        let previous = std::mem::replace(&mut self.program, program);
        if let Err(error) = self.decide(&self.project.clone(), &mut None) {
            self.program = previous;
            return Err(error);
        }
        self.bytes = image;
        self.patches = patches;
        Ok(())
    }

    /// Put `project` (bound to the unpatched binary) on the current program.
    fn decide(&mut self, project: &Project, report: &mut Option<ProjectApplyReport>) -> Result<()> {
        let mut bound = project.clone();
        if bound.binary_hash == self.original_hash {
            // Patched bytes hash differently; the addresses are the same.
            bound.binary_hash = self.program.undecided.hash.clone();
        }
        *report = Some(self.program.decide(&bound)?);
        Ok(())
    }
}

/// Plan `request` against `image` read as a file (not unpacked) and apply it
/// to `image`.
fn plan_on(image: &mut [u8], name: &str, request: &super::PatchRequest) -> Result<AppliedPatch> {
    let binary = LoadedBinary::from_bytes(image.to_vec(), name.to_string())
        .map_err(anyhow::Error::from)
        .with_context(|| format!("failed to parse binary `{name}`"))?;
    if binary.data.as_slice() != &*image {
        return Err(super::patch::not_the_file(&binary).into());
    }
    let plan = super::patch::plan_patch(&binary, request)?;
    image[plan.file_offset..plan.file_offset + plan.after.len()].copy_from_slice(&plan.after);
    Ok(AppliedPatch {
        address: request.address,
        file_offset: plan.file_offset,
        before: plan.before,
        after: plan.after,
    })
}

fn sha256_hex(bytes: &[u8]) -> String {
    fission_util::hex::to_hex(&fission_util::sha256::sha256(bytes))
}

/// Standard base64 (RFC 4648, section 4) with padding.
fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = u32::from(b[0]) << 16 | u32::from(b[1]) << 8 | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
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

    const SUM_BYTES: u64 = 0x201470;

    fn name_at(workspace: &Workspace, address: u64) -> String {
        let address = format!("0x{address:x}");
        workspace
            .program()
            .list()
            .as_array()
            .expect("list")
            .iter()
            .find(|f| f["address"] == address)
            .map(|f| f["name"].as_str().unwrap_or_default().to_string())
            .unwrap_or_default()
    }

    fn decomp_code(workspace: &Workspace, address: u64) -> String {
        workspace.program().decomp(address).expect("decomp")[0]["code"]
            .as_str()
            .expect("code")
            .to_string()
    }

    /// A patch is made to the bytes the program is read from: `decomp` and
    /// `export` see it, and taking it back restores the file exactly.
    #[test]
    fn a_patch_reaches_the_program_and_the_exported_file() {
        let Some(bytes) = fixture() else {
            return;
        };
        let mut workspace = Workspace::load(bytes.clone(), "fixture.elf").expect("load");
        let original_sha = sha256_hex(&bytes);
        let before = decomp_code(&workspace, SUM_BYTES);

        // mov eax, 42; ret
        let patched = workspace
            .patch(SUM_BYTES, Some("b8 2a 00 00 00 c3".into()), None)
            .expect("patch");
        assert_eq!(patched["address"], "0x201470");
        assert_eq!(patched["after"], "b8 2a 00 00 00 c3");
        let offset = usize::from_str_radix(
            patched["file_offset"]
                .as_str()
                .unwrap()
                .trim_start_matches("0x"),
            16,
        )
        .unwrap();
        assert_eq!(
            &workspace.bytes()[offset..offset + 6],
            &[0xb8, 0x2a, 0, 0, 0, 0xc3]
        );
        let after = decomp_code(&workspace, SUM_BYTES);
        assert_ne!(after, before, "decomp still reads the unpatched bytes");
        assert!(after.contains("0x2a") || after.contains("42"), "{after}");
        assert_ne!(workspace.export()["sha256"], json!(original_sha));

        let reset = workspace.reset().expect("reset");
        assert_eq!(reset["removed"], 1);
        assert_eq!(workspace.bytes(), bytes.as_slice());
        assert_eq!(workspace.export()["sha256"], json!(original_sha));
        assert_eq!(decomp_code(&workspace, SUM_BYTES), before);
    }

    /// The refusals are `fission_cli patch`'s, from the same function: bytes
    /// past the end of the section, an unmapped address, nothing to write. A
    /// refused patch changes nothing.
    #[test]
    fn a_patch_is_refused_where_the_command_refuses_it() {
        let Some(bytes) = fixture() else {
            return;
        };
        let mut workspace = Workspace::load(bytes.clone(), "fixture.elf").expect("load");
        let text_end = workspace
            .program()
            .binary()
            .sections
            .iter()
            .find(|s| s.name == ".text")
            .map(|s| s.virtual_address + s.virtual_size)
            .expect("the fixture has a .text");
        let error = workspace
            .patch(text_end - 1, Some("90 90".into()), None)
            .expect_err("past the section");
        assert!(
            error
                .to_string()
                .contains("run past the end of .text in the file"),
            "{error}"
        );
        let error = workspace.patch(SUM_BYTES, None, None).expect_err("nothing");
        assert!(error.to_string().contains("nothing to write"), "{error}");
        let error = workspace
            .patch(0xdead_0000, Some("90".into()), None)
            .expect_err("unmapped");
        assert!(
            error.to_string().contains("is not inside any section"),
            "{error}"
        );
        assert!(
            workspace.patches()["patches"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        assert_eq!(workspace.bytes(), bytes.as_slice());
    }

    /// Taking back one patch of several makes the others again on the
    /// original bytes: an overlapping later patch keeps its own bytes, and
    /// the one taken back leaves the original's.
    #[test]
    fn taking_back_one_patch_keeps_the_others() {
        let Some(bytes) = fixture() else {
            return;
        };
        let mut workspace = Workspace::load(bytes.clone(), "fixture.elf").expect("load");
        let first = workspace.patch(SUM_BYTES, None, Some(4)).expect("nop");
        let offset = usize::from_str_radix(
            first["file_offset"]
                .as_str()
                .unwrap()
                .trim_start_matches("0x"),
            16,
        )
        .unwrap();
        workspace
            .patch(SUM_BYTES + 2, Some("cc".into()), None)
            .expect("overlapping patch");
        let removed = workspace.unpatch(Some(0)).expect("unpatch the first");
        assert_eq!(removed["removed"]["after"], "90 90 90 90");
        let mut expected = bytes.clone();
        expected[offset + 2] = 0xcc;
        assert_eq!(workspace.bytes(), expected.as_slice());
        let listed = workspace.patches();
        let listed = listed["patches"].as_array().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0]["index"], 0);
        assert_eq!(listed[0]["before"], format!("{:02x}", bytes[offset + 2]));
        assert!(workspace.unpatch(Some(3)).is_err());
    }

    /// `db` edits reach `list` as the CLI's sidecar does, a removal takes the
    /// name off again, undo and redo move through the journal, and the
    /// decisions stay on the program after a patch.
    #[test]
    fn project_edits_reach_the_program_and_survive_a_patch() {
        let Some(bytes) = fixture() else {
            return;
        };
        let mut workspace = Workspace::load(bytes, "fixture.elf").expect("load");
        let named = workspace
            .db_edit(DbCommand::Name {
                addr: SUM_BYTES,
                name: "add_up".into(),
            })
            .expect("name");
        assert_eq!(named["action"], "name");
        assert_eq!(named["previous"], Value::Null);
        assert_eq!(named["revision"], 1);
        assert_eq!(name_at(&workspace, SUM_BYTES), "add_up");
        assert!(decomp_code(&workspace, SUM_BYTES).contains("add_up"));

        workspace
            .patch(SUM_BYTES, Some("b8 2a 00 00 00 c3".into()), None)
            .expect("patch");
        assert_eq!(
            name_at(&workspace, SUM_BYTES),
            "add_up",
            "the name went with the patch"
        );

        workspace
            .db_edit(DbCommand::RmName { addr: SUM_BYTES })
            .expect("rm-name");
        assert_eq!(name_at(&workspace, SUM_BYTES), "sum_bytes");
        let undo = workspace.db_edit(DbCommand::Undo).expect("undo");
        assert_eq!(undo["action"], "undo");
        assert_eq!(name_at(&workspace, SUM_BYTES), "add_up");
        workspace.db_edit(DbCommand::Redo).expect("redo");
        assert_eq!(name_at(&workspace, SUM_BYTES), "sum_bytes");
        assert_eq!(
            workspace.db_history().unwrap()["revisions"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
    }

    #[test]
    fn a_project_edit_rebuilds_the_verification_inputs() {
        let Some(bytes) = fixture() else {
            return;
        };
        let mut workspace = Workspace::load(bytes, "fixture.elf").expect("load");
        let flags = ["--tier".to_string(), "concrete".to_string()];
        workspace
            .program()
            .verify(SUM_BYTES, &flags)
            .expect("verify");
        workspace
            .db_edit(DbCommand::Name {
                addr: SUM_BYTES,
                name: "changed_sum".into(),
            })
            .expect("rename");
        assert!(decomp_code(&workspace, SUM_BYTES).contains("changed_sum"));

        let program = workspace.program();
        program
            .verify(SUM_BYTES, &flags)
            .expect("verify after rename");
        let cache = program.verify_cache.borrow();
        let verified = cache
            .as_ref()
            .expect("verify cache")
            .binary
            .function_at_exact(SUM_BYTES)
            .expect("verification entry");
        assert_eq!(verified.name, "changed_sum");
    }

    /// A refused edit is the command's refusal and leaves the project alone.
    #[test]
    fn a_refused_project_edit_changes_nothing() {
        let Some(bytes) = fixture() else {
            return;
        };
        let mut workspace = Workspace::load(bytes, "fixture.elf").expect("load");
        let before = workspace.db_show().unwrap();
        let error = workspace
            .db_edit(DbCommand::Name {
                addr: SUM_BYTES + 1,
                name: "typo".into(),
            })
            .expect_err("not an entry");
        assert!(
            error
                .to_string()
                .contains("but not its entry; name 0x201470 instead"),
            "{error}"
        );
        let error = workspace
            .db_edit(DbCommand::Sig {
                addr: SUM_BYTES,
                signature: "int (".into(),
            })
            .expect_err("bad signature");
        assert!(!error.to_string().is_empty());
        assert!(
            workspace
                .db_edit(DbCommand::RmNote { addr: SUM_BYTES })
                .is_err()
        );
        assert_eq!(workspace.db_show().unwrap(), before);
    }

    /// The exported project is the file `fission_cli db` writes for the
    /// unpatched binary, and it imports back, also into a workspace whose
    /// bytes are patched. A project for another binary is refused.
    #[test]
    fn an_exported_project_imports_back() {
        let Some(bytes) = fixture() else {
            return;
        };
        let mut workspace = Workspace::load(bytes.clone(), "fixture.elf").expect("load");
        workspace
            .db_edit(DbCommand::Sig {
                addr: SUM_BYTES,
                signature: "int (unsigned char *buf, int len)".into(),
            })
            .expect("sig");
        workspace
            .db_edit(DbCommand::Note {
                addr: SUM_BYTES,
                text: "adds the bytes".into(),
            })
            .expect("note");
        let exported = workspace.db_export().unwrap();
        assert_eq!(exported["file_name"], "fixture.elf.fission.json");
        let text = exported["text"].as_str().unwrap().to_string();
        let project = Project::from_json_bytes(text.as_bytes(), "t").unwrap();
        assert_eq!(project.binary_hash, workspace.original_hash);

        let mut other = Workspace::load(bytes, "fixture.elf").expect("load");
        other.patch(SUM_BYTES, None, Some(1)).expect("patch");
        let imported = other.db_import(text.as_bytes()).expect("import");
        assert_eq!(imported["signatures"], 1);
        assert_eq!(other.db_show().unwrap(), workspace.db_show().unwrap());
        assert_eq!(other.db_export().unwrap()["text"], json!(text));

        let foreign = text.replace(&workspace.original_hash, "0123");
        let error = other
            .db_import(foreign.as_bytes())
            .expect_err("another binary");
        assert!(
            error.to_string().contains("made for a different binary"),
            "{error}"
        );
        assert_eq!(other.db_export().unwrap()["text"], json!(text));
    }

    #[test]
    fn base64_is_rfc_4648() {
        for (input, expected) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(input.as_bytes()), expected, "{input:?}");
        }
        assert_eq!(base64(&[0xff, 0xfe, 0xfd]), "//79");
    }
}
