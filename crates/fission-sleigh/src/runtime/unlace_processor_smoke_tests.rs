//! Unlace's processor smoke rows (`fixtures/unlace_processors/rows.json`,
//! imported by `scripts/sleigh/gen_unlace_processor_smoke.py`), check (a):
//! the function at each row's address decodes and lifts, and no instruction
//! it reaches selects an `unimpl` constructor.
//!
//! What this proves is narrow. The bytes come from another project's test
//! (hand-assembled or tool-built images whose comments say what they hold);
//! a row passing means Fission's compiled `.sla` tables decode those bytes
//! into instructions whose ConstructTpl lifts without a typed error. It says
//! nothing about whether the p-code is right: that needs an execution oracle
//! (`crates/fission-emulator/tests/integration/imported_elf_oracles.rs`), and
//! it promotes nothing.
//!
//! Compile-only entries are lifted here too, through [`smoke_frontend`], a
//! frontend built in this test from the entry's verified `.sla` with the
//! runtime's compile-only gate bypassed. That is the only way to look at the
//! bytes of a language no oracle runs; production still refuses those entries
//! (`fission-cli`'s `unlace_processor_smoke_cli` checks the refusal), and
//! nothing here changes `executable-imported-entries.txt`.
//!
//! An `unimpl` constructor makes the lift fail
//! (`RuntimeSleighError::UnimplementedPcode`). The check also reads each
//! selected constructor's SLEIGH source line, independently of the compiled
//! flag the lift relies on.
//!
//! A row with `"xfail": {"decode": "<why>"}` is a known failure: it must still
//! fail (a row that starts passing fails the test until the marker is
//! dropped). Rows are sharded by entry so each test stays well under the
//! nextest timeout while the `.sla` images compile on first use.

use super::constructor_coverage::ConstructorTracer;
use super::registry::ExecutionEngineKey;
use super::{DecodeContract, RuntimeFrontendStatus, RuntimeSleighFrontend};
use crate::compiler::{runtime_entry_specs, EntrySpec};
use anyhow::{anyhow, bail, Context, Result};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;

const ROWS_JSON: &str = include_str!("../../fixtures/unlace_processors/rows.json");
const SHARDS: u64 = 8;
const INSTRUCTION_LIMIT: usize = 4096;

/// Emit structured row results for the CAQP runner when requested. The
/// repository test still asserts as before; this side channel lets CAQP map
/// one failing row to its own row, not to every row in the shard.
fn write_caqp_row_results(check: &str, shard: Option<u64>, rows: &[(String, &str, String)]) {
    let Some(dir) = std::env::var_os("FISSION_CAQP_ROW_RESULTS_DIR") else {
        return;
    };
    let dir = PathBuf::from(dir);
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    let shard_part = shard
        .map(|value| format!("_shard_{value}"))
        .unwrap_or_default();
    let name = format!("{check}{shard_part}_{}.jsonl", std::process::id());
    let mut out = String::new();
    for (row_id, outcome, detail) in rows {
        let record = serde_json::json!({
            "check": check,
            "row_id": row_id,
            "outcome": outcome,
            "detail": detail,
        });
        out.push_str(&serde_json::to_string(&record).expect("serialize CAQP row result"));
        out.push('\n');
    }
    let _ = std::fs::write(dir.join(name), out);
}

fn testdata_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/unlace_processors")
}

fn table() -> Value {
    serde_json::from_str(ROWS_JSON).expect("rows.json parses")
}

fn str_field<'a>(row: &'a Value, key: &str) -> &'a str {
    row[key]
        .as_str()
        .unwrap_or_else(|| panic!("row {} lacks `{key}`", row["id"]))
}

fn parse_hex_u64(text: &str) -> u64 {
    u64::from_str_radix(text.trim_start_matches("0x"), 16)
        .unwrap_or_else(|_| panic!("not a hex address: {text}"))
}

fn decode_hex(text: &str) -> Vec<u8> {
    assert!(text.len() % 2 == 0, "odd hex length");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex byte"))
        .collect()
}

/// The image a row decodes: a hex image of `images` or a copied fixture.
fn row_image(table: &Value, row: &Value) -> Vec<u8> {
    if let Some(key) = row["image"].as_str() {
        decode_hex(
            table["images"][key]["hex"]
                .as_str()
                .unwrap_or_else(|| panic!("image `{key}` missing")),
        )
    } else {
        let rel = str_field(row, "fixture");
        std::fs::read(testdata_dir().join("fixtures").join(rel))
            .unwrap_or_else(|e| panic!("fixture {rel}: {e}"))
    }
}

/// FNV-1a: a stable shard for an entry, independent of row order.
fn shard_of(entry: &str) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for byte in entry.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash % SHARDS
}

fn entry_spec(entry: &str) -> Result<EntrySpec> {
    let (processor, entry_id) = entry
        .split_once('/')
        .ok_or_else(|| anyhow!("entry `{entry}` is not <processor>/<entry_id>"))?;
    runtime_entry_specs()?
        .iter()
        .find(|spec| spec.arch == processor && spec.entry_id == entry_id)
        .cloned()
        .ok_or_else(|| anyhow!("entry `{entry}` is not registered"))
}

/// A frontend for `entry` whatever its runtime status: the `.sla` image is
/// compiled from the spec source and checked against its pinned digest as in
/// production (`frontend_artifact::load_or_build`); only the compile-only
/// gate is skipped. Test-only, see the module comment.
fn smoke_frontend(entry: &EntrySpec) -> Result<RuntimeSleighFrontend> {
    let compiled = super::frontend_artifact::load_or_build(&entry.path)
        .with_context(|| format!("build the .sla frontend of {}", entry.entry_id))?;
    Ok(RuntimeSleighFrontend {
        language: entry.entry_id.clone(),
        entry: entry.clone(),
        status: RuntimeFrontendStatus::ExecutableCandidate,
        engine: Some(ExecutionEngineKey::CompiledTable),
        compiled: Some(Arc::new(compiled)),
    })
}

/// Whether the SLEIGH constructor that starts at `line` of `file` ends in
/// `unimpl` rather than a `{ ... }` body.
fn constructor_is_unimpl(
    sources: &mut HashMap<PathBuf, Vec<String>>,
    file: &Path,
    line: u64,
) -> Result<bool> {
    if !sources.contains_key(file) {
        let text = std::fs::read_to_string(file)
            .with_context(|| format!("read SLEIGH source {}", file.display()))?;
        sources.insert(
            file.to_path_buf(),
            text.lines().map(str::to_owned).collect(),
        );
    }
    let lines = &sources[file];
    let start = usize::try_from(line)
        .unwrap_or(usize::MAX)
        .saturating_sub(1);
    for text in lines.iter().skip(start).take(64) {
        let code = text.split('#').next().unwrap_or("").trim_end();
        if code.contains('{') {
            return Ok(false);
        }
        if code == "unimpl" || code.ends_with(" unimpl") || code.ends_with("\tunimpl") {
            return Ok(true);
        }
    }
    Ok(false)
}

/// What a straight-line decode from `address` reads, for a failure message:
/// the instructions up to the first that does not decode.
fn linear_listing(
    frontend: &RuntimeSleighFrontend,
    image: &[u8],
    offset: usize,
    address: u64,
) -> String {
    let mut out = Vec::new();
    let mut at = address;
    let mut off = offset;
    while out.len() < 24 && off < image.len() {
        match frontend.decode_window(&image[off..], at, 1) {
            Ok(mut decoded) if !decoded.is_empty() => {
                let instruction = decoded.remove(0);
                out.push(format!("0x{at:x} {}", instruction.instruction_text()));
                let length = instruction.length.max(1);
                off += length;
                at += length as u64;
            }
            Ok(_) => break,
            Err(err) => {
                out.push(format!("0x{at:x} <{err}>"));
                break;
            }
        }
    }
    out.join(" | ")
}

struct Lifted {
    instructions: usize,
    trace_misses: usize,
}

/// Imported row coordinates are in default-space addressable units;
/// runtime decode/lift and image slices use byte coordinates.
fn row_byte_coordinates(
    base: u64,
    address: u64,
    word_size: u64,
    image_len: usize,
) -> Result<(usize, u64)> {
    let offset = address
        .checked_sub(base)
        .and_then(|rel| rel.checked_mul(word_size))
        .and_then(|rel| usize::try_from(rel).ok())
        .filter(|&off| off < image_len)
        .ok_or_else(|| anyhow!("address 0x{address:x} is outside the image"))?;
    let byte_address = address
        .checked_mul(word_size)
        .ok_or_else(|| anyhow!("address 0x{address:x} overflows byte coordinates"))?;
    Ok((offset, byte_address))
}

/// Check (a) for one row: lift the function at `address` and look at every
/// constructor its instructions select.
fn check_row(
    frontend: &RuntimeSleighFrontend,
    tracer: &ConstructorTracer,
    sources: &mut HashMap<PathBuf, Vec<String>>,
    image: &[u8],
    base: u64,
    address: u64,
) -> Result<Lifted> {
    let (offset, address) = row_byte_coordinates(
        base,
        address,
        tracer.compiled().sla_default_space_word_size(),
        image.len(),
    )?;
    let lifted = frontend
        .lift_raw_pcode_function_with_decode_contract(
            &image[offset..],
            address,
            DecodeContract::decomp_function(INSTRUCTION_LIMIT),
        )
        .map_err(|err| {
            anyhow!(
                "{err:#}; linear decode: {}",
                linear_listing(frontend, image, offset, address)
            )
        })?;
    if lifted.reachable_instruction_addresses.is_empty() {
        bail!("no instruction decoded");
    }
    let spec_dir = frontend
        .entry
        .path
        .parent()
        .ok_or_else(|| anyhow!("entry path has no directory"))?;
    let mut trace_misses = 0;
    for &at in &lifted.reachable_instruction_addresses {
        let Some(off) = at
            .checked_sub(address)
            .and_then(|rel| usize::try_from(rel).ok())
            .and_then(|rel| offset.checked_add(rel))
            .filter(|&off| off < image.len())
        else {
            continue;
        };
        // The trace decodes under the default context; an instruction the
        // lift reached under a committed context may not trace the same way.
        let Ok((keys, _)) = tracer.trace(&image[off..], at) else {
            trace_misses += 1;
            continue;
        };
        for (key, _) in keys {
            let Some(identity) = key
                .resolve(tracer.compiled())
                .and_then(|c| c.sla_identity.as_ref())
            else {
                continue;
            };
            if identity.source_file.is_empty() {
                continue;
            }
            let file = spec_dir.join(&identity.source_file);
            if constructor_is_unimpl(sources, &file, identity.source_line)? {
                let text = lifted
                    .instructions
                    .iter()
                    .find(|i| i.address == at)
                    .map(|i| i.instruction_text())
                    .unwrap_or_default();
                bail!(
                    "0x{at:x} `{text}` selects an unimpl constructor ({}:{})",
                    identity.source_file,
                    identity.source_line
                );
            }
        }
    }
    Ok(Lifted {
        instructions: lifted.reachable_instruction_addresses.len(),
        trace_misses,
    })
}

fn run_shard(shard: u64) {
    let table = table();
    let rows = table["rows"].as_array().expect("rows");
    let mut by_entry: BTreeMap<&str, Vec<&Value>> = BTreeMap::new();
    for row in rows.iter().filter(|r| r["language"].is_string()) {
        let entry = str_field(row, "entry");
        if shard_of(entry) == shard {
            by_entry.entry(entry).or_default().push(row);
        }
    }

    let mut problems = Vec::new();
    let (mut passed, mut xfailed) = (0usize, 0usize);
    let mut sources = HashMap::new();
    let mut row_results: Vec<(String, &str, String)> = Vec::new();
    for (entry, rows) in by_entry {
        let built = entry_spec(entry).and_then(|spec| {
            let frontend = smoke_frontend(&spec)?;
            let tracer = ConstructorTracer::new(&frontend)?;
            Ok((frontend, tracer))
        });
        for row in rows {
            let id = str_field(row, "id");
            let xfail = row["xfail"]["decode"].as_str();
            let outcome = match &built {
                Err(err) => Err(anyhow!("frontend: {err:#}")),
                Ok((frontend, tracer)) => check_row(
                    frontend,
                    tracer,
                    &mut sources,
                    &row_image(&table, row),
                    parse_hex_u64(str_field(row, "base")),
                    parse_hex_u64(str_field(row, "address")),
                ),
            };
            match (outcome, xfail) {
                (Ok(lifted), None) => {
                    passed += 1;
                    let detail = format!(
                        "{} instructions{}",
                        lifted.instructions,
                        if lifted.trace_misses > 0 {
                            format!(", {} not traced", lifted.trace_misses)
                        } else {
                            String::new()
                        }
                    );
                    eprintln!("pass  {id} [{entry}]: {detail}");
                    row_results.push((id.to_string(), "pass", detail));
                }
                (Err(err), Some(why)) => {
                    xfailed += 1;
                    let detail = format!("{why} (now: {err:#})");
                    eprintln!("xfail {id} [{entry}]: {detail}");
                    row_results.push((id.to_string(), "xfail", detail));
                }
                (Ok(_), Some(why)) => {
                    let detail = format!("passes now; drop its decode xfail ({why})");
                    problems.push(format!("{id} [{entry}]: {detail}"));
                    row_results.push((id.to_string(), "fail", detail));
                }
                (Err(err), None) => {
                    let detail = format!("{err:#}");
                    problems.push(format!("{id} [{entry}]: {detail}"));
                    row_results.push((id.to_string(), "fail", detail));
                }
            }
        }
    }
    write_caqp_row_results("check_a", Some(shard), &row_results);
    eprintln!("shard {shard}: {passed} passed, {xfailed} xfail");
    assert!(
        problems.is_empty(),
        "{} unexpected (a) outcomes:\n{}",
        problems.len(),
        problems.join("\n")
    );
}

macro_rules! shards {
    ($($name:ident = $shard:expr;)*) => {
        $(
            #[test]
            fn $name() {
                run_shard($shard);
            }
        )*
    };
}

shards! {
    decode_shard_0 = 0;
    decode_shard_1 = 1;
    decode_shard_2 = 2;
    decode_shard_3 = 3;
    decode_shard_4 = 4;
    decode_shard_5 = 5;
    decode_shard_6 = 6;
    decode_shard_7 = 7;
}

/// The table itself: every row either names a Fission language and an entry
/// the manifest has, with its status as the manifest records it, or says why
/// it is skipped; no row is dropped silently.
#[test]
fn every_row_is_mapped_or_skipped_with_a_reason() {
    let table = table();
    let rows = table["rows"].as_array().expect("rows");
    assert!(!rows.is_empty());
    let mut skipped: BTreeMap<&str, usize> = BTreeMap::new();
    for row in rows {
        match (row["language"].as_str(), row["skip"].as_str()) {
            (Some(_), None) => {
                let spec = entry_spec(str_field(row, "entry"))
                    .unwrap_or_else(|e| panic!("{}: {e:#}", row["id"]));
                let status = super::registry::status_for_entry(&spec);
                let recorded = str_field(row, "runtime_status");
                assert_eq!(status.as_str(), recorded, "{}: status", row["id"]);
                row_image(&table, row);
            }
            (None, Some(reason)) => *skipped.entry(reason).or_default() += 1,
            _ => panic!("{}: needs exactly one of language / skip", row["id"]),
        }
    }
    let mapped = rows.iter().filter(|r| r["language"].is_string()).count();
    eprintln!("{} rows: {mapped} mapped, skipped {skipped:?}", rows.len());
    assert_eq!(
        table["upstream"]["blob"],
        "d63e0f979ebbbb3bff365de2911503f999c4e8d4"
    );
}

/// Check (a) against a constructor known to be `unimpl`: AArch64's
/// `NotYetImplemented_UNK1` (`b_0031=0xe7ffdeff`, then `unimpl`), followed by
/// `ret`. The lift fails on it, and the source-line reader recognises it on
/// its own; `ret` alone must pass.
#[test]
fn an_unimpl_constructor_fails_check_a_and_ret_alone_passes() {
    let spec = entry_spec("AARCH64/AARCH64").expect("AARCH64 entry");
    let frontend = smoke_frontend(&spec).expect("frontend");
    let tracer = ConstructorTracer::new(&frontend).expect("tracer");
    let mut sources = HashMap::new();
    let ret = [0xc0, 0x03, 0x5f, 0xd6];
    let unimpl_then_ret = [0xff, 0xde, 0xff, 0xe7, 0xc0, 0x03, 0x5f, 0xd6];
    let lifted = check_row(&frontend, &tracer, &mut sources, &ret, 0x1000, 0x1000)
        .expect("ret alone lifts with no unimpl constructor");
    assert_eq!(lifted.instructions, 1);
    let err = check_row(
        &frontend,
        &tracer,
        &mut sources,
        &unimpl_then_ret,
        0x1000,
        0x1000,
    )
    .err()
    .expect("an unimpl constructor must fail (a)");
    assert!(
        format!("{err:#}").contains("UnimplementedPcode: AARCH64"),
        "{err:#}"
    );
    let source = frontend
        .entry
        .path
        .parent()
        .expect("entry directory")
        .join("AARCH64instructions.sinc");
    assert!(constructor_is_unimpl(&mut sources, &source, 3996).expect("read source"));
}

#[test]
fn word_addressed_nova_row_starts_at_add_not_padding() {
    let table = table();
    let row = table["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == "nova_operate_add")
        .expect("Nova row");
    let image = row_image(&table, row);
    let base = parse_hex_u64(str_field(row, "base"));
    let address = parse_hex_u64(str_field(row, "address"));
    let spec = entry_spec(str_field(row, "entry")).expect("Nova entry");
    let frontend = smoke_frontend(&spec).expect("frontend");
    let tracer = ConstructorTracer::new(&frontend).expect("tracer");
    let word_size = tracer.compiled().sla_default_space_word_size();
    assert_eq!(word_size, 2);
    let (offset, byte_address) =
        row_byte_coordinates(base, address, word_size, image.len()).unwrap();
    assert_eq!(offset, 0x20);
    assert_eq!(&image[offset..offset + 2], &[0xa6, 0x00]);
    let decoded = frontend
        .decode_window(&image[offset..], byte_address, 1)
        .expect("decode add");
    assert!(
        decoded[0]
            .instruction_text()
            .to_ascii_lowercase()
            .starts_with("add"),
        "{:?}",
        decoded[0].instruction_text()
    );
    let lifted = check_row(
        &frontend,
        &tracer,
        &mut HashMap::new(),
        &image,
        base,
        address,
    )
    .expect("Nova add row");
    assert!(
        lifted.instructions >= 2,
        "must lift the named function, not padding"
    );
}

#[test]
fn row_byte_coordinates_reject_out_of_range_and_overflow() {
    assert_eq!(row_byte_coordinates(0x10, 0x12, 2, 5).unwrap(), (4, 0x24));
    assert_eq!(row_byte_coordinates(0x10, 0x12, 1, 5).unwrap(), (2, 0x12));
    assert!(row_byte_coordinates(0x10, 0x12, 2, 4).is_err());
    assert!(row_byte_coordinates(0x12, 0x10, 2, 5).is_err());
    assert!(row_byte_coordinates(u64::MAX, u64::MAX, 2, 5).is_err());
}
