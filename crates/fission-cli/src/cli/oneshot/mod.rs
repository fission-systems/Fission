//! One-Shot CLI - Single command execution mode
//!
//! Executes a single command and exits (non-interactive).

mod analysis_db;
mod assessment;
mod binary_info;
mod call;
mod callgraph;
#[cfg(feature = "debugger")]
mod debug;
mod debug_bundle_extra;
mod debug_decomp;
#[cfg(feature = "debugger")]
mod debug_session;
mod disasm;
pub mod embed;
mod evidence;
mod fid;
mod function_select;
mod functions;
mod fuzz;
mod hex;
mod identify;
mod inventory;
mod languages;
mod leads;
mod lookup;
mod nir_stats;
mod patch;
mod pcode_diagnostics;
mod pcode_stages;
mod pcode_topology;
mod quotient;
mod raw_pcode;
mod rust_decomp;
#[cfg(feature = "script")]
mod script;
mod search;
mod similar;
mod strings;
mod xrefs;

use binary_info::{
    print_archive_info, print_binary_info, print_exports, print_imports, print_sections,
};
pub use callgraph::build_protocol_callgraph;
use callgraph::run_callgraph;
pub use disasm::to_disasm_response;
use disasm::{disassemble, disassemble_function};
pub(crate) use function_select::NameLookupError;
use functions::print_function_list;
pub use functions::{build_functions_response, function_info_to_fn_entry};
use hex::print_hex;
use identify::run_identify;
use inventory::{emit_function_facts_inventory, emit_program_metadata};
pub use leads::LeadsOptions;
pub use lookup::LookupQuery;
use nir_stats::emit_nir_stats;
pub use patch::PatchRequest;
use patch::run_patch;
use pcode_stages::emit_pcode_stages;
use pcode_topology::emit_pcode_topology;
use raw_pcode::emit_raw_pcode;
use rust_decomp::run_decompilation_rust_sleigh;
pub use search::SearchQuery;
use search::run_search;
use similar::run_similar;
use strings::print_strings;
use xrefs::run_xrefs;

use crate::cli::args::{
    LegacyInvocationKind, OneShotArgs, ParsedInvocation, ParsedOneShotArgs, parse_oneshot_args,
};
use anyhow::{Context, Result};
use fission_loader::loader::LoadedBinary;
use fission_static::analysis::discover_functions_with_runtime;
#[cfg(feature = "script")]
use script::execute_script;
use std::fs;
use std::io;

/// Force `binary`'s SLEIGH language to `language_id`, bypassing the usual
/// ELF/PE/Mach-O `.opinion`-based auto-detection entirely.
///
/// Most of Fission's ~130 lift-ready languages (see `fission-sleigh`'s
/// runtime-readiness audit -- 100% of constructor templates covered)
/// describe raw-firmware/embedded targets (8-bit MCUs, legacy ISA variants)
/// that never carry an ELF/PE/Mach-O header to auto-detect from -- same as
/// in Ghidra itself, where these need to be picked from a language list,
/// not inferred. This is that manual picker for the CLI.
fn language_descriptor(
    language_id: &str,
) -> Result<fission_core::architecture::ArchitectureDescriptor> {
    let known = fission_core::architecture::known_language_ids()
        .map_err(|e| anyhow::anyhow!("failed to load SLEIGH language manifest: {e}"))?;
    if !known.contains(language_id) {
        let prefix = language_id.split(':').next().unwrap_or(language_id);
        let mut suggestions: Vec<&String> =
            known.iter().filter(|id| id.starts_with(prefix)).collect();
        suggestions.sort();
        anyhow::bail!(
            "unknown --language `{language_id}` (not a lift-ready SLEIGH language id).{}",
            if suggestions.is_empty() {
                String::new()
            } else {
                format!(
                    "\nDid you mean one of:\n  {}",
                    suggestions
                        .iter()
                        .take(15)
                        .map(|s| s.as_str())
                        .collect::<Vec<_>>()
                        .join("\n  ")
                )
            }
        );
    }

    let parts: Vec<&str> = language_id.split(':').collect();
    let [processor, endian, size, variant] = parts[..] else {
        anyhow::bail!(
            "malformed --language id `{language_id}` (expected processor:endian:size:variant)"
        );
    };
    let bitness: u8 = size.parse().map_err(|_| {
        anyhow::anyhow!("malformed --language id `{language_id}`: size `{size}` is not a number")
    })?;

    let endian_word = match endian {
        "LE" | "le" => "little",
        "BE" | "be" => "big",
        other => other,
    };
    Ok(fission_core::architecture::ArchitectureDescriptor {
        processor: processor.to_string(),
        endian: endian_word.to_string(),
        bitness,
        variant: variant.to_string(),
        abi: None,
        raw_machine: "cli-language-override".to_string(),
    })
}

fn apply_language_override(binary: &mut LoadedBinary, language_id: &str) -> Result<()> {
    let architecture = language_descriptor(language_id)?;
    binary.load_spec = Some(fission_core::architecture::BinaryLoadSpec::new(
        binary.format.clone(),
        binary.image_base,
        language_id,
        "default",
        "cli-language-override",
    ));
    binary.arch_spec = language_id.to_string();
    binary.is_64bit = architecture.bitness == 64;
    binary.architecture = Some(architecture);
    Ok(())
}

/// `BinaryLoadSpec::source` of a binary whose format took `--language` while
/// loading (Intel HEX, S-record), as opposed to one relabelled after.
const CLI_LOAD_LANGUAGE_SOURCE: &str = "cli-language";

/// Load `data` as a raw image mapped at `base`: one executable section
/// holding the whole file, one function at `entry`. A raw image carries no
/// header, so the language is the caller's to give.
fn load_raw_image(
    data: Vec<u8>,
    path: String,
    base: u64,
    entry: Option<u64>,
    language_id: Option<&str>,
) -> Result<LoadedBinary> {
    let language_id = language_id.ok_or_else(|| {
        anyhow::anyhow!(
            "--base loads the file as a raw image, which says nothing about what it holds; \
             give --language too (`fission_cli languages` lists the IDs)"
        )
    })?;
    let architecture = language_descriptor(language_id)?;
    let entry = entry.unwrap_or(base);
    let end = base.checked_add(data.len() as u64).ok_or_else(|| {
        anyhow::anyhow!("--base 0x{base:x} plus the file's size overflows the address space")
    })?;
    anyhow::ensure!(
        (base..end).contains(&entry),
        "--entry 0x{entry:x} is outside the image (0x{base:x}..0x{end:x})"
    );
    let hint = fission_loader::loader::formats::raw::RawLoadHint {
        image_base: base,
        entry_point: entry,
        architecture,
        load_spec: fission_core::architecture::BinaryLoadSpec::new(
            "Raw Binary",
            base,
            language_id,
            "default",
            "cli-raw-load",
        ),
    };
    fission_loader::loader::formats::raw::BinaryLoader::parse_with_hint(
        fission_loader::loader::DataBuffer::Heap(data),
        path,
        hint,
    )
    .map_err(|err| anyhow::anyhow!("failed to load raw image: {err}"))
}

/// Print a one-time stderr warning when the DIE detection engine
/// (`fission_loader::detect`, backed by the full DIE corpus compiled in from
/// `fission-resources`) finds a Packer/Protector/SFX on this binary at Medium+
/// confidence.
///
/// This data was already being computed for every binary load (`fission_cli
/// info --detections` has always been able to show it), but nothing
/// surfaced it during ordinary decompilation -- a packed/protected
/// binary's `.text` is largely encrypted/compressed stub code, so
/// decompiling it as-is produces plausible-looking but meaningless output
/// with no indication why. Low-confidence hits are suppressed here (kept
/// for `info --detections`'s more exhaustive listing) since a single weak
/// indicator isn't worth interrupting every run for.
/// Where this invocation's analysis database lives, unless it was told not to
/// have one.
pub(crate) fn analysis_db_path(
    binary_path: &std::path::Path,
    explicit: Option<&std::path::Path>,
    disabled: bool,
) -> Option<std::path::PathBuf> {
    if disabled {
        return None;
    }
    Some(match explicit {
        Some(path) => path.to_path_buf(),
        None => fission_project::Project::default_path(binary_path),
    })
}

/// Read the analysis database and put its decisions onto the binary.
///
/// A database for a *different* binary is an error rather than a shrug: its
/// names would land on whatever happens to live at those addresses and the
/// result would read like analysis. A missing one is the ordinary case and
/// says nothing.
fn apply_analysis_db(cli: &OneShotArgs, binary: &mut LoadedBinary) -> Result<()> {
    let Some(path) = analysis_db_path(&cli.binary, cli.analysis_db.as_deref(), cli.no_analysis_db)
    else {
        return Ok(());
    };
    let Some(project) =
        fission_project::Project::read(&path).map_err(|e| anyhow::anyhow!("{e}"))?
    else {
        return Ok(());
    };
    let report = project
        .apply(binary)
        .map_err(|e| anyhow::anyhow!("{e} (database: {})", path.display()))?;
    if cli.verbose && report.total_applied() > 0 {
        eprintln!(
            "[*] {} decision(s) ({} name(s), {} signature(s), {} comment(s)) from {}",
            report.total_applied(),
            report.names_applied,
            report.signatures_applied,
            report.comments_applied,
            path.display()
        );
    }
    Ok(())
}

fn warn_if_packed_or_protected(binary: &LoadedBinary) {
    let detection = fission_loader::detect(binary);
    let hits: Vec<&fission_loader::Detection> = detection
        .detections
        .iter()
        .filter(|d| {
            matches!(
                d.detection_type,
                fission_loader::DetectionType::Packer
                    | fission_loader::DetectionType::Protector
                    | fission_loader::DetectionType::Sfx
            ) && d.confidence >= fission_loader::Confidence::Medium
        })
        .collect();
    if hits.is_empty() {
        return;
    }
    let names: Vec<String> = hits
        .iter()
        .map(|d| match &d.version {
            Some(v) => format!("{} {v}", d.name),
            None => d.name.clone(),
        })
        .collect();
    eprintln!(
        "[!] WARNING: binary appears packed/protected ({}) -- decompiled output may be unreliable until unpacked. Run `fission_cli info --detections` for the full list.",
        names.join(", ")
    );
    let statically_unpackable = binary
        .packing
        .as_ref()
        .and_then(|r| r.packer.as_ref())
        .is_some_and(|p| {
            p.unpack_support == fission_loader::loader::packers::UnpackSupport::Static
        });
    if statically_unpackable && binary.unpacked_from.is_none() {
        eprintln!(
            "[!] Fission can unpack this file statically; without --no-unpack it analyses the original program."
        );
    }
}

/// Entry point for one-shot CLI mode
pub fn run_oneshot() -> Result<()> {
    let result = run();
    fail_on_runtime_artifact_failure(result)
}

/// A command that decoded through a SLEIGH runtime artifact whose constructor
/// did not decode may have treated real code as undecodable, so it fails,
/// whatever it returned (#1199). The artifact is checked by digest when it is
/// read, so this signals a writer/reader mismatch, not ordinary bad input.
fn fail_on_runtime_artifact_failure(result: Result<()>) -> Result<()> {
    match fission_sleigh::runtime::runtime_artifact_failure() {
        None => result,
        Some(reason) => Err(anyhow::anyhow!(
            "the SLEIGH runtime artifact did not decode ({reason}); results may be missing code. Delete the `runtime` directory of the SLEIGH cache (FISSION_SLEIGH_CACHE_DIR) and rerun"
        )),
    }
}

/// Main entry point (for bin/fission_cli.rs binary)
pub fn main() -> Result<()> {
    run_oneshot()
}

fn run() -> Result<()> {
    let parsed = parse_oneshot_args();
    fission_core::resource_roots::validate_user_signature_dirs()
        .map_err(|message| anyhow::anyhow!(message))?;
    match parsed {
        ParsedInvocation::ResourcesNotices { json } => {
            match crate::cli::resources::print_resources_notices(json) {
                Err(error)
                    if error
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|err| err.kind() == io::ErrorKind::BrokenPipe) =>
                {
                    Ok(())
                }
                other => other,
            }
        }
        ParsedInvocation::ResourcesStatus { json, verbose } => {
            let mut logging_options =
                fission_core::logging::LoggingOptions::from_config(&fission_core::CONFIG.logging);
            logging_options.level = if verbose { "info" } else { "warn" }.to_string();
            logging_options.include_span_events = verbose;
            fission_core::logging::init_with_options(logging_options);

            if let Err(error) = crate::cli::resources::print_resources_status(json) {
                if error
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|err| err.kind() == io::ErrorKind::BrokenPipe)
                {
                    return Ok(());
                }
                return Err(match fission_core::logging::span_trace_context() {
                    Some(context) => error.context(context),
                    None => error,
                });
            }
            Ok(())
        }
        #[cfg(not(feature = "script"))]
        ParsedInvocation::Script(invocation) => {
            let _ = invocation;
            anyhow::bail!(
                "Script support is not compiled into this build. \
                 Rebuild with --features script."
            );
        }
        #[cfg(feature = "script")]
        ParsedInvocation::Script(invocation) => {
            let mut logging_options =
                fission_core::logging::LoggingOptions::from_config(&fission_core::CONFIG.logging);
            logging_options.level = if invocation.verbose { "info" } else { "warn" }.to_string();
            logging_options.include_span_events = invocation.verbose;
            fission_core::logging::init_with_options(logging_options);

            if let Err(error) = execute_script(invocation) {
                if error
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|err| err.kind() == io::ErrorKind::BrokenPipe)
                {
                    return Ok(());
                }
                return Err(match fission_core::logging::span_trace_context() {
                    Some(context) => error.context(context),
                    None => error,
                });
            }
            return Ok(());
        }
        ParsedInvocation::Db(args) => return analysis_db::run(args),
        ParsedInvocation::Debug(args) => {
            #[cfg(feature = "debugger")]
            {
                return debug::run_debug_command(args);
            }
            #[cfg(not(feature = "debugger"))]
            {
                let _ = args;
                anyhow::bail!(
                    "Debugger support is not compiled into this build. \
                     Rebuild with --features debugger."
                );
            }
        }
        ParsedInvocation::Sandbox(args) => run_sandbox(args),
        ParsedInvocation::Verify(args) => run_verify(args),
        ParsedInvocation::Schema(args) => crate::cli::contract::run_schema(&args),
        ParsedInvocation::Skill => crate::cli::skill::run_skill(),
        ParsedInvocation::Mcp => crate::cli::mcp::run_mcp(),
        ParsedInvocation::Languages(args) => languages::run(&args),
        ParsedInvocation::Call(args) => call::run(&args),
        ParsedInvocation::Quotient(args) => quotient::run(&args),
        ParsedInvocation::Evidence(args) => evidence::run(&args),
        ParsedInvocation::Fid(args) => fid::run(&args),
        ParsedInvocation::Fuzz(args) => fuzz::run(&args),
        ParsedInvocation::Api(args) => lookup::run_api(&args),
        ParsedInvocation::OneShot(parsed) => run_oneshot_inner(parsed),
    }
}

fn run_oneshot_inner(parsed: ParsedOneShotArgs) -> Result<()> {
    let cli = parsed.args;
    let mut logging_options =
        fission_core::logging::LoggingOptions::from_config(&fission_core::CONFIG.logging);
    logging_options.level = if cli.verbose { "info" } else { "warn" }.to_string();
    logging_options.include_span_events = cli.verbose;
    fission_core::logging::init_with_options(logging_options);
    if let Some(kind) = parsed.legacy_warning {
        emit_legacy_deprecation_warning(kind, &cli);
    }
    if cli.verbose {
        tracing::info!(binary = %cli.binary.display(), "initialized one-shot CLI");
    }

    // Capture BrokenPipe errors gracefully
    if let Err(error) = execute_command(&cli) {
        if error
            .downcast_ref::<io::Error>()
            .is_some_and(|err| err.kind() == io::ErrorKind::BrokenPipe)
        {
            return Ok(());
        }
        return Err(match fission_core::logging::span_trace_context() {
            Some(context) => error.context(context),
            None => error,
        });
    }
    Ok(())
}

/// Heavy, opt-in "deep verify" over `fission-dir`: concrete PreHIR/HIR
/// diffing, emulator-grounded ground truth, and solver-backed symbolic
/// equivalence. Distinct from `scripts/quality/prehir_hir_check.py`, which
/// stays the fast, cheap, no-solver/no-emulator structural heuristic run
/// routinely across the whole corpus -- this command spins up a real
/// emulator and/or solver per function and is meant for targeted
/// investigation, not a per-commit gate.
fn run_verify(args: crate::cli::args::VerifyArgs) -> Result<()> {
    let mut logging_options =
        fission_core::logging::LoggingOptions::from_config(&fission_core::CONFIG.logging);
    let batch = args.addr.is_none();
    // A batch runs thousands of emulator calls; the emulator's per-call
    // warnings (an unmodeled libc routine) would bury the summary.
    logging_options.level = if batch { "error" } else { "warn" }.to_string();
    fission_core::logging::init_with_options(logging_options);

    let mut binary = crate::cli::unpack::load_analysed(&args.binary)?;
    discover_functions_with_runtime(&mut binary);
    let selection = OneShotArgs {
        address: args.addr,
        decomp_all: batch,
        addresses_file: args.addresses_file.clone(),
        ..OneShotArgs::default()
    };
    let mut functions = rust_decomp::collect_target_functions(&selection, &binary)
        .with_context(|| match &args.addresses_file {
            Some(path) => format!("failed to read {}", path.display()),
            None => "failed to select functions to verify".to_string(),
        })?
        .functions;
    if let Some(addr) = args.addr {
        if functions.is_empty() {
            functions.push(fission_loader::loader::FunctionInfo {
                address: addr,
                ..Default::default()
            });
        }
        if !args.name.is_empty() {
            functions[0].name.clone_from(&args.name);
        }
    }
    // Like decomp, select from the full inventory and build render facts
    // from the view that excludes starts inferred solely by scanning.
    let binary = binary.without_scan_inferred_functions();
    let facts = rust_decomp::shared_fact_store(&binary, batch || functions.len() > 1, false);

    let mut harness = verify_harness(&args, || {
        fission_loader::loader::LoadedBinary::from_file(&args.binary)
            .with_context(|| format!("failed to read binary at {}", args.binary.display()))
    });

    let mut totals = VerifyTotals::default();
    for func in &functions {
        let out = verify_function_value(
            &args,
            &binary,
            &facts,
            func,
            batch,
            &mut harness,
            &mut totals,
        )?;
        if batch || args.json {
            println!("{}", serde_json::Value::Object(out));
        }
    }
    let VerifyTotals {
        counts,
        reasons,
        kill: kill_total,
        oracle: oracle_totals,
    } = totals;

    if batch {
        eprintln!("verified {} functions", functions.len());
        for ((tier, category), n) in &counts {
            eprintln!("  {tier:<13} {category:<12} {n}");
        }
        let mut top: Vec<_> = reasons.into_iter().collect();
        top.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        eprintln!("most common reasons:");
        for ((tier, reason), n) in top.into_iter().take(25) {
            eprintln!("  {n:>6}  {tier:<13} {reason}");
        }
    }
    if args.mutate && (batch || !args.json) {
        print_kill_table(&kill_total);
    }
    if args.cross_check_oracle && batch {
        oracle_totals.print();
    }
    Ok(())
}

/// Whether `args` asks for a tier that runs on the emulator harness.
pub(super) fn verify_needs_harness(args: &crate::cli::args::VerifyArgs) -> bool {
    use crate::cli::args::VerifyTierArg;
    matches!(args.tier, VerifyTierArg::GroundTruth | VerifyTierArg::All) || args.cross_check_oracle
}

/// The emulator the ground-truth tier and the oracle cross-check run on, when
/// `args` asks for either. One per binary: building it loads the whole image,
/// and every call restores the same baseline, so functions cannot see each
/// other. `image` reads the binary as given, not unpacked.
pub(super) fn verify_harness(
    args: &crate::cli::args::VerifyArgs,
    image: impl FnOnce() -> Result<LoadedBinary>,
) -> Option<std::result::Result<fission_dir::EmulatorHarness, String>> {
    if !verify_needs_harness(args) {
        return None;
    }
    let harness = image()
        .and_then(|binary| fission_dir::EmulatorHarness::from_binary(binary, Some(args.max_inst)));
    Some(harness.map_err(|err| err.to_string()))
}

/// What `verify` adds up over a batch, for the summary on stderr.
#[derive(Default)]
pub(super) struct VerifyTotals {
    counts: std::collections::BTreeMap<(String, String), usize>,
    reasons: std::collections::BTreeMap<(String, String), usize>,
    kill: fission_dir::mutate::KillMatrix,
    oracle: OracleCrossTotals,
}

/// Verify one function and build the object `verify --json` prints for it.
///
/// `run_verify` prints what this returns; the embedder
/// (`embed::Program::verify`) returns it, so both report the same payload.
/// Text output (`--json` off) is printed here as the tiers finish. A
/// decompile failure is an error for a single function and a `decompile`
/// tier row in a batch.
pub(super) fn verify_function_value(
    args: &crate::cli::args::VerifyArgs,
    binary: &LoadedBinary,
    facts: &fission_static::analysis::decomp::facts::FactStore,
    func: &fission_loader::loader::FunctionInfo,
    batch: bool,
    harness: &mut Option<std::result::Result<fission_dir::EmulatorHarness, String>>,
    totals: &mut VerifyTotals,
) -> Result<serde_json::Map<String, serde_json::Value>> {
    use crate::cli::args::VerifyTierArg;
    let run_concrete = matches!(args.tier, VerifyTierArg::Concrete | VerifyTierArg::All);
    let run_symbolic = matches!(args.tier, VerifyTierArg::Symbolic | VerifyTierArg::All);
    let mut out = serde_json::Map::new();
    if batch {
        out.insert("address".into(), format!("0x{:x}", func.address).into());
        out.insert("name".into(), func.name.clone().into());
    }
    let mut tiers: Vec<(&str, String, String, String, serde_json::Value)> = Vec::new();
    let named_func = rust_decomp::with_render_name(func);
    match fission_dir::decompile_one(binary, facts, &named_func) {
        Err(err) => {
            if !batch {
                return Err(err).with_context(|| {
                    format!("failed to decompile function at 0x{:x}", func.address)
                });
            }
            tiers.push((
                "decompile",
                "error".into(),
                err.to_string(),
                err.to_string(),
                serde_json::json!({}),
            ));
        }
        Ok(pair) => {
            if run_concrete {
                let samples = fission_dir::default_samples(pair.hir.params.len());
                let report =
                    fission_dir::diff_prehir_hir_detailed(&pair.prehir, &pair.hir, &samples);
                tiers.push((
                    "concrete",
                    report.outcome.category().into(),
                    concrete_diff_detail(&report),
                    concrete_diff_reason(&report),
                    concrete_diff_fields(&report),
                ));
            }
            if let Some(harness) = harness.as_mut() {
                match harness {
                    Ok(harness) => {
                        let plan = ground_truth_plan(&args);
                        let grounding =
                            fission_dir::Grounding::for_function(&binary, func.address, &pair);
                        let report = fission_dir::check_ground_truth_report(
                            harness,
                            func.address,
                            &pair.prehir,
                            &pair.hir,
                            &plan,
                            &grounding,
                        );
                        let outcome = &report.outcome;
                        tiers.push((
                            "ground_truth",
                            outcome.category().into(),
                            format!("{outcome:?}"),
                            verify_outcome_reason(outcome),
                            ground_truth_report_fields(&report),
                        ));
                    }
                    Err(err) => tiers.push((
                        "ground_truth",
                        "harness".into(),
                        format!("EmulatorSetupFailed({err})"),
                        format!("emulator setup failed: {err}"),
                        serde_json::json!({}),
                    )),
                }
            }
            if run_symbolic {
                let report = fission_dir::symbolic::check_symbolic_equivalence_with_options(
                    &pair.prehir,
                    &pair.hir,
                    symbolic_options(args, if binary.is_64bit { 64 } else { 32 }),
                );
                let assurance = symbolic_assurance_fields(&report);
                let (category, desc, reason, mut fields) = match report.outcome {
                    fission_dir::symbolic::SymbolicOutcome::Equivalent => (
                        "equivalent",
                        "Equivalent (proved, Unsat)".to_string(),
                        String::new(),
                        serde_json::json!({ "proved": true }),
                    ),
                    fission_dir::symbolic::SymbolicOutcome::Diverged(cx) => (
                        "diverged",
                        format!("Diverged (solver counterexample args={:?})", cx.args),
                        "solver counterexample".to_string(),
                        serde_json::json!({
                            "counterexamples": [{
                                // Numbers, as the ground-truth tier's are.
                                "args": cx.args,
                                "arg_widths": cx.arg_widths,
                            }],
                        }),
                    ),
                    fission_dir::symbolic::SymbolicOutcome::Unsupported(reason) => (
                        "unsupported",
                        format!("Unsupported({reason})"),
                        reason.to_string(),
                        serde_json::json!({}),
                    ),
                    fission_dir::symbolic::SymbolicOutcome::Inconclusive { reason } => (
                        "inconclusive",
                        format!("Inconclusive({reason})"),
                        reason,
                        serde_json::json!({}),
                    ),
                };
                if let serde_json::Value::Object(map) = &mut fields {
                    map.insert("assurance".into(), assurance);
                }
                tiers.push(("symbolic", category.into(), desc, reason, fields));
            }
            if args.mutate {
                let matrix = verify_mutation_matrix(
                    &args,
                    &binary,
                    func.address,
                    &pair,
                    &tiers,
                    harness.as_mut(),
                );
                out.insert("mutation".into(), kill_matrix_fields(&matrix));
                totals.kill.merge(&matrix);
            }
        }
    }
    if args.cross_check_oracle {
        let fields = match harness.as_mut() {
            Some(Ok(harness)) => {
                match fission_dir::oracle_cross::cross_check_oracles(
                    harness,
                    &binary,
                    func.address,
                    &ground_truth_plan(&args),
                ) {
                    Ok(report) => {
                        totals.oracle.add(&report);
                        oracle_cross_fields(&report)
                    }
                    Err(err) => {
                        totals.oracle.add_setup_error();
                        serde_json::json!({ "category": "setup_error", "reason": err })
                    }
                }
            }
            Some(Err(err)) => {
                serde_json::json!({ "category": "harness", "reason": err.clone() })
            }
            None => serde_json::json!({ "category": "harness", "reason": "no emulator" }),
        };
        if !batch && !args.json {
            eprintln!("oracle_cross: {fields}");
        }
        out.insert("oracle_cross".into(), fields);
    }
    let mut structured = serde_json::Map::new();
    for (tier, category, desc, reason, fields) in tiers {
        let mut tier_obj = serde_json::Map::new();
        tier_obj.insert("category".into(), category.clone().into());
        tier_obj.insert("detail".into(), desc.clone().into());
        tier_obj.insert("reason".into(), reason.clone().into());
        if let serde_json::Value::Object(fields) = fields {
            tier_obj.extend(fields);
        }
        *totals
            .counts
            .entry((tier.to_string(), category.clone()))
            .or_default() += 1;
        if batch {
            if category != "equivalent" {
                *totals
                    .reasons
                    .entry((tier.to_string(), verify_reason_key(&reason)))
                    .or_default() += 1;
            }
            out.insert(tier.to_string(), serde_json::Value::Object(tier_obj));
        } else {
            report_tier(tier, &desc, args.json, &mut out);
            structured.insert(tier.to_string(), serde_json::Value::Object(tier_obj));
        }
    }
    if !batch && args.json {
        // The per-tier strings above are the original single-function
        // shape and stay as they are; the same results as fields live
        // under `tiers`.
        out.insert("tiers".into(), serde_json::Value::Object(structured));
    }
    if args.json || batch {
        out.insert("seed".into(), args.seed.into());
    }
    Ok(out)
}

/// `--mutate`: run every tier that called this function equivalent again on
/// deliberately broken copies of the printed tree (`fission_dir::mutate`).
/// `baselines` are the tier results already computed for the original, so
/// the original is not checked twice.
fn verify_mutation_matrix(
    args: &crate::cli::args::VerifyArgs,
    binary: &LoadedBinary,
    address: u64,
    pair: &fission_dir::PreHirHirPair,
    baselines: &[(&str, String, String, String, serde_json::Value)],
    harness: Option<&mut std::result::Result<fission_dir::EmulatorHarness, String>>,
) -> fission_dir::mutate::KillMatrix {
    use fission_decompiler::HirFunction;
    use fission_dir::mutate::{MutationTier, kill_matrix};

    let baseline = |name: &str| {
        baselines
            .iter()
            .find(|tier| tier.0 == name)
            .map(|tier| tier.1.clone())
    };
    let concrete_base = baseline("concrete");
    let ground_truth_base = baseline("ground_truth");
    let symbolic_base = baseline("symbolic");

    let samples = fission_dir::default_samples(pair.hir.params.len());
    let mut concrete = |hir: &HirFunction| {
        fission_dir::diff_prehir_hir_detailed(&pair.prehir, hir, &samples)
            .outcome
            .category()
            .to_string()
    };

    let plan = ground_truth_plan(args);
    let grounding = fission_dir::Grounding::for_function(binary, address, pair);
    let mut emulator = match harness {
        Some(Ok(harness)) => Some(harness),
        _ => None,
    };
    let mut ground_truth = |hir: &HirFunction| {
        let Some(harness) = emulator.as_deref_mut() else {
            return "harness".to_string();
        };
        let report = fission_dir::check_ground_truth_report(
            harness,
            address,
            &pair.prehir,
            hir,
            &plan,
            &grounding,
        );
        match report.outcome {
            // Agreement on no run at all is not a survival.
            fission_dir::report::VerifyOutcome::Equivalent { checked: 0 } => {
                "unchecked".to_string()
            }
            outcome => outcome.category().to_string(),
        }
    };

    let mut symbolic = |hir: &HirFunction| {
        let report = fission_dir::symbolic::check_symbolic_equivalence_with_options(
            &pair.prehir,
            hir,
            symbolic_options(args, if binary.is_64bit { 64 } else { 32 }),
        );
        match report.outcome {
            fission_dir::symbolic::SymbolicOutcome::Equivalent => "equivalent",
            fission_dir::symbolic::SymbolicOutcome::Diverged(_) => "diverged",
            fission_dir::symbolic::SymbolicOutcome::Unsupported(_) => "unsupported",
            fission_dir::symbolic::SymbolicOutcome::Inconclusive { .. } => "inconclusive",
        }
        .to_string()
    };

    let mut tiers: Vec<MutationTier<'_>> = Vec::new();
    if let Some(base) = concrete_base.as_deref() {
        tiers.push(MutationTier {
            name: "concrete",
            baseline: Some(base),
            check: &mut concrete,
        });
    }
    if let Some(base) = ground_truth_base.as_deref() {
        tiers.push(MutationTier {
            name: "ground_truth",
            baseline: Some(base),
            check: &mut ground_truth,
        });
    }
    if let Some(base) = symbolic_base.as_deref() {
        tiers.push(MutationTier {
            name: "symbolic",
            baseline: Some(base),
            check: &mut symbolic,
        });
    }
    kill_matrix(&pair.hir, args.mutate_sites, &mut tiers)
}

/// One function's `mutation` object: per tier, per operator, the counts, and
/// every mutant that survived.
fn kill_matrix_fields(matrix: &fission_dir::mutate::KillMatrix) -> serde_json::Value {
    let mut tiers = serde_json::Map::new();
    for ((tier, operator), counts) in &matrix.cells {
        let entry = tiers
            .entry(tier.clone())
            .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
        if let serde_json::Value::Object(ops) = entry {
            ops.insert(
                operator.as_str().to_string(),
                serde_json::json!({
                    "sites": counts.sites,
                    "mutants": counts.mutants,
                    "killed": counts.killed,
                    "survived": counts.survived,
                    "inconclusive": counts.inconclusive,
                }),
            );
        }
    }
    let survivors: Vec<serde_json::Value> = matrix
        .survivors
        .iter()
        .map(|s| {
            serde_json::json!({
                "tier": s.tier,
                "operator": s.operator.as_str(),
                "site": s.site,
                "address": s.address.map(|a| format!("0x{a:x}")),
            })
        })
        .collect();
    serde_json::json!({ "tiers": tiers, "survivors": survivors })
}

/// The batch's kill table on stderr: each tier's kill rate overall and per
/// operator, over the mutants it gave a verdict on.
fn print_kill_table(matrix: &fission_dir::mutate::KillMatrix) {
    fn rate(killed: usize, survived: usize) -> String {
        let decided = killed + survived;
        if decided == 0 {
            "-".to_string()
        } else {
            format!("{:.1}%", 100.0 * killed as f64 / decided as f64)
        }
    }
    eprintln!("mutation kill rate (killed / (killed + survived)):");
    eprintln!(
        "  {:<13} {:<17} {:>7} {:>7} {:>8} {:>12} {:>8}",
        "tier", "operator", "mutants", "killed", "survived", "inconclusive", "rate"
    );
    for (tier, total) in matrix.per_tier() {
        for ((cell_tier, operator), counts) in &matrix.cells {
            if *cell_tier != tier {
                continue;
            }
            eprintln!(
                "  {:<13} {:<17} {:>7} {:>7} {:>8} {:>12} {:>8}",
                tier,
                operator.as_str(),
                counts.mutants,
                counts.killed,
                counts.survived,
                counts.inconclusive,
                rate(counts.killed, counts.survived)
            );
        }
        eprintln!(
            "  {:<13} {:<17} {:>7} {:>7} {:>8} {:>12} {:>8}",
            tier,
            "(all)",
            total.mutants,
            total.killed,
            total.survived,
            total.inconclusive,
            rate(total.killed, total.survived)
        );
    }
}

/// `--cross-check-oracle` counts over a batch.
#[derive(Default)]
struct OracleCrossTotals {
    functions: std::collections::BTreeMap<&'static str, usize>,
    runs_agreed: usize,
    runs_disagreed: usize,
    tiny_refused: std::collections::BTreeMap<String, usize>,
    emulator_refused: std::collections::BTreeMap<String, usize>,
}

impl OracleCrossTotals {
    fn add(&mut self, report: &fission_dir::oracle_cross::OracleCrossReport) {
        *self.functions.entry(report.category()).or_default() += 1;
        self.runs_agreed += report.agreed;
        self.runs_disagreed += report.disagreed;
        for (reason, n) in &report.tiny_refused {
            *self.tiny_refused.entry(reason.clone()).or_default() += n;
        }
        for (reason, n) in &report.emulator_refused {
            *self.emulator_refused.entry(reason.clone()).or_default() += n;
        }
    }

    fn add_setup_error(&mut self) {
        *self.functions.entry("setup_error").or_default() += 1;
    }

    fn print(&self) {
        eprintln!("oracle cross-check (emulator vs independent p-code interpreter):");
        for (category, n) in &self.functions {
            eprintln!("  functions {category:<12} {n}");
        }
        eprintln!(
            "  runs agreed {}, disagreed {}",
            self.runs_agreed, self.runs_disagreed
        );
        for (side, reasons) in [
            ("tiny model refused", &self.tiny_refused),
            ("emulator refused", &self.emulator_refused),
        ] {
            let mut top: Vec<_> = reasons.iter().collect();
            top.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
            for (reason, n) in top.into_iter().take(10) {
                eprintln!("  {n:>6}  {side}: {reason}");
            }
        }
    }
}

/// One function's `oracle_cross` object.
fn oracle_cross_fields(report: &fission_dir::oracle_cross::OracleCrossReport) -> serde_json::Value {
    serde_json::json!({
        "category": report.category(),
        "planned_runs": report.planned_runs,
        "agreed_runs": report.agreed,
        "disagreed_runs": report.disagreed,
        "disagreements": report
            .disagreements
            .iter()
            .map(|d| serde_json::json!({ "seed": d.seed, "run": d.run, "detail": d.detail }))
            .collect::<Vec<_>>(),
        "tiny_model_refused": report.tiny_refused,
        "emulator_refused": report.emulator_refused,
        "compared_registers": report.compared_registers,
    })
}

/// The ground-truth tier's runs: how many, and the seed their initial
/// states are drawn from.
fn ground_truth_plan(args: &crate::cli::args::VerifyArgs) -> fission_dir::RunPlan {
    fission_dir::RunPlan {
        runs: args.runs,
        seed: args.seed,
    }
}

/// The symbolic tier's options, from the command line.
/// `pointer_bits`: the binary's pointer width, the width the decompiler
/// itself reads pointers at (`LoadedBinary::is_64bit`).
fn symbolic_options(
    args: &crate::cli::args::VerifyArgs,
    pointer_bits: u32,
) -> fission_dir::symbolic::SymbolicVerificationOptions {
    use crate::cli::args::VerifyReturnModeArg;
    use fission_dir::symbolic::ReturnComparisonMode;
    fission_dir::symbolic::SymbolicVerificationOptions {
        return_mode: match args.return_mode {
            VerifyReturnModeArg::LanguageValue => ReturnComparisonMode::LanguageValue,
            VerifyReturnModeArg::ExactScalar => ReturnComparisonMode::ExactScalar,
            VerifyReturnModeArg::BitPattern => ReturnComparisonMode::BitPattern,
        },
        solver_check_lowered_paths: args.check_paths,
        check_leaf_reachability: args.check_reachability,
        pointer_bits: Some(pointer_bits),
        ..Default::default()
    }
}

/// Stable name of an obligation's status; the detail text stays out of the
/// key so a caller can switch on it.
fn obligation_status(status: &fission_dir::symbolic::ObligationStatus) -> serde_json::Value {
    use fission_dir::symbolic::ObligationStatus;
    let (name, detail) = match status {
        ObligationStatus::Discharged => ("discharged", None),
        ObligationStatus::DischargedByConstruction => ("discharged_by_construction", None),
        ObligationStatus::Failed { detail } => ("failed", Some(detail)),
        ObligationStatus::Unknown { detail } => ("unknown", Some(detail)),
        ObligationStatus::SkippedBudget { detail } => ("skipped_budget", Some(detail)),
    };
    match detail {
        Some(detail) => serde_json::json!({ "status": name, "detail": detail }),
        None => serde_json::json!({ "status": name }),
    }
}

fn assumption_fields(assumptions: &[fission_dir::ValidationAssumption]) -> serde_json::Value {
    assumptions
        .iter()
        .map(|a| serde_json::json!({ "kind": a.kind.as_str(), "description": a.description }))
        .collect()
}

fn unresolved_effect_fields(effects: &[fission_dir::UnresolvedEffect]) -> serde_json::Value {
    effects
        .iter()
        .map(|e| serde_json::json!({ "kind": e.kind.as_str(), "description": e.description }))
        .collect()
}

/// How strong the symbolic tier's answer is, and what it rests on: an
/// `equivalent` category alone does not say whether it was proved for every
/// input or only under assumptions.
fn symbolic_assurance_fields(
    report: &fission_dir::symbolic::SymbolicEquivalenceReport,
) -> serde_json::Value {
    let obligations = report.path_obligations.as_ref().map(|o| {
        let side = |s: &fission_dir::symbolic::SidePathObligationReport| {
            serde_json::json!({
                "return_leaves": s.return_leaf_count,
                "path_coverage": obligation_status(&s.path_coverage),
                "path_exclusivity": obligation_status(&s.path_exclusivity),
                "complete_exit_modeling": obligation_status(&s.complete_exit_modeling),
                "leaf_reachability": s.leaf_reachability.as_ref().map(obligation_status),
                "unreachable_leaves": s.unreachable_leaf_count,
            })
        };
        serde_json::json!({
            "all_required_discharged": o.all_required_discharged,
            "domain_non_vacuity": obligation_status(&o.domain_non_vacuity),
            "prehir": side(&o.prehir),
            "hir": side(&o.hir),
        })
    });
    serde_json::json!({
        "band": report.band().as_str(),
        "verdict": report.verdict.as_str(),
        "evidence_strength": report.evidence.strength.as_str(),
        "assumptions": assumption_fields(&report.evidence.assumptions),
        "unresolved_effects": unresolved_effect_fields(&report.evidence.unresolved_effects),
        "obligations": obligations,
    })
}

/// The ground-truth outcome's fields plus the run accounting behind them:
/// how many runs were planned, checked, agreed, skipped and why, and whether
/// each divergence started from a state the native code could really see.
fn ground_truth_report_fields(report: &fission_dir::GroundTruthReport) -> serde_json::Value {
    let mut obj = match verify_outcome_fields(&report.outcome) {
        serde_json::Value::Object(map) => map,
        _ => serde_json::Map::new(),
    };
    let d = &report.denominators;
    obj.insert(
        "denominators".into(),
        serde_json::json!({
            "planned_runs": d.planned_runs,
            "attempted_runs": d.attempted_runs,
            "checked_runs": d.checked_runs,
            "agreed_runs": d.agreed_runs,
            "diverged_runs": d.diverged_runs,
            "suspect_runs": d.suspect_runs,
            "native_admissible_runs": d.native_admissible_runs,
            "synthetic_model_runs": d.synthetic_model_runs,
            "unknown_runs": d.unknown_runs,
            "skipped_interpreter_errors": d.skipped_interpreter_errors,
            "skipped_emulator_errors": d.skipped_emulator_errors,
            "asymmetric_fault_runs": d.asymmetric_fault_runs,
            "unjustified_frame_runs": d.unjustified_frame_runs,
            "abi_violation_runs": d.abi_violation_runs,
            "prehir_skipped_runs": d.prehir_skipped_runs,
            "budget_stopped_runs": d.budget_stopped_runs,
            // `null` when every run sits in exactly one bucket.
            "consistency_error": d.consistency_error(),
        }),
    );
    obj.insert(
        "native_admissible_divergences".into(),
        report.native_admissible_divergences().len().into(),
    );
    obj.insert(
        "synthetic_divergences".into(),
        report.synthetic_divergences().len().into(),
    );
    obj.insert("assumptions".into(), assumption_fields(&report.assumptions));
    obj.insert(
        "unresolved_effects".into(),
        unresolved_effect_fields(&report.unresolved_effects),
    );
    serde_json::Value::Object(obj)
}

fn concrete_diff_detail(report: &fission_dir::ConcreteDiffReport) -> String {
    let c = &report.counts;
    match report.status {
        fission_dir::ConcreteDiffStatus::CompleteSampledAgreement => format!(
            "CompleteSampledAgreement ({}/{} samples agreed; not a universal proof)",
            c.agreed, c.requested
        ),
        fission_dir::ConcreteDiffStatus::PartialSampledAgreement => format!(
            "PartialSampledAgreement ({}/{} comparable samples agreed, {} symmetric errors; not a universal proof)",
            c.agreed, c.requested, c.symmetric_errors
        ),
        fission_dir::ConcreteDiffStatus::Diverged => format!(
            "Diverged ({} divergent out of {} requested samples; {} asymmetric errors, {} symmetric errors)",
            c.divergent, c.requested, c.asymmetric_errors, c.symmetric_errors
        ),
        fission_dir::ConcreteDiffStatus::NoComparableEvidence => format!(
            "NoComparableEvidence (0/{} comparable samples; {} symmetric errors)",
            c.requested, c.symmetric_errors
        ),
    }
}

fn concrete_diff_reason(report: &fission_dir::ConcreteDiffReport) -> String {
    match report.status {
        fission_dir::ConcreteDiffStatus::PartialSampledAgreement => format!(
            "partial sampled agreement: {} of {} samples failed symmetrically",
            report.counts.symmetric_errors, report.counts.requested
        ),
        _ => verify_outcome_reason(&report.outcome),
    }
}

fn concrete_diff_fields(report: &fission_dir::ConcreteDiffReport) -> serde_json::Value {
    let mut obj = match verify_outcome_fields(&report.outcome) {
        serde_json::Value::Object(map) => map,
        _ => serde_json::Map::new(),
    };
    let sym_reasons: serde_json::Map<String, serde_json::Value> = report
        .counts
        .symmetric_error_reasons
        .iter()
        .map(|(k, &v)| (k.as_str().to_string(), serde_json::json!(v)))
        .collect();
    let asym_reasons: serde_json::Map<String, serde_json::Value> = report
        .counts
        .asymmetric_error_reasons
        .iter()
        .map(|(k, &v)| (k.as_str().to_string(), serde_json::json!(v)))
        .collect();
    obj.insert(
        "sample_status".into(),
        serde_json::json!(report.status.as_str()),
    );
    obj.insert("proved".into(), serde_json::json!(false));
    obj.insert(
        "samples".into(),
        serde_json::json!({
            "requested": report.counts.requested,
            "comparable": report.counts.comparable,
            "agreed": report.counts.agreed,
            "divergent": report.counts.divergent,
            "symmetric_errors": report.counts.symmetric_errors,
            "asymmetric_errors": report.counts.asymmetric_errors,
            "symmetric_error_reasons": sym_reasons,
            "asymmetric_error_reasons": asym_reasons,
        }),
    );
    serde_json::Value::Object(obj)
}

/// A tier's outcome as fields, so a caller does not have to parse the
/// `Debug` text in `detail`: how many inputs agreed, and each input that did
/// not, with every side's result.
fn verify_outcome_fields(outcome: &fission_dir::VerifyOutcome) -> serde_json::Value {
    fn divergence(d: &fission_dir::Divergence) -> serde_json::Value {
        serde_json::json!({
            "run": d.run,
            "args": d.args,
            "prehir_result": d.prehir_result,
            "hir_result": d.hir_result,
            "emulator_result": d.emulator_result,
            "detail": d.detail,
        })
    }
    match outcome {
        fission_dir::VerifyOutcome::Equivalent { checked } => {
            serde_json::json!({ "checked": checked })
        }
        fission_dir::VerifyOutcome::Diverged(found)
        | fission_dir::VerifyOutcome::Suspect(found) => {
            serde_json::json!({ "counterexamples": found.iter().map(divergence).collect::<Vec<_>>() })
        }
        fission_dir::VerifyOutcome::Unsupported(_)
        | fission_dir::VerifyOutcome::Inconclusive { .. } => serde_json::json!({}),
    }
}

/// What made a tier say something other than "equivalent", in words.
fn verify_outcome_reason(outcome: &fission_dir::VerifyOutcome) -> String {
    match outcome {
        fission_dir::VerifyOutcome::Equivalent { .. } => String::new(),
        fission_dir::VerifyOutcome::Diverged(_) => "diverged".to_string(),
        fission_dir::VerifyOutcome::Suspect(_) => {
            "an argument differs at a call with a recovered prototype".to_string()
        }
        fission_dir::VerifyOutcome::Unsupported(reason) => reason.to_string(),
        fission_dir::VerifyOutcome::Inconclusive { reason } => reason.clone(),
    }
}

/// A reason with the parts that differ per function removed, so a batch can
/// count them: numbers and single-quoted names become placeholders.
fn verify_reason_key(desc: &str) -> String {
    let mut key = String::with_capacity(desc.len().min(160));
    let mut chars = desc.chars().peekable();
    while let Some(c) = chars.next() {
        if key.len() >= 160 {
            break;
        }
        match c {
            '\'' => {
                key.push(c);
                key.push('_');
                for d in chars.by_ref() {
                    if d == c {
                        break;
                    }
                }
                key.push(c);
            }
            '0'..='9' => {
                key.push('N');
                while chars
                    .peek()
                    .is_some_and(|d| d.is_ascii_hexdigit() || *d == 'x')
                {
                    chars.next();
                }
            }
            _ => key.push(c),
        }
    }
    key
}

fn report_tier(
    tier: &str,
    desc: &str,
    json: bool,
    out: &mut serde_json::Map<String, serde_json::Value>,
) {
    if json {
        out.insert(
            tier.to_string(),
            serde_json::Value::String(desc.to_string()),
        );
    } else {
        println!("{tier}: {desc}");
    }
}

/// How many explored states the sandbox report lists with solved inputs;
/// each one costs a solver query, and the counts per stash cover the rest.
const SYMBOLIC_REPORT_STATE_CAP: usize = 64;

fn run_sandbox(args: crate::cli::args::SandboxArgs) -> Result<()> {
    // Offline SRD diff: no guest execution required.
    if let Some(paths) = &args.srd_diff {
        anyhow::ensure!(
            paths.len() == 2,
            "--srd-diff expects exactly two snapshot paths"
        );
        let left = fission_emulator::SemanticReplaySnapshot::read_json_file(&paths[0])
            .with_context(|| format!("read SRD left {}", paths[0].display()))?;
        let right = fission_emulator::SemanticReplaySnapshot::read_json_file(&paths[1])
            .with_context(|| format!("read SRD right {}", paths[1].display()))?;
        let delta = fission_emulator::SemanticReplayDelta::diff(&left, &right);
        let json = delta.to_json_pretty().context("serialize SRD delta")?;
        if let Some(out) = &args.srd_diff_out {
            std::fs::write(out, &json)
                .with_context(|| format!("write SRD delta to {}", out.display()))?;
            tracing::info!("Wrote SRD delta to {}", out.display());
        }
        println!("{json}");
        return Ok(());
    }

    let binary_path = args.binary.as_ref().ok_or_else(|| {
        anyhow::anyhow!("sandbox requires BINARY (or use --srd-diff LEFT RIGHT for offline SRD)")
    })?;

    // A loader or library directory that is not there would quietly fall back
    // to emulated imports, and the run would not be the one asked for.
    if let Some(path) = &args.ld_so {
        anyhow::ensure!(
            path.is_file(),
            "--ld-so {} is not a file on this host",
            path.display()
        );
    }
    for dir in &args.lib_path {
        anyhow::ensure!(
            dir.is_dir(),
            "--lib-path {} is not a directory",
            dir.display()
        );
    }
    // Dynamic linking is decided once for the process, before any image is
    // mapped. Options left unset keep reading their environment variables.
    if args.dynlink || args.ld_so.is_some() || !args.lib_path.is_empty() || args.lazy_bind {
        fission_emulator::os::linux::dynlink::set_dynlink_options(
            fission_emulator::os::linux::dynlink::DynlinkOptions {
                host_interpreter: args.dynlink.then_some(true),
                ld_so: args.ld_so.clone(),
                lib_paths: args.lib_path.clone(),
                lazy_bind: args.lazy_bind.then_some(true),
            },
        );
    }

    let mut logging_options =
        fission_core::logging::LoggingOptions::from_config(&fission_core::CONFIG.logging);
    logging_options.level = "debug".to_string(); // Force debug for sandbox
    logging_options.include_span_events = true;
    fission_core::logging::init_with_options(logging_options);

    tracing::info!("Starting sandbox for {}", binary_path.display());

    // Parse binary using fission-loader
    crate::cli::unpack::require_runtime_resources()?;
    let binary = fission_loader::loader::LoadedBinary::from_file(binary_path)
        .with_context(|| format!("failed to read binary at {}", binary_path.display()))?;

    let mut state = fission_emulator::MachineState::new();

    // Load binary sections into emulator RAM (format-aware)
    let mut linux_image = None;
    let mut pe_image = None;
    match binary.format.as_str() {
        "PE" => {
            pe_image = Some(fission_emulator::os::windows::loader::load_pe(
                &mut state, &binary,
            )?);
        }
        "ELF" | "ELF64" => {
            // argv[0] mirrors what a real `execve` gives the guest when
            // invoked as `./binary`: the path as named on the command line,
            // not the loader's placeholder "fission-guest". Without a real
            // argv[0] plus the user's own trailing args here, `if (argc !=
            // 2) return 2;` (or any argument-reading crackme) always takes
            // the same "wrong invocation" branch, so dynamic confirmation
            // can never actually run the path it exists to check.
            let mut argv = vec![binary_path.display().to_string()];
            argv.extend(args.args.iter().cloned());
            let process_args = fission_emulator::os::linux::ProcessArgs {
                argv,
                ..fission_emulator::os::linux::ProcessArgs::default()
            };
            linux_image = Some(fission_emulator::os::linux::loader::load_elf_with_args(
                &mut state,
                &binary,
                &process_args,
            )?);
        }
        fmt => anyhow::bail!("Unsupported binary format for sandbox loader: {}", fmt),
    }

    // Initialize Sleigh Frontend
    let load_spec = binary
        .load_spec()
        .with_context(|| "Binary lacks load_spec")?;
    let frontends =
        fission_sleigh::runtime::RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(
            load_spec,
        )
        .with_context(|| "Failed to create Sleigh frontend candidates")?;
    let sleigh = frontends
        .into_iter()
        .next()
        .with_context(|| "No suitable Sleigh frontend found")?;

    // Derive ArchInfo from Sleigh Language ID + binary format
    let lang_id = load_spec.pair.language_id.as_str();
    let arch = fission_emulator::ArchInfo::from_language_id(lang_id, Some(&binary))
        .with_context(|| format!("Unsupported architecture: {}", lang_id))?;

    // Choose OS environment based on binary format
    let os: Box<dyn fission_emulator::OsEnvironment> = match binary.format.as_str() {
        "PE" => Box::new(fission_emulator::WindowsEnv::new()),
        "ELF" | "ELF64" => Box::new(fission_emulator::LinuxEnv::new()),
        fmt => anyhow::bail!("Unsupported binary format for sandbox: {}", fmt),
    };

    let trace_stdin = args.stdin_mock.clone();

    // Create Emulator and Run
    let mut emu = fission_emulator::core::Emulator::new(state, binary, sleigh, arch, os)?
        .with_deadline(
            args.timeout_ms
                .map(|ms| std::time::Instant::now() + std::time::Duration::from_millis(ms)),
        )
        .with_max_inst(args.max_inst)
        // The guest's console reads reach this process's stdin only when a
        // person is at it. Piped or backgrounded, an open stdin that never
        // closes would block the run forever on the first REPL prompt.
        .with_host_stdin(
            args.stdin_mock.is_none() && std::io::IsTerminal::is_terminal(&std::io::stdin()),
        )
        .with_stdin_mock(args.stdin_mock)
        .with_ttd(args.ttd_record.unwrap_or(0));
    // Protocol stdout is one JSON document. The guest bytes remain in VFS
    // and are attached to the typed report; text mode keeps console echo.
    emu.set_host_stdout_echo(!args.json);

    if let Some(info) = linux_image {
        emu.apply_linux_image(info)?;
    }
    if let Some(info) = pe_image {
        emu.apply_windows_image(info)?;
    }

    // Setup Ctrl+C handler
    crate::cli::interrupt::set_flag_on_interrupt(&fission_emulator::core::IS_INTERRUPTED)
        .unwrap_or_else(|e| tracing::warn!("Failed to set Ctrl+C handler: {}", e));

    if let Some(trigger) = args.snapshot_at {
        tracing::info!("Configured snapshot trigger at 0x{:X}", trigger);
        emu.snapshot_triggers.push(trigger);
    }

    if let Some(snapshot_path) = args.restore_snapshot {
        tracing::info!("Restoring snapshot from {}", snapshot_path.display());
        let snapshot = fission_emulator::EmulatorSnapshot::load_from_disk(&snapshot_path)?;
        snapshot
            .try_restore_into(&mut emu)
            .map_err(|e| anyhow::anyhow!("failed to restore snapshot: {e}"))?;
    }
    if args.dump_trace.is_some() {
        emu.trace.enabled = true;
    }

    // The behaviour log needs no instrumentation in compiled code -- syscalls
    // and HLE stubs dispatch outside the JIT -- so it is always on. Coverage
    // costs a callback per block, so it is asked for.
    emu.add_observer(Box::new(fission_emulator::observe::BehaviorLog::new()));
    if args.coverage {
        emu.add_observer(Box::new(fission_emulator::observe::Coverage::new()));
    }
    if args.taint {
        emu.set_shadow_mode(fission_emulator::observe::ShadowMode::Taint);
    }
    if args.indirect_trace_out.is_some() {
        emu.add_observer(Box::new(
            fission_analysis_kernel::record::IndirectRecorder::default(),
        ));
    }

    tracing::info!("Starting Emulator Execution Loop at PC=0x{:X}", emu.pc);

    let mut symbolic_report = None;
    if args.sym_explore {
        let mut sym_runner =
            fission_emulator::sym::SymbolicExecutor::new(emu).with_max_steps(args.sym_max_steps);
        if let Some(target) = args.find {
            sym_runner.use_technique(Box::new(
                fission_emulator::sym::exploration::DirectedSearch::new(target, args.avoid.clone()),
            ));
        }
        sym_runner.explore()?;
        symbolic_report = Some(sym_runner.report(SYMBOLIC_REPORT_STATE_CAP));
        emu = sym_runner.emu;
    } else {
        let outcome = emu.run().map(|_| ());
        // A run that failed still observed something; the trace says it is
        // incomplete.
        if let Some(path) = &args.indirect_trace_out {
            let inputs = fission_analysis_kernel::record::inputs_digest(
                &args.args,
                trace_stdin.as_deref().map(str::as_bytes),
                args.max_inst,
            );
            let error = outcome.as_ref().err().map(|error| format!("{error:#}"));
            evidence::write_indirect_trace(&emu, path, inputs, error.as_deref())?;
        }
        outcome?;
    }

    let mut ttd_state = None;
    if let Some(seek_step) = args.ttd_seek {
        tracing::info!("Seeking to TTD step {} after execution", seek_step);
        emu.ttd_seek(seek_step)?;
        tracing::info!("PC after seek: 0x{:X}", emu.pc);
        ttd_state = Some(emu.machine_state_report(&args.ttd_read));
    }

    if let Some(path) = &args.snapshot_out {
        let snapshot = emu.snapshots.first().ok_or_else(|| {
            anyhow::anyhow!(
                "the run never reached --snapshot-at 0x{:x}, so there is no snapshot to write",
                args.snapshot_at.unwrap_or_default()
            )
        })?;
        snapshot
            .save_to_disk(path)
            .with_context(|| format!("write snapshot to {}", path.display()))?;
        tracing::info!("Wrote snapshot to {}", path.display());
    }

    if let Some(trace_path) = args.dump_trace {
        tracing::info!("Dumping execution trace to {}", trace_path.display());
        let f = std::fs::File::create(&trace_path)
            .with_context(|| format!("Failed to create trace file {}", trace_path.display()))?;
        let mut writer = std::io::BufWriter::new(f);
        // Writing each entry as a separate JSON object per line (JSONL) is better for large traces,
        // but for simplicity, we serialize the array if it's small enough, or serialize entry by entry.
        for entry in &emu.trace.entries {
            serde_json::to_writer(&mut writer, entry)?;
            use std::io::Write;
            writer.write_all(b"\n")?;
        }
    }

    // Metrics JSON + optional quality budget (opcodes + HLE misses + unknown syscalls).
    let want_budget = args.fail_on_budget
        || args.max_unimpl_events.is_some()
        || args.max_unimpl_kinds.is_some()
        || args.max_hle_misses.is_some()
        || args.max_unknown_syscalls.is_some();
    let binary_label = binary_path.display().to_string();
    let report = if want_budget {
        let max_events = args.max_unimpl_events.unwrap_or(0);
        let max_kinds = args.max_unimpl_kinds.unwrap_or(0);
        // HLE gates: unlimited unless explicitly set (or fail_on_budget with explicit flags).
        let max_hle = args.max_hle_misses.unwrap_or(u64::MAX);
        let max_unk = args.max_unknown_syscalls.unwrap_or(u64::MAX);
        fission_emulator::SandboxMetricsReport::from_run_quality(
            binary_label.clone(),
            emu.binary.format.clone(),
            emu.halt_requested,
            emu.pc,
            emu.metrics.clone(),
            Some((max_events, max_kinds, max_hle, max_unk)),
        )
    } else {
        fission_emulator::SandboxMetricsReport::from_run(
            binary_label.clone(),
            emu.binary.format.clone(),
            emu.halt_requested,
            emu.pc,
            emu.metrics.clone(),
            None,
        )
    };
    let observers = emu.take_observers();
    let behavior_log = observers.iter().find_map(|o| {
        o.as_any()
            .downcast_ref::<fission_emulator::observe::BehaviorLog>()
    });
    let coverage = observers.iter().find_map(|o| {
        o.as_any()
            .downcast_ref::<fission_emulator::observe::Coverage>()
    });
    let report = match behavior_log {
        Some(log) => report.with_behavior(log, coverage),
        None => report,
    };
    let report = if args.taint {
        report.with_taint(&emu.taint)
    } else {
        report
    };
    if let Some(code) = emu.exit_code {
        tracing::info!("Guest exited with code {code}");
    }
    let report = report
        .with_exit_code(emu.exit_code)
        .with_guest_output(&emu.vfs);
    let report = match symbolic_report {
        Some(symbolic) => report.with_symbolic(symbolic),
        None => report,
    };
    let report = match ttd_state {
        Some(state) => report.with_ttd_state(state),
        None => report,
    };

    // On stderr in every mode: after the guest's own console output for a
    // person, and beside the JSON document (which carries the same warnings)
    // for a program.
    for warning in &report.warnings {
        eprintln!(
            "warning [{}]: the verdict may be wrong: {}",
            warning.code, warning.message
        );
    }

    if let Some(path) = args.metrics_out {
        let json = report
            .to_json_pretty()
            .context("serialize sandbox metrics report")?;
        std::fs::write(&path, json)
            .with_context(|| format!("write metrics to {}", path.display()))?;
        tracing::info!("Wrote sandbox metrics to {}", path.display());
    }
    if args.json {
        println!(
            "{}",
            report
                .to_json_pretty()
                .context("serialize sandbox metrics report")?
        );
    }
    if args.fail_on_budget && !report.budget_ok() {
        let err = report
            .budget
            .as_ref()
            .and_then(|b| b.error.clone())
            .unwrap_or_else(|| "quality budget exceeded".into());
        return Err(anyhow::Error::new(
            crate::cli::contract::QualityBudgetExceeded(err),
        ));
    }

    if let Some(path) = args.srd_out {
        let label = args.srd_label.clone().unwrap_or_else(|| {
            binary_path
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "run".into())
        });
        let snap = fission_emulator::SemanticReplaySnapshot::capture(
            &mut emu,
            fission_emulator::CaptureOpts {
                label,
                binary: binary_label,
                probe_mallocng: args.srd_mallocng,
                ..Default::default()
            },
        );
        snap.write_json_file(&path)
            .with_context(|| format!("write SRD snapshot to {}", path.display()))?;
        tracing::info!("Wrote SRD snapshot to {}", path.display());
    }

    Ok(())
}

/// Returns whether this one-shot command reads `binary.functions` or
/// `binary.function_at*` and therefore requires SLEIGH function discovery.
///
/// Mirrors the exact dispatch order of `execute_command`, conservatively
/// returning `true` for any command that reads discovered functions or falls
/// through to disassembly/decompilation.
fn command_needs_function_discovery(cli: &OneShotArgs) -> bool {
    if cli.info {
        return true;
    }
    if cli.sections {
        return false;
    }
    if cli.imports
        || cli.exports
        || cli.xrefs_cmd
        || cli.callgraph_cmd
        || matches!(&cli.lookup, Some(LookupQuery::Whatis { .. }))
    {
        return true;
    }
    if matches!(&cli.lookup, Some(LookupQuery::Types { .. })) {
        return false;
    }
    if cli.identify_cmd
        || cli.similar_cmd
        || cli.list
        || cli.preview_candidate_inventory
        || cli.preview_candidate_scan_batch
        || cli.emit_function_facts_inventory
        || cli.emit_program_metadata
    {
        return true;
    }
    if cli.patch.is_some() {
        return false;
    }
    if let Some(query) = &cli.search {
        return query.with_xrefs;
    }
    if cli.hex_addr.is_some() {
        return false;
    }
    if cli.strings.is_some() {
        return cli.strings_xrefs || cli.strings_context;
    }
    if cli.disasm.is_some() || cli.disasm_function.is_some() {
        return true;
    }
    true
}

fn execute_command(cli: &OneShotArgs) -> Result<()> {
    if cli.verbose {
        eprintln!("[*] Loading binary: {}", cli.binary.display());
    }

    anyhow::ensure!(
        cli.binary.exists(),
        "binary path does not exist: {}",
        cli.binary.display()
    );

    let binary_data = fs::read(&cli.binary)
        .with_context(|| format!("failed to read binary `{}`", cli.binary.display()))?;

    // A universal file holds several architectures, and every later command
    // sees only the one taken here. The inventory is read before slicing so
    // `info` can report what the file carries, not just what was picked.
    let universal = fission_loader::loader::macho::universal_slices(&binary_data);
    let binary_data = match cli.arch.as_deref() {
        Some(arch) => {
            let range = fission_loader::loader::macho::universal_slice_range(&binary_data, arch)
                .ok_or_else(|| {
                    let carried: Vec<&str> =
                        universal.iter().map(|slice| slice.arch.as_str()).collect();
                    if carried.is_empty() {
                        anyhow::anyhow!(
                            "`{}` is not a universal binary; --arch has nothing to choose from",
                            cli.binary.display()
                        )
                    } else {
                        anyhow::anyhow!(
                            "`{}` carries {}, not `{arch}`",
                            cli.binary.display(),
                            carried.join(", ")
                        )
                    }
                })?;
            binary_data[range].to_vec()
        }
        None => binary_data,
    };

    // An `ar` archive holds object files, not a program: `--member` picks the
    // one every later command sees, exactly as `--arch` picks a slice. A
    // universal static library is an archive per slice; without `--arch` the
    // member comes from the slice the loader would have preferred.
    let archive_bytes = if cli.arch.is_none() && !universal.is_empty() {
        fission_loader::loader::macho::default_universal_slice_range(&binary_data)
            .map(|range| &binary_data[range])
            .filter(|slice| fission_loader::loader::containers::archive::is_archive(slice))
    } else {
        Some(binary_data.as_slice())
            .filter(|bytes| fission_loader::loader::containers::archive::is_archive(bytes))
    };
    let mut archive_member = None;
    let binary_data = match (archive_bytes, cli.member.as_deref()) {
        (Some(archive), Some(selector)) => {
            let member =
                fission_loader::loader::containers::archive::select_archive_member(archive, selector)
                    .map_err(|err| {
                        anyhow::Error::from(err).context(format!(
                            "failed to select member `{selector}` of `{}` (`fission_cli info` on the archive lists its members)",
                            cli.binary.display()
                        ))
                    })?;
            let bytes = archive[member.range()].to_vec();
            archive_member = Some(member);
            bytes
        }
        (Some(archive), None) if cli.info => {
            let members = fission_loader::loader::containers::archive::archive_members(archive)
                .map_err(|err| {
                    anyhow::Error::from(err)
                        .context(format!("failed to read archive `{}`", cli.binary.display()))
                })?
                .unwrap_or_default();
            return Ok(print_archive_info(
                &cli.binary,
                &members,
                &universal,
                archive.len(),
                cli.json,
            )?);
        }
        (Some(_), None) => anyhow::bail!(
            "`{}` is an ar archive of object files; pick one with --member <NAME> (`fission_cli info {}` lists them)",
            cli.binary.display(),
            cli.binary.display()
        ),
        (None, Some(_)) => anyhow::bail!(
            "`{}` is not an ar archive; --member has nothing to choose from",
            cli.binary.display()
        ),
        (None, None) => binary_data,
    };

    anyhow::ensure!(
        cli.raw_entry.is_none() || cli.raw_base.is_some(),
        "--entry only applies to a raw image; give --base too"
    );

    // A file carrying a packer Fission can undo statically is analysed as the
    // program it carries, not as its unpacking stub. Nothing is executed and
    // the file on disk is never written: the rebuilt image lives in memory,
    // and the loaded binary records where it came from. `patch` edits the
    // file's own bytes, so it always sees them as they are.
    let (binary_data, unpacked_from) =
        if cli.raw_base.is_none() && !cli.no_unpack && cli.patch.is_none() {
            crate::cli::unpack::unpack_for_analysis(binary_data, &cli.binary)
        } else {
            (binary_data, None)
        };
    crate::cli::unpack::require_runtime_resources()?;
    let mut binary = match cli.raw_base {
        Some(base) => load_raw_image(
            binary_data.clone(),
            cli.binary.to_string_lossy().to_string(),
            base,
            cli.raw_entry,
            cli.language_override.as_deref(),
        )?,
        None => {
            let path = cli.binary.to_string_lossy().to_string();
            // Formats that name no processor (Intel HEX, S-record) take the
            // language at load time; every other format ignores it and is
            // relabelled below.
            let explicit_language = match cli.language_override.as_deref() {
                Some(language_id) => Some(fission_loader::loader::pipeline::ExplicitLanguage {
                    language_id: language_id.to_string(),
                    architecture: language_descriptor(language_id)?,
                    source: CLI_LOAD_LANGUAGE_SOURCE.to_string(),
                }),
                None => None,
            };
            // A directory the user named is a request: one that is not there
            // must fail, not make a name quietly go missing.
            for dir in &cli.library_paths {
                if !dir.is_dir() {
                    return Err(anyhow::Error::from(std::io::Error::new(
                        if dir.exists() {
                            std::io::ErrorKind::InvalidInput
                        } else {
                            std::io::ErrorKind::NotFound
                        },
                        format!(
                            "library path is not an existing directory: {}",
                            dir.display()
                        ),
                    )));
                }
            }
            let loaded = LoadedBinary::from_bytes_with_options(
                binary_data.clone(),
                path,
                &fission_loader::loader::pipeline::LoadOptions {
                    language: explicit_language.as_ref(),
                    library_dirs: &cli.library_paths,
                },
            );
            loaded.map_err(|err| {
                let hint = if cli.language_override.is_some() {
                    " (to read it as a raw image, give --base <ADDR>)"
                } else if err.to_string().contains("LoadSpecNotFound") {
                    " (the file names no processor: give --language, \
                     `fission_cli languages` lists the IDs)"
                } else {
                    ""
                };
                // Context, not a new message: the contract classifier finds
                // the loader's `FissionError` in the chain.
                anyhow::Error::from(err).context(format!(
                    "failed to parse binary `{}`{hint}",
                    cli.binary.display()
                ))
            })?
        }
    };

    binary.unpacked_from = unpacked_from;

    // A raw image and a format that took the language at load time already
    // carry it, with their own provenance; relabelling would overwrite that.
    let language_taken_at_load = binary
        .load_spec()
        .is_some_and(|spec| spec.source == CLI_LOAD_LANGUAGE_SOURCE);
    if let Some(language_id) = cli
        .language_override
        .as_deref()
        .filter(|_| cli.raw_base.is_none() && !language_taken_at_load)
    {
        apply_language_override(&mut binary, language_id)?;
        if cli.verbose {
            eprintln!("[*] Forced SLEIGH language: {language_id}");
        }
    }

    // Section file offsets index the loaded data. For every container format
    // that is the file (or the universal slice) itself; an Intel HEX or
    // S-record file is decoded into a different image, and the commands below
    // that read bytes by file offset must read that image, not the text.
    let loaded_bytes_are_the_file = binary.data.as_slice() == binary_data.as_slice();
    let binary_data = if loaded_bytes_are_the_file {
        binary_data
    } else {
        binary.data.as_slice().to_vec()
    };

    // The one function discovery. Every command that reads the function table
    // reads the table this builds, so `list`, `decomp --all`, `callgraph`,
    // `xrefs` and the rest cannot disagree about which functions exist.
    // Commands that operate purely on raw sections, strings (without xrefs),
    // hex, bytes/text search (without xrefs), patches, or preloaded types skip
    // discovery, and plain `disasm --addr` skips it on languages without a
    // low-bit code mode (#1724).
    if !command_needs_function_discovery(cli) {
        if cli.verbose {
            eprintln!(
                "[*] SLEIGH function discovery: skipped (command operates without discovered function table)"
            );
        }
    } else if is_plain_disasm_at_address(cli) && !disasm_needs_function_discovery(&binary) {
        if cli.verbose {
            eprintln!(
                "[*] SLEIGH function discovery: skipped (disasm at an address reads nothing it builds on this language)"
            );
        }
    } else {
        let report = discover_functions_with_runtime(&mut binary);
        if cli.verbose {
            eprintln!(
                "[*] SLEIGH function discovery: +{} functions (decoded={}, decodes={}, calls={}, jumps={}, unsupported_runtime={})",
                report.accepted_function_count,
                report.decoded_instruction_count,
                report.decode_count,
                report.call_target_count,
                report.jump_target_count,
                report.unsupported_runtime
            );
        }
    }

    if cli.verbose {
        eprintln!(
            "[ok] Loaded: {} ({}-bit, {} functions)",
            cli.binary.display(),
            if binary.is_64bit { 64 } else { 32 },
            binary.functions.len()
        );
    }

    // Decisions someone made about this binary, put back onto it before
    // anything reads it. Everything downstream -- listing, decompiling,
    // disassembling -- goes through this same `LoadedBinary`, so a chosen
    // name reaches all of them from here and nowhere else.
    apply_analysis_db(cli, &mut binary)?;

    warn_if_packed_or_protected(&binary);

    if cli.info {
        return Ok(print_binary_info(
            &binary,
            &universal,
            archive_member.as_ref(),
            cli.json,
            cli.info_detections,
            cli.info_identity,
            cli.info_xrefs,
        )?);
    }

    if cli.sections {
        return Ok(print_sections(&binary, cli.json)?);
    }

    if cli.imports {
        return Ok(print_imports(&binary, cli.info_xrefs, cli.json)?);
    }

    if cli.exports {
        return Ok(print_exports(&binary, cli.json)?);
    }

    if cli.xrefs_cmd {
        return Ok(run_xrefs(cli, &binary)?);
    }

    if cli.callgraph_cmd {
        return Ok(run_callgraph(cli, &binary)?);
    }

    if let Some(options) = &cli.leads {
        return Ok(leads::run_leads(cli, options, &binary)?);
    }

    if let Some(query) = &cli.lookup {
        return lookup::run(cli, &binary, query);
    }

    if cli.identify_cmd {
        return Ok(run_identify(cli, &binary)?);
    }

    if cli.similar_cmd {
        return Ok(run_similar(cli, &binary)?);
    }

    if cli.list {
        return Ok(print_function_list(
            &binary,
            cli.json,
            cli.include_nonuser_functions,
        )?);
    }

    if cli.preview_candidate_inventory {
        anyhow::bail!("preview candidate inventory is deprecated with native_decomp removal");
    }

    if cli.preview_candidate_scan_batch {
        anyhow::bail!("preview candidate scan batch is deprecated with native_decomp removal");
    }

    if cli.emit_function_facts_inventory {
        return Ok(emit_function_facts_inventory(cli, &binary, &binary_data)?);
    }

    if cli.emit_program_metadata {
        return emit_program_metadata(cli, &binary);
    }

    if let Some(request) = &cli.patch {
        return Ok(run_patch(
            &mut binary,
            request,
            // A member patched alone would be written out as a loose object
            // in place of the archive.
            loaded_bytes_are_the_file && archive_member.is_none(),
            cli.json,
        )?);
    }

    if let Some(query) = &cli.search {
        return Ok(run_search(&binary, query, cli.json)?);
    }

    if let Some(addr) = cli.hex_addr {
        return Ok(print_hex(&binary, addr, cli.hex_count, cli.json)?);
    }

    if let Some(min_len) = cli.strings {
        return Ok(print_strings(
            &binary,
            &binary_data,
            // The caller's threshold, not a silent floor: `--min-len 2` used to
            // behave as 4. The default (4) is set where the flag is declared.
            min_len.max(1),
            &strings::StringsView {
                with_xrefs: cli.strings_xrefs,
                context: cli.strings_context,
                contains: cli.strings_contains.clone(),
                sections: cli.strings_sections.clone(),
            },
            cli.json,
        )?);
    }

    if let Some(addr) = cli.disasm {
        return Ok(disassemble(
            &binary,
            &binary_data,
            addr,
            cli.count,
            cli.json,
        )?);
    }

    if let Some(addr) = cli.disasm_function {
        return Ok(disassemble_function(&binary, &binary_data, addr, cli.json)?);
    }

    if let Some(addr) = cli.raw_pcode {
        return Ok(emit_raw_pcode(
            &binary,
            addr,
            cli.raw_pcode_max_bytes,
            cli.raw_pcode_instruction_limit,
            cli.raw_pcode_continue_past_indirect,
            cli.json,
        )?);
    }

    if let Some(addr) = cli.pcode_stages {
        return Ok(emit_pcode_stages(
            &binary,
            addr,
            cli.pcode_stages_max_bytes,
            cli.pcode_stages_instruction_limit,
            cli.pcode_stages_strict_indirect_stop,
            cli.json,
        )?);
    }

    if let Some(addr) = cli.nir_stats {
        return Ok(emit_nir_stats(
            &binary,
            addr,
            cli.nir_stats_max_bytes,
            cli.nir_stats_instruction_limit,
            cli.nir_stats_strict_indirect_stop,
            cli.json,
        )?);
    }

    if let Some(addr) = cli.pcode_topology {
        return Ok(emit_pcode_topology(
            &binary,
            addr,
            cli.pcode_topology_max_bytes,
            cli.pcode_topology_instruction_limit,
            cli.pcode_topology_strict_indirect_stop,
            cli.json,
        )?);
    }

    let by_name;
    let cli = match cli.function_name.as_deref() {
        Some(name) => {
            let address = function_select::select_function_address_by_name(&binary, name)
                .map_err(crate::cli::contract::FunctionSelectorError)?;
            by_name = OneShotArgs {
                address: Some(address),
                function_name: None,
                ..cli.clone()
            };
            &by_name
        }
        None => cli,
    };

    if cli.address.is_some() || cli.decomp_all {
        if cli.debug_decomp && !cli.json && !cli.benchmark {
            anyhow::bail!(
                "`--debug-decomp` requires `--json` or `--benchmark` when embedding `debug_decomp` in stdout output"
            );
        }

        run_decompilation_rust_sleigh(cli, &binary, &binary_data)?;
        return Ok(());
    }

    print_help();
    Ok(())
}

/// Whether this invocation is a plain `disasm --addr` (not `--function`):
/// with the disasm fields and the load-only global flags cleared, the
/// arguments are the defaults, so no other branch of the dispatch can run.
/// Any other flag keeps function discovery on.
fn is_plain_disasm_at_address(cli: &OneShotArgs) -> bool {
    if cli.disasm.is_none() {
        return false;
    }
    let defaults = OneShotArgs {
        binary: cli.binary.clone(),
        ..OneShotArgs::default()
    };
    let rest = OneShotArgs {
        disasm: None,
        count: defaults.count,
        json: defaults.json,
        verbose: defaults.verbose,
        language_override: None,
        library_paths: Vec::new(),
        arch: None,
        member: None,
        raw_base: None,
        raw_entry: None,
        analysis_db: None,
        no_analysis_db: defaults.no_analysis_db,
        no_unpack: defaults.no_unpack,
        ..cli.clone()
    };
    rest == defaults
}

/// Whether `disasm --addr` on `binary` reads anything function discovery
/// writes. Discovery writes the function table (which `disasm --addr` does
/// not read) and the low-bit (Thumb) function starts, which
/// `decode_context_for_address` consults only when the language has a
/// low-bit code mode. Without one the output cannot depend on discovery.
/// Unknown (no load spec, no frontend) keeps discovery on.
fn disasm_needs_function_discovery(binary: &LoadedBinary) -> bool {
    let Some(load_spec) = binary.load_spec() else {
        return true;
    };
    match fission_sleigh::runtime::RuntimeSleighFrontend::new_for_load_spec(load_spec) {
        Ok(frontend) => frontend.low_bit_code_mode_override().is_some(),
        Err(_) => true,
    }
}

fn emit_legacy_deprecation_warning(kind: LegacyInvocationKind, cli: &OneShotArgs) {
    let binary = cli.binary.display();
    let replacement = match kind {
        LegacyInvocationKind::Info => {
            if cli.sections {
                format!("fission_cli info {binary} --sections")
            } else if cli.imports {
                format!("fission_cli info {binary} --imports")
            } else if cli.exports {
                format!("fission_cli info {binary} --exports")
            } else {
                format!("fission_cli info {binary}")
            }
        }
        LegacyInvocationKind::List => format!("fission_cli list {binary}"),
        LegacyInvocationKind::Disasm => {
            if let Some(addr) = cli.disasm_function {
                format!("fission_cli disasm {binary} --addr 0x{addr:x} --function")
            } else if let Some(addr) = cli.disasm {
                format!("fission_cli disasm {binary} --addr 0x{addr:x}")
            } else {
                format!("fission_cli disasm {binary} --addr <ADDR>")
            }
        }
        LegacyInvocationKind::Decomp => {
            if cli.decomp_all {
                if let Some(limit) = cli.decomp_limit {
                    format!("fission_cli decomp {binary} --all --limit {limit}")
                } else {
                    format!("fission_cli decomp {binary} --all")
                }
            } else if let Some(addr) = cli.address {
                format!("fission_cli decomp {binary} --addr 0x{addr:x}")
            } else {
                format!("fission_cli decomp {binary} --addr <ADDR>")
            }
        }
    };

    eprintln!(
        "warning: legacy flat CLI syntax is deprecated; use canonical subcommand syntax `{replacement}` instead"
    );
}

fn print_help() {
    println!("Fission CLI - headless-first binary analysis and decompilation");
    println!();
    println!("Usage:");
    println!("  fission_cli info <binary> [--sections|--imports|--exports] [--json]");
    println!("  fission_cli list <binary> [--json]");
    println!("  fission_cli disasm <binary> --addr <ADDR> [--count N] [--function] [--json]");
    println!("  fission_cli raw-pcode <binary> --addr <ADDR> [--json]");
    println!("  fission_cli pcode-stages <binary> --addr <ADDR> [--json]");
    println!("  fission_cli nir-stats <binary> --addr <ADDR> [--json]");
    println!("  fission_cli pcode-topology <binary> --addr <ADDR> [--json]");
    println!("  fission_cli decomp <binary> (--addr <ADDR> | --all) [OPTIONS]");
    println!("  fission_cli strings <binary> [--min-len N] [--json]");
    println!(
        "  fission_cli xrefs <binary> [--json] [--no-disassembly] [--pcode] [--function ADDR]"
    );
    println!("  fission_cli callgraph <binary> [--json]");
    println!(
        "  fission_cli leads <binary> [--sink NAME[:SLOTS]] [--source NAME[:ret|:outN]] [--json]"
    );
    println!("  fission_cli inventory <SUBCOMMAND> <binary> [OPTIONS]");
    println!("  fission_cli script check --script <FILE>");
    println!("  fission_cli script run <binary> --script <FILE> [--json]");
    println!("  fission_cli debug capabilities [--json]");
    println!("  fission_cli debug --emulator capabilities [--json]");
    println!("  fission_cli debug init <path> [args...] [--json]");
    println!("  fission_cli debug attach <PID> [--json]");
    println!("  fission_cli debug detach");
    println!("  fission_cli debug continue | pause | stop");
    println!("  fission_cli debug step | step-over | step-out | skip");
    println!("  fission_cli debug bp <addr> [--json]");
    println!("  fission_cli debug rmbp <addr> [--json]");
    println!("  fission_cli debug bpenable <addr> | bpdisable <addr> | bplist [--json]");
    println!("  fission_cli debug hwbp <addr> [--kind execute|write|read-write] [--json]");
    println!(
        "  fission_cli debug membp <addr> --size <N> [--kind read|write|execute|access] [--json]"
    );
    println!("  fission_cli debug rmmembp <addr> [--json]");
    println!("  fission_cli debug dllbp <name> | rmdllbp <name>");
    println!("  fission_cli debug exbp <code> | rmexbp <code>");
    println!("  fission_cli debug regs | setreg <name> <hex-value> [--json]");
    println!("  fission_cli debug getflag <name> | setflag <name> <true|false> [--json]");
    println!("  fission_cli debug read <addr> --size <N> [--json]");
    println!("  fission_cli debug write <addr> <hex-data> [--json]");
    println!("  fission_cli debug alloc <size> [--addr <hex>] [--json]");
    println!("  fission_cli debug free <addr> [--json]");
    println!("  fission_cli debug getprotect <addr> [--json]");
    println!("  fission_cli debug setprotect <addr> <size> <protect-u32> [--json]");
    println!(
        "  fission_cli debug stack-peek [--offset <N>] | stack-pop | stack-push <value> [--json]"
    );
    println!("  fission_cli debug find <start> <size> <hex-pattern> [--json]");
    println!("  fission_cli debug exports <base-addr> | imports <base-addr> [--json]");
    println!("  fission_cli debug modules | threads | switch-thread <tid>");
    println!("  fission_cli debug event");
    println!();
    println!("Commands:");
    println!("  info       Show binary metadata and inventory views");
    println!("  list       List discovered functions");
    println!("  disasm     Disassemble instructions or full functions");
    println!("  raw-pcode  Emit Rust-Sleigh raw p-code");
    println!("  pcode-stages  Emit Rust-Sleigh/NIR stage diagnostics");
    println!("  nir-stats  Emit canonical NirBuildStats telemetry");
    println!("  pcode-topology  Emit raw p-code block topology");
    println!("  decomp     Decompile one function or all discovered functions");
    println!("  strings    Extract strings");
    println!("  xrefs      Canonical xref index (loader + optional disassembly/p-code)");
    println!("  callgraph  Call graph from xref analysis");
    println!("  leads      Source-to-sink call leads with argument provenance");
    println!("  inventory  Operator-oriented inventory and batch emitters");
    println!("  script     Rhai automation against read-only binary inventory");
    println!(
        "  debug      Headless emulation and platform-native debugger operations; run debug capabilities"
    );
    println!();
    println!("Decomp options:");
    println!("      --profile <P>          balanced|quality|speed|nir");
    println!("      --engine <E>           auto|nir|rust-sleigh");
    println!("      --compiler-id <ID>     Override compiler ABI hint");
    println!("      --timeout-ms <MS>      Per-function timeout");
    println!("      --output <FILE>        Write results to file");
    println!("      --json                 JSON output format");
    println!("      --verbose              Show detailed progress");
    println!("      --no-header            Suppress function header comments");
    println!("      --ghidra-compat        Suppress headers/warnings + strip inferred structs");
    println!("      --no-warnings          Suppress WARNING/NOTICE lines");
    println!("      --benchmark            Add timing metadata to JSON output");
    println!();
    println!("Examples:");
    println!("  fission_cli info app.exe");
    println!("  fission_cli list app.exe");
    println!("  fission_cli disasm app.exe --addr 0x140001000");
    println!("  fission_cli raw-pcode app.exe --addr 0x140001000");
    println!("  fission_cli pcode-stages app.exe --addr 0x140001000 --json");
    println!("  fission_cli nir-stats app.exe --addr 0x140001000 --json");
    println!("  fission_cli pcode-topology app.exe --addr 0x140001000");
    println!("  fission_cli decomp app.exe --addr 0x140001000");
    println!("  fission_cli decomp app.exe --all --limit 10");
    println!(
        "  fission_cli inventory function-facts app.exe --output-jsonl rows.jsonl --summary-json summary.json"
    );
    println!();
    println!(
        "Legacy flat invocations still work during the transition, but now emit deprecation warnings and normalize into the canonical subcommand path."
    );
}

#[cfg(test)]
mod verify_fields_tests {
    use super::verify_outcome_fields;

    /// A divergence reaches the JSON as fields, every side's result included,
    /// instead of only inside the `Debug` text of `detail`.
    /// `--seed` and `--runs` reach the plan the ground-truth tier runs, not
    /// only the echo in the output.
    #[test]
    fn the_seed_and_run_count_reach_the_run_plan() {
        use clap::Parser;
        #[derive(Parser)]
        struct Wrapper {
            #[command(flatten)]
            verify: crate::cli::args::VerifyArgs,
        }
        let parsed =
            Wrapper::parse_from(["x", "bin", "--addr", "0x10", "--seed", "42", "--runs", "3"]);
        let plan = super::ground_truth_plan(&parsed.verify);
        assert_eq!(plan.seed, 42);
        assert_eq!(plan.runs, 3);
        let default = Wrapper::parse_from(["x", "bin", "--addr", "0x10"]);
        assert_eq!(
            super::ground_truth_plan(&default.verify).seed,
            fission_dir::DEFAULT_SEED
        );
    }

    #[test]
    fn a_divergence_is_reported_field_by_field() {
        let found = fission_dir::Divergence {
            run: Some(3),
            args: vec![1, -2],
            prehir_result: Some(5),
            hir_result: Some(6),
            emulator_result: Some(5),
            detail: Some("return value".to_string()),
        };
        let fields = verify_outcome_fields(&fission_dir::VerifyOutcome::Diverged(vec![found]));
        let cx = &fields["counterexamples"][0];
        assert_eq!(cx["run"], 3);
        assert_eq!(cx["args"], serde_json::json!([1, -2]));
        assert_eq!(cx["hir_result"], 6);
        assert_eq!(cx["emulator_result"], 5);
        assert_eq!(cx["detail"], "return value");

        let fields = verify_outcome_fields(&fission_dir::VerifyOutcome::Equivalent { checked: 9 });
        assert_eq!(fields["checked"], 9);
        assert!(fields.get("counterexamples").is_none());
    }

    #[test]
    fn concrete_diff_projection_preserves_sample_denominator_and_no_universal_proof() {
        use fission_dir::{
            ConcreteDiffReport, ConcreteDiffStatus, ConcreteSampleCounts, SampleErrorKind,
            UnsupportedReason, VerifyOutcome,
        };
        use std::collections::BTreeMap;

        let partial = ConcreteDiffReport {
            status: ConcreteDiffStatus::PartialSampledAgreement,
            counts: ConcreteSampleCounts {
                requested: 5,
                comparable: 3,
                agreed: 3,
                divergent: 0,
                symmetric_errors: 2,
                asymmetric_errors: 0,
                symmetric_error_reasons: BTreeMap::from([(
                    SampleErrorKind::DivisionOrModuloByZero,
                    2,
                )]),
                asymmetric_error_reasons: BTreeMap::new(),
            },
            outcome: VerifyOutcome::Equivalent { checked: 3 },
        };
        assert!(partial.counts.reconciles());
        let fields = super::concrete_diff_fields(&partial);
        assert_eq!(fields["proved"], false);
        assert_eq!(fields["checked"], 3);
        assert_eq!(fields["sample_status"], "partial_sampled_agreement");
        assert_eq!(fields["samples"]["requested"], 5);
        assert_eq!(fields["samples"]["comparable"], 3);
        assert_eq!(fields["samples"]["agreed"], 3);
        assert_eq!(fields["samples"]["symmetric_errors"], 2);
        assert_eq!(
            fields["samples"]["symmetric_error_reasons"]["division_or_modulo_by_zero"],
            2
        );
        assert!(super::concrete_diff_reason(&partial).contains("2 of 5"));
        assert!(super::concrete_diff_detail(&partial).contains("PartialSampledAgreement"));

        let empty = ConcreteDiffReport {
            status: ConcreteDiffStatus::NoComparableEvidence,
            counts: ConcreteSampleCounts::default(),
            outcome: VerifyOutcome::Unsupported(UnsupportedReason::Construct(
                "no concrete samples were requested",
            )),
        };
        assert!(empty.counts.reconciles());
        let empty_fields = super::concrete_diff_fields(&empty);
        assert_eq!(empty_fields["proved"], false);
        assert_eq!(empty_fields["sample_status"], "no_comparable_evidence");
        assert_eq!(empty_fields["samples"]["requested"], 0);
    }

    #[test]
    fn verify_outcome_serialization_never_promotes_faults_or_missing_evidence_to_pass() {
        use fission_dir::{
            ConcreteDiffReport, ConcreteDiffStatus, ConcreteSampleCounts, SampleErrorKind,
            UnsupportedReason, VerifyOutcome,
        };
        use std::collections::BTreeMap;

        let cases = [
            (
                VerifyOutcome::Diverged(vec![fission_dir::Divergence {
                    run: Some(1),
                    args: vec![42],
                    prehir_result: Some(10),
                    hir_result: Some(99),
                    emulator_result: Some(10),
                    detail: Some("HIR corruption".into()),
                }]),
                "diverged",
            ),
            (
                VerifyOutcome::Suspect(vec![fission_dir::Divergence {
                    run: Some(2),
                    args: vec![7],
                    prehir_result: Some(0),
                    hir_result: Some(0),
                    emulator_result: Some(0),
                    detail: Some("recovered call prototype".into()),
                }]),
                "suspect",
            ),
            (
                VerifyOutcome::Unsupported(UnsupportedReason::Harness("native crash".into())),
                "harness",
            ),
            (
                VerifyOutcome::Unsupported(UnsupportedReason::EmulatorSetup("bad image".into())),
                "harness",
            ),
            (
                VerifyOutcome::Unsupported(UnsupportedReason::ContainsLoop),
                "unsupported",
            ),
            (
                VerifyOutcome::Inconclusive {
                    reason: "stale witness".into(),
                },
                "inconclusive",
            ),
        ];

        for (outcome, expected_cat) in cases {
            assert_eq!(outcome.category(), expected_cat);
            assert!(!outcome.is_equivalent());
            let reason = super::verify_outcome_reason(&outcome);
            assert!(!reason.is_empty(), "non-passing outcome must explain why");
            let fields = super::verify_outcome_fields(&outcome);
            if matches!(
                outcome,
                VerifyOutcome::Diverged(_) | VerifyOutcome::Suspect(_)
            ) {
                assert_eq!(fields["counterexamples"].as_array().unwrap().len(), 1);
            }
        }

        let asym_div = ConcreteDiffReport {
            status: ConcreteDiffStatus::Diverged,
            counts: ConcreteSampleCounts {
                requested: 2,
                comparable: 1,
                agreed: 1,
                divergent: 1,
                symmetric_errors: 0,
                asymmetric_errors: 1,
                symmetric_error_reasons: BTreeMap::new(),
                asymmetric_error_reasons: BTreeMap::from([(SampleErrorKind::FuelExhausted, 1)]),
            },
            outcome: VerifyOutcome::Diverged(vec![]),
        };
        assert!(asym_div.counts.reconciles());
        let fields = super::concrete_diff_fields(&asym_div);
        assert_eq!(fields["proved"], false);
        assert_eq!(fields["sample_status"], "diverged");
        assert_eq!(
            fields["samples"]["asymmetric_error_reasons"]["fuel_exhausted"],
            1
        );
    }

    #[test]
    fn command_needs_function_discovery_skips_pure_byte_and_section_commands() {
        let base = super::OneShotArgs::default();
        assert!(super::command_needs_function_discovery(&base));

        let info = super::OneShotArgs {
            info: true,
            sections: true,
            ..base.clone()
        };
        assert!(super::command_needs_function_discovery(&info));

        for skipped in [
            super::OneShotArgs {
                sections: true,
                ..base.clone()
            },
            super::OneShotArgs {
                strings: Some(4),
                ..base.clone()
            },
            super::OneShotArgs {
                hex_addr: Some(0x1000),
                ..base.clone()
            },
            super::OneShotArgs {
                lookup: Some(super::LookupQuery::Types {
                    source: None,
                    name: None,
                }),
                ..base.clone()
            },
            super::OneShotArgs {
                search: Some(super::SearchQuery {
                    bytes: None,
                    text: Some("hello".into()),
                    value: None,
                    value_size: 0,
                    sections: Vec::new(),
                    limit: 10,
                    with_xrefs: false,
                }),
                ..base.clone()
            },
            super::OneShotArgs {
                patch: Some(super::PatchRequest {
                    address: 0x1000,
                    bytes: Some("90".into()),
                    nop: None,
                    output: None,
                    force: false,
                }),
                ..base.clone()
            },
        ] {
            assert!(
                !super::command_needs_function_discovery(&skipped),
                "expected no discovery for {skipped:?}"
            );
        }

        for required in [
            super::OneShotArgs {
                imports: true,
                ..base.clone()
            },
            super::OneShotArgs {
                exports: true,
                ..base.clone()
            },
            super::OneShotArgs {
                list: true,
                ..base.clone()
            },
            super::OneShotArgs {
                xrefs_cmd: true,
                ..base.clone()
            },
            super::OneShotArgs {
                callgraph_cmd: true,
                ..base.clone()
            },
            super::OneShotArgs {
                identify_cmd: true,
                ..base.clone()
            },
            super::OneShotArgs {
                similar_cmd: true,
                ..base.clone()
            },
            super::OneShotArgs {
                lookup: Some(super::LookupQuery::Whatis { address: 0x1000 }),
                ..base.clone()
            },
            super::OneShotArgs {
                strings: Some(4),
                strings_xrefs: true,
                ..base.clone()
            },
            super::OneShotArgs {
                strings: Some(4),
                strings_context: true,
                ..base.clone()
            },
            super::OneShotArgs {
                search: Some(super::SearchQuery {
                    bytes: Some("90".into()),
                    text: None,
                    value: None,
                    value_size: 0,
                    sections: Vec::new(),
                    limit: 10,
                    with_xrefs: true,
                }),
                ..base.clone()
            },
            super::OneShotArgs {
                raw_pcode: Some(0x1000),
                ..base.clone()
            },
            super::OneShotArgs {
                disasm: Some(0x1000),
                ..base.clone()
            },
            super::OneShotArgs {
                disasm_function: Some(0x1000),
                ..base.clone()
            },
            super::OneShotArgs {
                address: Some(0x1000),
                ..base.clone()
            },
            super::OneShotArgs {
                decomp_all: true,
                ..base.clone()
            },
        ] {
            assert!(
                super::command_needs_function_discovery(&required),
                "expected discovery for {required:?}"
            );
        }
    }
}

#[cfg(test)]
mod disasm_discovery_tests {
    use super::{OneShotArgs, is_plain_disasm_at_address};
    use crate::cli::args::{ParsedInvocation, parse_oneshot_args_from};

    fn parsed(args: &[&str]) -> OneShotArgs {
        match parse_oneshot_args_from(std::iter::once("fission_cli").chain(args.iter().copied())) {
            ParsedInvocation::OneShot(parsed) => parsed.args,
            _ => panic!("not a one-shot invocation: {args:?}"),
        }
    }

    /// `disasm --addr` is plain with its own options and the load-only global
    /// flags; `--function` and any flag that selects another dispatch branch
    /// are not, so they keep function discovery.
    #[test]
    fn only_a_plain_disasm_at_an_address_skips_discovery() {
        assert!(is_plain_disasm_at_address(&parsed(&[
            "disasm", "a.bin", "--addr", "0x10"
        ])));
        assert!(is_plain_disasm_at_address(&parsed(&[
            "disasm",
            "a.bin",
            "--addr",
            "0x10",
            "-n",
            "5",
            "--json",
            "--verbose",
        ])));
        assert!(is_plain_disasm_at_address(&parsed(&[
            "--language",
            "x86:LE:64:default",
            "--no-db",
            "disasm",
            "a.bin",
            "--addr",
            "0x10",
        ])));
        assert!(!is_plain_disasm_at_address(&parsed(&[
            "disasm",
            "a.bin",
            "--addr",
            "0x10",
            "--function",
        ])));
        assert!(!is_plain_disasm_at_address(&parsed(&["list", "a.bin"])));
        // A flag that reaches an earlier dispatch branch.
        let mut with_info = parsed(&["disasm", "a.bin", "--addr", "0x10"]);
        with_info.info = true;
        assert!(!is_plain_disasm_at_address(&with_info));
        let mut with_strings = parsed(&["disasm", "a.bin", "--addr", "0x10"]);
        with_strings.strings = Some(4);
        assert!(!is_plain_disasm_at_address(&with_strings));
    }

    fn fixture(relative: &str) -> fission_loader::loader::LoadedBinary {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join(relative);
        fission_loader::loader::LoadedBinary::from_file(path.to_str().unwrap())
            .unwrap_or_else(|e| panic!("load {relative}: {e}"))
    }

    /// Which languages keep discovery for `disasm --addr`, pinned on real
    /// fixtures: ARM with Thumb interworking does, x86-64 and AArch64 do not.
    #[test]
    fn only_a_language_with_a_low_bit_code_mode_needs_discovery_for_disasm() {
        use super::disasm_needs_function_discovery;
        assert!(disasm_needs_function_discovery(&fixture(
            "fission-loader/testdata/arm_mixed_mode_stripped.elf"
        )));
        assert!(!disasm_needs_function_discovery(&fixture(
            "fission-causal/testdata/x64_password.elf"
        )));
        assert!(!disasm_needs_function_discovery(&fixture(
            "fission-causal/testdata/a64_password.elf"
        )));
    }

    /// Why ARM keeps it: in a stripped interworking image, the decode context
    /// of a Thumb function at an even address comes from discovery. Without
    /// discovery `disasm` would decode it as ARM.
    #[test]
    fn discovery_decides_the_thumb_context_of_a_stripped_interworking_function() {
        let mut binary = fixture("fission-loader/testdata/arm_mixed_mode_stripped.elf");
        let frontend = fission_sleigh::runtime::RuntimeSleighFrontend::new_for_load_spec(
            binary.load_spec().expect("load spec"),
        )
        .expect("frontend");
        // `thumb_c` in the unstripped `arm_mixed_mode.elf`.
        let thumb_function = 0x201f4;
        let before = fission_static::analysis::decode_context_for_address(
            &binary,
            &frontend,
            thumb_function,
            None,
        );
        fission_static::analysis::discover_functions_with_runtime(&mut binary);
        let after = fission_static::analysis::decode_context_for_address(
            &binary,
            &frontend,
            thumb_function,
            None,
        );
        assert_eq!(after, frontend.low_bit_code_mode_override());
        assert!(after.is_some());
        assert_ne!(
            before, after,
            "discovery must change the decode context here"
        );
    }
}
