//! One-Shot CLI - Single command execution mode
//!
//! Executes a single command and exits (non-interactive).

mod analysis_db;
mod assessment;
mod binary_info;
mod boot;
mod call;
mod callgraph;
mod compile;
#[cfg(feature = "debugger")]
mod debug;
mod debug_bundle_extra;
mod debug_decomp;
#[cfg(feature = "debugger")]
mod debug_provider;
#[cfg(feature = "debugger")]
mod debug_session;
mod decomp_dir;
mod disasm;
pub mod embed;
mod evidence;
mod function_select;
mod functions;
mod fuzz;
mod hex;
mod identify;
mod inventory;
mod kept_output;
mod languages;
mod leads;
mod load;
mod lookup;
mod model;
mod nir_stats;
mod patch;
mod pcode_diagnostics;
mod pcode_stages;
mod pcode_topology;
mod raw_pcode;
mod rust_decomp;
#[cfg(feature = "script")]
mod script;
mod search;
mod similar;
mod strings;
mod verify_batch;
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
use rust_decomp::hooks::{Hooks, Phase, say};
use rust_decomp::run_decompilation_rust_sleigh;
pub use search::SearchQuery;
use search::run_search;
use similar::run_similar;
use strings::print_strings;
use xrefs::run_xrefs;

use crate::cli::args::{OneShotArgs, ParsedInvocation, parse_oneshot_args};
use anyhow::{Context, Result};
use fission_loader::loader::LoadedBinary;
use fission_static::analysis::discover_functions_with_runtime;
#[cfg(feature = "script")]
use script::execute_script;
use std::fs;
use std::io;

/// Print a one-time stderr warning when the detectors (`fission_loader::detect`,
/// which includes the loader's packing analysis) find a Packer/Protector/SFX on
/// this binary at Medium+ confidence.
///
/// This data was already being computed for every binary load (`fission_cli
/// info --detections` has always been able to show it), but nothing
/// surfaced it during ordinary decompilation -- a packed/protected
/// binary's `.text` is largely encrypted/compressed stub code, so
/// decompiling it as-is produces plausible-looking but meaningless output
/// with no indication why. Low-confidence hits are suppressed here (kept
/// for `info --detections`'s more exhaustive listing) since a single weak
/// indicator isn't worth interrupting every run for.
fn command_needs_packer_warning(cli: &OneShotArgs) -> bool {
    if cli.info || cli.info_detections {
        return true;
    }
    if cli.sections
        || cli.patch.is_some()
        || cli.hex_addr.is_some()
        || cli.strings.is_some()
        || cli.search.is_some()
        || matches!(&cli.lookup, Some(LookupQuery::Types { .. }))
    {
        return false;
    }
    true
}

fn warn_if_packed_or_protected(
    binary: &LoadedBinary,
    hooks: &Hooks,
) -> fission_loader::DetectionResult {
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
        return detection;
    }
    let names: Vec<String> = hits
        .iter()
        .map(|d| match &d.version {
            Some(v) => format!("{} {v}", d.name),
            None => d.name.clone(),
        })
        .collect();
    say(
        hooks,
        &format!(
            "[!] WARNING: binary appears packed/protected ({}) -- decompiled output may be unreliable until unpacked. Run `fission_cli info --detections` for the full list.",
            names.join(", ")
        ),
    );
    let statically_unpackable = binary
        .packing
        .as_ref()
        .and_then(|r| r.packer.as_ref())
        .is_some_and(|p| {
            p.unpack_support == fission_loader::loader::packers::UnpackSupport::Static
        });
    if statically_unpackable && binary.unpacked_from.is_none() {
        say(
            hooks,
            "[!] Fission can unpack this file statically; without --no-unpack it analyses the original program.",
        );
    }
    detection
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
    if !matches!(parsed, ParsedInvocation::ResourcesNotices { .. }) {
        fission_core::resource_roots::validate_user_signature_dirs()
            .map_err(|message| anyhow::anyhow!(message))?;
    }
    // Answers that only change with the program, this executable or its
    // resources are kept between runs (`docs/ANALYSIS_CACHE.md`).
    crate::cli::analysis_cache::begin(&parsed);
    let result = dispatch(parsed);
    crate::cli::analysis_cache::finish();
    result
}

fn dispatch_resource_status(json: bool, verbose: bool, verify: bool) -> Result<()> {
    if verbose || std::env::var_os("RUST_LOG").is_some() {
        let mut logging_options =
            fission_core::logging::LoggingOptions::from_config(&fission_core::CONFIG.logging);
        logging_options.level = if verbose { "info" } else { "warn" }.to_string();
        logging_options.include_span_events = verbose;
        fission_core::logging::init_with_options(logging_options);
    }

    let Err(error) = crate::cli::resources::print_resources_status(json, verify) else {
        return Ok(());
    };
    if error
        .downcast_ref::<std::io::Error>()
        .is_some_and(|err| err.kind() == io::ErrorKind::BrokenPipe)
    {
        return Ok(());
    }
    Err(match fission_core::logging::span_trace_context() {
        Some(context) => error.context(context),
        None => error,
    })
}

fn dispatch(parsed: ParsedInvocation) -> Result<()> {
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
        ParsedInvocation::ResourcesStatus {
            json,
            verbose,
            verify,
        } => dispatch_resource_status(json, verbose, verify),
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
        ParsedInvocation::DecompDir(args) => decomp_dir::run_decomp_dir(args),
        ParsedInvocation::Schema(args) => crate::cli::contract::run_schema(&args),
        ParsedInvocation::Skill(args) => crate::cli::skill::run_skill(&args),
        ParsedInvocation::Runtime(args) => crate::cli::runtime::run_runtime(&args),
        ParsedInvocation::Mcp(args) => crate::cli::mcp::run_mcp(args),
        ParsedInvocation::Languages(args) => languages::run(&args),
        ParsedInvocation::Model(args) => model::run(&args),
        ParsedInvocation::Call(args) => call::run(&args),
        ParsedInvocation::Evidence(args) => evidence::run(&args),
        ParsedInvocation::Fuzz(args) => fuzz::run(&args),
        ParsedInvocation::Boot(args) => boot::run(&args),
        ParsedInvocation::Api(args) => lookup::run_api(&args),
        ParsedInvocation::Compile(args) => compile::run(&args),
        ParsedInvocation::OneShot(parsed) => run_oneshot_inner(parsed),
    }
}

fn run_oneshot_inner(cli: OneShotArgs) -> Result<()> {
    let mut logging_options =
        fission_core::logging::LoggingOptions::from_config(&fission_core::CONFIG.logging);
    logging_options.level = if cli.verbose { "info" } else { "warn" }.to_string();
    logging_options.include_span_events = cli.verbose;
    fission_core::logging::init_with_options(logging_options);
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
    if cli.verbose {
        if let Some(summary) = crate::cli::analysis_cache::summary() {
            eprintln!("[*] Analysis cache: {summary}");
        }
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

    let mut binary = load::load_program(&load::LoadRequest {
        path: &args.binary,
        flags: &args.load,
        unpack: true,
        archive_listing: false,
        require_resources: true,
        verbose: false,
    })?
    .program()?
    .binary;
    discover_functions_with_runtime(&mut binary);
    // The decisions `decomp` shows (names, signatures, types) land on the
    // decompiler's tree only. The oracle below reads the image as loaded,
    // so a decision cannot change what the function is checked against.
    load::apply_analysis_db(&args.binary, &args.load, false, &mut binary)?;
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

    let mut totals = VerifyTotals::default();
    let ctx = verify_batch::Context {
        args: &args,
        binary: &binary,
        facts: &facts,
    };
    verify_batch::run(ctx, &functions, batch, &mut totals)?;
    let VerifyTotals {
        counts,
        reasons,
        kill: kill_total,
        oracle: oracle_totals,
        undefined_reads,
    } = totals;

    if batch {
        eprintln!("verified {} functions", functions.len());
        for ((tier, category), n) in &counts {
            eprintln!("  {tier:<13} {category:<12} {n}");
        }
        eprintln!(
            "  undefined reads: {} functions on every path, {} on some paths, {} unresolved",
            undefined_reads.every_path, undefined_reads.some_paths, undefined_reads.unresolved
        );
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
    undefined_reads: UndefinedReadTotals,
}

/// Functions by their worst undefined read (`fission_dir::undefined_reads`).
#[derive(Default)]
struct UndefinedReadTotals {
    every_path: usize,
    some_paths: usize,
    unresolved: usize,
}

impl UndefinedReadTotals {
    fn add(&mut self, reads: Option<&[fission_dir::UndefinedRead]>) {
        use fission_dir::UndefinedReach;
        match reads.map(|reads| reads.iter().map(|read| read.reach).max()) {
            None => self.unresolved += 1,
            Some(Some(UndefinedReach::EveryPath)) => self.every_path += 1,
            Some(Some(UndefinedReach::SomePaths)) => self.some_paths += 1,
            Some(None) => {}
        }
    }

    fn merge(&mut self, other: &Self) {
        self.every_path += other.every_path;
        self.some_paths += other.some_paths;
        self.unresolved += other.unresolved;
    }
}

/// `undefined_reads` of a `verify` row: the locals the printed text reads
/// before anything defines them, or `null` when the check gave no answer.
fn undefined_reads_fields(reads: Option<&[fission_dir::UndefinedRead]>) -> serde_json::Value {
    let Some(reads) = reads else {
        return serde_json::Value::Null;
    };
    reads
        .iter()
        .map(|read| {
            serde_json::json!({
                "name": read.name,
                "reach": read.reach.as_str(),
                "address": read.address.map(|address| format!("0x{address:x}")),
            })
        })
        .collect()
}

fn undefined_reads_detail(reads: Option<&[fission_dir::UndefinedRead]>) -> String {
    match reads {
        None => "unresolved (the control flow did not settle)".into(),
        Some([]) => "none".into(),
        Some(reads) => reads
            .iter()
            .map(|read| match read.address {
                Some(address) => {
                    format!("{} ({} at 0x{address:x})", read.name, read.reach.as_str())
                }
                None => format!("{} ({})", read.name, read.reach.as_str()),
            })
            .collect::<Vec<_>>()
            .join(", "),
    }
}

impl VerifyTotals {
    /// Add another worker's counts. `kill` and `oracle` are only filled by
    /// `--mutate` and `--cross-check-oracle`, which run on one thread.
    fn merge(&mut self, other: VerifyTotals) {
        for (key, n) in other.counts {
            *self.counts.entry(key).or_default() += n;
        }
        for (key, n) in other.reasons {
            *self.reasons.entry(key).or_default() += n;
        }
        self.undefined_reads.merge(&other.undefined_reads);
    }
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
    let mut surface_names = std::collections::BTreeMap::new();
    // Why no tier may call this function equivalent, whatever its runs found.
    let mut vacuous = None;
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
            // The report names variables as the printed code does.
            surface_names = pair.surface_names.clone();
            vacuous = pair.agreement_is_vacuous();
            if let Some(incomplete) = &pair.incomplete_lift {
                if !batch && !args.json {
                    println!("incomplete_lift: {}", incomplete.message);
                }
                out.insert("incomplete_lift".into(), serde_json::json!(incomplete));
            }
            let reads = printed_undefined_reads(&pair);
            totals.undefined_reads.add(reads.as_deref());
            if !batch && !args.json {
                println!(
                    "undefined_reads: {}",
                    undefined_reads_detail(reads.as_deref())
                );
            }
            out.insert(
                "undefined_reads".into(),
                undefined_reads_fields(reads.as_deref()),
            );
            if run_concrete {
                let samples = fission_dir::default_samples(pair.hir.params.len());
                let report = fission_dir::diff_prehir_hir_with_return_policy(
                    &pair.prehir,
                    &pair.hir,
                    &samples,
                    pair.debug_info_declares_void,
                    pair.debug_info_overrides_return_signedness(),
                );
                tiers.push((
                    "concrete",
                    report.outcome.category().into(),
                    concrete_diff_detail(&report),
                    verify_outcome_reason(&report.outcome),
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
                            format!(
                                "{outcome:?} ({}/{} checked)",
                                report.denominators.checked_runs, report.denominators.planned_runs
                            ),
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
                    symbolic_options_for_pair(
                        args,
                        if binary.is_64bit { 64 } else { 32 },
                        &pair,
                        &pair.hir,
                    ),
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
                out.insert(
                    "mutation".into(),
                    kill_matrix_fields(&matrix, &surface_names),
                );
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
    if let Some(why) = &vacuous {
        withhold_agreement(&mut tiers, why);
    }
    let mut structured = serde_json::Map::new();
    for (tier, category, desc, reason, mut fields) in tiers {
        let desc = spell_quoted_names(&desc, &surface_names);
        let reason = spell_quoted_names(&reason, &surface_names);
        spell_quoted_names_in(&mut fields, &surface_names);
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

/// Turn every `equivalent` and `inconclusive` verdict into `inconclusive` for
/// `why`, for a pair whose agreement says nothing about the function: both
/// trees come from one lift, so instructions it left out are missing from
/// both. `inconclusive` is among them because a partial sampled agreement is
/// reported that way. A difference between the trees is still a difference,
/// and a tier that refused claims nothing.
fn withhold_agreement(tiers: &mut [(&str, String, String, String, serde_json::Value)], why: &str) {
    for (_, category, desc, reason, fields) in tiers {
        if !matches!(category.as_str(), "equivalent" | "inconclusive") {
            continue;
        }
        *category = "inconclusive".to_string();
        *desc = format!("Inconclusive({why})");
        *reason = why.to_string();
        // What samples did agree, they agreed on less than the function.
        if let Some(status) = fields.get_mut("sample_status")
            && matches!(
                status.as_str(),
                Some("complete_sampled_agreement" | "partial_sampled_agreement")
            )
        {
            *status = "incomplete_lift".into();
        }
        if let Some(proved) = fields.get_mut("proved") {
            *proved = false.into();
        }
    }
}

/// `fission_dir::undefined_reads` of `pair`, naming variables as the printed
/// code does.
fn printed_undefined_reads(
    pair: &fission_dir::PreHirHirPair,
) -> Option<Vec<fission_dir::UndefinedRead>> {
    let mut reads = fission_dir::undefined_reads(&pair.hir)?;
    for read in &mut reads {
        if let Some(spelled) = pair.surface_names.get(&read.name) {
            read.name.clone_from(spelled);
        }
    }
    Some(reads)
}

/// `text` with every `'name'` or `"name"` that `surface_names` spells
/// differently in the printed code spelled that way.
fn spell_quoted_names(
    text: &str,
    surface_names: &std::collections::BTreeMap<String, String>,
) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(open) = rest.find(['\'', '"']) {
        let (before, quoted) = rest.split_at(open + 1);
        out.push_str(before);
        rest = quoted;
        let quote = char::from(before.as_bytes()[open]);
        if let Some((name, after)) = quoted.split_once(quote)
            && let Some(spelled) = surface_names.get(name)
        {
            out.push_str(spelled);
            out.push(quote);
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

fn spell_quoted_names_in(
    value: &mut serde_json::Value,
    surface_names: &std::collections::BTreeMap<String, String>,
) {
    match value {
        serde_json::Value::String(text) => *text = spell_quoted_names(text, surface_names),
        serde_json::Value::Array(items) => {
            for item in items {
                spell_quoted_names_in(item, surface_names);
            }
        }
        serde_json::Value::Object(map) => {
            for item in map.values_mut() {
                spell_quoted_names_in(item, surface_names);
            }
        }
        _ => {}
    }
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
        fission_dir::diff_prehir_hir_with_return_policy(
            &pair.prehir,
            hir,
            &samples,
            pair.debug_info_declares_void,
            pair.debug_info_overrides_return_signedness_for(hir),
        )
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
            symbolic_options_for_pair(args, if binary.is_64bit { 64 } else { 32 }, pair, hir),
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
/// every mutant that survived, its variables spelled as printed.
fn kill_matrix_fields(
    matrix: &fission_dir::mutate::KillMatrix,
    surface_names: &std::collections::BTreeMap<String, String>,
) -> serde_json::Value {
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
                    "excluded_equivalent": counts.excluded_equivalent,
                    "excluded_pseudo_calls": counts.excluded_pseudo_calls,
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
                "before": spell_quoted_names(&s.before, surface_names),
                "after": spell_quoted_names(&s.after, surface_names),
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
        "  {:<13} {:<17} {:>7} {:>7} {:>8} {:>12} {:>10} {:>10} {:>8}",
        "tier",
        "operator",
        "mutants",
        "killed",
        "survived",
        "inconclusive",
        "equiv_skip",
        "pseudo_skip",
        "rate"
    );
    for (tier, total) in matrix.per_tier() {
        for ((cell_tier, operator), counts) in &matrix.cells {
            if *cell_tier != tier {
                continue;
            }
            eprintln!(
                "  {:<13} {:<17} {:>7} {:>7} {:>8} {:>12} {:>10} {:>10} {:>8}",
                tier,
                operator.as_str(),
                counts.mutants,
                counts.killed,
                counts.survived,
                counts.inconclusive,
                counts.excluded_equivalent,
                counts.excluded_pseudo_calls,
                rate(counts.killed, counts.survived)
            );
        }
        eprintln!(
            "  {:<13} {:<17} {:>7} {:>7} {:>8} {:>12} {:>10} {:>10} {:>8}",
            tier,
            "(all)",
            total.mutants,
            total.killed,
            total.survived,
            total.inconclusive,
            total.excluded_equivalent,
            total.excluded_pseudo_calls,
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
fn symbolic_options_for_pair(
    args: &crate::cli::args::VerifyArgs,
    pointer_bits: u32,
    pair: &fission_dir::PreHirHirPair,
    hir: &fission_decompiler::HirFunction,
) -> fission_dir::symbolic::SymbolicVerificationOptions {
    let mut opts = symbolic_options(args, pointer_bits);
    if opts.return_mode == fission_dir::symbolic::ReturnComparisonMode::LanguageValue
        && pair.debug_info_overrides_return_signedness_for(hir)
    {
        opts.return_mode = fission_dir::symbolic::ReturnComparisonMode::BitPattern;
    }
    opts
}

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
    obj.insert("checked".into(), d.checked_runs.into());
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
            "Diverged ({} divergent, {}/{} comparable samples; {} asymmetric errors, {} symmetric errors)",
            c.divergent, c.comparable, c.requested, c.asymmetric_errors, c.symmetric_errors
        ),
        fission_dir::ConcreteDiffStatus::NoComparableEvidence => format!(
            "NoComparableEvidence (0/{} comparable samples; {} symmetric errors)",
            c.requested, c.symmetric_errors
        ),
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
    obj.insert("checked".into(), report.counts.comparable.into());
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
/// `Debug` text in `detail`: the input count and each counterexample with
/// every side's result.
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

fn emit_sandbox_report(
    report: &fission_emulator::SandboxMetricsReport,
    metrics_out: Option<std::path::PathBuf>,
    json: bool,
    termination: Option<String>,
) -> Result<()> {
    // On stderr in every mode: after the guest's own console output for a
    // person, and beside the JSON document (which carries the same warnings)
    // for a program.
    for warning in &report.warnings {
        eprintln!(
            "warning [{}]: the verdict may be wrong: {}",
            warning.code, warning.message
        );
    }

    if let Some(path) = metrics_out {
        let json = report
            .to_json_pretty()
            .context("serialize sandbox metrics report")?;
        std::fs::write(&path, json)
            .with_context(|| format!("write metrics to {}", path.display()))?;
        tracing::info!("Wrote sandbox metrics to {}", path.display());
    }
    if json {
        println!(
            "{}",
            report
                .to_json_pretty()
                .context("serialize sandbox metrics report")?
        );
    } else if let Some(message) = termination {
        eprintln!("{message}");
    }
    Ok(())
}

fn guest_termination(signal: Option<i32>, code: Option<u32>) -> Option<String> {
    match (signal, code) {
        (Some(sig), _) => Some(format!("guest terminated by signal {sig}")),
        (_, Some(code)) => Some(format!("guest exited with status {code}")),
        _ => None,
    }
}

/// Mark Linux ELF `argv[1..]` strings symbolic on the initial guest stack.
fn symbolize_argv(emu: &mut fission_emulator::core::Emulator) -> Result<()> {
    let info = emu
        .image_info
        .clone()
        .ok_or_else(|| anyhow::anyhow!("--sym-argv currently requires a Linux ELF guest"))?;
    let ptr_size = usize::from(emu.arch.pointer_size);
    let big_endian = emu.state.spaces_layout.big_endian;
    let ram = emu.state.ram_space();
    for index in 1..info.argc {
        let entry = info.argv.wrapping_add(index.wrapping_mul(ptr_size as u64));
        let bytes = emu.state.read_space_readonly(ram, entry, ptr_size)?;
        let string_addr = if big_endian {
            let mut raw = [0u8; 8];
            raw[8 - ptr_size..].copy_from_slice(&bytes);
            u64::from_be_bytes(raw)
        } else {
            let mut raw = [0u8; 8];
            raw[..ptr_size].copy_from_slice(&bytes);
            u64::from_le_bytes(raw)
        };
        let mut len = 0usize;
        while len < 4096 {
            match emu
                .state
                .read_space_readonly(ram, string_addr.wrapping_add(len as u64), 1)
            {
                Ok(byte) if byte[0] == 0 => break,
                Ok(_) => len += 1,
                Err(_) => break,
            }
        }
        if len > 0 {
            emu.symbolize_range(string_addr, len, &format!("argv{index}"));
        }
    }
    Ok(())
}

fn windows_command_line(path: &str, args: &[String]) -> String {
    let quote = |arg: &str| {
        if arg.is_empty() || arg.contains([' ', '\t', '"']) {
            format!("\"{}\"", arg.replace('"', "\\\""))
        } else {
            arg.to_string()
        }
    };
    std::iter::once(path)
        .chain(args.iter().map(String::as_str))
        .map(quote)
        .collect::<Vec<_>>()
        .join(" ")
}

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
    let stdin_bytes = if let Some(path) = &args.stdin_file {
        if path == std::path::Path::new("-") {
            let mut bytes = Vec::new();
            io::Read::read_to_end(&mut io::stdin(), &mut bytes)
                .context("read binary stdin from this process")?;
            Some(bytes)
        } else {
            Some(
                fs::read(path)
                    .with_context(|| format!("read sandbox stdin file {}", path.display()))?,
            )
        }
    } else {
        args.stdin_mock
            .as_ref()
            .map(|text| text.as_bytes().to_vec())
    };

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
    // Keep sandbox stderr quiet by default so `--json` / `--contract` and
    // plain runs are not buried in loader/emulator DEBUG/INFO trace lines;
    // `RUST_LOG=debug` still overrides this default.
    logging_options.level = "warn".to_string();
    logging_options.include_span_events = false;
    fission_core::logging::init_with_options(logging_options);

    tracing::info!("Starting sandbox for {}", binary_path.display());

    // Parse binary using fission-loader
    // Refuses a model file, then looks for the resources.
    let binary = load::load_execution_image(binary_path, &args.load)?;

    let mut state = fission_emulator::MachineState::new();

    // Load binary sections into emulator RAM (format-aware)
    let mut linux_image = None;
    let mut pe_image = None;
    match binary.format.as_str() {
        "PE" => {
            if args.args.is_empty() {
                pe_image = Some(fission_emulator::os::windows::loader::load_pe(
                    &mut state, &binary,
                )?);
            } else {
                let pe_args = fission_emulator::os::windows::PeProcessArgs {
                    command_line: windows_command_line(
                        &binary_path.display().to_string(),
                        &args.args,
                    ),
                    ..Default::default()
                };
                pe_image = Some(fission_emulator::os::windows::loader::load_pe_with_args(
                    &mut state, &binary, &pe_args,
                )?);
            }
        }
        "ELF" | "ELF32" | "ELF64" => {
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
        // A flat image (raw, Intel HEX, S-record, UF2) has no loader of its own:
        // its sections are the image.
        fmt if fission_emulator::os::is_flat_image_format(fmt) => {
            fission_emulator::loader::map_binary_to_state(&mut state, &binary)?
        }
        fmt => anyhow::bail!("Unsupported binary format for sandbox loader: {}", fmt),
    }

    // Initialize Sleigh Frontend
    let load_spec = binary
        .load_spec()
        .with_context(|| "Binary lacks load_spec")?;
    let sleigh = fission_sleigh::runtime::RuntimeSleighFrontend::new_for_load_spec(load_spec)
        .with_context(|| "Failed to create Sleigh frontend")?;

    // Derive ArchInfo from Sleigh Language ID + binary format
    let lang_id = load_spec.pair.language_id.as_str();
    let arch = fission_emulator::ArchInfo::from_language_id(lang_id, Some(&binary))
        .with_context(|| format!("Unsupported architecture: {}", lang_id))?;

    // Choose OS environment based on binary format
    let os: Box<dyn fission_emulator::OsEnvironment> = match binary.format.as_str() {
        "PE" => Box::new(fission_emulator::WindowsEnv::new()),
        "ELF" | "ELF32" | "ELF64" => Box::new(fission_emulator::LinuxEnv::new()),
        fmt if fission_emulator::os::is_flat_image_format(fmt) => {
            Box::new(fission_emulator::os::BareMetalEnv::new())
        }
        fmt => anyhow::bail!("Unsupported binary format for sandbox: {}", fmt),
    };

    let trace_stdin = stdin_bytes.clone();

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
            stdin_bytes.is_none() && std::io::IsTerminal::is_terminal(&std::io::stdin()),
        )
        .with_ttd(args.ttd_record.unwrap_or(0));
    if let Some(bytes) = &stdin_bytes {
        emu.seed_stdin(bytes);
    }
    // Protocol stdout is one JSON document. The guest bytes remain in VFS
    // and are attached to the typed report; text mode keeps console echo.
    emu.set_host_stdout_echo(!args.json);
    emu.vfs.host_files = args.host_files.into();

    if let Some(info) = linux_image {
        emu.apply_linux_image(info)?;
    }
    if let Some(info) = pe_image {
        emu.apply_windows_image(info)?;
    }

    if args.sym_explore {
        if args.sym_argv {
            symbolize_argv(&mut emu)?;
        }
        for &(addr, size) in &args.sym_ranges {
            let marked = emu.symbolize_range(addr, size, "sym");
            tracing::info!("Marked {marked} bytes symbolic at 0x{addr:x}");
        }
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
    let taint_enabled = args.taint || !args.taint_ranges.is_empty();
    if taint_enabled {
        emu.set_shadow_mode(fission_emulator::observe::ShadowMode::Taint);
    }
    for &(addr, size) in &args.taint_ranges {
        emu.taint_range(addr, size as u64, format!("cli:0x{addr:x}:{size}"));
    }
    if args.indirect_trace_out.is_some() {
        emu.add_observer(Box::new(
            fission_analysis_kernel::record::IndirectRecorder::default(),
        ));
    }

    tracing::info!("Starting Emulator Execution Loop at PC=0x{:X}", emu.pc);

    let mut symbolic_report = None;
    let run_outcome = if args.sym_explore {
        let mut sym_runner =
            fission_sym::SymbolicExecutor::new(emu).with_max_steps(args.sym_max_steps);
        if let Some(target) = args.find {
            sym_runner.use_technique(Box::new(fission_sym::exploration::DirectedSearch::new(
                target,
                args.avoid.clone(),
            )));
        }
        let outcome = sym_runner.explore();
        symbolic_report = Some(sym_runner.report(SYMBOLIC_REPORT_STATE_CAP));
        emu = sym_runner.emu;
        outcome
    } else {
        evidence::run_with_indirect_trace(
            &mut emu,
            args.indirect_trace_out.as_deref(),
            &args.args,
            trace_stdin.as_deref(),
            args.max_inst,
        )
    };

    evidence::dump_run_trace(&emu, args.dump_trace.as_deref(), run_outcome.is_err())?;
    run_outcome?;

    // How the run ended. A seek restores the machine to an earlier step,
    // exit and halt state and the guest's output included, but the report's
    // top-level `exit_code`, `halt_requested` and `guest_output` describe the
    // run; the machine at the sought step is `ttd_state`.
    let run_exit_signal = emu.exit_signal;
    let run_halt_requested = emu.halt_requested;
    let run_exit_code = emu.exit_code;
    let run_fault = emu
        .exit_signal
        .zip(emu.last_fault)
        .filter(|_| emu.metrics.exit_reason.as_deref() == Some("memory_fault"));
    let run_guest_vfs = args.ttd_seek.map(|_| emu.vfs.clone());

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
            run_halt_requested,
            emu.pc,
            emu.metrics.clone(),
            Some((max_events, max_kinds, max_hle, max_unk)),
        )
    } else {
        fission_emulator::SandboxMetricsReport::from_run(
            binary_label.clone(),
            emu.binary.format.clone(),
            run_halt_requested,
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
    let report = if taint_enabled {
        report.with_taint(&emu.taint)
    } else {
        report
    };
    let termination = guest_termination(run_exit_signal, run_exit_code);
    if let Some(message) = &termination {
        tracing::info!("{message}");
    }
    let report = report
        .with_exit_code(run_exit_code)
        .with_exit_signal(run_exit_signal)
        .with_guest_output(run_guest_vfs.as_ref().unwrap_or(&emu.vfs));
    let report = match symbolic_report {
        Some(symbolic) => report.with_symbolic(symbolic),
        None => report,
    };
    let report = match ttd_state {
        Some(state) => report.with_ttd_state(state),
        None => report,
    };

    emit_sandbox_report(&report, args.metrics_out, args.json, termination)?;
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

    write_run_snapshot(
        &mut emu,
        args.srd_out,
        args.srd_label,
        binary_path,
        binary_label,
        args.srd_mallocng,
    )?;
    report_guest_fault(run_fault, args.json)
}

fn write_run_snapshot(
    emu: &mut fission_emulator::core::Emulator,
    out: Option<std::path::PathBuf>,
    label: Option<String>,
    binary_path: &std::path::Path,
    binary_label: String,
    probe_mallocng: bool,
) -> Result<()> {
    if let Some(path) = out {
        let label = label.unwrap_or_else(|| {
            binary_path
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "run".into())
        });
        let snap = fission_emulator::SemanticReplaySnapshot::capture(
            emu,
            fission_emulator::CaptureOpts {
                label,
                binary: binary_label,
                probe_mallocng,
                ..Default::default()
            },
        );
        snap.write_json_file(&path)
            .with_context(|| format!("write SRD snapshot to {}", path.display()))?;
        tracing::info!("Wrote SRD snapshot to {}", path.display());
    }

    Ok(())
}

fn report_guest_fault(
    fault: Option<(i32, fission_emulator::core::GuestFault)>,
    json: bool,
) -> Result<()> {
    let Some((signal, fault)) = fault else {
        return Ok(());
    };
    let message = format_unhandled_guest_fault(signal, fault);
    // Contract consumers must still receive the machine-readable report.
    if !json {
        anyhow::bail!("{message}");
    }
    eprintln!("{message}");
    Ok(())
}

fn format_unhandled_guest_fault(sig: i32, fault: fission_emulator::core::GuestFault) -> String {
    let reason = if fault.mapped {
        "permission violation"
    } else {
        "page not mapped"
    };
    format!(
        "memory access failed at guest PC 0x{:X}: {reason} at 0x{:X} ({:?}), terminated by signal {sig}",
        fault.pc, fault.addr, fault.access
    )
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
    execute_command_with(cli, None)
}

/// `info` on a model file: a summary of what `model` reports. The flags that
/// ask for a view of a program, or say how to load one, have nothing to do, and
/// say so.
fn summarize_model(cli: &OneShotArgs) -> Result<()> {
    for (given, flag) in [
        (cli.info_detections, "--detections"),
        (cli.info_identity, "--identity"),
        (cli.info_xrefs, "--xrefs"),
        (cli.language_override.is_some(), "--language"),
        (!cli.library_paths.is_empty(), "--library-path"),
        (cli.analysis_db.is_some(), "--db"),
        (cli.no_analysis_db, "--no-db"),
    ] {
        if given {
            eprintln!("warning: `{flag}` is ignored for a model file");
        }
    }
    // The summary lists no tensor or metadata rows.
    let options = fission_model::Options {
        limit: 0,
        ..fission_model::Options::default()
    };
    let report = model::analyze(&cli.binary, &options)?;
    model::print_info_summary(&cli.binary, &report, cli.json)
}

/// [`execute_command`] inside a process that runs several of them.
fn execute_command_with(cli: &OneShotArgs, hooks: Hooks) -> Result<()> {
    if cli.verbose {
        eprintln!(
            "[*] Analysis cache: {}",
            crate::cli::analysis_cache::describe()
        );
        eprintln!("[*] Loading binary: {}", cli.binary.display());
    }

    let needs_discovery = command_needs_function_discovery(cli);
    let loading = hooks.as_ref().map(|hooks| hooks.phase(Phase::Load));
    let program = match load::load_program(&load::LoadRequest {
        path: &cli.binary,
        flags: &cli.load_flags(),
        // `patch` edits the file's own bytes, so it always sees them as they are.
        unpack: !cli.no_unpack && cli.patch.is_none(),
        archive_listing: cli.info,
        require_resources: needs_discovery,
        verbose: cli.verbose,
    })? {
        load::Loaded::Program(program) => *program,
        load::Loaded::ArchiveListing {
            container,
            members,
            universal,
            size,
        } => {
            return Ok(print_archive_info(
                &cli.binary,
                container,
                &members,
                &universal,
                size,
                cli.json,
            )?);
        }
        load::Loaded::Model => return summarize_model(cli),
    };
    let load::LoadedProgram {
        mut binary,
        binary_data,
        universal,
        archive_member,
        loaded_bytes_are_the_file,
    } = program;
    drop(loading);

    // The one function discovery. Every command that reads the function table
    // reads the table this builds, so `list`, `decomp --all`, `callgraph`,
    // `xrefs` and the rest cannot disagree about which functions exist.
    // Commands that operate purely on raw sections, strings (without xrefs),
    // hex, bytes/text search (without xrefs), patches, or preloaded types skip
    // discovery, and plain `disasm --addr` skips it on languages without a
    // low-bit code mode (#1724).
    if !needs_discovery {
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
        let discovering = hooks.as_ref().map(|hooks| hooks.phase(Phase::Discover));
        let report = discover_functions_with_runtime(&mut binary);
        drop(discovering);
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

    // Reading what is beside the program and checking it can hang or die like
    // loading it, so a host hears of this stage too.
    let preparing = hooks.as_ref().map(|hooks| hooks.phase(Phase::Load));

    // Decisions someone made about this binary, put back onto it before
    // anything reads it. Everything downstream -- listing, decompiling,
    // disassembling -- goes through this same `LoadedBinary`, so a chosen
    // name reaches all of them from here and nowhere else.
    load::apply_analysis_db(&cli.binary, &cli.load_flags(), cli.verbose, &mut binary)?;
    // Caches that outlive one binary are keyed by its content hash, but what
    // is beside a file (saved decisions, a debug companion) also changes what
    // is recovered. A process that loads several gives each file entries of
    // its own. Set only now: the database is matched against the unchanged
    // hash.
    if let Some(tag) = hooks.as_ref().and_then(|hooks| hooks.cache_tag()) {
        binary.hash = rust_decomp::hooks::tagged_hash(&binary.hash, &tag);
    }

    if let Some(hooks) = &hooks {
        hooks.loaded(&binary);
    }

    let cached_detection =
        command_needs_packer_warning(cli).then(|| warn_if_packed_or_protected(&binary, &hooks));
    drop(preparing);

    if cli.info {
        return Ok(print_binary_info(
            &binary,
            &universal,
            archive_member.as_ref(),
            cli.json,
            cli.info_detections,
            cli.info_identity,
            cli.info_xrefs,
            cached_detection.as_ref(),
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
            cli.list_facts,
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

    // `disasm --name`: the name stands for one entry address, found the same
    // way `decomp --name` finds it. The result fills the address fields, so the
    // two branches below run unchanged and return before the `decomp --name`
    // branch further down can see `function_name`.
    let disasm_by_name;
    let cli = match cli.function_name.as_deref() {
        Some(name) if cli.disasm_by_name => {
            let address = function_select::select_function_address_by_name(&binary, name)
                .map_err(crate::cli::contract::FunctionSelectorError)?;
            disasm_by_name = OneShotArgs {
                disasm: (!cli.disasm_whole_function).then_some(address),
                disasm_function: cli.disasm_whole_function.then_some(address),
                ..cli.clone()
            };
            &disasm_by_name
        }
        _ => cli,
    };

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
            cli.raw_pcode_optimize,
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

        run_decompilation_rust_sleigh(cli, &binary, &binary_data, hooks)?;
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

/// No one-shot action was selected. Every canonical subcommand sets one, so
/// this prints the parser's own help rather than a hand-kept copy of it.
fn print_help() {
    let _ = crate::cli::args::canonical_clap_command().print_help();
}

#[cfg(test)]
mod verify_fields_tests {
    use super::{
        kill_matrix_fields, spell_quoted_names, spell_quoted_names_in, verify_outcome_fields,
    };

    /// Verification runs on the builder's names; what it reports is spelled
    /// as the printed code spells the same variables.
    #[test]
    fn reported_variables_are_spelled_as_the_printed_code_does() {
        let names: std::collections::BTreeMap<String, String> =
            [("param_1", "a1"), ("local_8", "v1")]
                .map(|(old, new)| (old.to_string(), new.to_string()))
                .into();
        assert_eq!(
            spell_quoted_names("can't read 'local_8' or 'param_1', 'other'", &names),
            "can't read 'v1' or 'a1', 'other'"
        );
        let mut fields = serde_json::json!({"reason": "'local_8'", "runs": [2, "'param_1'"]});
        spell_quoted_names_in(&mut fields, &names);
        assert_eq!(
            fields,
            serde_json::json!({"reason": "'v1'", "runs": [2, "'a1'"]})
        );
    }

    /// A surviving mutant is shown as the tree's `Debug` text, which quotes
    /// names with `"`.
    #[test]
    fn a_surviving_mutant_is_spelled_as_the_printed_code_is() {
        let names: std::collections::BTreeMap<String, String> =
            [("local_8".to_string(), "v1".to_string())].into();
        let matrix = fission_dir::mutate::KillMatrix {
            survivors: vec![fission_dir::mutate::Survivor {
                tier: "concrete".into(),
                operator: fission_dir::mutate::MutationOperator::DropStore,
                site: 0,
                address: None,
                before: r#"Assign { lhs: Var("local_8"), rhs: AddressOfGlobal("\"%d\"") }"#.into(),
                after: r#"Var("local_8")"#.into(),
            }],
            ..Default::default()
        };
        let fields = kill_matrix_fields(&matrix, &names);
        assert_eq!(
            fields["survivors"][0]["before"],
            r#"Assign { lhs: Var("v1"), rhs: AddressOfGlobal("\"%d\"") }"#
        );
        assert_eq!(fields["survivors"][0]["after"], r#"Var("v1")"#);
    }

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
            outcome: VerifyOutcome::Inconclusive {
                reason: "partial sampled agreement".to_string(),
            },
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
    fn a_partial_lift_is_never_reported_equivalent() {
        let tier = |name, category: &str, fields| {
            (
                name,
                category.to_string(),
                category.to_string(),
                String::new(),
                fields,
            )
        };
        let mut tiers = vec![
            tier(
                "concrete",
                "equivalent",
                serde_json::json!({ "checked": 7, "sample_status": "complete_sampled_agreement" }),
            ),
            tier(
                "symbolic",
                "equivalent",
                serde_json::json!({ "proved": true }),
            ),
            tier("ground_truth", "diverged", serde_json::json!({})),
        ];
        super::withhold_agreement(&mut tiers, "incomplete lift: stopped at 0x10");
        for (name, category, desc, reason, fields) in &tiers[..2] {
            assert_eq!(category, "inconclusive", "{name}");
            assert_eq!(desc, "Inconclusive(incomplete lift: stopped at 0x10)");
            assert_eq!(reason, "incomplete lift: stopped at 0x10");
            assert_ne!(fields["proved"], serde_json::json!(true));
        }
        assert_eq!(tiers[0].4["sample_status"], "incomplete_lift");
        assert_eq!(tiers[2].1, "diverged");
    }

    /// Some samples agreeing is agreement too: on a partial lift it says as
    /// little as all of them agreeing.
    #[test]
    fn a_partial_lift_reports_no_sampled_agreement() {
        let why = "incomplete lift: stopped at 0x10";
        let partial = "partial sampled agreement: 3 of 5 samples agreed";
        let mut tiers = vec![
            (
                "concrete",
                "inconclusive".to_string(),
                format!("Inconclusive({partial})"),
                partial.to_string(),
                serde_json::json!({ "checked": 3, "sample_status": "partial_sampled_agreement" }),
            ),
            (
                "ground_truth",
                "inconclusive".to_string(),
                format!("Inconclusive({partial})"),
                partial.to_string(),
                serde_json::json!({ "checked": 3 }),
            ),
            (
                "symbolic",
                "unsupported".to_string(),
                "Unsupported(loops)".to_string(),
                "loops".to_string(),
                serde_json::json!({}),
            ),
        ];
        super::withhold_agreement(&mut tiers, why);
        for (name, category, desc, reason, _) in &tiers[..2] {
            assert_eq!(category, "inconclusive", "{name}");
            assert_eq!(desc, &format!("Inconclusive({why})"), "{name}");
            assert_eq!(reason, why, "{name}");
        }
        assert_eq!(tiers[0].4["sample_status"], "incomplete_lift");
        // A refusal claims nothing and keeps its own reason.
        assert_eq!(tiers[2].1, "unsupported");
        assert_eq!(tiers[2].3, "loops");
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
                    crypto: false,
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
                lookup: Some(super::LookupQuery::Whatis {
                    address: 0x1000,
                    facts: false,
                }),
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
                    crypto: false,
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
            ParsedInvocation::OneShot(args) => args,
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
            "fission-loader/fixtures/arm_mixed_mode_stripped.elf"
        )));
        assert!(!disasm_needs_function_discovery(&fixture(
            "fission-causal/fixtures/x64_password.elf"
        )));
        assert!(!disasm_needs_function_discovery(&fixture(
            "fission-causal/fixtures/a64_password.elf"
        )));
    }

    /// Why ARM keeps it: in a stripped interworking image, the decode context
    /// of a Thumb function at an even address comes from discovery. Without
    /// discovery `disasm` would decode it as ARM.
    #[test]
    fn discovery_decides_the_thumb_context_of_a_stripped_interworking_function() {
        let mut binary = fixture("fission-loader/fixtures/arm_mixed_mode_stripped.elf");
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

    #[test]
    fn format_unhandled_guest_fault_reports_pc_address_and_reason() {
        let fault = fission_emulator::core::GuestFault {
            pc: 0x401027,
            addr: 0x8,
            access: fission_emulator::pcode::page_map::AccessKind::Write,
            mapped: false,
        };
        let msg = super::format_unhandled_guest_fault(11, fault);
        assert_eq!(
            msg,
            "memory access failed at guest PC 0x401027: page not mapped at 0x8 (Write), terminated by signal 11"
        );

        let prot = fission_emulator::core::GuestFault {
            mapped: true,
            ..fault
        };
        assert!(super::format_unhandled_guest_fault(11, prot).contains("permission violation"));
    }
}
