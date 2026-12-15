//! `fission_cli fid build`: a FID database from the user's own libraries.
//!
//! Reading the inputs and writing the files only. What a record holds and how
//! it is hashed belongs to `fission_decompiler::fid::build`; the table format
//! to `fission_signatures::fidbf::fpk_store`.

use crate::cli::args::{FidArgs, FidCommand};
use crate::cli::contract::mark_input_read_error;
use anyhow::{Context, Result, bail};
use fission_decompiler::fid::build::{FidDatabaseBuilder, FidLibraryIdentity};
use fission_signatures::fidbf::fpk_store::{LazyFidDatabase, table_file_names, write_tables};
use serde_json::json;
use std::path::{Path, PathBuf};

pub(super) fn run(args: &FidArgs) -> Result<()> {
    // Hashing lifts every function of every input.
    crate::cli::unpack::require_runtime_resources()?;
    match &args.command {
        FidCommand::Build {
            inputs,
            output,
            name,
            library,
            version,
            force,
        } => build(
            inputs,
            output,
            name.as_deref(),
            library.as_deref(),
            version,
            *force,
            args.json,
        ),
    }
}

/// `libc.a` -> `libc`; the stem is what the four files are named after.
fn default_stem(input: &Path) -> Option<String> {
    input
        .file_stem()
        .and_then(|s| s.to_str())
        .map(str::to_string)
}

fn build(
    inputs: &[PathBuf],
    output: &Path,
    name: Option<&str>,
    library: Option<&str>,
    version: &str,
    force: bool,
    json: bool,
) -> Result<()> {
    let stem = match name {
        Some(name) => name.to_string(),
        None => inputs
            .first()
            .and_then(|input| default_stem(input))
            .context("cannot name the database after the first input; pass --name")?,
    };
    if stem.is_empty()
        || stem.starts_with('.')
        || stem.contains(['/', '\\'])
        || stem.chars().any(char::is_control)
    {
        bail!("--name `{stem}` is not a usable file stem");
    }

    std::fs::create_dir_all(output)
        .with_context(|| format!("cannot create output directory {}", output.display()))?;
    if !force {
        if let Some(existing) = table_file_names(&stem)
            .iter()
            .map(|file| output.join(file))
            .find(|path| path.exists())
        {
            bail!(
                "{} already exists; pass --force to replace the `{stem}` database",
                existing.display()
            );
        }
    }

    let mut builder = FidDatabaseBuilder::new(FidLibraryIdentity {
        family: library.unwrap_or(&stem).to_string(),
        version: version.to_string(),
        variant: String::new(),
    });
    for input in inputs {
        let bytes = std::fs::read(input)
            .map_err(mark_input_read_error)
            .with_context(|| format!("cannot read {}", input.display()))?;
        builder.add_file_bytes(bytes, &input.display().to_string());
    }
    let reports = builder.inputs().to_vec();
    // Named the way discovery and the lazy reader address a database: by the
    // `.fidbf` its packed tables stand in for.
    let database_path = output.join(format!("{stem}.fidbf"));
    let (database, summary) = builder.finish(database_path.display().to_string());

    if summary.functions == 0 {
        let reasons: Vec<String> = reports
            .iter()
            .filter_map(|r| r.skipped.as_ref().map(|why| format!("{}: {why}", r.source)))
            .take(5)
            .collect();
        bail!(
            "no function could be recorded ({} named, {} not hashable, {} of {} inputs skipped){}",
            summary.named_functions,
            summary.not_hashed,
            summary.inputs_skipped,
            summary.inputs,
            if reasons.is_empty() {
                String::new()
            } else {
                format!(": {}", reasons.join("; "))
            }
        );
    }

    let files = write_tables(&database, output, &stem)
        .with_context(|| format!("cannot write the database into {}", output.display()))?;

    // Read back through the reader `--signature-path` uses, so a database
    // that would not load is an error here rather than a silent no-match.
    let reopened = LazyFidDatabase::open(&database_path).with_context(|| {
        format!(
            "the written database at {} does not open",
            database_path.display()
        )
    })?;
    if reopened.function_count() != summary.functions {
        bail!(
            "the written database holds {} functions, {} were recorded",
            reopened.function_count(),
            summary.functions
        );
    }

    let languages: Vec<&str> = database
        .libraries
        .iter()
        .map(|l| l.language_id.as_str())
        .collect();
    if json {
        let payload = json!({
            "output_dir": output.display().to_string(),
            "stem": stem,
            "files": files.iter().map(|f| f.display().to_string()).collect::<Vec<_>>(),
            "library": database.libraries.first().map(|l| l.family_name.clone()),
            "version": version,
            "languages": languages,
            "summary": summary,
            "inputs": reports,
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
        return Ok(());
    }

    println!(
        "fid build: {} functions, {} relations from {} named functions in {} inputs ({} skipped)",
        summary.functions,
        summary.relations,
        summary.named_functions,
        summary.inputs,
        summary.inputs_skipped
    );
    println!(
        "  not hashable (too short or unsupported): {}",
        summary.not_hashed
    );
    println!(
        "  calls to names no input defines: {}, to names defined more than once: {}",
        summary.calls_to_undefined_names, summary.calls_to_ambiguous_names
    );
    println!(
        "  full hash shared with another name: {} need the specific hash, {} never match",
        summary.force_specific, summary.auto_fail
    );
    println!("  languages: {}", languages.join(", "));
    for file in &files {
        println!("  wrote {}", file.display());
    }
    println!(
        "use it with: fission_cli --signature-path {} identify <binary>",
        output.display()
    );
    Ok(())
}
