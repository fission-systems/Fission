//! Canonical xref index emission (`fission-static::xref_index`).

use anyhow::{Context, Result};
use fission_loader::loader::LoadedBinary;
use fission_static::analysis::{FunctionXrefsSummary, build_xref_index_with_options};
use serde_json::json;
use std::io::Write;

use crate::cli::args::OneShotArgs;

pub(super) fn run_xrefs(cli: &OneShotArgs, binary: &LoadedBinary) -> Result<()> {
    super::kept_output::print(cli, binary, |out| write_xrefs(cli, binary, out))
}

fn write_xrefs(cli: &OneShotArgs, binary: &LoadedBinary, stdout: &mut dyn Write) -> Result<()> {
    let include_disasm = !cli.xref_no_disassembly;
    let idx = build_xref_index_with_options(binary, include_disasm, cli.xref_pcode);
    let summary = idx.summary();
    let pcode_refs = summary.by_layer.get("pcode").copied().unwrap_or(0);

    // "Who references this address?" -- the first question anyone asks of an
    // index, and the one that used to need `--json` piped through a filter.
    if let Some(target) = cli.xref_to {
        return report_references_to(stdout, binary, &idx, target, cli.json);
    }

    if cli.json {
        let mut payload = json!({
            "summary": summary,
            "analysis": idx.analysis,
            "refs": idx.refs,
        });

        if let Some(fa) = cli.xref_function {
            match idx.function_summary_for(binary, fa, 0x100) {
                Some(fs) => {
                    payload["function"] =
                        serde_json::to_value(&fs).context("serialize function xref slice")?;
                }
                None => {
                    payload["function"] = serde_json::Value::Null;
                    payload["function_note"] = json!(
                        "no discovered function entry contains this VA for aggregation buckets"
                    );
                }
            }
        }

        let text = serde_json::to_string_pretty(&payload).context("serialize xrefs JSON")?;
        writeln!(stdout, "{text}").context("write xrefs JSON")?;
        return Ok(());
    }

    writeln!(
        stdout,
        "xref_index: total={} calls={} jumps={} data={} imports={} exports={} strings={} globals={}; relocations={} pcode={}",
        summary.total,
        summary.calls,
        summary.jumps,
        summary.data,
        summary.imports,
        summary.exports,
        summary.strings,
        summary.globals,
        summary.relocations,
        pcode_refs,
    )
    .context("write xref summary")?;

    if let Some(note) = &summary.relocation_note {
        writeln!(stdout, "note: {}", note).context("write xref note")?;
    }
    writeln!(
        stdout,
        "xref_analysis: {}",
        serde_json::to_string(&idx.analysis).context("serialize xref analysis coverage")?
    )
    .context("write xref analysis coverage")?;

    if let Some(fa) = cli.xref_function {
        match idx.function_summary_for(binary, fa, 0x100) {
            Some(fs) => print_function_slice_text(stdout, binary, &idx, fa, &fs)?,
            None => writeln!(
                stdout,
                "(no function bucket for --function 0x{:x}; discovery profile may omit this entry)",
                fa
            )
            .context("write function xref miss")?,
        }
    }

    writeln!(
        stdout,
        "hint: pass --json for full records (`refs`) and optional `function` slice"
    )
    .context("write xref hint")?;

    Ok(())
}

/// The per-function slice, spelled out.
///
/// This used to print counts -- `callers=0 strings=8` -- which answers
/// "how many" for a question that is always "which". Getting the answer meant
/// dumping `--json` and joining ids to records by hand.
fn print_function_slice_text(
    w: &mut dyn Write,
    binary: &LoadedBinary,
    idx: &fission_static::analysis::XrefIndex,
    entry: u64,
    fs: &FunctionXrefsSummary,
) -> Result<()> {
    writeln!(
        w,
        "function 0x{:x}  {}",
        entry,
        function_label(binary, entry)
    )
    .context("write function xref slice")?;
    let groups: [(&str, &Vec<u32>); 7] = [
        ("callers", &fs.callers),
        ("calls", &fs.calls_out),
        ("jumps", &fs.jumps_out),
        ("strings", &fs.strings),
        ("globals read", &fs.globals_read),
        ("globals written", &fs.globals_written),
        ("imports used", &fs.imports_used),
    ];
    for (title, ids) in groups {
        if ids.is_empty() {
            continue;
        }
        writeln!(w, "  {title} ({}):", ids.len()).context("write xref group")?;
        for id in ids {
            let Some(record) = idx.refs.get(*id as usize) else {
                continue;
            };
            writeln!(
                w,
                "    0x{:012x} -> {}",
                record.source.address,
                describe_target(binary, record)
            )
            .context("write xref row")?;
        }
    }
    Ok(())
}

/// A function's name, or its address when discovery never named it.
fn function_label(binary: &LoadedBinary, address: u64) -> String {
    match binary.function_at_exact(address) {
        Some(function) if !function.name.is_empty() => function.name.clone(),
        _ => format!("0x{address:x}"),
    }
}

/// What one record points at, in the most specific terms available.
fn describe_target(binary: &LoadedBinary, record: &fission_static::analysis::XrefRecord) -> String {
    // An import carries its own symbol; nothing the loader knows beats it.
    if let Some(symbol) = &record.target.symbol {
        return symbol.clone();
    }
    let Some(address) = record.target.address else {
        return "?".to_string();
    };
    if let Some(function) = binary.function_at_exact(address)
        && !function.name.is_empty()
    {
        return format!("{} (0x{address:x})", function.name);
    }
    // A loader-layer string record carries its text in the evidence note.
    if let Some(preview) = record
        .evidence
        .note
        .as_deref()
        .and_then(|note| note.split_once("preview="))
        .map(|(_, preview)| preview)
    {
        return format!("0x{address:x}  {preview}");
    }
    // A disassembly-layer read has no note, but the loader scanned the same
    // bytes and kept the text. Without this the strings group of a function
    // slice is a column of addresses -- the one group whose whole value is
    // being able to read it.
    if let Some(text) = binary.string_map.get(&address) {
        return format!("0x{address:x}  \"{}\"", text.escape_default());
    }
    format!("0x{address:x}")
}

/// Every reference that points at `target`.
///
/// The index already holds them; nothing could ask. An agent checking what
/// uses a string, a global or a function had to dump the whole index as JSON
/// and join records by hand.
fn report_references_to(
    w: &mut dyn Write,
    binary: &LoadedBinary,
    idx: &fission_static::analysis::XrefIndex,
    target: u64,
    json: bool,
) -> Result<()> {
    let hits: Vec<_> = idx
        .refs
        .iter()
        .filter(|record| record.target.address == Some(target))
        .collect();

    if json {
        let payload = json!({
            "target": format!("0x{target:x}"),
            "count": hits.len(),
            "analysis": idx.analysis,
            "refs": hits,
        });
        writeln!(
            w,
            "{}",
            serde_json::to_string_pretty(&payload).context("serialize xref --to JSON")?
        )
        .context("write xref --to JSON")?;
        return Ok(());
    }

    if hits.is_empty() {
        writeln!(
            w,
            "no indexed reference points at 0x{target:x}; xref_analysis reports which requested layers completed"
        )
        .context("write empty xref --to")?;
        writeln!(
            w,
            "xref_analysis: {}",
            serde_json::to_string(&idx.analysis).context("serialize xref analysis coverage")?
        )
        .context("write xref analysis coverage")?;
        return Ok(());
    }

    writeln!(w, "{} reference(s) to 0x{target:x}:", hits.len())
        .context("write xref --to header")?;
    writeln!(
        w,
        "xref_analysis: {}",
        serde_json::to_string(&idx.analysis).context("serialize xref analysis coverage")?
    )
    .context("write xref analysis coverage")?;
    writeln!(
        w,
        "{:>18}  {:<18}  {:<24}  {}",
        "From", "Kind", "In function", "Evidence"
    )
    .context("write xref --to columns")?;
    writeln!(w, "{:─<96}", "").context("write xref --to rule")?;

    for record in hits {
        let from = record.source.address;
        let in_function = match binary.function_at(from) {
            Some(function) if !function.name.is_empty() => function.name.clone(),
            Some(function) => format!("0x{:x}", function.address),
            None => "-".to_string(),
        };
        let evidence = record
            .evidence
            .note
            .clone()
            .unwrap_or_else(|| format!("{:?}", record.evidence.layer));
        writeln!(
            w,
            "  0x{from:012x}  {:<18}  {:<24}  {}",
            format!("{:?}", record.kind),
            in_function,
            evidence
        )
        .context("write xref --to row")?;
    }
    Ok(())
}
