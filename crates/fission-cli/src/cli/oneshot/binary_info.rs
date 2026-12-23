use fission_loader::detector;
use fission_loader::loader::containers::archive::{ArchiveMember, ArchiveMemberKind};
use fission_loader::loader::function_view::{
    canonical_export_forwarders, canonical_exports_sorted, canonical_imports_sorted,
    canonical_view_counts,
};
use fission_loader::loader::{FunctionInfo, LoadedBinary};
use fission_static::analysis::build_xref_index;
use serde_json::Value;
use std::io::{self, Write};

/// The `info --json` payload for a loaded binary (or one archive member).
pub(crate) fn binary_info_value(
    binary: &LoadedBinary,
    archive_member: Option<&ArchiveMember>,
    include_detections: bool,
    include_identity: bool,
    include_xrefs: bool,
) -> io::Result<Value> {
    binary_info_value_with_detection(
        binary,
        archive_member,
        include_detections,
        include_identity,
        include_xrefs,
        None,
    )
}

pub(super) fn binary_info_value_with_detection(
    binary: &LoadedBinary,
    archive_member: Option<&ArchiveMember>,
    include_detections: bool,
    include_identity: bool,
    include_xrefs: bool,
    cached_detection: Option<&detector::DetectionResult>,
) -> io::Result<Value> {
    let (arch_json, bits) = binary
        .architecture
        .as_ref()
        .map(|arch| {
            (
                match arch.processor.as_str() {
                    "AARCH64" => "arm64".to_string(),
                    "ARM" => "arm".to_string(),
                    "x86" if arch.bitness == 64 => "x86_64".to_string(),
                    "x86" => "x86".to_string(),
                    other => other.to_ascii_lowercase(),
                },
                arch.bitness,
            )
        })
        .unwrap_or_else(|| ("unknown".to_string(), if binary.is_64bit { 64 } else { 32 }));

    let counts = canonical_view_counts(binary);
    let mut payload = serde_json::json!({
        "path": binary.path,
        "format": binary.format,
        "arch": arch_json,
        "bits": bits,
        "entry": format!("0x{:x}", binary.entry_point),
        "image_base": format!("0x{:x}", binary.image_base),
        "sections": binary.sections.len(),
        "functions": counts.functions,
        "imports": counts.imports,
        "exports": counts.exports,
    });
    // Everything above describes this one member, not the archive.
    if let Some(member) = archive_member {
        payload["archive_member"] = serde_json::json!(member.name);
    }
    // `entry` stays a string under contract v1; this says it is not one.
    if binary.declared_entry_point().is_none() {
        payload["entry_declared"] = serde_json::json!(false);
    }
    // Present only when there is something to say, so a plain binary's
    // shape is unchanged: the packing fact when a packer was detected or
    // suspected, and the origin when these bytes were unpacked from the
    // file rather than read from it.
    if let Some(report) = binary
        .packing
        .as_ref()
        .filter(|r| r.verdict != fission_loader::loader::packers::PackingVerdict::NotPacked)
    {
        payload["packing"] = serde_json::to_value(report.as_ref()).map_err(|e| {
            io::Error::new(io::ErrorKind::Other, format!("packing JSON failed: {e}"))
        })?;
    }
    if let Some(origin) = &binary.unpacked_from {
        payload["unpacked_from"] = serde_json::to_value(origin.as_ref()).map_err(|e| {
            io::Error::new(io::ErrorKind::Other, format!("unpack JSON failed: {e}"))
        })?;
    }
    if include_detections {
        let owned;
        let dr = match cached_detection {
            Some(dr) => dr,
            None => {
                owned = detector::detect(binary);
                &owned
            }
        };
        let detections: Vec<Value> = dr
            .detections
            .iter()
            .map(|d| {
                serde_json::json!({
                    "detection_type": d.detection_type.to_string(),
                    "name": &d.name,
                    "version": &d.version,
                    "details": &d.details,
                    "confidence": d.confidence.to_string(),
                })
            })
            .collect();
        if let Value::Object(ref mut map) = payload {
            map.insert("detections".to_string(), Value::Array(detections));
        }
    }
    if include_identity {
        if let Some(ref rep) = binary.identity_report {
            let id_json = serde_json::to_value(rep.as_ref()).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::Other,
                    format!("identity JSON serialization failed: {e}"),
                )
            })?;
            if let Value::Object(ref mut map) = payload {
                map.insert("identity".to_string(), id_json);
            }
        }
    }
    if include_xrefs {
        let idx = build_xref_index(binary, true);
        let summary = idx.summary();
        if let Value::Object(ref mut map) = payload {
            map.insert(
                "xrefs".to_string(),
                serde_json::json!({ "summary": summary, "analysis": idx.analysis }),
            );
        }
    }
    Ok(payload)
}

pub(super) fn print_binary_info(
    binary: &LoadedBinary,
    universal: &[fission_loader::loader::macho::UniversalSlice],
    archive_member: Option<&ArchiveMember>,
    json: bool,
    include_detections: bool,
    include_identity: bool,
    include_xrefs: bool,
    cached_detection: Option<&detector::DetectionResult>,
) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    if json {
        let payload = binary_info_value_with_detection(
            binary,
            archive_member,
            include_detections,
            include_identity,
            include_xrefs,
            cached_detection,
        )?;
        writeln!(
            stdout,
            "{}",
            serde_json::to_string_pretty(&payload).map_err(|e| io::Error::new(
                io::ErrorKind::Other,
                format!("JSON serialization failed: {}", e)
            ))?
        )?;
    } else {
        let mut rows: Vec<(&str, String)> = vec![
            ("Path", binary.path.clone()),
            ("Format", binary.format.clone()),
        ];
        if let Some(member) = archive_member {
            rows.push(("Member", member.name.clone()));
        }

        let arch_display = binary
            .architecture
            .as_ref()
            .map(|arch| format!("{} {}-bit ({})", arch.processor, arch.bitness, arch.variant))
            .unwrap_or_else(|| "unknown".to_string());
        rows.push(("Arch", arch_display));

        // Which bytes everything below describes: the file, or the program
        // Fission unpacked from it.
        if let Some(origin) = &binary.unpacked_from {
            rows.push((
                "Image",
                format!(
                    "unpacked from {} {} ({} -> {} bytes)",
                    origin.packer, origin.method, origin.packed_size, origin.derived_size
                ),
            ));
        } else if let Some(report) = binary
            .packing
            .as_ref()
            .filter(|r| r.verdict != fission_loader::loader::packers::PackingVerdict::NotPacked)
        {
            let what = report.packer.as_ref().map_or_else(
                || "unknown packer".to_string(),
                |p| match &p.method {
                    Some(m) => format!("{} {m}", p.name),
                    None => p.name.clone(),
                },
            );
            rows.push((
                "Packed",
                format!("{:?}: {what} (packed bytes)", report.verdict),
            ));
        }

        // Which architectures the file carries, and which one everything
        // below is about. A universal binary silently analysed as whichever
        // slice the loader preferred is an operator reading the wrong
        // machine code with nothing on screen to say so.
        if !universal.is_empty() {
            let carried = universal
                .iter()
                .map(|slice| {
                    if binary.data.as_slice().len() == slice.size {
                        format!("{} *", slice.arch)
                    } else {
                        slice.arch.clone()
                    }
                })
                .collect::<Vec<_>>()
                .join(", ");
            rows.push(("Universal", format!("{carried}  (* = analysed)")));
        }

        // What every later command actually decodes and decompiles with.
        //
        // The tool has three answers to "what compiled this": `--detections`
        // says `GCC 15.2.0`, `--identity` says `MinGW`, and the pipeline picks
        // a Ghidra compiler spec by yet another route. Only the last one
        // changes any output, and it was the one nothing printed -- an
        // operator seeing a wrong calling convention had no way to check what
        // convention was chosen.
        let language_display = match (binary.sleigh_language_id(), binary.get_ghidra_compiler_id())
        {
            (Some(language), Some(compiler)) => format!("{language}  /  {compiler}"),
            (Some(language), None) => language.to_string(),
            (None, Some(compiler)) => format!("(no language)  /  {compiler}"),
            (None, None) => "unresolved".to_string(),
        };
        rows.push(("Language", language_display));
        rows.push((
            "Entry",
            binary
                .declared_entry_point()
                .map_or_else(|| "none".to_string(), |entry| format!("0x{entry:x}")),
        ));
        rows.push(("Image Base", format!("0x{:x}", binary.image_base)));

        let counts = canonical_view_counts(binary);
        rows.push(("Sections", binary.sections.len().to_string()));
        rows.push(("Functions", counts.functions.to_string()));
        rows.push(("IAT", binary.iat_symbols.len().to_string()));
        rows.push(("Imports", counts.imports.to_string()));
        rows.push(("Exports", counts.exports.to_string()));

        write_info_rows(&mut stdout, &rows)?;

        if include_detections {
            let owned;
            let dr = match cached_detection {
                Some(dr) => dr,
                None => {
                    owned = detector::detect(binary);
                    &owned
                }
            };
            writeln!(stdout)?;
            writeln!(
                stdout,
                "\x1b[1;36m──────────────────────────────────────────────────────────\x1b[0m"
            )?;
            writeln!(stdout, "\x1b[1;35mDetections\x1b[0m (rules + DiE)")?;
            if dr.detections.is_empty() {
                writeln!(stdout, "  (none)")?;
            } else {
                for d in &dr.detections {
                    writeln!(stdout, "  {}", d.display())?;
                    if let Some(ref details) = d.details {
                        writeln!(stdout, "    {}", truncate(details, 72))?;
                    }
                }
            }
        }

        if include_identity {
            if let Some(ref rep) = binary.identity_report {
                writeln!(stdout)?;
                writeln!(
                    stdout,
                    "\x1b[1;36m──────────────────────────────────────────────────────────\x1b[0m"
                )?;
                writeln!(
                    stdout,
                    "\x1b[1;35mIdentity\x1b[0m (loader provenance / hints)"
                )?;
                let s = &rep.summary;
                writeln!(
                    stdout,
                    "  packed_score={:.2} overlay={} high_entropy_exec_sections={} aggregate_confidence={}",
                    s.packed_score, s.has_overlay, s.high_entropy_executable_sections, s.confidence
                )?;
                if let Some(ref c) = s.likely_compiler {
                    writeln!(stdout, "  likely_compiler: {c}")?;
                }
                if let Some(ref l) = s.likely_language {
                    writeln!(stdout, "  likely_language: {l}")?;
                }
                if let Some(ref p) = s.likely_packer {
                    writeln!(stdout, "  likely_packer: {p}")?;
                }
                if let Some(ref r) = rep.resources {
                    writeln!(
                        stdout,
                        "  identity.resources: die_pe_json={} patterns={} win_api_txt={} fid_bf_count={:?}",
                        r.die_pe_json_present,
                        r.pattern_json_count.unwrap_or(0),
                        r.win_typeinfo_present,
                        r.fid_bf_count
                    )?;
                }
                if let Some(ref dc) = rep.die_compat {
                    writeln!(
                        stdout,
                        "  identity.die_compat: rules {}/{} supported, sigs matched {}",
                        dc.rules_supported, dc.rules_seen, dc.signatures_matched
                    )?;
                }
                if let Some(ref wc) = rep.winapi_catalog {
                    writeln!(
                        stdout,
                        "  identity.winapi_catalog: IAT symbols {} catalog hits {} misses {}",
                        wc.symbols_considered, wc.symbols_in_catalog, wc.symbols_not_in_catalog
                    )?;
                }
                writeln!(
                    stdout,
                    "  detections={} (see --identity --json for evidence)",
                    rep.detections.len()
                )?;
            }
        }

        if include_xrefs {
            let idx = build_xref_index(binary, true);
            let sum = idx.summary();
            writeln!(stdout)?;
            writeln!(
                stdout,
                "\x1b[1;36m──────────────────────────────────────────────────────────\x1b[0m"
            )?;
            writeln!(stdout, "\x1b[1;35mXrefs\x1b[0m (canonical index)")?;
            writeln!(
                stdout,
                "  total={} calls={} jumps={} data={} imports={} exports={} strings={} globals={} relocations={}",
                sum.total,
                sum.calls,
                sum.jumps,
                sum.data,
                sum.imports,
                sum.exports,
                sum.strings,
                sum.globals,
                sum.relocations
            )?;
            writeln!(
                stdout,
                "  xref_analysis: {}",
                serde_json::to_string(&idx.analysis).map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::Other,
                        format!("xref analysis coverage serialization failed: {e}"),
                    )
                })?
            )?;
            if let Some(ref note) = sum.relocation_note {
                writeln!(stdout, "  note: {}", note)?;
            }
        }
    }
    Ok(())
}

/// The `info` panel: a heading, then one field per line with the labels
/// padded to one column.
///
/// There is no drawn border. A border needs every value cut to a fixed number
/// of terminal columns, and that kept breaking: an emoji in the title or a
/// wide glyph in a path pushed the right edge out of line, and long paths
/// lost their head. Values are printed whole instead.
fn write_info_rows(out: &mut impl Write, rows: &[(&str, String)]) -> io::Result<()> {
    writeln!(out, "\x1b[1;35mBinary information\x1b[0m")?;
    let width = rows
        .iter()
        .map(|(label, _)| label.len() + 1)
        .max()
        .unwrap_or(0);
    for (label, value) in rows {
        let label = format!("{label}:");
        writeln!(out, "  {label:<width$}  {value}")?;
    }
    Ok(())
}

/// Fit `text` into exactly `width` terminal columns, keeping its tail.
///
/// The previous version indexed by *bytes* into a `&str`, so a path with any
/// multi-byte character long enough to need truncating panicked outright:
/// `start byte index 12 is not a char boundary`.
///
/// Columns rather than characters because the result goes into fixed-width
/// table cells (`sections`): a Hangul or CJK glyph occupies two columns.
fn fit(text: &str, width: usize) -> String {
    use unicode_width::UnicodeWidthChar;

    let char_width = |c: char| UnicodeWidthChar::width(c).unwrap_or(0);
    let total: usize = text.chars().map(char_width).sum();
    if total <= width {
        return format!("{text}{}", " ".repeat(width - total));
    }
    // Keep the tail -- the file name matters more than the directories above
    // it -- behind a leading ellipsis.
    let mut kept: Vec<char> = Vec::new();
    let mut used = 0usize;
    for c in text.chars().rev() {
        let w = char_width(c);
        if used + w > width.saturating_sub(3) {
            break;
        }
        used += w;
        kept.push(c);
    }
    kept.reverse();
    let tail: String = kept.into_iter().collect();
    format!("...{tail}{}", " ".repeat(width - 3 - used))
}

fn truncate(s: &str, max: usize) -> String {
    fit(s, max).trim_end().to_string()
}

pub(super) fn print_sections(binary: &LoadedBinary, json: bool) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    if json {
        let sections: Vec<serde_json::Value> = binary
            .sections
            .iter()
            .map(|s| {
                serde_json::json!({
                    "name": s.name,
                    "virtual_address": format!("0x{:x}", s.virtual_address),
                    "virtual_size": s.virtual_size,
                    "file_offset": format!("0x{:x}", s.file_offset),
                    "file_size": s.file_size,
                    "executable": s.is_executable,
                    "readable": s.is_readable,
                    "writable": s.is_writable,
                })
            })
            .collect();
        writeln!(
            stdout,
            "{}",
            serde_json::to_string_pretty(&sections).map_err(|e| io::Error::new(
                io::ErrorKind::Other,
                format!("JSON serialization failed: {}", e)
            ))?
        )?;
    } else {
        writeln!(stdout, "Sections ({}):", binary.sections.len())?;
        writeln!(
            stdout,
            "{:<20} {:>16} {:>10} {:>16} {:>10} {:>5}",
            "Name", "VirtAddr", "VirtSize", "FileOffset", "FileSize", "Flags"
        )?;
        writeln!(stdout, "{:─<83}", "")?;
        for sec in &binary.sections {
            let flags = format!(
                "{}{}{}",
                if sec.is_readable { "R" } else { "-" },
                if sec.is_writable { "W" } else { "-" },
                if sec.is_executable { "X" } else { "-" }
            );
            writeln!(
                stdout,
                "{:<20} {:>16} {:>10} {:>16} {:>10} {:>5}",
                truncate(&sec.name, 20),
                format!("0x{:x}", sec.virtual_address),
                sec.virtual_size,
                format!("0x{:x}", sec.file_offset),
                sec.file_size,
                flags
            )?;
        }
    }
    Ok(())
}

pub(super) fn print_imports(binary: &LoadedBinary, with_xrefs: bool, json: bool) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    let imports: Vec<&FunctionInfo> = canonical_imports_sorted(binary);
    let users = if with_xrefs {
        import_users(binary, &imports)
    } else {
        std::collections::HashMap::new()
    };

    if json {
        let funcs: Vec<serde_json::Value> = imports
            .iter()
            .map(|f| {
                serde_json::json!({
                    "address": format!("0x{:x}", f.address),
                    "name": f.display_name(),
                    "origin": f.origin,
                    "kind": f.kind,
                    "source_section": f.source_section,
                    "external_library": f.external_library,
                    "is_thunk_like": f.is_thunk_like,
                    "thunk_target": f.thunk_target.map(|target| format!("0x{target:x}")),
                    "used_by": users.get(&f.address).map(|callers| {
                        callers
                            .iter()
                            .map(|addr| serde_json::json!({
                                "address": format!("0x{addr:x}"),
                                "name": function_label(binary, *addr),
                            }))
                            .collect::<Vec<_>>()
                    }),
                })
            })
            .collect();
        writeln!(
            stdout,
            "{}",
            serde_json::to_string_pretty(&funcs).map_err(|e| io::Error::new(
                io::ErrorKind::Other,
                format!("JSON serialization failed: {}", e)
            ))?
        )?;
    } else if with_xrefs {
        writeln!(stdout, "Imported Functions ({}):", imports.len())?;
        writeln!(stdout, "{:>18}  {:<46}  Used by", "Address", "Name")?;
        writeln!(stdout, "{:─<100}", "")?;
        for func in imports {
            let callers = users
                .get(&func.address)
                .map(|callers| {
                    let shown = callers
                        .iter()
                        .take(2)
                        .map(|addr| function_label(binary, *addr))
                        .collect::<Vec<_>>()
                        .join(" ");
                    if callers.len() > 2 {
                        format!("{shown} +{}", callers.len() - 2)
                    } else {
                        shown
                    }
                })
                .unwrap_or_default();
            writeln!(
                stdout,
                "  0x{:012x}  {:<46}  {}",
                func.address,
                func.display_name(),
                callers
            )?;
        }
    } else {
        writeln!(stdout, "Imported Functions ({}):", imports.len())?;
        writeln!(stdout, "{:>18}  Name", "Address")?;
        writeln!(stdout, "{:─<60}", "")?;
        for func in imports {
            writeln!(stdout, "  0x{:012x}  {}", func.address, func.display_name())?;
        }
    }
    Ok(())
}

pub(super) fn print_exports(binary: &LoadedBinary, json: bool) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    let exports: Vec<&FunctionInfo> = canonical_exports_sorted(binary);
    // Exports implemented in another module (PE forwarders): exported names
    // all the same, so they are listed, after the code exports.
    let forwarders = canonical_export_forwarders(binary);

    if json {
        let funcs: Vec<serde_json::Value> = exports
            .iter()
            .map(|f| {
                serde_json::json!({
                    "address": format!("0x{:x}", f.address),
                    "name": f.display_name(),
                    "size": f.size,
                    "origin": f.origin,
                    "kind": f.kind,
                    "source_section": f.source_section,
                    "external_library": f.external_library,
                    "is_thunk_like": f.is_thunk_like,
                    "thunk_target": f.thunk_target.map(|target| format!("0x{target:x}")),
                })
            })
            .chain(forwarders.iter().map(|forwarder| {
                serde_json::json!({
                    "address": format!("0x{:x}", forwarder.address),
                    "name": forwarder.name,
                    "size": 0,
                    "origin": "pe-export-table",
                    "kind": "export_forwarder",
                    "source_section": null,
                    "external_library": forwarder.target.split_once('.').map(|(module, _)| module),
                    "forwarded_to": forwarder.target,
                    "is_thunk_like": false,
                    "thunk_target": null,
                })
            }))
            .collect();
        writeln!(
            stdout,
            "{}",
            serde_json::to_string_pretty(&funcs).map_err(|e| io::Error::new(
                io::ErrorKind::Other,
                format!("JSON serialization failed: {}", e)
            ))?
        )?;
    } else {
        writeln!(stdout, "Exported Functions ({}):", exports.len())?;
        writeln!(stdout, "{:>18}  {:>8}  Name", "Address", "Size")?;
        writeln!(stdout, "{:─<60}", "")?;
        for func in exports {
            writeln!(
                stdout,
                "  0x{:012x}  {:>6}  {}",
                func.address,
                func.size,
                func.display_name()
            )?;
        }
        if !forwarders.is_empty() {
            writeln!(stdout)?;
            writeln!(stdout, "Forwarded Exports ({}):", forwarders.len())?;
            for forwarder in &forwarders {
                writeln!(stdout, "  {} -> {}", forwarder.name, forwarder.target)?;
            }
        }
    }
    Ok(())
}

/// Which functions call each import.
///
/// The import list says what a binary is able to do -- `VirtualProtect`,
/// `Sleep`, a crypto entry point -- and the next question is always which of
/// its functions does it. The xref index has the calls and records the import
/// slot as a reference to itself, so nothing joined the two.
///
/// A call can reach the slot directly or through a thunk that jumps via it,
/// and the loader already recognises those and records the slot in
/// `thunk_target`, so both are followed. On the binaries measured the thunk
/// hop adds nothing -- every import whose thunk is recognised turns out to be
/// called directly too -- but the hop costs one lookup and the shape it covers
/// is real, so it stays.
///
/// Counting *every* reference instead is much worse: it picks up the thunk's
/// own jump, which has no enclosing function, and the address then lands on
/// whatever the range scan says covers it -- `__p__environ` claimed to use
/// nearly every import in the binary. So a user is a call, from a function
/// that could be named.
///
/// Eight imports of 39 get a caller on the fixture binary, nine of 36 on the
/// corpus ones. The rest are reached only from code the discovery pass never
/// made a function of, and saying nothing is the honest answer there.
fn import_users(
    binary: &LoadedBinary,
    imports: &[&FunctionInfo],
) -> std::collections::HashMap<u64, Vec<u64>> {
    use fission_static::analysis::build_xref_index;
    use fission_static::analysis::xref_index::{XrefKind, XrefSourceCategory};

    let slots: std::collections::HashSet<u64> = imports.iter().map(|f| f.address).collect();
    // Thunk entry -> the import slot it jumps through.
    let thunks: std::collections::HashMap<u64, u64> = binary
        .functions
        .iter()
        .filter_map(|f| {
            f.thunk_target
                .filter(|target| slots.contains(target))
                .map(|target| (f.address, target))
        })
        .collect();

    let mut users: std::collections::HashMap<u64, Vec<u64>> = std::collections::HashMap::new();
    let index = build_xref_index(binary, true);
    for record in &index.refs {
        if record.kind != XrefKind::Call {
            continue;
        }
        let Some(target) = record.target.address else {
            continue;
        };
        let slot = if slots.contains(&target) {
            target
        } else if let Some(&slot) = thunks.get(&target) {
            slot
        } else {
            continue;
        };
        // Without an enclosing function there is no caller to name, and
        // guessing from the instruction address misattributes it.
        let XrefSourceCategory::Instruction {
            enclosing_function: Some(user),
        } = record.source.category
        else {
            continue;
        };
        let entry = users.entry(slot).or_default();
        if !entry.contains(&user) {
            entry.push(user);
        }
    }
    for callers in users.values_mut() {
        callers.sort_unstable();
    }
    users
}

/// A function's name, or its address when discovery never named it.
fn function_label(binary: &LoadedBinary, address: u64) -> String {
    match binary.function_at(address) {
        Some(function) if !function.name.is_empty() => function.name.clone(),
        _ => format!("0x{address:x}"),
    }
}

#[cfg(test)]
mod fit_tests {
    use super::fit;

    /// Table cells are fixed-width, so a fitted field must occupy exactly its columns.
    #[test]
    fn a_wide_glyph_costs_two_columns() {
        // Hangul renders double-width; counting characters left a cell a
        // column short for each one.
        assert_eq!(fit("가나", 6), "가나  ");
        assert_eq!(fit("ab", 6), "ab    ");
    }

    /// Byte indexing panicked here: `start byte index 12 is not a char
    /// boundary`. `fission_cli info` crashed on its own `Path:` line for any
    /// non-ASCII path long enough to need truncating, back when it truncated.
    #[test]
    fn truncating_a_multi_byte_string_keeps_its_tail_and_does_not_panic() {
        let path = format!("/tmp/{}/x.exe", "가".repeat(13));
        let fitted = fit(&path, 20);
        assert!(fitted.starts_with("..."), "{fitted}");
        assert!(fitted.trim_end().ends_with("/x.exe"), "{fitted}");
        let width: usize = fitted
            .chars()
            .map(|c| unicode_width::UnicodeWidthChar::width(c).unwrap_or(0))
            .sum();
        assert_eq!(width, 20, "{fitted}");
    }
}

#[cfg(test)]
mod info_rows_tests {
    use super::write_info_rows;

    fn render(rows: &[(&str, String)]) -> String {
        let mut out = Vec::new();
        write_info_rows(&mut out, rows).unwrap();
        String::from_utf8(out).unwrap()
    }

    /// The panel used to be a drawn box. Its title carried an emoji and every
    /// value was cut to 46 columns, so the right border came out ragged and
    /// long paths lost their head. Now no line has a border and values are
    /// printed whole.
    #[test]
    fn values_print_whole_with_no_border() {
        let path = format!("/tmp/{}/x.exe", "가".repeat(30));
        let text = render(&[
            ("Path", path.clone()),
            ("Image Base", "0x140000000".to_string()),
        ]);
        assert!(!text.contains('║') && !text.contains('╔'), "{text}");
        assert!(!text.contains("..."), "{text}");
        assert!(text.contains(&path), "{text}");
    }

    /// Every value starts in the same column, whatever its label.
    #[test]
    fn values_start_in_one_column() {
        let text = render(&[
            ("Path", "/bin/ls".to_string()),
            ("Image Base", "0x0".to_string()),
            ("IAT", "3".to_string()),
        ]);
        let starts: Vec<usize> = text
            .lines()
            .skip(1)
            .map(|line| {
                let after_label = line.find(':').unwrap() + 1;
                after_label + line[after_label..].find(|c: char| c != ' ').unwrap()
            })
            .collect();
        assert_eq!(starts, vec![starts[0]; 3], "{text}");
        assert_eq!(text.lines().nth(1), Some("  Path:        /bin/ls"));
    }
}

/// `info` on an `ar` archive: what it holds, since no single member is the
/// program. Each member is listed with what it is, so a caller can pick one
/// for `--member` without extracting the archive first.
pub(super) fn print_archive_info(
    path: &std::path::Path,
    container: &str,
    members: &[ArchiveMember],
    universal: &[fission_loader::loader::macho::UniversalSlice],
    archive_size: usize,
    json: bool,
) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    let listed: Vec<&ArchiveMember> = members
        .iter()
        .filter(|member| {
            !matches!(
                member.kind,
                ArchiveMemberKind::SymbolIndex | ArchiveMemberKind::LongNames
            )
        })
        .collect();
    let count = |label: &str| listed.iter().filter(|m| m.kind.label() == label).count();
    let has_symbol_index = members
        .iter()
        .any(|member| member.kind == ArchiveMemberKind::SymbolIndex);
    if json {
        let entries: Vec<Value> = listed
            .iter()
            .map(|member| {
                let mut entry = serde_json::json!({
                    "name": member.name,
                    "offset": format!("0x{:x}", member.offset),
                    "size": member.size,
                    "kind": member.kind.label(),
                });
                match &member.kind {
                    ArchiveMemberKind::Object(format) => {
                        entry["format"] = serde_json::json!(format)
                    }
                    ArchiveMemberKind::ShortImport { symbol, dll } => {
                        entry["import"] = serde_json::json!({ "symbol": symbol, "dll": dll });
                    }
                    ArchiveMemberKind::Other(what) => entry["detail"] = serde_json::json!(what),
                    ArchiveMemberKind::SymbolIndex | ArchiveMemberKind::LongNames => {}
                }
                entry
            })
            .collect();
        let mut payload = serde_json::json!({
            "path": path.display().to_string(),
            "format": container,
            "size": archive_size,
            "symbol_index": has_symbol_index,
            "member_counts": {
                "object": count("object"),
                "short_import": count("short_import"),
                "other": count("other"),
            },
            "members": entries,
        });
        if !universal.is_empty() {
            payload["universal"] = serde_json::json!(
                universal
                    .iter()
                    .map(|slice| slice.arch.as_str())
                    .collect::<Vec<_>>()
            );
        }
        return writeln!(
            stdout,
            "{}",
            serde_json::to_string_pretty(&payload).map_err(|e| io::Error::new(
                io::ErrorKind::Other,
                format!("JSON serialization failed: {}", e)
            ))?
        );
    }
    writeln!(stdout, "Path:     {}", path.display())?;
    writeln!(stdout, "Format:   {container} ({archive_size} bytes)")?;
    if !universal.is_empty() {
        let carried: Vec<&str> = universal.iter().map(|slice| slice.arch.as_str()).collect();
        writeln!(stdout, "Universal: {}", carried.join(", "))?;
    }
    writeln!(
        stdout,
        "Members:  {} object, {} short import, {} other{}",
        count("object"),
        count("short_import"),
        count("other"),
        if has_symbol_index {
            " (plus a symbol index)"
        } else {
            ""
        }
    )?;
    writeln!(stdout, "Pick one with --member <NAME>.")?;
    writeln!(stdout)?;
    for member in &listed {
        let what = match &member.kind {
            ArchiveMemberKind::Object(format) => format.clone(),
            ArchiveMemberKind::ShortImport { symbol, dll } => format!("import {symbol} from {dll}"),
            ArchiveMemberKind::Other(what) => what.clone(),
            ArchiveMemberKind::SymbolIndex | ArchiveMemberKind::LongNames => continue,
        };
        writeln!(stdout, "  {:>10}  {:<40}  {what}", member.size, member.name)?;
    }
    Ok(())
}
