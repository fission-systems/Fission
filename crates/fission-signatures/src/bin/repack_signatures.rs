//! Re-pack embedded signature tables (ADR 0022). Pure Rust; no Python.
//!
//! ```text
//! repack_signatures zstd <in.fpk> <out.fpk> [--block BYTES]
//!     Same records, zstd row blocks. Refuses a table whose records are not
//!     already in first-field order: re-sorting would change what lookups see.
//!
//! repack_signatures go-merge <golang-dir> <out-dir> [--block BYTES]
//!     Merges every go1.<minor>.0.{fn,ty}.fpk into go.fn.fpk / go.ty.fpk:
//!     one record per key and run of consecutive versions with identical
//!     fields, `<key>|<from>-<to>|<fields>`, plus a `\0versions|<minors>`
//!     record. Every old record is looked up in the merged table before
//!     anything is written; any difference aborts.
//!
//! repack_signatures pack-text <input> <out.fpk> --kind pipe-text|json-lines
//!     Packs a line-oriented text file: zlib, 64 KiB blocks, records sorted by
//!     their key. Blank lines and lines starting with `#` are dropped.
//!
//! repack_signatures ordinals-extract <ord-dir> [--output <out.json>] [-v]
//!     Merges RetDec's per-DLL `.ord` tables (`support/ordinals/{x86,arm}`)
//!     into one `{dll: {ordinal: name}}` JSON: sorted keys, compact, ASCII.
//!     Writes to stdout (with a newline) when `--output` is absent or `-`.
//!
//! repack_signatures pack-ordinals <out.fpk> <first.json> [<next.json>...]
//!     Packs ordinal JSONs into the shipped `ordinals.fpk` (zstd row blocks of
//!     262144 bytes, one record per DLL). The inputs are merged in the order
//!     given and the first one to define an ordinal wins; the shipped file is
//!     `x86_ordinals.json` then `arm_ordinals.json`.
//!
//! repack_signatures pack-exports <symbols-dir> <out.fpk>
//!     Packs Ghidra's `symbols/*/*.exports` (`win16`, `win32`, `win64`) into the
//!     shipped `ghidra_exports.fpk`: one `<dll>|<ordinal>:<name>,...` record per
//!     DLL, zstd row blocks of 65536 bytes.
//!
//! repack_signatures pack-golang <snapshot-dir> <out-dir>
//!     Packs every `go1.*.json` Go API snapshot (Ghidra's go-api-parser output)
//!     into `<out-dir>/go1.X.0.{fn,ty}.fpk`: pipe-text, zlib, 64 KiB blocks,
//!     keyed `<tag>\x1f<symbol>`. `go-merge` turns those into the shipped
//!     `go.fn.fpk` / `go.ty.fpk`.
//!
//! repack_signatures enum-groups --metadata <enums.json> [--constants <flat.json>] [--output <out.json>]
//!     Builds `win32/enum_groups.json` from win32metadata's
//!     `generation/WinSDK/enums.json` (pin `d31cac66...`); `--constants` is the
//!     flat `{name: value}` table `autoPopulate` groups draw from. Runs the
//!     self-test first and writes nothing if it fails.
//!
//! repack_signatures gdt-enums <archive.gdt> [--output <flat.json>] [--groups-output <groups.json>] [--self-test]
//!     Extracts the enum constants of a Ghidra `.gdt` archive: `--output` is the
//!     flat `{name: value}` table (what `enum-groups --constants` reads),
//!     `--groups-output` is `{group: [{name, value}]}`. Either output (or
//!     `--self-test`) first checks nine documented Windows constants and exits
//!     1, writing nothing, on any mismatch.
//!
//! repack_signatures gdt-structs <archive.gdt> [--output <structures.json>]
//!     Extracts the struct layouts of a Ghidra `.gdt` archive as `structures.json`
//!     records (`--output -` or none is stdout). One archive has one pointer
//!     width, so each record repeats it in `size_32` and `size_64`.
//!
//! repack_signatures gdt-signatures <archive.gdt> [--output <out.txt>] [--fallback-only]
//!     Extracts function signatures from a Ghidra `.gdt` archive as
//!     `name|return_type|param:type,...` text, one sorted record per line
//!     (`--output -` or none is stdout). The scan is heuristic and runs as the
//!     retired extractor did; `--fallback-only` skips the B-tree pass and lists
//!     bare `name|int|void` identifiers. `pack-text --kind pipe-text` then makes a
//!     `*_signatures.fpk`. WARNING: the shipped `generic_clib`, `generic_clib_64`,
//!     `mac_osx` and `win_api` signature packs do NOT come from this scan (a
//!     later, untracked extractor made them; see #2631), so do not regenerate
//!     them with it until the owner decides. (The old `--verbose` flag is dropped.)
//!
//! repack_signatures phnt-structs <include-dir> <base_types.json> [--output <out.json>]
//!     Computes struct layouts for 32- and 64-bit pointers from System
//!     Informer's phnt headers (`<include-dir>/*.h`; the pinned set is tag
//!     `v3.2.25011.2103`) and writes `structures.json` records (`--output -` or
//!     none is stdout; a file gets no trailing newline, as before). It applies
//!     MSVC natural alignment itself and skips any struct it cannot resolve with
//!     confidence. `base_types.json` seeds and overrides the primitive sizes.
//!     (The old `--verbose` flag is dropped.)
//!
//! repack_signatures merge-struct-widths <32-bit.json> <64-bit.json> [--output <out.json>]
//!     Merges a 32-bit and a 64-bit `gdt-structs` extraction into one dual-width
//!     file, keeping the structs and fields both describe (for example
//!     `generic_clib` + `generic_clib_64`, or `windows_vs12_32` + `windows_vs12_64`).
//!
//! repack_signatures pack-structures <corpus-dir> <out-dir> [--allow-missing-base]
//!     Merges the six struct corpus files under `<corpus-dir>`
//!     (`win32/structures.json` and `rust/rust_structures.json` overwrite;
//!     `win32/phnt_structures.json`, `win32/windows_vs12_structures.json`,
//!     `generic/generic_clib_structures.json` and
//!     `mac_10.9/mac_osx_structures.json` are additive; an absent additive or
//!     overwrite file is skipped, but a missing `win32/structures.json` is an
//!     error unless `--allow-missing-base`: that base exists only inside the
//!     shipped `structures.fpk`, and a pack without it has about 70% fewer
//!     structs) and writes `<out-dir>/structures.fpk` (name -> struct) and
//!     `<out-dir>/structures.bysize.fpk` (`<width>:<size>` -> names).
//!
//! repack_signatures wdk-extract <wdk-dir> [--skip-names <file>...] --output <out.txt>
//!     Extracts WDK prototypes from angr's `procedures/definitions/wdk/*.json`
//!     into `name|return_type|param:type,...` text (`--output -` is stdout).
//!     A skip file is an `FPK1` pack or a text file; its names are left out.
//!     `pack-text --kind pipe-text` then makes `wdk_signatures.fpk`.
//! ```

use fission_signatures::fpk::{self, FpkReader};
use fission_signatures::regen::gdt::{
    buffer_file::BufferFile, enums as gdt_enums, signatures as gdt_signatures, structs,
};
use fission_signatures::regen::{enum_groups, exports, golang, ordinals, phnt, text_pack, wdk};
use fission_signatures::regen::{struct_layout, struct_merge, structures};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const VERSIONS_KEY: &str = "\u{0}versions";

fn die(message: impl std::fmt::Display) -> ! {
    eprintln!("repack_signatures: {message}");
    std::process::exit(1);
}

fn key_of(line: &str) -> &str {
    line.split('|').next().unwrap_or(line)
}

fn block_arg(args: &[String], default: usize) -> usize {
    match args.iter().position(|a| a == "--block") {
        Some(i) => args
            .get(i + 1)
            .and_then(|v| v.parse().ok())
            .unwrap_or_else(|| die("--block needs a byte count")),
        None => default,
    }
}

fn open(path: &Path) -> FpkReader {
    FpkReader::open(path).unwrap_or_else(|e| die(format!("{}: {e}", path.display())))
}

fn repack_zstd(input: &Path, output: &Path, block: usize) {
    let reader = open(input);
    let records = reader
        .read_all()
        .unwrap_or_else(|e| die(format!("{}: {e}", input.display())));
    if let Some(pair) = records.windows(2).find(|w| key_of(&w[0]) > key_of(&w[1])) {
        die(format!(
            "{}: records are not in first-field order ({:?} before {:?}); not re-sorting",
            input.display(),
            key_of(&pair[0]),
            key_of(&pair[1])
        ));
    }
    let image = fpk::pack_with(&records, reader.kind(), fpk::CODEC_ZSTD_ROW, 0, block);
    let back = FpkReader::from_bytes(image.clone())
        .and_then(|r| r.read_all())
        .unwrap_or_else(|e| die(format!("re-read: {e}")));
    if back != records {
        die("re-packed table does not read back identically");
    }
    std::fs::write(output, &image).unwrap_or_else(|e| die(format!("{}: {e}", output.display())));
    println!(
        "{}: {} -> {} bytes, {} records",
        input.display(),
        std::fs::metadata(input).map(|m| m.len()).unwrap_or(0),
        image.len(),
        records.len()
    );
}

fn pack_text_file(input: &Path, output: &Path, kind: &str) {
    let kind = match kind {
        "pipe-text" => text_pack::KIND_PIPE_TEXT,
        "json-lines" => text_pack::KIND_JSON_LINES,
        other => die(format!(
            "unknown --kind {other:?}; use pipe-text or json-lines"
        )),
    };
    let text =
        std::fs::read_to_string(input).unwrap_or_else(|e| die(format!("{}: {e}", input.display())));
    if kind == text_pack::KIND_JSON_LINES {
        for (n, record) in text_pack::records_from_text(&text).iter().enumerate() {
            if serde_json::from_str::<serde_json::Value>(record).is_err() {
                die(format!(
                    "{}: record {} is not valid JSON",
                    input.display(),
                    n + 1
                ));
            }
        }
    }
    let image = text_pack::pack_text(&text, kind);
    let reader = FpkReader::from_bytes(image.clone())
        .unwrap_or_else(|e| die(format!("packed image does not re-open: {e}")));
    std::fs::write(output, &image).unwrap_or_else(|e| die(format!("{}: {e}", output.display())));
    println!(
        "{}: {} records, {} blocks, {} bytes",
        output.display(),
        reader.record_count(),
        reader.block_count(),
        image.len()
    );
}

fn ordinals_extract(dir: &Path, output: Option<&Path>, verbose: bool) {
    let (tables, n_files, n_entries) =
        ordinals::extract_dir(dir).unwrap_or_else(|e| die(format!("{}: {e}", dir.display())));
    if verbose {
        eprintln!("[+] {n_files} DLLs, {n_entries} ordinal entries");
    }
    let json = ordinals::tables_to_json(&tables);
    match output {
        None => println!("{json}"),
        Some(path) => {
            std::fs::write(path, json).unwrap_or_else(|e| die(format!("{}: {e}", path.display())));
            eprintln!(
                "Wrote {n_files} DLLs / {n_entries} entries -> {}",
                path.display()
            );
        }
    }
}

fn pack_ordinals(output: &Path, inputs: &[String]) {
    let sources: Vec<ordinals::Tables> = inputs
        .iter()
        .map(|path| {
            let text =
                std::fs::read_to_string(path).unwrap_or_else(|e| die(format!("{path}: {e}")));
            ordinals::tables_from_json(&text).unwrap_or_else(|e| die(format!("{path}: {e}")))
        })
        .collect();
    let merged = ordinals::merge_sources(&sources);
    let image = ordinals::pack(&merged);
    let reader = FpkReader::from_bytes(image.clone())
        .unwrap_or_else(|e| die(format!("packed image does not re-open: {e}")));
    std::fs::write(output, &image).unwrap_or_else(|e| die(format!("{}: {e}", output.display())));
    println!(
        "{}: {} DLLs, {} blocks, {} bytes",
        output.display(),
        reader.record_count(),
        reader.block_count(),
        image.len()
    );
}

fn pack_exports(dir: &Path, output: &Path) {
    let files = exports::read_dir(dir).unwrap_or_else(|e| die(format!("{}: {e}", dir.display())));
    let (image, table, warnings) = exports::pack_files(&files);
    for warning in &warnings {
        eprintln!("[!] {warning}");
    }
    eprintln!(
        "[+] {} files, {} DLLs, {} exports",
        files.len(),
        table.dll_count(),
        table.export_count()
    );
    let reader = FpkReader::from_bytes(image.clone())
        .unwrap_or_else(|e| die(format!("packed image does not re-open: {e}")));
    std::fs::write(output, &image).unwrap_or_else(|e| die(format!("{}: {e}", output.display())));
    println!(
        "{}: {} DLLs, {} blocks, {} bytes",
        output.display(),
        reader.record_count(),
        reader.block_count(),
        image.len()
    );
}

fn pack_golang(dir: &Path, out: &Path) {
    let done = golang::pack_dir(dir, out).unwrap_or_else(|e| die(e));
    if done.is_empty() {
        die(format!("no go1.*.json in {}", dir.display()));
    }
    for p in &done {
        eprintln!("[+] {}: {} funcs, {} types", p.stem, p.funcs, p.types);
    }
    println!("{}: {} snapshots packed", out.display(), done.len());
}

fn wdk_extract(dir: &Path, skip_files: &[String], output: &str) {
    let skip = wdk::load_skip_names(skip_files).unwrap_or_else(|e| die(e));
    let out = wdk::render_dir(dir, &skip).unwrap_or_else(|e| die(e));
    if output == "-" {
        println!("{}", out.text);
    } else {
        std::fs::write(output, &out.text).unwrap_or_else(|e| die(format!("{output}: {e}")));
        eprintln!(
            "Wrote {} new signatures across {} libraries -> {output}",
            out.total, out.libraries
        );
    }
}

fn enum_groups_cmd(metadata: &Path, constants: Option<&Path>, output: Option<&Path>) {
    let read = |p: &Path| {
        std::fs::read_to_string(p).unwrap_or_else(|e| die(format!("{}: {e}", p.display())))
    };
    let metadata: serde_json::Value = serde_json::from_str(&read(metadata))
        .unwrap_or_else(|e| die(format!("{}: {e}", metadata.display())));
    let constants = constants
        .map(|p| enum_groups::parse_constants(&read(p)).unwrap_or_else(|e| die(e)))
        .unwrap_or_default();
    let table = enum_groups::build(&metadata, &constants).unwrap_or_else(|e| die(e));
    let (groups, flagged, members, methods) = table.summary();
    eprintln!(
        "[+] {groups} groups ({flagged} flag sets), {members} members, \
         {methods} methods with parameter mappings"
    );
    let (failures, lines) = enum_groups::self_test(&table);
    for line in lines {
        eprintln!("{line}");
    }
    if failures > 0 {
        eprintln!("[!] {failures} checks failed");
        std::process::exit(1);
    }
    if let Some(output) = output {
        let text = table.render().unwrap_or_else(|e| die(e));
        std::fs::write(output, text).unwrap_or_else(|e| die(format!("{}: {e}", output.display())));
        eprintln!("[+] Wrote {}", output.display());
    }
}

fn pack_structures_cmd(corpus: &Path, out: &Path, allow_missing_base: bool) {
    std::fs::create_dir_all(out).unwrap_or_else(|e| die(format!("{}: {e}", out.display())));
    let (merged, reports) = structures::load(corpus, allow_missing_base).unwrap_or_else(|e| die(e));
    for report in &reports {
        println!("{}", report.line());
    }
    let (names, sizes) = structures::pack_merged(&merged).unwrap_or_else(|e| die(e));
    let write = |file: &str, image: &[u8]| {
        let path = out.join(file);
        std::fs::write(&path, image).unwrap_or_else(|e| die(format!("{}: {e}", path.display())));
        let reader = FpkReader::from_bytes(image.to_vec())
            .unwrap_or_else(|e| die(format!("{file}: packed image does not re-open: {e}")));
        println!(
            "{file}: {} records, {} blocks, {} bytes",
            reader.record_count(),
            reader.block_count(),
            image.len()
        );
    };
    write("structures.fpk", &names);
    write("structures.bysize.fpk", &sizes);
}

fn gdt_structs_cmd(gdt: &Path, output: Option<&Path>) {
    let archive = std::fs::read(gdt).unwrap_or_else(|e| die(format!("{}: {e}", gdt.display())));
    let bf =
        BufferFile::from_gdt(&archive).unwrap_or_else(|e| die(format!("{}: {e}", gdt.display())));
    let layouts = structs::extract(&bf);
    let text = struct_layout::render(&layouts);
    match output {
        None => println!("{text}"),
        Some(path) if path == Path::new("-") => println!("{text}"),
        Some(path) => {
            std::fs::write(path, text + "\n")
                .unwrap_or_else(|e| die(format!("{}: {e}", path.display())));
            eprintln!("Wrote {} structs -> {}", layouts.len(), path.display());
        }
    }
}

fn phnt_structs_cmd(include_dir: &Path, base_types: &Path, output: Option<&Path>) {
    if !include_dir.is_dir() {
        eprintln!(
            "warning: {} is not a directory; no headers",
            include_dir.display()
        );
    }
    let layouts = phnt::extract(include_dir, base_types).unwrap_or_else(|e| die(e.to_string()));
    let text = struct_layout::render(&layouts);
    match output {
        None => println!("{text}"),
        Some(path) if path == Path::new("-") => println!("{text}"),
        Some(path) => {
            std::fs::write(path, text).unwrap_or_else(|e| die(format!("{}: {e}", path.display())));
            eprintln!("Wrote {} structs -> {}", layouts.len(), path.display());
        }
    }
}

fn gdt_signatures_cmd(gdt: &Path, output: Option<&Path>, fallback_only: bool) {
    let archive = std::fs::read(gdt).unwrap_or_else(|e| die(format!("{}: {e}", gdt.display())));
    let bf =
        BufferFile::from_gdt(&archive).unwrap_or_else(|e| die(format!("{}: {e}", gdt.display())));
    let sigs = if fallback_only {
        gdt_signatures::fallback_string_scan(&bf)
    } else {
        gdt_signatures::extract(&bf)
    };
    let text: String = sigs.iter().map(|line| format!("{line}\n")).collect();
    match output {
        None => print!("{text}"),
        Some(path) if path == Path::new("-") => print!("{text}"),
        Some(path) => {
            std::fs::write(path, text).unwrap_or_else(|e| die(format!("{}: {e}", path.display())));
            eprintln!("Wrote {} signatures -> {}", sigs.len(), path.display());
        }
    }
}

fn merge_struct_widths_cmd(json_32: &Path, json_64: &Path, output: Option<&Path>) {
    let load = |path: &Path| {
        let text = std::fs::read_to_string(path)
            .unwrap_or_else(|e| die(format!("{}: {e}", path.display())));
        struct_layout::parse(&text).unwrap_or_else(|e| die(format!("{}: {e}", path.display())))
    };
    let (a32, a64) = (load(json_32), load(json_64));
    let (merged, skipped) = struct_merge::merge_counted(&a32, &a64);
    if skipped > 0 {
        eprintln!("[+] skipped {skipped} structs with mismatched field sets between widths");
    }
    let text = struct_layout::render(&merged);
    match output {
        None => println!("{text}"),
        Some(path) if path == Path::new("-") => println!("{text}"),
        Some(path) => {
            std::fs::write(path, text).unwrap_or_else(|e| die(format!("{}: {e}", path.display())));
            eprintln!(
                "Wrote {} dual-width structs -> {}",
                merged.len(),
                path.display()
            );
        }
    }
}

fn gdt_enums_cmd(gdt: &Path, output: Option<&Path>, groups_output: Option<&Path>, check: bool) {
    let archive = std::fs::read(gdt).unwrap_or_else(|e| die(format!("{}: {e}", gdt.display())));
    let bf =
        BufferFile::from_gdt(&archive).unwrap_or_else(|e| die(format!("{}: {e}", gdt.display())));
    let groups = gdt_enums::extract_enums(&bf);
    let flat = groups.flatten();
    eprintln!(
        "[+] {} enums ({} with more than one member), {} distinct constants",
        groups.len(),
        groups.multi_member(),
        flat.len()
    );
    if check || output.is_some() || groups_output.is_some() {
        let (failures, lines) = gdt_enums::self_test(&flat);
        for line in lines {
            eprintln!("{line}");
        }
        if failures > 0 {
            eprintln!("[!] {failures} documented constants did not match");
            std::process::exit(1);
        }
    }
    let write = |path: &Path, text: String| {
        std::fs::write(path, text).unwrap_or_else(|e| die(format!("{}: {e}", path.display())));
    };
    if let Some(path) = output {
        write(path, gdt_enums::render_flat(&flat));
        eprintln!("[+] Wrote {} constants -> {}", flat.len(), path.display());
    }
    if let Some(path) = groups_output {
        write(path, groups.render());
        eprintln!("[+] Wrote {} groups -> {}", groups.len(), path.display());
    }
}

fn minor_of(path: &Path) -> Option<u32> {
    let name = path.file_name()?.to_str()?;
    name.strip_prefix("go1.")?.split('.').next()?.parse().ok()
}

/// The record a merged table answers for `key` at `minor`, in the old form.
fn merged_lookup(reader: &FpkReader, key: &str, minor: u32) -> Option<String> {
    reader.records_for(key).ok()?.into_iter().find_map(|line| {
        let (k, rest) = line.split_once('|')?;
        let (range, fields) = rest.split_once('|')?;
        let (from, to) = range.split_once('-')?;
        let covers = from.parse::<u32>().ok()? <= minor && minor <= to.parse::<u32>().ok()?;
        covers.then(|| format!("{k}|{fields}"))
    })
}

fn go_merge(dir: &Path, out: &Path, block: usize) {
    std::fs::create_dir_all(out).unwrap_or_else(|e| die(format!("{}: {e}", out.display())));
    for kind in ["fn", "ty"] {
        let mut tables: Vec<(u32, PathBuf)> = std::fs::read_dir(dir)
            .unwrap_or_else(|e| die(format!("{}: {e}", dir.display())))
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("go1.") && n.ends_with(&format!(".{kind}.fpk")))
            })
            .filter_map(|p| Some((minor_of(&p)?, p)))
            .collect();
        tables.sort();
        if tables.is_empty() {
            die(format!("no go1.*.{kind}.fpk in {}", dir.display()));
        }
        let minors: Vec<u32> = tables.iter().map(|(m, _)| *m).collect();
        if minors.windows(2).any(|w| w[1] != w[0] + 1) {
            die(format!("versions are not consecutive: {minors:?}"));
        }

        let mut kind_code = None;
        let mut old: Vec<(u32, Vec<String>)> = Vec::new();
        // key -> [(minor, fields)] in version order
        let mut by_key: BTreeMap<String, Vec<(u32, String)>> = BTreeMap::new();
        let mut input_bytes = 0u64;
        for (minor, path) in &tables {
            input_bytes += std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
            let reader = open(path);
            kind_code.get_or_insert(reader.kind());
            let records = reader
                .read_all()
                .unwrap_or_else(|e| die(format!("{}: {e}", path.display())));
            for line in &records {
                let (key, fields) = line
                    .split_once('|')
                    .unwrap_or_else(|| die(format!("{}: record without fields", path.display())));
                by_key
                    .entry(key.to_owned())
                    .or_default()
                    .push((*minor, fields.to_owned()));
            }
            old.push((*minor, records));
        }

        let mut merged: Vec<String> = vec![format!(
            "{VERSIONS_KEY}|{}",
            minors
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(",")
        )];
        for (key, entries) in &by_key {
            let mut runs: Vec<(u32, u32, &str)> = Vec::new();
            for (minor, fields) in entries {
                match runs.last_mut() {
                    Some(run) if run.2 == fields && run.1 + 1 == *minor => run.1 = *minor,
                    _ => runs.push((*minor, *minor, fields)),
                }
            }
            for (from, to, fields) in runs {
                merged.push(format!("{key}|{from}-{to}|{fields}"));
            }
        }

        let image =
            fpk::pack_keeping_key_runs(&merged, kind_code.unwrap_or(1), fpk::CODEC_ZSTD_ROW, block);
        let reader = FpkReader::from_bytes(image.clone()).unwrap_or_else(|e| die(e));
        // Every old record must come back exactly, and nothing else may.
        for (minor, records) in &old {
            for line in records {
                let key = key_of(line);
                if merged_lookup(&reader, key, *minor).as_deref() != Some(line.as_str()) {
                    die(format!("go1.{minor} {kind}: {key:?} does not round-trip"));
                }
            }
        }
        for (key, entries) in &by_key {
            for minor in &minors {
                let present = entries.iter().any(|(m, _)| m == minor);
                if merged_lookup(&reader, key, *minor).is_some() != present {
                    die(format!("go1.{minor} {kind}: {key:?} presence differs"));
                }
            }
        }

        let path = out.join(format!("go.{kind}.fpk"));
        std::fs::write(&path, &image).unwrap_or_else(|e| die(format!("{}: {e}", path.display())));
        println!(
            "go {kind}: {} tables, {} -> {} bytes; {} records -> {} merged; verified",
            tables.len(),
            input_bytes,
            image.len(),
            old.iter().map(|(_, r)| r.len()).sum::<usize>(),
            merged.len() - 1
        );
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("zstd") if args.len() >= 3 => {
            repack_zstd(
                Path::new(&args[1]),
                Path::new(&args[2]),
                block_arg(&args, 1 << 20),
            );
        }
        Some("go-merge") if args.len() >= 3 => {
            go_merge(
                Path::new(&args[1]),
                Path::new(&args[2]),
                block_arg(&args, 64 * 1024),
            );
        }
        Some("pack-golang") if args.len() == 3 => {
            pack_golang(Path::new(&args[1]), Path::new(&args[2]));
        }
        Some("pack-structures")
            if args.len() == 3 || (args.len() == 4 && args[3] == "--allow-missing-base") =>
        {
            pack_structures_cmd(Path::new(&args[1]), Path::new(&args[2]), args.len() == 4);
        }
        Some("pack-text") if args.len() >= 5 && args[3] == "--kind" => {
            pack_text_file(Path::new(&args[1]), Path::new(&args[2]), &args[4]);
        }
        Some("ordinals-extract") if args.len() >= 2 => {
            let rest = &args[2..];
            let output = rest
                .iter()
                .position(|a| a == "--output" || a == "-o")
                .map(|i| {
                    rest.get(i + 1)
                        .unwrap_or_else(|| die("--output needs a path"))
                });
            let output = output.filter(|p| *p != "-").map(Path::new);
            let verbose = rest.iter().any(|a| a == "-v" || a == "--verbose");
            ordinals_extract(Path::new(&args[1]), output, verbose);
        }
        Some("pack-ordinals") if args.len() >= 3 => {
            pack_ordinals(Path::new(&args[1]), &args[2..]);
        }
        Some("pack-exports") if args.len() == 3 => {
            pack_exports(Path::new(&args[1]), Path::new(&args[2]));
        }
        Some("wdk-extract") if args.len() >= 4 => {
            let mut skip = Vec::new();
            let mut output = None;
            let mut rest = args[2..].iter();
            let mut in_skip = false;
            while let Some(arg) = rest.next() {
                match arg.as_str() {
                    "--skip-names" => in_skip = true,
                    "--output" | "-o" => {
                        in_skip = false;
                        output = Some(
                            rest.next()
                                .unwrap_or_else(|| die("--output needs a path"))
                                .clone(),
                        );
                    }
                    other if in_skip && !other.starts_with("--") => skip.push(other.to_owned()),
                    other => die(format!("unexpected argument {other:?}")),
                }
            }
            let output = output.unwrap_or_else(|| die("wdk-extract needs --output"));
            wdk_extract(Path::new(&args[1]), &skip, &output);
        }
        Some("gdt-enums") if args.len() >= 2 => {
            let (mut output, mut groups_output, mut check) = (None, None, false);
            let mut rest = args[2..].iter();
            while let Some(arg) = rest.next() {
                let slot = match arg.as_str() {
                    "--self-test" => {
                        check = true;
                        continue;
                    }
                    "--output" | "-o" => &mut output,
                    "--groups-output" => &mut groups_output,
                    other => die(format!("unexpected argument {other:?}")),
                };
                *slot = Some(
                    rest.next()
                        .unwrap_or_else(|| die(format!("{arg} needs a path"))),
                );
            }
            gdt_enums_cmd(
                Path::new(&args[1]),
                output.map(Path::new),
                groups_output.map(Path::new),
                check,
            );
        }
        Some("gdt-structs") if args.len() >= 2 => {
            let mut output = None;
            let mut rest = args[2..].iter();
            while let Some(arg) = rest.next() {
                match arg.as_str() {
                    "--output" | "-o" => {
                        output = Some(
                            rest.next()
                                .unwrap_or_else(|| die(format!("{arg} needs a path"))),
                        );
                    }
                    other => die(format!("unexpected argument {other:?}")),
                }
            }
            gdt_structs_cmd(Path::new(&args[1]), output.map(Path::new));
        }
        Some("gdt-signatures") if args.len() >= 2 => {
            let mut output = None;
            let mut fallback_only = false;
            let mut rest = args[2..].iter();
            while let Some(arg) = rest.next() {
                match arg.as_str() {
                    "--output" | "-o" => {
                        output = Some(
                            rest.next()
                                .unwrap_or_else(|| die(format!("{arg} needs a path"))),
                        );
                    }
                    "--fallback-only" => fallback_only = true,
                    other => die(format!("unexpected argument {other:?}")),
                }
            }
            gdt_signatures_cmd(Path::new(&args[1]), output.map(Path::new), fallback_only);
        }
        Some("phnt-structs") if args.len() >= 3 => {
            let mut output = None;
            let mut rest = args[3..].iter();
            while let Some(arg) = rest.next() {
                match arg.as_str() {
                    "--output" | "-o" => {
                        output = Some(
                            rest.next()
                                .unwrap_or_else(|| die(format!("{arg} needs a path"))),
                        );
                    }
                    other => die(format!("unexpected argument {other:?}")),
                }
            }
            phnt_structs_cmd(
                Path::new(&args[1]),
                Path::new(&args[2]),
                output.map(Path::new),
            );
        }
        Some("merge-struct-widths") if args.len() >= 3 => {
            let mut output = None;
            let mut rest = args[3..].iter();
            while let Some(arg) = rest.next() {
                match arg.as_str() {
                    "--output" | "-o" => {
                        output = Some(
                            rest.next()
                                .unwrap_or_else(|| die(format!("{arg} needs a path"))),
                        );
                    }
                    other => die(format!("unexpected argument {other:?}")),
                }
            }
            merge_struct_widths_cmd(
                Path::new(&args[1]),
                Path::new(&args[2]),
                output.map(Path::new),
            );
        }
        Some("enum-groups") if args.len() >= 3 => {
            let (mut metadata, mut constants, mut output) = (None, None, None);
            let mut rest = args[1..].iter();
            while let Some(arg) = rest.next() {
                let slot = match arg.as_str() {
                    "--metadata" => &mut metadata,
                    "--constants" => &mut constants,
                    "--output" | "-o" => &mut output,
                    other => die(format!("unexpected argument {other:?}")),
                };
                *slot = Some(
                    rest.next()
                        .unwrap_or_else(|| die(format!("{arg} needs a path"))),
                );
            }
            let metadata = metadata.unwrap_or_else(|| die("enum-groups needs --metadata"));
            enum_groups_cmd(
                Path::new(metadata),
                constants.map(Path::new),
                output.map(Path::new),
            );
        }
        _ => {
            eprintln!(
                "usage: repack_signatures zstd <in.fpk> <out.fpk> [--block BYTES]\n       repack_signatures go-merge <golang-dir> <out-dir> [--block BYTES]\n       repack_signatures pack-text <input> <out.fpk> --kind pipe-text|json-lines\n       repack_signatures ordinals-extract <ord-dir> [--output <out.json>] [-v]\n       repack_signatures pack-ordinals <out.fpk> <first.json> [<next.json>...]\n       repack_signatures pack-exports <symbols-dir> <out.fpk>\n       repack_signatures pack-golang <snapshot-dir> <out-dir>\n       repack_signatures pack-structures <corpus-dir> <out-dir> [--allow-missing-base]\n       repack_signatures wdk-extract <wdk-dir> [--skip-names <file>...] --output <out.txt>\n       repack_signatures enum-groups --metadata <enums.json> [--constants <flat-constants.json>] [--output <out.json>]\n       repack_signatures gdt-enums <archive.gdt> [--output <flat.json>] [--groups-output <groups.json>] [--self-test]\n       repack_signatures gdt-structs <archive.gdt> [--output <structures.json>]\n       repack_signatures gdt-signatures <archive.gdt> [--output <out.txt>] [--fallback-only]\n       repack_signatures phnt-structs <include-dir> <base_types.json> [--output <out.json>]\n       repack_signatures merge-struct-widths <32-bit.json> <64-bit.json> [--output <out.json>]"
            );
            return ExitCode::from(2);
        }
    }
    ExitCode::SUCCESS
}
