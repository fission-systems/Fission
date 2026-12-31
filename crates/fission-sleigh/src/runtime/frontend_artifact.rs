//! The runtime's frontend artifact: one file per entry from which a process
//! gets its lift frontend without decoding all of it (#1199, stage b2).
//!
//! The compiler's bincode cache decodes every executable constructor of an
//! ISA on every process start, and those are most of a frontend's bytes
//! (x86-64 55%, AArch64 79%). This artifact keeps each constructor as its own
//! byte range, decoded on first use (`ExecutableConstructors`), and decodes
//! the rest -- decision trees, spaces, userops, layout -- up front.
//!
//! What it holds beyond the compiler's view:
//! - the walk facts that would otherwise make the first decode walk a whole
//!   table (`subtable_consumes_sequential_bytes`, and per constructor
//!   `constructor_consumes_sequential_operand_bytes`), computed when the
//!   artifact is written;
//! - nothing the runtime does not read: `construct_templates`,
//!   `pattern_nodes` and `macros` are compiler-side data and are left empty.
//!
//! Identity and integrity. The file name carries the artifact format, the
//! compiler's bincode layout (`FRONTEND_CACHE_LAYOUT`, since the head and every
//! constructor are bincode `CompiledFrontend` data), the crate version and the
//! `.sla` content key; the header repeats the format and layout and carries the
//! fingerprint of every spec source, checked against the sources on disk
//! before use, as the compiler's cache does. A reader checks the magic and
//! format first, so a file of any other layout (the compiler's `FSC4` cache
//! included) is refused, never misread. It then checks a digest of the whole
//! body and that every constructor range lies inside the file, before any
//! table is built. A refused file is rebuilt. After that check, a constructor
//! that does not decode is an internal error reported as
//! `RuntimeSleighError::CorruptRuntimeArtifact`, never a missing constructor.

use fission_core::resource_fs as rfs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{anyhow, bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};

use crate::compiler::{
    self, CompiledFrontend, ExecutableConstructors, FrontendSources, LazyArtifactBytes,
    LazyConstructorEntry,
};

const MAGIC: &[u8; 4] = b"FRTA";
/// Bump on any change to the layout below or to what the artifact holds.
/// Changes to `CompiledFrontend`'s own bincode layout bump
/// `compiler::FRONTEND_CACHE_LAYOUT` instead, which keys the artifact too.
///
/// Format 3 validates `head_digest` on open and each constructor's own
/// `digest` lazily on first decode, so warm startups over a read-only `mmap`
/// never page in or hash untouched constructors.
pub(crate) const RUNTIME_ARTIFACT_FORMAT: u32 = 3;
/// magic, format, compiler layout, source key, body length, head digest.
const HEADER_LEN: usize = 4 + 4 + 4 + 8 + 8 + 8;

#[derive(Serialize, Deserialize)]
struct Head {
    /// The frontend with every table's constructors removed.
    frontend: CompiledFrontend,
    /// One entry per table, in `frontend.subtables` order.
    tables: Vec<TableIndex>,
}

#[derive(Serialize, Deserialize)]
struct TableIndex {
    name: String,
    consumes_sequential_bytes: Option<bool>,
    constructors: Vec<ConstructorIndex>,
}

#[derive(Serialize, Deserialize)]
struct ConstructorIndex {
    /// Offset from the start of the constructor bytes.
    offset: u64,
    len: u64,
    constructor_id: u32,
    digest: u64,
    consumes_sequential_operand_bytes: Option<bool>,
}

/// Where `sources`' artifact lives under `cache_root`.
pub(crate) fn artifact_path(cache_root: &Path, sources: &FrontendSources) -> PathBuf {
    cache_root.join("runtime").join(format!(
        "{}.rt{RUNTIME_ARTIFACT_FORMAT}.l{}.{}.{:016x}.bin",
        sources.entry_id,
        compiler::FRONTEND_CACHE_LAYOUT,
        env!("CARGO_PKG_VERSION"),
        sources.sla_key
    ))
}

/// The runtime frontend of `entry_spec`: from its artifact when one is valid
/// for the sources on disk, otherwise compiled and written as one.
pub(crate) fn load_or_build(entry_spec: &Path) -> Result<CompiledFrontend> {
    load_or_build_in(entry_spec, &compiler::sleigh_build_cache_root())
}

pub(crate) fn load_or_build_in(entry_spec: &Path, cache_root: &Path) -> Result<CompiledFrontend> {
    let sources = compiler::frontend_sources(entry_spec)?;
    load_or_build_from(entry_spec, &sources, cache_root)
}

/// [`load_or_build_in`] with the sources already read. A valid artifact is
/// used without resolving the `.sla` image (`FrontendSources::sla`); only a
/// build needs it.
fn load_or_build_from(
    entry_spec: &Path,
    sources: &FrontendSources,
    cache_root: &Path,
) -> Result<CompiledFrontend> {
    let path = artifact_path(cache_root, sources);
    match read(&path) {
        Ok((key, frontend)) => {
            let current = compiler::frontend_source_fingerprint(
                entry_spec,
                &frontend.include_manifest,
                sources.sla_key,
            );
            if current == Some(key) {
                tracing::info!("Loaded runtime frontend artifact {}", path.display());
                return Ok(frontend);
            }
            tracing::debug!(
                "Runtime frontend artifact {} was built from other spec sources",
                path.display()
            );
        }
        Err(error) => {
            tracing::debug!(
                "No usable runtime frontend artifact {}: {error:#}",
                path.display()
            )
        }
    }

    let compiled = compile(entry_spec, sources)?;
    match compiler::frontend_source_fingerprint(
        entry_spec,
        &compiled.include_manifest,
        sources.sla_key,
    ) {
        Some(key) => {
            if let Err(error) = write(&path, key, &compiled) {
                tracing::warn!(
                    "Failed to write runtime frontend artifact {}: {error:#}",
                    path.display()
                );
            }
        }
        None => tracing::warn!(
            "Not writing a runtime frontend artifact for {}: a spec source could not be read",
            entry_spec.display()
        ),
    }
    Ok(compiled)
}

/// The runtime frontend of `entry_spec`, compiled from `sources`: what an
/// artifact of it holds.
pub(crate) fn compile(entry_spec: &Path, sources: &FrontendSources) -> Result<CompiledFrontend> {
    let mut compiled = compiler::compile_frontend_from_sources(entry_spec, sources)?;
    strip_compiler_only(&mut compiled);
    crate::runtime::spine::compiled_table::precompute_walk_facts(&compiled);
    Ok(compiled)
}

/// Clear what only the compiler reads, so a freshly compiled frontend and
/// one read back from an artifact hold the same data.
fn strip_compiler_only(compiled: &mut CompiledFrontend) {
    compiled.construct_templates = Vec::new();
    compiled.pattern_nodes = Vec::new();
    compiled.macros = Vec::new();
}

/// Write `compiled` (whose tables are built) as an artifact recording `key`.
fn write(path: &Path, key: u64, compiled: &CompiledFrontend) -> Result<()> {
    let mut blobs = Vec::new();
    let mut tables = Vec::with_capacity(compiled.subtables.len());
    for (name, subtable) in &compiled.subtables {
        let mut constructors = Vec::with_capacity(subtable.constructors.len());
        for constructor in subtable.constructors.iter() {
            let constructor = constructor.map_err(|e| anyhow!("{name}: {e}"))?;
            let offset = blobs.len() as u64;
            bincode::serialize_into(&mut blobs, &**constructor)
                .with_context(|| format!("serialize a constructor of {name}"))?;
            let offset_usize = usize::try_from(offset)?;
            let digest = compiler::content_fingerprint(&[&blobs[offset_usize..]]);
            constructors.push(ConstructorIndex {
                offset,
                len: blobs.len() as u64 - offset,
                constructor_id: constructor.constructor_id,
                digest,
                consumes_sequential_operand_bytes: constructor
                    .consumes_sequential_operand_bytes
                    .get(),
            });
        }
        tables.push(TableIndex {
            name: name.clone(),
            consumes_sequential_bytes: subtable.consumes_sequential_bytes.get(),
            constructors,
        });
    }

    // A built table clones as `Arc`s, so this copies the head, not the
    // constructors.
    let mut frontend = compiled.clone();
    for subtable in frontend.subtables.values_mut() {
        subtable.constructors = ExecutableConstructors::default();
    }
    let head = bincode::serialize(&Head { frontend, tables })
        .context("serialize runtime artifact head")?;

    let head_len = head.len();
    let head_digest = compiler::content_fingerprint(&[&head]);
    let body_len = 8 + head_len + blobs.len();
    let mut out = Vec::with_capacity(HEADER_LEN + body_len);
    out.resize(HEADER_LEN, 0);
    out.extend_from_slice(&(head_len as u64).to_le_bytes());
    out.extend_from_slice(&head);
    out.extend_from_slice(&blobs);
    drop(head);
    drop(blobs);

    out[0..4].copy_from_slice(MAGIC);
    out[4..8].copy_from_slice(&RUNTIME_ARTIFACT_FORMAT.to_le_bytes());
    out[8..12].copy_from_slice(&compiler::FRONTEND_CACHE_LAYOUT.to_le_bytes());
    out[12..20].copy_from_slice(&key.to_le_bytes());
    out[20..28].copy_from_slice(&(body_len as u64).to_le_bytes());
    out[28..36].copy_from_slice(&head_digest.to_le_bytes());

    if let Some(dir) = path.parent() {
        rfs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    }
    // Beside the target and renamed into place, under a name unique per
    // write, so a concurrent reader sees the old complete file or the new one.
    static WRITE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = WRITE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = path.with_extension(format!("tmp{}-{seq}", rfs::process_tag()));
    rfs::write(&tmp, &out).with_context(|| format!("write {}", tmp.display()))?;
    rfs::rename(&tmp, path).inspect_err(|_| {
        let _ = rfs::remove_file(&tmp);
    })?;
    Ok(())
}

fn open_artifact_bytes(path: &Path) -> Result<LazyArtifactBytes> {
    #[cfg(not(target_arch = "wasm32"))]
    if !rfs::is_in_memory(path) {
        let file = std::fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
        let len = usize::try_from(
            file.metadata()
                .with_context(|| format!("stat {}", path.display()))?
                .len(),
        )?;
        return Ok(LazyArtifactBytes::from_file(file, len));
    }
    let bytes = rfs::read_shared(path).with_context(|| format!("read {}", path.display()))?;
    Ok(LazyArtifactBytes::from(bytes))
}

/// Read and validate an artifact: the source key it records and the frontend
/// with lazily decoded tables. Any layout, head-digest or range problem refuses
/// the file; individual constructor digests are verified lazily on first decode.
fn read(path: &Path) -> Result<(u64, CompiledFrontend)> {
    // Only the header + head (~1.8 MB on AArch64) are read on open; the
    // constructor blobs (~37 MB) stay on disk and are demand-read via `pread`.
    let bytes = open_artifact_bytes(path)?;
    ensure!(
        bytes.len() >= HEADER_LEN,
        "shorter than the artifact header"
    );
    let header = bytes
        .read_range(0, HEADER_LEN)
        .with_context(|| format!("read header of {}", path.display()))?;
    ensure!(
        &header[..4] == MAGIC,
        "not a runtime frontend artifact (magic {:?})",
        &header[..4]
    );
    let format = u32::from_le_bytes(header[4..8].try_into().expect("4 bytes"));
    ensure!(
        format == RUNTIME_ARTIFACT_FORMAT,
        "artifact format {format}, expected {RUNTIME_ARTIFACT_FORMAT}"
    );
    let layout = u32::from_le_bytes(header[8..12].try_into().expect("4 bytes"));
    ensure!(
        layout == compiler::FRONTEND_CACHE_LAYOUT,
        "compiler layout {layout}, expected {}",
        compiler::FRONTEND_CACHE_LAYOUT
    );
    let key = u64::from_le_bytes(header[12..20].try_into().expect("8 bytes"));
    let body_len = u64::from_le_bytes(header[20..28].try_into().expect("8 bytes"));
    let head_digest = u64::from_le_bytes(header[28..36].try_into().expect("8 bytes"));
    let actual_body_len = bytes.len() - HEADER_LEN;
    ensure!(
        actual_body_len as u64 == body_len,
        "body is {actual_body_len} bytes, header says {body_len}"
    );

    ensure!(actual_body_len >= 8, "no head length");
    let head_len_bytes = bytes
        .read_range(HEADER_LEN, 8)
        .with_context(|| format!("read head length of {}", path.display()))?;
    let head_len = usize::try_from(u64::from_le_bytes(
        head_len_bytes[..8].try_into().expect("8 bytes"),
    ))?;
    ensure!(head_len <= actual_body_len - 8, "head runs past the body");
    let head = bytes
        .read_range(HEADER_LEN + 8, head_len)
        .with_context(|| format!("read head of {}", path.display()))?;
    ensure!(
        compiler::content_fingerprint(&[&head]) == head_digest,
        "head digest mismatch"
    );
    let blobs_start = HEADER_LEN + 8 + head_len;
    let blobs_len = bytes.len() - blobs_start;
    let Head {
        mut frontend,
        tables,
    } = bincode::deserialize(&head).context("decode runtime artifact head")?;

    ensure!(
        tables.len() == frontend.subtables.len(),
        "{} table indexes for {} tables",
        tables.len(),
        frontend.subtables.len()
    );
    let mut lazy_tables = Vec::with_capacity(tables.len());
    for (table, (name, subtable)) in tables.into_iter().zip(&frontend.subtables) {
        ensure!(
            table.name == *name,
            "table index {} where {name} was expected",
            table.name
        );
        ensure!(
            subtable.constructors.is_empty(),
            "table {name} holds constructors in the head"
        );
        let mut entries = Vec::with_capacity(table.constructors.len());
        for constructor in table.constructors {
            let end = constructor
                .offset
                .checked_add(constructor.len)
                .filter(|&end| constructor.len > 0 && end <= blobs_len as u64)
                .ok_or_else(|| {
                    anyhow!(
                        "constructor {} of {name} at {}+{} is outside the {blobs_len} constructor bytes",
                        constructor.constructor_id,
                        constructor.offset,
                        constructor.len
                    )
                })?;
            entries.push(LazyConstructorEntry {
                start: blobs_start + usize::try_from(constructor.offset)?,
                len: usize::try_from(end - constructor.offset)?,
                constructor_id: constructor.constructor_id,
                digest: Some(constructor.digest),
                consumes_sequential_operand_bytes: constructor.consumes_sequential_operand_bytes,
            });
        }
        lazy_tables.push((entries, table.consumes_sequential_bytes));
    }

    for (subtable, (entries, consumes)) in frontend.subtables.values_mut().zip(lazy_tables) {
        subtable.constructors = ExecutableConstructors::lazy(bytes.clone(), entries);
        if let Some(consumes) = consumes {
            subtable.consumes_sequential_bytes.set(consumes);
        }
    }
    Ok((key, frontend))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler::spec_root_for_arch;
    use std::fs;

    fn scratch_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "fission-runtime-artifact-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn x86_64_spec() -> PathBuf {
        spec_root_for_arch("x86").join("x86-64.slaspec")
    }

    /// The frontend read back from an artifact equals the one it was written
    /// from, decodes nothing until asked, and keeps the walk facts.
    #[test]
    fn an_artifact_reads_back_lazily_as_the_frontend_it_was_written_from() {
        let dir = scratch_dir("roundtrip");
        let spec = x86_64_spec();
        let built = load_or_build_in(&spec, &dir).unwrap();
        let sources = compiler::frontend_sources(&spec).unwrap();
        let path = artifact_path(&dir, &sources);
        let (_, lazy) = read(&path).unwrap();

        let instruction = &lazy.subtables["instruction"];
        assert!(instruction.constructors.is_lazy());
        assert_eq!(instruction.constructors.materialized_count(), 0);
        assert_eq!(
            instruction.consumes_sequential_bytes.get(),
            built.subtables["instruction"]
                .consumes_sequential_bytes
                .get()
        );
        assert!(instruction.consumes_sequential_bytes.get().is_some());
        let first = instruction.constructors.get(0).unwrap().unwrap();
        assert!(first.consumes_sequential_operand_bytes.get().is_some());
        assert_eq!(instruction.constructors.materialized_count(), 1);

        assert_eq!(lazy, built);
        assert!(built.construct_templates.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    /// A valid artifact is loaded without the `.sla` image: the warm path
    /// never resolves `FrontendSources::sla`, so a process whose artifact is
    /// cached neither reads nor compiles the image. Negative control: with no
    /// artifact, the build does resolve it.
    #[test]
    fn a_valid_artifact_loads_without_resolving_the_sla_image() {
        let dir = scratch_dir("no-image");
        let spec = x86_64_spec();

        let cold = compiler::frontend_sources(&spec).unwrap();
        assert!(!cold.image_resolved());
        let built = load_or_build_from(&spec, &cold, &dir).unwrap();
        assert!(cold.image_resolved(), "a build must resolve the image");

        let warm = compiler::frontend_sources(&spec).unwrap();
        let loaded = load_or_build_from(&spec, &warm, &dir).unwrap();
        assert!(
            !warm.image_resolved(),
            "the warm path resolved the .sla image"
        );
        assert_eq!(loaded, built);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A byte flipped inside one constructor's range is caught when the file
    /// is read, and the artifact is rebuilt rather than used.
    #[test]
    fn a_corrupted_constructor_byte_refuses_the_artifact_and_rebuilds_it() {
        let dir = scratch_dir("corrupt");
        let spec = x86_64_spec();
        let built = load_or_build_in(&spec, &dir).unwrap();
        let sources = compiler::frontend_sources(&spec).unwrap();
        let path = artifact_path(&dir, &sources);

        let (_, lazy) = read(&path).unwrap();
        let LazyConstructorEntry { start, len, .. } = lazy.subtables["instruction"]
            .constructors
            .lazy_entry(7)
            .unwrap();
        let mut bytes = fs::read(&path).unwrap();
        bytes[start + len / 2] ^= 0x5a;
        fs::write(&path, &bytes).unwrap();

        let (_, corrupted) = read(&path).unwrap();
        let error = corrupted.subtables["instruction"]
            .constructors
            .get(7)
            .unwrap_err();
        assert!(error.reason.contains("digest"), "{error}");

        // A corrupted head byte is still caught immediately at `read()`.
        let mut head_bad = fs::read(&path).unwrap();
        head_bad[HEADER_LEN + 8 + 4] ^= 0x5a;
        fs::write(&path, &head_bad).unwrap();
        let error = read(&path).unwrap_err();
        assert!(format!("{error:#}").contains("digest"), "{error:#}");

        let rebuilt = load_or_build_in(&spec, &dir).unwrap();
        assert_eq!(rebuilt, built);
        assert!(read(&path).is_ok(), "the rebuilt artifact is valid again");
        let _ = fs::remove_dir_all(&dir);
    }

    /// A file of another layout under the artifact's name -- the compiler's
    /// `FSC4` cache, or a future format -- is refused, never misread.
    #[test]
    fn a_file_of_another_format_is_refused_and_rebuilt() {
        let dir = scratch_dir("format");
        let spec = x86_64_spec();
        let built = load_or_build_in(&spec, &dir).unwrap();
        let sources = compiler::frontend_sources(&spec).unwrap();
        let path = artifact_path(&dir, &sources);

        let mut old = b"FSC4".to_vec();
        old.extend_from_slice(&[0u8; 64]);
        fs::write(&path, &old).unwrap();
        assert!(format!("{:#}", read(&path).unwrap_err()).contains("magic"));
        let mut newer = fs::read(&path).unwrap();
        newer.splice(0..4, *MAGIC);
        newer.truncate(4);
        newer.extend_from_slice(&(RUNTIME_ARTIFACT_FORMAT + 1).to_le_bytes());
        newer.extend_from_slice(&[0u8; HEADER_LEN]);
        fs::write(&path, &newer).unwrap();
        assert!(format!("{:#}", read(&path).unwrap_err()).contains("format"));

        assert_eq!(load_or_build_in(&spec, &dir).unwrap(), built);
        assert!(read(&path).is_ok());
        let _ = fs::remove_dir_all(&dir);
    }

    /// A range outside the file is refused at read time, before any table is
    /// built from it.
    #[test]
    fn a_constructor_range_outside_the_file_is_refused() {
        let dir = scratch_dir("bounds");
        let spec = x86_64_spec();
        load_or_build_in(&spec, &dir).unwrap();
        let sources = compiler::frontend_sources(&spec).unwrap();
        let path = artifact_path(&dir, &sources);
        let bytes = fs::read(&path).unwrap();
        // Drop the last constructor's bytes and update body_len (head_digest is
        // unchanged), so only the range check can catch it.
        let mut cut = bytes[..bytes.len() - 1].to_vec();
        let body_len = (cut.len() - HEADER_LEN) as u64;
        cut[20..28].copy_from_slice(&body_len.to_le_bytes());
        fs::write(&path, &cut).unwrap();
        let error = format!("{:#}", read(&path).unwrap_err());
        assert!(error.contains("outside"), "{error}");
        let _ = fs::remove_dir_all(&dir);
    }

    /// Decoding a few instructions from an artifact decodes a few
    /// constructors, not whole tables -- including AArch64, whose root
    /// constructor dispatches `instruction` again as an operand.
    #[test]
    fn decoding_a_few_instructions_decodes_a_few_constructors() {
        let cases: [(&str, &str, &[u8]); 2] = [
            // xor rbp,rbp; mov rdi,rsp; lea rsi,[rip-0x10093cd]
            (
                "x86",
                "x86-64",
                &[
                    0x48, 0x31, 0xed, 0x48, 0x89, 0xe7, 0x48, 0x8d, 0x35, 0x33, 0x6c, 0xff, 0xfe,
                ],
            ),
            // mov x29,#0; mov x30,#0; mov x0,sp
            (
                "AARCH64",
                "AARCH64",
                &[
                    0x1d, 0x00, 0x80, 0xd2, 0x1e, 0x00, 0x80, 0xd2, 0xe0, 0x03, 0x00, 0x91,
                ],
            ),
        ];
        for (arch, entry, bytes) in cases {
            let dir = scratch_dir(&format!("lazy-{entry}"));
            let spec = spec_root_for_arch(arch).join(format!("{entry}.slaspec"));
            load_or_build_in(&spec, &dir).unwrap();
            let frontend = load_or_build_in(&spec, &dir).unwrap();
            let total: usize = frontend
                .subtables
                .values()
                .map(|t| t.constructors.len())
                .sum();
            let mut offset = 0;
            while offset < bytes.len() {
                let decoded = crate::runtime::spine::compiled_table::decode_instruction(
                    &frontend,
                    &bytes[offset..],
                    0x1000 + offset as u64,
                )
                .unwrap();
                offset += decoded.length as usize;
            }
            let materialized: usize = frontend
                .subtables
                .values()
                .map(|t| t.constructors.materialized_count())
                .sum();
            eprintln!("{entry}: {materialized} of {total} constructors decoded");
            assert!(
                materialized <= 64,
                "{entry}: three instructions decoded {materialized} of {total} constructors"
            );
            let _ = fs::remove_dir_all(&dir);
        }
    }

    /// An artifact written under another compiler bincode layout is never
    /// decoded: the layout is part of the file name, so another layout's file
    /// is not opened, and a file under this name whose header records another
    /// layout is refused and rebuilt.
    #[test]
    fn an_artifact_of_another_compiler_layout_is_refused_and_rebuilt() {
        let dir = scratch_dir("layout");
        let spec = x86_64_spec();
        let built = load_or_build_in(&spec, &dir).unwrap();
        let sources = compiler::frontend_sources(&spec).unwrap();
        let path = artifact_path(&dir, &sources);
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        assert!(
            name.contains(&format!(".l{}.", compiler::FRONTEND_CACHE_LAYOUT)),
            "{name}"
        );

        // Same body and digest, another layout in the header.
        let mut bytes = fs::read(&path).unwrap();
        bytes[8..12].copy_from_slice(&(compiler::FRONTEND_CACHE_LAYOUT + 1).to_le_bytes());
        fs::write(&path, &bytes).unwrap();
        let error = format!("{:#}", read(&path).unwrap_err());
        assert!(error.contains("compiler layout"), "{error}");

        assert_eq!(load_or_build_in(&spec, &dir).unwrap(), built);
        assert!(read(&path).is_ok(), "the rebuilt artifact is valid again");
        let _ = fs::remove_dir_all(&dir);
    }

    /// Shards of [`read_back_shard`]: over every entry the check took 67 s on
    /// a CI runner with four threads, so it runs as this many single-threaded
    /// tests instead, like the compiler's frontend parity check.
    const READ_BACK_SHARDS: usize = 8;

    /// Every executable constructor of every checked-in entry in the
    /// `shard`-th of [`READ_BACK_SHARDS`] interleaved slices reads back from
    /// its artifact equal to the one it was written from, so a lazy decode
    /// cannot fail on an artifact this build wrote.
    fn read_back_shard(shard: usize) {
        let slas: Vec<(String, String)> = compiler::discovery::compiled_language_entries().unwrap();
        assert!(slas.len() > 100, "{} entries", slas.len());
        let dir = scratch_dir(&format!("every-entry-{shard}"));
        // One thread: nextest already runs as many tests as the runner has
        // cores, and a shard that spawned more starved the others.
        let mut failures = Vec::new();
        let mut checked = 0;
        for (arch, id) in slas
            .iter()
            .enumerate()
            .filter(|(i, _)| i % READ_BACK_SHARDS == shard)
            .map(|(_, entry)| entry)
        {
            checked += 1;
            let relative = std::path::PathBuf::from(arch).join(id);
            let spec = compiler::sleigh_languages_root()
                .join(arch)
                .join(format!("{id}.slaspec"));
            let outcome = (|| -> Result<()> {
                let built = load_or_build_in(&spec, &dir)?;
                let sources = compiler::frontend_sources(&spec)?;
                let (_, lazy) = read(&artifact_path(&dir, &sources))?;
                for (name, table) in &lazy.subtables {
                    ensure!(table.constructors.is_lazy() || table.constructors.is_empty());
                    let expected = &built.subtables[name].constructors;
                    for index in 0..table.constructors.len() {
                        let read_back = table.constructors.get(index)?.unwrap();
                        ensure!(
                            Some(read_back) == expected.get(index)?,
                            "{name} constructor {index} differs"
                        );
                    }
                }
                ensure!(lazy == built, "frontends differ");
                Ok(())
            })();
            if let Err(error) = outcome {
                failures.push(format!("{}: {error:#}", relative.display()));
            }
        }
        let _ = fs::remove_dir_all(&dir);
        assert!(checked > 0, "shard {shard} checked no entry");
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    #[test]
    fn every_entry_reads_back_from_its_artifact_shard_0() {
        read_back_shard(0);
    }
    #[test]
    fn every_entry_reads_back_from_its_artifact_shard_1() {
        read_back_shard(1);
    }
    #[test]
    fn every_entry_reads_back_from_its_artifact_shard_2() {
        read_back_shard(2);
    }
    #[test]
    fn every_entry_reads_back_from_its_artifact_shard_3() {
        read_back_shard(3);
    }
    #[test]
    fn every_entry_reads_back_from_its_artifact_shard_4() {
        read_back_shard(4);
    }
    #[test]
    fn every_entry_reads_back_from_its_artifact_shard_5() {
        read_back_shard(5);
    }
    #[test]
    fn every_entry_reads_back_from_its_artifact_shard_6() {
        read_back_shard(6);
    }
    #[test]
    fn every_entry_reads_back_from_its_artifact_shard_7() {
        read_back_shard(7);
    }
}
