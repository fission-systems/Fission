//! Every spec compiles to the element stream `compiled.sha256` pins.
//!
//! For each `languages/<arch>/<entry>.slaspec` under the spec root outside
//! `Toy/` (Ghidra's example ISA, which has no release build), compile it and
//! check the SHA-256 of its uncompressed element stream (the compiled image,
//! inflated) against `compiled.sha256`, which must list exactly those entries.
//! The spec root is this workspace's `crates/fission-sleigh/specs`, or
//! `FISSION_SLEIGH_SPEC_DIR` when set; an installed resource bundle is never
//! consulted, so the test always checks the sources it is built with. The
//! sources include Fission's local deviations (README.md), so this also checks
//! the patched sources.
//!
//! The digests were recorded from the `.sla` images Ghidra's Java compiler
//! built, which this compiler reproduced byte for byte before they left the
//! repository (#1199, ADR 0022). They are the oracle now: the runtime compiles
//! each language from source and refuses an image whose stream does not match.
//! A root that still has `compiled/<entry>.sla` (a bundle built before ADR 0022)
//! is also compared byte for byte, with the first differing offset reported.
//! Every mismatch is listed before the test fails. A second test checks that
//! [`fission_slacomp::compile_slaspec_stream`] returns that same stream.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const SLA_HEADER: &[u8] = b"sla\x04";

fn inflate(image: &[u8]) -> Result<Vec<u8>, String> {
    let body = image
        .strip_prefix(SLA_HEADER)
        .ok_or_else(|| "no sla\\x04 header".to_string())?;
    let mut stream = Vec::new();
    flate2::read::ZlibDecoder::new(body)
        .read_to_end(&mut stream)
        .map_err(|e| format!("inflate: {e}"))?;
    Ok(stream)
}

fn first_difference(a: &[u8], b: &[u8]) -> Option<usize> {
    a.iter()
        .zip(b)
        .position(|(x, y)| x != y)
        .or((a.len() != b.len()).then(|| a.len().min(b.len())))
}

struct Outcome {
    entry: String,
    elapsed: Duration,
    mismatch: Option<String>,
    /// A checked-in `.sla` was there and compared byte for byte.
    compared_image: bool,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `compiled.sha256`: `<sha256 hex>  <arch>/<entry>` per line, `#` comments.
fn read_manifest(specs: &Path) -> BTreeMap<String, String> {
    let path = specs.join("compiled.sha256");
    let text =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let mut manifest = BTreeMap::new();
    for (number, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (digest, entry) = line.split_once("  ").unwrap_or_else(|| {
            panic!(
                "{}:{}: expected `<digest>  <entry>`",
                path.display(),
                number + 1
            )
        });
        assert!(
            digest.len() == 64
                && digest
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
            "{}:{}: not a lowercase SHA-256: {digest}",
            path.display(),
            number + 1
        );
        let previous = manifest.insert(entry.to_string(), digest.to_string());
        assert!(
            previous.is_none(),
            "{}: {entry} listed twice",
            path.display()
        );
    }
    manifest
}

fn check(specs: &Path, entry: &str, pinned: &str) -> Outcome {
    // Entry ids may contain dots (`RISCV/riscv.ilp32d`), so append, never `with_extension`.
    let slaspec = specs.join("languages").join(format!("{entry}.slaspec"));
    let start = Instant::now();
    let produced = fission_slacomp::compile_slaspec(&slaspec);
    let elapsed = start.elapsed();
    let mut problems = Vec::new();
    match &produced {
        Err(e) => problems.push(format!("did not compile: {e}")),
        Ok(image) => match inflate(image) {
            Err(e) => problems.push(format!("produced image does not inflate: {e}")),
            Ok(stream) => {
                let digest = hex(&fission_util::sha256::sha256(&stream));
                if digest != pinned {
                    problems.push(format!(
                        "stream digest {digest} != pinned {pinned} ({} bytes)",
                        stream.len()
                    ));
                }
            }
        },
    }

    // A pre-ADR-0022 root still carries the image; compare it byte for byte.
    let sla = specs.join("compiled").join(format!("{entry}.sla"));
    let mut compared_image = false;
    if let (Ok(expected), Ok(produced)) = (std::fs::read(&sla), &produced) {
        compared_image = true;
        if expected != *produced {
            let file = first_difference(&expected, produced).unwrap_or(0);
            problems.push(format!(
                "{} differs at byte {file} ({} vs {} bytes)",
                sla.display(),
                expected.len(),
                produced.len()
            ));
        }
    }
    Outcome {
        entry: entry.to_string(),
        elapsed,
        mismatch: (!problems.is_empty()).then(|| problems.join("; ")),
        compared_image,
    }
}

/// `FISSION_SLEIGH_SPEC_DIR` if set, else this workspace's spec tree.
fn spec_root() -> PathBuf {
    if let Some(dir) = std::env::var_os("FISSION_SLEIGH_SPEC_DIR") {
        let dir = PathBuf::from(dir);
        return if dir.ends_with("languages") {
            dir.parent().expect("languages/ has a parent").to_path_buf()
        } else {
            dir
        };
    }
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .find(|dir| dir.join("Cargo.lock").is_file())
        .expect("crate inside a workspace");
    workspace
        .join("crates")
        .join("fission-sleigh")
        .join("specs")
}

/// Entry names (`<arch>/<entry>`) of every file with `extension` under `dir`.
fn entry_names(dir: &Path, extension: &str) -> BTreeSet<String> {
    fn walk(dir: &Path, base: &Path, extension: &str, out: &mut BTreeSet<String>) {
        for entry in
            std::fs::read_dir(dir).unwrap_or_else(|e| panic!("read {}: {e}", dir.display()))
        {
            let path = entry.expect("directory entry").path();
            if path.is_dir() {
                walk(&path, base, extension, out);
            } else if path.extension().is_some_and(|e| e == extension) {
                let relative = path
                    .strip_prefix(base)
                    .expect("under base")
                    .with_extension("");
                // `/`-separated like the manifest, whatever the host's separator.
                let name: Vec<String> = relative
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect();
                out.insert(name.join("/"));
            }
        }
    }
    let mut out = BTreeSet::new();
    walk(dir, dir, extension, &mut out);
    out
}

#[test]
fn every_spec_compiles_to_its_pinned_stream() {
    let specs = spec_root();

    // Coverage: the pinned set is exactly the non-Toy sources.
    let sources: BTreeSet<String> = entry_names(&specs.join("languages"), "slaspec")
        .into_iter()
        .filter(|entry| !entry.starts_with("Toy/"))
        .collect();
    let manifest = read_manifest(&specs);
    let pinned: BTreeSet<String> = manifest.keys().cloned().collect();
    let unpinned: Vec<_> = sources.difference(&pinned).collect();
    let stale: Vec<_> = pinned.difference(&sources).collect();
    assert!(
        unpinned.is_empty() && stale.is_empty(),
        "compiled.sha256 under {}: sources without a digest: {unpinned:?}; digests without a source: {stale:?}",
        specs.display()
    );
    assert!(
        sources.len() > 100,
        "only {} .slaspec under {}",
        sources.len(),
        specs.display()
    );

    // Largest specs first so the long ones do not finish last on one thread.
    let mut queue: Vec<(&String, &String)> = manifest.iter().collect();
    let size = |entry: &str| {
        let dir = specs.join("languages").join(entry);
        let dir = dir.parent().expect("entry has an arch");
        std::fs::read_dir(dir)
            .map(|d| {
                d.flatten()
                    .filter_map(|e| e.metadata().ok())
                    .map(|m| m.len())
                    .sum::<u64>()
            })
            .unwrap_or(0)
    };
    queue.sort_by_cached_key(|(entry, _)| std::cmp::Reverse(size(entry)));
    let next = AtomicUsize::new(0);
    let outcomes = Mutex::new(Vec::new());
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get().min(4));
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                let Some((entry, pinned)) = queue.get(i) else {
                    break;
                };
                let outcome = check(&specs, entry, pinned);
                outcomes.lock().expect("outcomes").push(outcome);
            });
        }
    });

    let mut outcomes = outcomes.into_inner().expect("outcomes");
    outcomes.sort_by(|a, b| a.entry.cmp(&b.entry));
    for o in &outcomes {
        println!(
            "{:>8.3}s  {}  {}",
            o.elapsed.as_secs_f64(),
            o.entry,
            o.mismatch.as_deref().unwrap_or("digest pinned")
        );
    }
    let mismatches: Vec<_> = outcomes
        .iter()
        .filter_map(|o| o.mismatch.as_ref().map(|m| format!("{}: {m}", o.entry)))
        .collect();
    println!(
        "{}/{} stream digests match compiled.sha256; {} checked-in .sla compared byte for byte",
        outcomes.len() - mismatches.len(),
        outcomes.len(),
        outcomes.iter().filter(|o| o.compared_image).count()
    );
    assert!(
        mismatches.is_empty(),
        "{} mismatches over {} entries:\n{}",
        mismatches.len(),
        outcomes.len(),
        mismatches.join("\n")
    );
}

/// `compile_slaspec_stream` returns exactly the inflated `compile_slaspec`
/// image, and its digest is the pinned one. One entry stands for all: both
/// share the compile pass and differ only in the final encoding step.
/// (`fission-sleigh` compiles every entry through the stream API in its
/// frontend-equality test.)
#[test]
fn the_stream_api_returns_the_inflated_image() {
    let specs = spec_root();
    let entry = "x86/x86-64";
    let slaspec = specs
        .join("languages")
        .join(entry)
        .with_extension("slaspec");
    let image = fission_slacomp::compile_slaspec(&slaspec).expect("image compiles");
    let stream = fission_slacomp::compile_slaspec_stream(&slaspec).expect("stream compiles");
    assert!(
        inflate(&image).expect("image inflates") == stream,
        "{entry}: compile_slaspec_stream differs from the inflated compile_slaspec image"
    );
    let pinned = read_manifest(&specs)
        .remove(entry)
        .expect("entry pinned in compiled.sha256");
    assert_eq!(
        hex(&fission_util::sha256::sha256(&stream)),
        pinned,
        "{entry}"
    );
}

/// The library collects the compiler's warnings instead of printing them to
/// its host's stderr: x86-64 has some (NOP constructors, unreferenced tables),
/// and they come back to the caller, where printing would have lost them.
#[test]
fn the_library_returns_warnings_instead_of_printing_them() {
    let slaspec = spec_root().join("languages/x86/x86-64.slaspec");
    let (_, warnings) =
        fission_slacomp::compile_slaspec_with_diagnostics(&slaspec).expect("x86-64 compiles");
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("NOP constructors found")),
        "{warnings:?}"
    );
    assert!(
        warnings.iter().all(|w| w.starts_with("WARN  ")),
        "{warnings:?}"
    );
}
