//! Every checked-in `.sla` is reproduced byte for byte from its `.slaspec`.
//!
//! For each `compiled/<arch>/<entry>.sla` under the spec root, compile
//! `languages/<arch>/<entry>.slaspec` and compare. The spec root is this
//! workspace's `utils/sleigh-specs`, or `FISSION_SLEIGH_SPEC_DIR` when set; an
//! installed resource bundle is never consulted, so the test always checks
//! the sources it is built with. Every `.slaspec` outside `Toy/` (which has no
//! release `.sla`) must have a checked-in `.sla`, and the reverse. The checked-in files
//! include Fission's local deviations (README.md), so this also checks the
//! patched sources. A mismatch is reported per entry with the first differing
//! offset, both in the file and in the decompressed element stream, and every
//! mismatch is listed before the test fails.
//!
//! Each entry's uncompressed element stream (the compiled image, inflated) is
//! also checked against the SHA-256 pinned in `compiled.sha256`, which lists
//! exactly the same entries. Those digests were recorded from the checked-in
//! `.sla`, not from this compiler, and are the oracle that remains once the
//! `.sla` files leave the repository (#1199). A second test checks that
//! [`fission_slacomp::compile_slaspec_stream`] returns that same stream.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const SLA_HEADER: &[u8] = b"sla\x04";

fn compiled_entries(root: &Path) -> Vec<PathBuf> {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .unwrap_or_else(|e| panic!("read {}: {e}", dir.display()))
            .map(|e| e.expect("directory entry").path())
            .collect();
        entries.sort();
        for path in entries {
            if path.is_dir() {
                walk(&path, out);
            } else if path.extension().is_some_and(|e| e == "sla") {
                out.push(path);
            }
        }
    }
    let mut out = Vec::new();
    walk(root, &mut out);
    out
}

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
    digest_mismatch: Option<String>,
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

fn check(specs: &Path, sla: &Path, manifest: &BTreeMap<String, String>) -> Outcome {
    let relative = sla
        .strip_prefix(specs.join("compiled"))
        .expect("entry under compiled/");
    let entry = relative.with_extension("").display().to_string();
    let slaspec = specs
        .join("languages")
        .join(relative)
        .with_extension("slaspec");
    let expected = std::fs::read(sla).expect("read checked-in .sla");
    let start = Instant::now();
    let produced = fission_slacomp::compile_slaspec(&slaspec);
    let elapsed = start.elapsed();
    let mismatch = match &produced {
        Err(e) => Some(format!("did not compile: {e}")),
        Ok(produced) if *produced == expected => None,
        Ok(produced) => {
            let file = first_difference(&expected, produced).unwrap_or(0);
            let stream = match (inflate(&expected), inflate(produced)) {
                (Ok(a), Ok(b)) => match first_difference(&a, &b) {
                    None => "element stream identical".to_string(),
                    Some(at) => format!(
                        "element stream differs at byte {at} ({} vs {} bytes)",
                        a.len(),
                        b.len()
                    ),
                },
                (a, b) => format!("stream not comparable: {:?} / {:?}", a.err(), b.err()),
            };
            Some(format!(
                "file differs at byte {file} ({} vs {} bytes); {stream}",
                expected.len(),
                produced.len()
            ))
        }
    };

    // The stream digest comes from the same compile, inflated: one compile
    // per entry. `compile_slaspec_stream` itself is checked against the
    // inflated image in `the_stream_api_returns_the_inflated_image`.
    let digest_mismatch = match produced.as_ref().map(|image| inflate(image)) {
        Err(e) => Some(format!("did not compile: {e}")),
        Ok(Err(e)) => Some(format!("produced image does not inflate: {e}")),
        Ok(Ok(stream)) => {
            let digest = hex(&fission_util::sha256::sha256(&stream));
            match manifest.get(&entry) {
                None => Some(format!("not in compiled.sha256 (stream digest {digest})")),
                Some(pinned) if *pinned != digest => Some(format!(
                    "stream digest {digest} != pinned {pinned} ({} bytes)",
                    stream.len()
                )),
                Some(_) => None,
            }
        }
    };
    Outcome {
        entry,
        elapsed,
        mismatch,
        digest_mismatch,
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
    workspace.join("utils").join("sleigh-specs")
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
                out.insert(relative.display().to_string());
            }
        }
    }
    let mut out = BTreeSet::new();
    walk(dir, dir, extension, &mut out);
    out
}

#[test]
fn every_checked_in_sla_is_reproduced() {
    let specs = spec_root();
    let entries = compiled_entries(&specs.join("compiled"));

    // Coverage: the compiled set is exactly the non-Toy sources.
    let compiled = entry_names(&specs.join("compiled"), "sla");
    let sources: BTreeSet<String> = entry_names(&specs.join("languages"), "slaspec")
        .into_iter()
        .filter(|entry| !entry.starts_with("Toy/"))
        .collect();
    let without_sla: Vec<_> = sources.difference(&compiled).collect();
    let without_source: Vec<_> = compiled.difference(&sources).collect();
    assert!(
        without_sla.is_empty() && without_source.is_empty(),
        "under {}: .slaspec without a checked-in .sla: {without_sla:?}; .sla without a .slaspec: {without_source:?}",
        specs.display()
    );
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
        !entries.is_empty(),
        "no compiled .sla under {}",
        specs.display()
    );

    // Largest specs first so the long ones do not finish last on one thread.
    let mut queue: Vec<&PathBuf> = entries.iter().collect();
    queue.sort_by_key(|p| std::cmp::Reverse(std::fs::metadata(p).map(|m| m.len()).unwrap_or(0)));
    let next = AtomicUsize::new(0);
    let outcomes = Mutex::new(Vec::new());
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                let Some(sla) = queue.get(i) else { break };
                let outcome = check(&specs, sla, &manifest);
                outcomes.lock().expect("outcomes").push(outcome);
            });
        }
    });

    let mut outcomes = outcomes.into_inner().expect("outcomes");
    outcomes.sort_by(|a, b| a.entry.cmp(&b.entry));
    for o in &outcomes {
        println!(
            "{:>8.3}s  {}  {}; {}",
            o.elapsed.as_secs_f64(),
            o.entry,
            o.mismatch.as_deref().unwrap_or("identical"),
            o.digest_mismatch.as_deref().unwrap_or("digest pinned")
        );
    }
    let mismatches: Vec<_> = outcomes
        .iter()
        .flat_map(|o| {
            [&o.mismatch, &o.digest_mismatch]
                .into_iter()
                .flatten()
                .map(|m| format!("{}: {m}", o.entry))
        })
        .collect();
    let identical = outcomes.iter().filter(|o| o.mismatch.is_none()).count();
    let pinned_ok = outcomes
        .iter()
        .filter(|o| o.digest_mismatch.is_none())
        .count();
    println!(
        "{identical}/{n} files identical, {pinned_ok}/{n} stream digests match compiled.sha256",
        n = outcomes.len()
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
