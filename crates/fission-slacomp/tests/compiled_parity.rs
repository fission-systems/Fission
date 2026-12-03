//! Every checked-in `.sla` is reproduced byte for byte from its `.slaspec`.
//!
//! For each `compiled/<arch>/<entry>.sla` under the spec root, compile
//! `languages/<arch>/<entry>.slaspec` and compare. The checked-in files
//! include Fission's local deviations (README.md), so this also checks the
//! patched sources. A mismatch is reported per entry with the first differing
//! offset, both in the file and in the decompressed element stream, and every
//! mismatch is listed before the test fails.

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
}

fn check(specs: &Path, sla: &Path) -> Outcome {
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
    let mismatch = match produced {
        Err(e) => Some(format!("did not compile: {e}")),
        Ok(produced) if produced == expected => None,
        Ok(produced) => {
            let file = first_difference(&expected, &produced).unwrap_or(0);
            let stream = match (inflate(&expected), inflate(&produced)) {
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
    Outcome {
        entry,
        elapsed,
        mismatch,
    }
}

#[test]
fn every_checked_in_sla_is_reproduced() {
    let specs = fission_core::resource_roots::find_sleigh_specs_root();
    let entries = compiled_entries(&specs.join("compiled"));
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
                let outcome = check(&specs, sla);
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
            o.mismatch.as_deref().unwrap_or("identical")
        );
    }
    let mismatches: Vec<_> = outcomes
        .iter()
        .filter_map(|o| o.mismatch.as_ref().map(|m| format!("{}: {m}", o.entry)))
        .collect();
    let identical = outcomes.len() - mismatches.len();
    println!("{identical}/{} identical", outcomes.len());
    assert!(
        mismatches.is_empty(),
        "{} of {} checked-in .sla not reproduced:\n{}",
        mismatches.len(),
        outcomes.len(),
        mismatches.join("\n")
    );
}
