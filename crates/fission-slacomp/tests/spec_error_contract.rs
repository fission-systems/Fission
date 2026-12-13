//! What the SLEIGH compiler does with a spec it cannot compile.
//!
//! The crate's contract is a `Result`: a spec that does not compile comes back
//! as `CompileError` carrying the compiler's own diagnostics, and the library
//! prints nothing. Nothing tested that. `compiled_parity.rs` compiles the
//! specs this repository ships, which all compile; the diagnostic path -- the
//! one a caller reaches with a spec tree of its own, through
//! `compile_slaspec_with_reader` -- had no test at all, and the crate has seven
//! tests for 31k lines.
//!
//! Two shapes do not honour the contract today (#2346), and their tests are
//! `#[ignore]`d with the issue number until it is fixed:
//!
//! * a spec that includes itself, which is followed until the process dies
//!   (measured: 4.97 GB resident before the OOM kill),
//! * an unknown `@@` preprocessor directive, which panics in
//!   `preproc_error` (`compiler/slghscan.rs`) rather than returning an error.
//!
//! The cycle test is written so that running it *before* the fix stays
//! bounded: the reader hands out a file at most [`READ_LIMIT`] times and then
//! fails, so the recursion stops at 65 reads instead of growing without limit,
//! and the test fails on the property it states (the compiler must stop on its
//! own, well before the reader's cap) rather than on the machine's memory.
//!
//! A panic is a distinct outcome here, not an error return: a test that read
//! "the compiler panicked with a good message" as `Err(message)` would pass
//! while the contract it names is broken, which is how the first version of
//! this file launderered the `@@` panic into a green test.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// How many times the reader will hand out one file. A compile that follows a
/// self-include keeps asking; this is the bound that keeps the test from being
/// the incident it describes.
const READ_LIMIT: usize = 64;

/// Specs that are malformed in ways the compiler already reports, with the
/// entry name the reader serves them under.
const INVALID: &[(&str, &str)] = &[
    ("empty.slaspec", ""),
    (
        "truncated.slaspec",
        "define register offset=0 size=4 [ r0 r1 r2 r3 ];\n:mov r0, \n",
    ),
    ("unterminated.slaspec", "define token t (8) a=\"x;\n"),
    ("comment-only.slaspec", "# nothing but a comment\n"),
];

/// What one compile did. A panic is kept apart from a rejected spec on
/// purpose: both would otherwise arrive as a message string, and a panic whose
/// text happens to mention the input would satisfy a test about diagnostics.
#[derive(Debug)]
enum Outcome {
    Compiled(Vec<u8>),
    Rejected(String),
    Panicked(String),
}

/// Each read is counted by file name, so tests cannot affect each other's
/// number and no test has to reset shared state.
static READS: Mutex<BTreeMap<String, usize>> = Mutex::new(BTreeMap::new());

fn source(name: &str) -> Option<&'static str> {
    INVALID
        .iter()
        .find(|(entry, _)| *entry == name)
        .map(|(_, text)| *text)
        .or_else(|| match name {
            // Includes itself. The reader cannot tell the entry from the
            // include, which is exactly what a self-include looks like.
            "cycle.slaspec" => Some("@include \"cycle.slaspec\"\n"),
            // A directive the compiler does not know.
            "directive.slaspec" => Some("@@@ nonsense ###\n"),
            _ => None,
        })
}

fn reader(path: &Path) -> io::Result<Vec<u8>> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default()
        .to_owned();
    {
        let mut reads = READS.lock().expect("read counter");
        let count = reads.entry(name.clone()).or_insert(0);
        *count += 1;
        if *count > READ_LIMIT {
            return Err(io::Error::other(format!(
                "{name} was read more than {READ_LIMIT} times"
            )));
        }
    }
    match source(&name) {
        Some(text) => Ok(text.as_bytes().to_vec()),
        None => Err(io::Error::from(io::ErrorKind::NotFound)),
    }
}

fn read_count(name: &str) -> usize {
    READS
        .lock()
        .expect("read counter")
        .get(name)
        .copied()
        .unwrap_or(0)
}

fn compile(entry: &str) -> Outcome {
    let path = PathBuf::from("/spec").join(entry);
    let compiled =
        std::panic::catch_unwind(|| fission_slacomp::compile_slaspec_with_reader(&path, reader));
    match compiled {
        Ok(Ok((image, _warnings))) => Outcome::Compiled(image),
        Ok(Err(error)) => Outcome::Rejected(error.0),
        Err(payload) => Outcome::Panicked(
            payload
                .downcast_ref::<&str>()
                .map(|text| (*text).to_owned())
                .or_else(|| payload.downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "a panic with no message".to_owned()),
        ),
    }
}

/// The diagnostic of a spec the compiler rejected, or a failure naming what
/// happened instead.
fn rejected(entry: &str) -> String {
    match compile(entry) {
        Outcome::Rejected(message) => message,
        Outcome::Compiled(image) => panic!(
            "{entry}: this spec must not compile, got {} image bytes",
            image.len()
        ),
        Outcome::Panicked(message) => panic!(
            "{entry}: a spec that does not compile must return CompileError, not panic: {message}"
        ),
    }
}

/// The contract for input the compiler rejects: an `Err`, with a diagnostic in
/// it that names the spec. A caller that got `Ok` here would decode
/// instructions with an image built from a spec that never parsed.
#[test]
fn malformed_specs_return_an_error_carrying_a_diagnostic() {
    let mut checked = 0;
    for (entry, _) in INVALID {
        let message = rejected(entry);
        assert!(
            !message.trim().is_empty(),
            "{entry}: the error carries no diagnostic"
        );
        assert!(
            message.contains(entry.trim_end_matches(".slaspec")),
            "{entry}: the error does not name the spec: {message}"
        );
        checked += 1;
    }
    assert_eq!(checked, INVALID.len());
}

/// #2346: a spec that includes itself must fail to compile. Today the compiler
/// follows the include until the process is killed; the reader's cap bounds
/// that here, and the assertion is the property rather than the crash: the
/// compiler has to notice the cycle itself, long before a reader gives up.
#[test]
#[ignore = "#2346: a self-including spec is followed until the process dies instead of returning CompileError"]
fn a_self_including_spec_fails_without_recursing_forever() {
    let outcome = compile("cycle.slaspec");
    let reads = read_count("cycle.slaspec");
    let message = match outcome {
        Outcome::Rejected(message) => message,
        Outcome::Compiled(image) => panic!(
            "a self-including spec must not compile, got {} image bytes",
            image.len()
        ),
        Outcome::Panicked(message) => panic!(
            "a self-including spec must return CompileError, not panic, after {reads} reads: {message}"
        ),
    };
    assert!(
        reads < READ_LIMIT,
        "the compiler asked for cycle.slaspec {reads} times before failing \
         (the reader gives up at {READ_LIMIT}); a self-include must be detected, \
         not followed: {message}"
    );
    assert!(
        !message.trim().is_empty(),
        "the cycle error carries no diagnostic"
    );
}

/// #2346: an unknown preprocessor directive is a compile error like any other
/// malformed input. Today `preproc_error` panics, so a caller that compiles a
/// spec tree of its own gets a process abort instead of an `Err`.
#[test]
#[ignore = "#2346: an unknown @@ directive panics in preproc_error instead of returning CompileError"]
fn an_unknown_preprocessor_directive_is_a_compile_error() {
    let message = rejected("directive.slaspec");
    assert!(
        message.contains("preprocessing") || message.contains("@@"),
        "the error does not name the directive: {message}"
    );
}
