//! What the SLEIGH compiler does with a spec it cannot compile.
//!
//! The crate's contract is a `Result`: a spec that does not compile comes back
//! as `CompileError` carrying the compiler's own diagnostics, and the library
//! prints nothing. Nothing tested that. `tests/golden.rs` compiles the
//! specs this repository ships, which all compile; the diagnostic path -- the
//! one a caller reaches with a spec tree of its own, through
//! `compile_slaspec_with_reader` -- had no test at all, and the crate has seven
//! tests for 31k lines.
//!
//! Two shapes once did not honour it (#2346): a spec that includes itself and
//! an unknown `@@` preprocessor directive. The cycle test stays bounded if
//! that comes back: the reader hands out a file at most [`READ_LIMIT`] times
//! and then fails.
//!
//! A panic is a distinct outcome here, not an error return: a test that read
//! "the compiler panicked with a good message" as `Err(message)` would pass
//! while the contract it names is broken, which is how the first version of
//! this file launderered the `@@` panic into a green test.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use fission_slacomp::SleighCompile;

/// How many times the reader will hand out one file. A compile that follows a
/// self-include keeps asking; this is the bound that keeps the test from being
/// the incident it describes.
const READ_LIMIT: usize = 64;

/// A minimal spec prefix the compiler accepts (see
/// `a_minimal_valid_spec_compiles`), so each malformed fixture below fails at
/// the construct it is named for and not at a missing `define endian`.
const PREFIX: &str = "define endian=little;\n\
                      define alignment=1;\n\
                      define space ram type=ram_space size=4 default;\n\
                      define space register type=register_space size=4;\n\
                      define register offset=0 size=4 [ r0 r1 r2 r3 ];\n\
                      define token instr (8) op=(0,7);\n";

/// Specs that are malformed in ways the compiler already reports: entry name,
/// body after `PREFIX` (or the whole file when `with_prefix` is false), and
/// the compiler's own diagnostic, which the path in the message cannot supply.
const INVALID: &[(&str, bool, &str, &str)] = &[
    (
        "empty.slaspec",
        false,
        "",
        "SLEIGH parse error: expected DefineKey, got Eof",
    ),
    (
        "comment-only.slaspec",
        false,
        "# nothing but a comment\n",
        "SLEIGH parse error: expected DefineKey, got Eof",
    ),
    (
        "truncated.slaspec",
        true,
        ":mov r0, \n",
        "unexpected token in display section: Eof",
    ),
    (
        "unterminated.slaspec",
        true,
        ":nop \"x is op=0 {}\n",
        "unexpected token in display section: Char1(34)",
    ),
];

/// The positive control for `PREFIX`.
const VALID: &str = ":nop is op=0 {}\n";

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

fn source(name: &str) -> Option<String> {
    if let Some((_, with_prefix, body, _)) = INVALID.iter().find(|(entry, ..)| *entry == name) {
        return Some(if *with_prefix {
            format!("{PREFIX}{body}")
        } else {
            (*body).to_owned()
        });
    }
    match name {
        "valid.slaspec" => Some(format!("{PREFIX}{VALID}")),
        // Includes itself. The reader cannot tell the entry from the
        // include, which is exactly what a self-include looks like.
        "cycle.slaspec" => Some("@include \"cycle.slaspec\"\n".to_owned()),
        // A directive the compiler does not know.
        "directive.slaspec" => Some("@@@ nonsense ###\n".to_owned()),
        // The body starts on line 7, after `PREFIX`.
        "unknown-name.slaspec" => Some(format!("{PREFIX}:nop is op=0 {{\n  r0 = nosuch;\n}}\n")),
        "included-error.slaspec" => Some(format!("{PREFIX}@include \"part.sinc\"\n")),
        "part.sinc" => Some("\n:nop is op=0 { r0 = nosuch; }\n".to_owned()),
        "after-include.slaspec" => Some(format!(
            "{PREFIX}@include \"blank.sinc\"\n:nop is op=0 {{ r0 = nosuch; }}\n"
        )),
        "blank.sinc" => Some("\n\n".to_owned()),
        // Preprocessor errors, each on line 7 unless it says otherwise.
        "missing-include.slaspec" => Some(format!("{PREFIX}@include \"nosuch.sinc\"\n")),
        "trailing-text.slaspec" => Some(format!("{PREFIX}@include \"part.sinc\" junk\n")),
        // The bad directive is on line 8, inside a region that is erased.
        "erased.slaspec" => Some(format!("{PREFIX}@ifdef NOSUCH\n@bogus\n@endif\n")),
        "unknown-macro.slaspec" => Some(format!("{PREFIX}$(NOSUCH)\n")),
        _ => None,
    }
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
        Some(text) => Ok(text.into_bytes()),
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

/// An error the parser cannot continue from says where it is and what it was
/// reading: without both, one bad line in a tree of includes cannot be found.
#[test]
fn a_parse_error_names_the_file_the_line_and_the_text() {
    for (entry, place) in [
        ("unknown-name.slaspec", "unknown-name.slaspec:8"),
        ("included-error.slaspec", "part.sinc:2"),
    ] {
        let message = rejected(entry);
        assert!(
            message.contains(place),
            "{entry}: no `{place}` in {message}"
        );
        assert!(message.contains("(at `nosuch`)"), "{entry}: {message}");
    }
}

/// A preprocessor or macro error names the line it is on, in the file it is
/// in: not the next line, and not the file an `@include` on it names.
#[test]
fn a_preprocessor_error_names_the_line_it_is_on() {
    let mut wrong = Vec::new();
    for (entry, line, diagnostic) in [
        ("missing-include.slaspec", 7, "Could not open included file"),
        ("trailing-text.slaspec", 7, "Extra characters"),
        (
            "erased.slaspec",
            8,
            "Unknown preprocessing directive: bogus",
        ),
        (
            "unknown-macro.slaspec",
            7,
            "Unknown preprocessing macro NOSUCH",
        ),
    ] {
        let message = rejected(entry);
        let place = format!("{entry}:{line} - ERROR");
        if !message.contains(&place) || !message.contains(diagnostic) {
            wrong.push(format!("no `{place} ... {diagnostic}` in {message}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// An `@include` that succeeds counts as one line of the file it is in.
#[test]
fn an_error_after_an_include_names_the_outer_line() {
    let message = rejected("after-include.slaspec");
    assert!(
        message.contains("after-include.slaspec:8 - ERROR"),
        "{message}"
    );
}

/// The error count belongs to one compile: a spec rejected before it defined
/// anything must not fail the next one on the same compiler.
#[test]
fn a_compiler_compiles_a_valid_spec_after_a_rejected_one() {
    let mut compiler = SleighCompile::new();
    compiler.set_base_dir("/spec");
    compiler.set_source_reader(reader);
    compiler.collect_diagnostics();

    assert!(compiler
        .compile_to_bytes("empty.slaspec")
        .expect("a rejected spec is not an engine error")
        .is_none());
    compiler.take_diagnostics();

    let image = compiler
        .compile_to_bytes("valid.slaspec")
        .expect("a valid spec is not an engine error");
    assert!(image.is_some(), "{:?}", compiler.take_diagnostics());
}

/// The fixtures' prefix is a spec the compiler accepts, so a rejection below
/// comes from the construct each fixture is named for.
#[test]
fn a_minimal_valid_spec_compiles() {
    match compile("valid.slaspec") {
        Outcome::Compiled(image) => assert!(!image.is_empty()),
        other => panic!("the fixture prefix must compile: {other:?}"),
    }
}

/// The contract for input the compiler rejects: an `Err` that names the spec
/// and carries the compiler's own diagnostic for the malformed construct. A
/// caller that got `Ok` here would decode instructions with an image built
/// from a spec that never parsed.
#[test]
fn malformed_specs_return_an_error_carrying_a_diagnostic() {
    let mut checked = 0;
    for (entry, _, _, diagnostic) in INVALID {
        let message = rejected(entry);
        assert!(
            message.contains(entry.trim_end_matches(".slaspec")),
            "{entry}: the error does not name the spec: {message}"
        );
        assert!(
            message.contains(diagnostic),
            "{entry}: the error does not carry the compiler's diagnostic `{diagnostic}`: {message}"
        );
        checked += 1;
    }
    assert_eq!(checked, INVALID.len());
}

/// #2346: a spec that includes itself must fail to compile, and the compiler
/// has to notice the cycle itself, long before the reader gives up.
#[test]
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
/// malformed input, not a panic.
#[test]
fn an_unknown_preprocessor_directive_is_a_compile_error() {
    let message = rejected("directive.slaspec");
    assert!(
        message.contains("preprocessing") || message.contains("@@"),
        "the error does not name the directive: {message}"
    );
}
