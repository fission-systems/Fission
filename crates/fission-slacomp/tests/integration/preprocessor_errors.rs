use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

use fission_slacomp::{compile_slaspec_with_reader, SleighCompile};

static CYCLE_READS: AtomicUsize = AtomicUsize::new(0);
static SELF_CYCLE_READS: AtomicUsize = AtomicUsize::new(0);
static DIRECTIVE_READS: AtomicUsize = AtomicUsize::new(0);
static REPEATED_INCLUDE_READS: AtomicUsize = AtomicUsize::new(0);
static REUSE_PHASE: AtomicUsize = AtomicUsize::new(0);
const MAX_CYCLE_READS: usize = 8;

fn cycle_reader(path: &Path) -> std::io::Result<Vec<u8>> {
    let count = CYCLE_READS.fetch_add(1, Ordering::SeqCst) + 1;
    if count > MAX_CYCLE_READS {
        return Err(std::io::Error::other("cycle reader limit reached"));
    }
    let path = path.to_string_lossy();
    let source = if path.ends_with("cycle.slaspec") {
        "@include \"nested/child.slaspec\"\n"
    } else if path.ends_with("child.slaspec") {
        "@include \".././cycle.slaspec\"\n"
    } else {
        return Err(std::io::ErrorKind::NotFound.into());
    };
    Ok(source.as_bytes().to_vec())
}

fn self_cycle_reader(_path: &Path) -> std::io::Result<Vec<u8>> {
    SELF_CYCLE_READS.fetch_add(1, Ordering::SeqCst);
    Ok(b"@include \"./self.slaspec\"\n".to_vec())
}

fn directive_reader(_path: &Path) -> std::io::Result<Vec<u8>> {
    DIRECTIVE_READS.fetch_add(1, Ordering::SeqCst);
    Ok(b"@@@ nonsense ###\n".to_vec())
}

fn unmatched_elif_reader(_path: &Path) -> std::io::Result<Vec<u8>> {
    Ok(b"@elif 1\n".to_vec())
}

fn repeated_include_reader(path: &Path) -> std::io::Result<Vec<u8>> {
    let source = match path.file_name().and_then(|name| name.to_str()) {
        Some("main.slaspec") => {
            b"@include \"shared.slaspec\"\n@include \"shared.slaspec\"\n".as_slice()
        }
        Some("shared.slaspec") => {
            REPEATED_INCLUDE_READS.fetch_add(1, Ordering::SeqCst);
            b"@define SHARED 1\n".as_slice()
        }
        _ => return Err(std::io::ErrorKind::NotFound.into()),
    };
    Ok(source.to_vec())
}

fn reuse_reader(path: &Path) -> std::io::Result<Vec<u8>> {
    match path.file_name().and_then(|name| name.to_str()) {
        Some("main.slaspec") if REUSE_PHASE.load(Ordering::SeqCst) == 0 => {
            Ok(b"@include \"child.slaspec\"\n".to_vec())
        }
        Some("main.slaspec") => Ok(b"@include \"child.slaspec\"\n@@@ nonsense ###\n".to_vec()),
        Some("child.slaspec") if REUSE_PHASE.load(Ordering::SeqCst) == 0 => {
            Ok(b"@include \"main.slaspec\"\n".to_vec())
        }
        Some("child.slaspec") => Ok(b"@define CHILD 1\n".to_vec()),
        _ => Err(std::io::ErrorKind::NotFound.into()),
    }
}

#[test]
fn include_cycles_return_a_bounded_compile_error() {
    CYCLE_READS.store(0, Ordering::SeqCst);
    let result = std::panic::catch_unwind(|| {
        compile_slaspec_with_reader(Path::new("/spec/cycle.slaspec"), cycle_reader)
    });
    let error = match result {
        Ok(Err(error)) => error,
        Ok(Ok((image, _))) => panic!("cyclic spec unexpectedly compiled to {} bytes", image.len()),
        Err(payload) => panic!(
            "include cycle panicked instead of returning CompileError: {}",
            payload
                .downcast_ref::<String>()
                .map(String::as_str)
                .or_else(|| payload.downcast_ref::<&str>().copied())
                .unwrap_or("unknown panic")
        ),
    };

    let reads = CYCLE_READS.load(Ordering::SeqCst);
    assert!(
        reads <= 2,
        "cycle was not detected before repeated reads: {reads}"
    );
    assert!(
        error.to_string().contains("Include cycle detected"),
        "cycle diagnostic must identify the cycle: {error}"
    );
}

#[test]
fn direct_self_include_returns_a_compile_error_before_rereading() {
    SELF_CYCLE_READS.store(0, Ordering::SeqCst);
    let error = compile_slaspec_with_reader(Path::new("/spec/self.slaspec"), self_cycle_reader)
        .expect_err("a self-including spec must fail");

    assert_eq!(SELF_CYCLE_READS.load(Ordering::SeqCst), 1);
    assert!(
        error.to_string().contains("Include cycle detected"),
        "cycle diagnostic must identify the self-include: {error}"
    );
}

#[test]
fn unknown_preprocessor_directives_return_compile_error_instead_of_panicking() {
    DIRECTIVE_READS.store(0, Ordering::SeqCst);
    let result = std::panic::catch_unwind(|| {
        compile_slaspec_with_reader(Path::new("/spec/directive.slaspec"), directive_reader)
    });
    let error = match result {
        Ok(Err(error)) => error,
        Ok(Ok((image, _))) => {
            panic!(
                "unknown directive unexpectedly compiled to {} bytes",
                image.len()
            )
        }
        Err(payload) => panic!(
            "unknown directive panicked instead of returning CompileError: {}",
            payload
                .downcast_ref::<String>()
                .map(String::as_str)
                .or_else(|| payload.downcast_ref::<&str>().copied())
                .unwrap_or("unknown panic")
        ),
    };

    assert_eq!(DIRECTIVE_READS.load(Ordering::SeqCst), 1);
    assert!(
        error
            .to_string()
            .contains("SLEIGH preprocessor error: Unknown preprocessing directive: @@"),
        "compiler diagnostic should name the unknown directive: {error}"
    );
}

#[test]
fn unmatched_elif_returns_compile_error_instead_of_unwrapping_empty_stack() {
    let error = compile_slaspec_with_reader(
        Path::new("/spec/unmatched-elif.slaspec"),
        unmatched_elif_reader,
    )
    .expect_err("an elif without an if must fail");

    assert!(
        error.to_string().contains("elif without preceding if"),
        "the error should identify the malformed conditional directive: {error}"
    );
}

#[test]
fn a_file_can_be_included_again_after_its_first_include_finishes() {
    REPEATED_INCLUDE_READS.store(0, Ordering::SeqCst);
    let result =
        compile_slaspec_with_reader(Path::new("/spec/main.slaspec"), repeated_include_reader);
    let error = result.expect_err("the incomplete outer spec should fail to parse");

    assert_eq!(REPEATED_INCLUDE_READS.load(Ordering::SeqCst), 2);
    assert!(
        !error.to_string().contains("Include cycle detected"),
        "sequential includes are not cycles: {error}"
    );
}

#[test]
fn a_failed_parse_does_not_leave_active_include_frames_for_reuse() {
    REUSE_PHASE.store(0, Ordering::SeqCst);
    let mut compiler = SleighCompile::new();
    compiler.set_base_dir("/spec");
    compiler.set_source_reader(reuse_reader);
    compiler.collect_diagnostics();

    assert!(compiler.compile_to_bytes("main.slaspec").unwrap().is_none());
    REUSE_PHASE.store(1, Ordering::SeqCst);
    assert!(compiler.compile_to_bytes("main.slaspec").unwrap().is_none());
    let diagnostics = compiler.take_diagnostics().join("\n");

    assert!(
        diagnostics.contains("Unknown preprocessing directive: @@"),
        "the second parse should reach its own source after the earlier cycle: {diagnostics}"
    );
}

fn recursive_macro_reader(_path: &Path) -> std::io::Result<Vec<u8>> {
    Ok(b"@define A \"$(A)\"\n$(A)\n".to_vec())
}

#[test]
fn a_self_expanding_macro_returns_a_compile_error() {
    let error = compile_slaspec_with_reader(
        Path::new("/spec/recursive-macro.slaspec"),
        recursive_macro_reader,
    )
    .expect_err("a macro that expands itself must fail");

    assert!(
        error
            .to_string()
            .contains("Preprocessing macro A nests more than"),
        "the error should name the recursive macro: {error}"
    );
    // One `:macro` however deep the expansion went.
    assert!(
        error
            .to_string()
            .contains("recursive-macro.slaspec:macro:2 - ERROR"),
        "the error should name the line of the expansion: {error}"
    );
}
