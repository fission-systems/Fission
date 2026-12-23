//! Experimental LLVM IR output (`decomp --lang llvm-ir`, ADR 0037).

use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

const A64: &str = "crates/fission-sleigh/fixtures/a64_csel_select.so";
const A64_SEL_ZERO: &str = "0x103dc";

fn repo_root() -> PathBuf {
    PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
}

fn cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .current_dir(repo_root())
        .arg("--no-db")
        .args(args)
        .env_remove("FISSION_CONTRACT")
        .output()
        .expect("run fission_cli")
}

#[test]
fn text_output_is_a_well_formed_llvm_module_with_comment_banners() {
    let output = cli(&["decomp", A64, "--addr", A64_SEL_ZERO, "--lang", "llvm-ir"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("; ===="), "{text}");
    assert!(
        text.contains("define i32 @fn.sel_zero(i32 %a0, i32 %a1) {"),
        "{text}"
    );
    assert!(!text.lines().any(|line| line.starts_with("//")), "{text}");
}

/// External oracle check (ADR 0037): the emitted text parses and verifies
/// with LLVM's own tools. Run explicitly with `FISSION_LLVM_AS` set (or
/// `llvm-as`/`opt` on PATH):
///
/// ```text
/// cargo nextest run -p fission-cli --test integration llvm_ir_passes
/// ```
#[test]
#[ignore = "needs llvm-as/opt (FISSION_LLVM_AS, FISSION_OPT, or PATH)"]
fn llvm_ir_passes_external_llvm_tools() {
    let tool = |env_name: &str, default: &str| {
        std::env::var(env_name).unwrap_or_else(|_| default.to_string())
    };
    let llvm_as = tool("FISSION_LLVM_AS", "llvm-as");
    let opt = tool("FISSION_OPT", "opt");
    let output = cli(&[
        "decomp",
        A64,
        "--addr",
        A64_SEL_ZERO,
        "--lang",
        "llvm-ir",
        "--no-header",
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let ir = output.stdout;
    let run = |program: &str, args: &[&str]| {
        let mut child = Command::new(program)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|error| panic!("spawn {program}: {error}"));
        use std::io::Write;
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(&ir)
            .expect("write IR");
        let finished = child.wait_with_output().expect("wait");
        assert!(
            finished.status.success(),
            "{program} rejected the module: {}",
            String::from_utf8_lossy(&finished.stderr)
        );
    };
    run(&llvm_as, &["-", "-o", "/dev/null"]);
    run(&opt, &["-passes=verify", "-disable-output", "-"]);
}
