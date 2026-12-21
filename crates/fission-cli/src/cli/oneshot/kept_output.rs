//! What a command printed for a program, kept for the next run.
//!
//! `xrefs` and `callgraph` sweep the whole program to print an answer that
//! is a function of the loaded program and the command line. That answer is
//! kept in the analysis cache under a key built from both, and a run that
//! asks the same question prints it without sweeping anything
//! (`docs/ANALYSIS_CACHE.md`).
//!
//! The key holds every argument of the command line, the ones that cannot
//! change the answer too: a flag added later is part of the key without
//! anyone having to remember it. Only what a command wrote to standard
//! output before it returned success is kept; a command that fails prints
//! what it wrote and is run again next time.

use std::io::Write;
use std::sync::Arc;

use anyhow::{Context, Result};
use fission_core::analysis_cache::{self, Store};
use fission_loader::loader::LoadedBinary;

use crate::cli::args::OneShotArgs;

const NAMESPACE: &str = "command-output";
/// Bump when what is kept under a key changes.
const VERSION: u32 = 1;

/// Print what `render` writes for `cli` on `binary`, or what an earlier run
/// of the same command line on the same program wrote.
pub(super) fn print(
    cli: &OneShotArgs,
    binary: &LoadedBinary,
    render: impl FnOnce(&mut dyn Write) -> Result<()>,
) -> Result<()> {
    let mut stdout = std::io::stdout().lock();
    write(analysis_cache::active(), cli, binary, &mut stdout, render)
}

fn write(
    store: Option<Arc<Store>>,
    cli: &OneShotArgs,
    binary: &LoadedBinary,
    out: &mut dyn Write,
    render: impl FnOnce(&mut dyn Write) -> Result<()>,
) -> Result<()> {
    let Some(store) = store else {
        return render(out);
    };
    let mut key = store.key(NAMESPACE, VERSION);
    key.digest(&binary.state_fingerprint()).debug(cli);
    let key = key.finish();
    if let Some(kept) = store.load(NAMESPACE, &key) {
        return out.write_all(&kept).context("write kept output");
    }
    let mut text = Vec::new();
    let rendered = render(&mut text);
    // What a failing command wrote before it failed is printed as before.
    out.write_all(&text).context("write output")?;
    rendered?;
    store.store(NAMESPACE, &key, &text);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use fission_core::analysis_cache::Fingerprinter;
    use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder};

    fn store() -> (fission_util::tempdir::TempDir, Arc<Store>) {
        let dir = fission_util::tempdir::tempdir().expect("temp dir");
        let mut ambient = Fingerprinter::new("kept-output-test");
        ambient.str("ambient");
        let store = Arc::new(Store::new(dir.path().join("cache"), ambient.finish()));
        (dir, store)
    }

    fn program(byte: u8) -> LoadedBinary {
        LoadedBinaryBuilder::new("kept-output.bin".into(), DataBuffer::Heap(vec![byte; 16]))
            .format("TEST")
            .image_base(0x1000)
            .build()
            .expect("fixture")
    }

    /// Run the command, counting the renders in `renders`.
    fn run(
        store: Option<&Arc<Store>>,
        cli: &OneShotArgs,
        binary: &LoadedBinary,
        renders: &mut usize,
        text: &str,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        write(store.cloned(), cli, binary, &mut out, |out| {
            *renders += 1;
            out.write_all(text.as_bytes())?;
            Ok(())
        })
        .expect("the command succeeds");
        out
    }

    #[test]
    fn a_command_prints_what_it_printed_before_without_rendering_again() {
        let (_dir, store) = store();
        let binary = program(0x90);
        let cli = OneShotArgs {
            xrefs_cmd: true,
            json: true,
            ..Default::default()
        };
        let mut renders = 0;
        let first = run(
            Some(&store),
            &cli,
            &binary,
            &mut renders,
            "{\"refs\": []}\n",
        );
        assert_eq!(first, b"{\"refs\": []}\n");
        assert_eq!(renders, 1);
        // The text a second render would write is not what is printed.
        let second = run(
            Some(&store),
            &cli,
            &binary,
            &mut renders,
            "rendered again\n",
        );
        assert_eq!(second, first);
        assert_eq!(renders, 1);
        // An empty answer is an answer too.
        let quiet = OneShotArgs {
            callgraph_cmd: true,
            ..Default::default()
        };
        assert_eq!(run(Some(&store), &quiet, &binary, &mut renders, ""), b"");
        assert_eq!(run(Some(&store), &quiet, &binary, &mut renders, "x"), b"");
        assert_eq!(renders, 2);
    }

    #[test]
    fn output_is_kept_for_one_program_and_one_command_line() {
        let (_dir, store) = store();
        let binary = program(0x90);
        let cli = OneShotArgs {
            xrefs_cmd: true,
            ..Default::default()
        };
        let mut renders = 0;
        run(Some(&store), &cli, &binary, &mut renders, "kept\n");
        assert_eq!(renders, 1);

        let other_program = program(0xcc);
        let out = run(Some(&store), &cli, &other_program, &mut renders, "other\n");
        assert_eq!(out, b"other\n");
        assert_eq!(renders, 2);

        let edits: Vec<(&str, fn(&mut OneShotArgs))> = vec![
            ("--json", |cli| cli.json = true),
            ("--to", |cli| cli.xref_to = Some(0x1000)),
            ("--function", |cli| cli.xref_function = Some(0x1000)),
            ("--pcode", |cli| cli.xref_pcode = true),
            ("--no-disassembly", |cli| cli.xref_no_disassembly = true),
            ("the command", |cli| {
                cli.xrefs_cmd = false;
                cli.callgraph_cmd = true;
            }),
            ("callgraph --function", |cli| {
                cli.callgraph_function = Some(0x1000)
            }),
        ];
        for (what, edit) in edits {
            let mut edited = cli.clone();
            edit(&mut edited);
            let before = renders;
            let out = run(Some(&store), &edited, &binary, &mut renders, what);
            assert_eq!(out, what.as_bytes(), "{what}");
            assert_eq!(renders, before + 1, "{what} is part of the key");
        }

        // The control: the first command line still prints what it kept.
        let out = run(Some(&store), &cli, &binary, &mut renders, "again\n");
        assert_eq!(out, b"kept\n");
    }

    #[test]
    fn a_failed_command_prints_what_it_wrote_and_is_run_again() {
        let (_dir, store) = store();
        let binary = program(0x90);
        let cli = OneShotArgs {
            callgraph_cmd: true,
            ..Default::default()
        };
        let mut out = Vec::new();
        let failed = write(Some(Arc::clone(&store)), &cli, &binary, &mut out, |out| {
            out.write_all(b"partial")?;
            anyhow::bail!("no function there")
        });
        assert_eq!(failed.unwrap_err().to_string(), "no function there");
        assert_eq!(out, b"partial");
        assert_eq!(store.counters().stores, 0);

        let mut renders = 0;
        let out = run(Some(&store), &cli, &binary, &mut renders, "whole\n");
        assert_eq!(out, b"whole\n");
        assert_eq!(renders, 1);
    }

    #[test]
    fn without_a_store_every_run_renders() {
        let binary = program(0x90);
        let cli = OneShotArgs {
            xrefs_cmd: true,
            ..Default::default()
        };
        let mut renders = 0;
        assert_eq!(run(None, &cli, &binary, &mut renders, "one\n"), b"one\n");
        assert_eq!(run(None, &cli, &binary, &mut renders, "two\n"), b"two\n");
        assert_eq!(renders, 2);
    }
}
