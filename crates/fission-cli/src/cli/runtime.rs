//! `fission_cli runtime <language>`: the runtime module printed code imports.
//!
//! `decomp --lang python` prints `from fission_rt import *`; this command is
//! how a reader gets that module, offline, from the build that printed the
//! code. The bytes are `fission_pcode`'s `python_rt.py`, compiled in, so the
//! module always matches the printer. Nothing here runs Python.
//!
//! `--out DIR` writes `DIR/fission_rt.py`; `--out FILE` writes `FILE`. A file
//! that differs from this build's module is never replaced without `--force`,
//! and an identical one is left untouched (`written: false`).

use crate::cli::args::{RuntimeArgs, RuntimeLanguage};
use anyhow::{Context, Result};
use serde_json::json;
use std::io::Write;
use std::path::{Path, PathBuf};

/// The file name a directory target receives.
pub const PYTHON_MODULE_FILE: &str = "fission_rt.py";

fn module(language: RuntimeLanguage) -> (&'static str, u32) {
    match language {
        RuntimeLanguage::Python => (
            fission_decompiler::python_runtime_module(),
            fission_decompiler::PYTHON_RUNTIME_API,
        ),
    }
}

/// The file `--out` names: the module file inside an existing directory,
/// otherwise the path itself.
fn target_file(out: &Path) -> PathBuf {
    if out.is_dir() {
        out.join(PYTHON_MODULE_FILE)
    } else {
        out.to_path_buf()
    }
}

pub fn run_runtime(args: &RuntimeArgs) -> Result<()> {
    let (text, api) = module(args.language);
    let Some(out) = &args.out else {
        std::io::stdout().lock().write_all(text.as_bytes())?;
        return Ok(());
    };
    let path = target_file(out);
    let written = match std::fs::read(&path) {
        Ok(existing) if existing == text.as_bytes() => false,
        Ok(_) if !args.force => anyhow::bail!(
            "{} differs from this build's {} runtime and was left alone; pass --force to replace it",
            path.display(),
            args.language.as_str()
        ),
        Ok(_) => true,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
        Err(error) => {
            return Err(error).with_context(|| format!("cannot read {}", path.display()));
        }
    };
    if written {
        std::fs::write(&path, text).with_context(|| format!("cannot write {}", path.display()))?;
    }
    if args.json {
        let report = json!({
            "language": args.language.as_str(),
            "api": api,
            "path": path.to_string_lossy(),
            "written": written,
        });
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        let status = if written { "written" } else { "unchanged" };
        println!("{status}  {}", path.display());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_directory_receives_the_module_file_and_a_file_path_is_kept() {
        let dir = std::env::temp_dir();
        assert_eq!(target_file(&dir), dir.join(PYTHON_MODULE_FILE));
        let file = dir.join("fission-runtime-not-a-dir.py");
        assert_eq!(target_file(&file), file);
    }

    #[test]
    fn the_python_module_names_its_api() {
        let (text, api) = module(RuntimeLanguage::Python);
        assert_eq!(
            text.lines().next(),
            Some(format!("# fission_rt api {api}").as_str())
        );
    }
}
